"""Background mailbox polling.

One cycle: open IMAPS -> read UIDVALIDITY -> find UIDs above the stored cursor ->
size-check -> fetch -> skip duplicates -> hand the bytes to the existing
``ingest_message`` pipeline -> advance the cursor.

The cursor is advanced **per message, after** that message is fully ingested.
A transient failure therefore leaves the cursor where it was, and the next cycle
retries the same UID. A message that can never succeed (oversized, or the server
refuses it) is recorded in ``audit_events`` and only then passed over.

Concurrency: :class:`MailboxPoller` holds a lock for the whole cycle, so two
cycles can never overlap even if a tick is slow.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.core.config import Settings
from app.models import AuditEvent, EmailEvidence, MailboxCursor
from app.models.audit_event import (
    EVENT_MAILBOX_MESSAGE_SKIPPED,
    EVENT_MAILBOX_POLL_COMPLETED,
    EVENT_MAILBOX_UIDVALIDITY_CHANGED,
)
from app.models.email_evidence import SOURCE_MAILBOX
from app.services.evidence import EvidenceStore
from app.services.ingestion import ingest_message
from app.services.mailbox import client
from app.services.mailbox.client import MailboxError

logger = logging.getLogger(__name__)

SessionFactory = async_sessionmaker[Any]

#: Transient-looking failures are retried on the next cycle. A permanent one is
#: audited and passed over so the mailbox cannot be wedged by one bad message.
TRANSIENT_REASONS: frozenset[str] = frozenset(
    {
        "connect_timeout",
        "connect_failed",
        "tls_failed",
        "fetch_failed",
        "search_failed",
        "size_fetch_failed",
        "uidvalidity_failed",
        "select_failed",
        "provider_timeout",
    }
)


def _digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


class MailboxPoller:
    """Owns one mailbox folder's polling cycle."""

    def __init__(
        self,
        settings: Settings,
        store: EvidenceStore,
        session_factory: SessionFactory,
        semaphore: asyncio.Semaphore | None = None,
    ) -> None:
        self._settings = settings
        self._store = store
        self._session_factory = session_factory
        self._semaphore = semaphore
        self._lock = asyncio.Lock()
        self._task: asyncio.Task[None] | None = None
        self._stop = asyncio.Event()
        # The most recent failure reason, kept in memory only. The status
        # endpoint reads it so the panel can say why collection stopped instead
        # of only that it did. It is a reason code, never a server reply and
        # never a credential; it is cleared by the next successful cycle.
        self.last_failure: str | None = None

    # -- cursor -------------------------------------------------------------

    async def _cursor(self) -> tuple[MailboxCursor, bool]:
        """Load or create the cursor row. Returns ``(row, created)``.

        A new row starts at UID 0. The caller moves it to the newest UID before
        the first search unless history import was requested, so a large mailbox
        does not crawl years of old mail before reaching today's.
        """
        folder = self._settings.mailbox_folder
        async with self._session_factory() as session, session.begin():
            row = await session.scalar(
                select(MailboxCursor).where(MailboxCursor.folder == folder).with_for_update()
            )
            if row is None:
                row = MailboxCursor(folder=folder, uidvalidity=0, last_uid=0)
                session.add(row)
                await session.flush()
                return row, True
            return row, False

    async def _save_cursor(self, *, uidvalidity: int, last_uid: int, ingested: int = 0) -> None:
        folder = self._settings.mailbox_folder
        async with self._session_factory() as session, session.begin():
            await session.execute(
                update(MailboxCursor)
                .where(MailboxCursor.folder == folder)
                .values(
                    uidvalidity=uidvalidity,
                    last_uid=last_uid,
                    ingested_count=MailboxCursor.ingested_count + ingested,
                )
            )

    async def _already_ingested(self, digest: str) -> bool:
        async with self._session_factory() as session:
            found = await session.scalar(
                select(EmailEvidence.id).where(EmailEvidence.sha256 == digest).limit(1)
            )
        return found is not None

    async def _audit(self, event_type: str, detail: dict[str, Any]) -> None:
        """Record an audit event. Content and credentials are never included."""
        try:
            async with self._session_factory() as session, session.begin():
                session.add(AuditEvent(event_type=event_type, detail=detail, actor="mailbox"))
        except SQLAlchemyError:
            logger.warning("mailbox audit event could not be stored: %s", event_type)

    # -- one cycle ----------------------------------------------------------

    async def poll_once(self) -> dict[str, int]:
        """Run one polling cycle. Returns counters; never raises.

        Every failure is logged and classified. A connection problem ends the
        cycle with the cursor untouched, so nothing is skipped permanently
        because the mailbox was briefly unavailable.
        """
        if self._lock.locked():
            # A slow cycle holds the lock; the next tick simply does nothing.
            return {"skipped_overlap": 1}
        async with self._lock:
            return await self._poll_locked()

    async def _poll_locked(self) -> dict[str, int]:
        counters = {"found": 0, "ingested": 0, "duplicates": 0, "failed": 0, "skipped": 0}
        cursor, fresh = await self._cursor()
        last_uid = cursor.last_uid
        uidvalidity = cursor.uidvalidity

        try:
            with client.session(self._settings) as live:
                current_validity = live.uidvalidity()
                if uidvalidity and current_validity != uidvalidity:
                    # Old UIDs are meaningless now. Re-scan; digests prevent
                    # duplicates, so nothing is ingested twice.
                    await self._audit(
                        EVENT_MAILBOX_UIDVALIDITY_CHANGED,
                        {"folder": self._settings.mailbox_folder, "new": current_validity},
                    )
                    last_uid = 0
                uidvalidity = current_validity
                if fresh and not self._settings.mailbox_import_history:
                    # Start where the mailbox is now. Without this, a first
                    # connection to a large account ingests from the oldest
                    # message and can take hours to reach new mail.
                    newest = live.max_uid()
                    last_uid = newest
                    logger.info(
                        "mailbox first run: starting after UID %s (history import is off)",
                        newest,
                    )
                await self._save_cursor(uidvalidity=uidvalidity, last_uid=last_uid)

                with live.read_only():
                    uids = live.uids_after(last_uid)[: self._settings.mailbox_max_per_poll]
                    counters["found"] = len(uids)

                    for uid in uids:
                        outcome = await self._ingest_uid(live, uid, counters)
                        if outcome is None:
                            # Transient: leave the cursor here and stop the
                            # cycle so the same UID is retried next time.
                            break
                        last_uid = uid
                        await self._save_cursor(
                            uidvalidity=uidvalidity,
                            last_uid=last_uid,
                            ingested=1 if outcome == "ingested" else 0,
                        )
        except MailboxError as exc:
            if exc.reason in TRANSIENT_REASONS:
                logger.warning("mailbox poll postponed: %s", exc.reason)
            else:
                logger.warning("mailbox poll failed: %s", exc.reason)
            counters["failed"] += 1
            self.last_failure = exc.reason
            return counters
        except Exception:  # noqa: BLE001 - a poll must never crash the app
            logger.exception("unexpected mailbox poll failure")
            counters["failed"] += 1
            self.last_failure = "provider_error"
            return counters

        # A cycle that reached the server clears the previous failure: the
        # stored credential is still accepted, so the earlier reason no longer
        # describes the mailbox.
        self.last_failure = None
        if counters["found"]:
            await self._audit(
                EVENT_MAILBOX_POLL_COMPLETED,
                {"folder": self._settings.mailbox_folder, **counters},
            )
        return counters

    async def _ingest_uid(
        self, live: client.ImapSession, uid: int, counters: dict[str, int]
    ) -> str | None:
        """Ingest one UID. Returns the outcome, or None for a transient failure."""
        max_bytes = self._settings.max_upload_bytes
        try:
            size = live.size_of(uid)
            if size > max_bytes:
                # Never download it. Audit, then pass over permanently.
                await self._audit(
                    EVENT_MAILBOX_MESSAGE_SKIPPED,
                    {"folder": self._settings.mailbox_folder, "uid": uid, "reason": "oversized"},
                )
                counters["skipped"] += 1
                logger.warning("mailbox message %s skipped: oversized", uid)
                return "skipped"
            fetched = live.fetch(uid)
        except MailboxError as exc:
            if exc.reason in TRANSIENT_REASONS:
                logger.warning("mailbox message %s deferred: %s", uid, exc.reason)
                return None
            await self._audit(
                EVENT_MAILBOX_MESSAGE_SKIPPED,
                {"folder": self._settings.mailbox_folder, "uid": uid, "reason": exc.reason},
            )
            counters["skipped"] += 1
            logger.warning("mailbox message %s skipped: %s", uid, exc.reason)
            return "skipped"

        digest = _digest(fetched.payload)
        if await self._already_ingested(digest):
            counters["duplicates"] += 1
            return "duplicate"

        try:
            await ingest_message(
                _single_chunk(fetched.payload),
                "message/rfc822",
                self._settings,
                self._store,
                self._session_factory,
                self._semaphore,
                source=SOURCE_MAILBOX,
                # Recorded so the inbox can show one folder's mail at a time.
                mailbox_folder=self._settings.mailbox_folder,
                # Collection only. The inbox lists the message; the operator
                # starts its investigation from the UI, which calls
                # POST /emails/{id}/analyze. Polling therefore costs one fetch
                # per message instead of a score, an OTX/RDAP round-trip and an
                # AI narrative for every newsletter in the mailbox.
                investigate=False,
            )
        except Exception as exc:  # noqa: BLE001 - classified below
            # A staging or parse rejection is permanent for this message; a
            # database or storage outage is not. Only the permanent class may be
            # passed over, otherwise a brief outage would silently drop mail.
            if _is_permanent_ingest_failure(exc):
                await self._audit(
                    EVENT_MAILBOX_MESSAGE_SKIPPED,
                    {
                        "folder": self._settings.mailbox_folder,
                        "uid": uid,
                        "reason": type(exc).__name__,
                    },
                )
                counters["skipped"] += 1
                logger.warning("mailbox message %s skipped: %s", uid, type(exc).__name__)
                return "skipped"
            logger.warning("mailbox message %s deferred: %s", uid, type(exc).__name__)
            return None

        counters["ingested"] += 1
        return "ingested"

    # -- background loop ----------------------------------------------------

    async def _run(self) -> None:
        interval = self._settings.mailbox_poll_seconds
        logger.info("mailbox polling started for folder %s", self._settings.mailbox_folder)
        try:
            while not self._stop.is_set():
                if not self._settings.mailbox_enabled:
                    return
                try:
                    counters = await self.poll_once()
                    if counters.get("ingested"):
                        logger.info("mailbox poll ingested %s message(s)", counters["ingested"])
                except asyncio.CancelledError:
                    raise
                except Exception:  # noqa: BLE001 - the loop must survive
                    logger.exception("mailbox polling cycle failed")
                try:
                    await asyncio.wait_for(self._stop.wait(), timeout=interval)
                except TimeoutError:
                    continue
        finally:
            logger.info("mailbox polling stopped")

    def start(self) -> None:
        """Start the background task if the feature is enabled."""
        if not self._settings.mailbox_enabled or self._task is not None:
            return
        self._task = asyncio.create_task(self._run(), name="phishguard-mailbox-poll")

    async def stop(self) -> None:
        """Signal the loop and wait for it to finish."""
        self._stop.set()
        task = self._task
        self._task = None
        if task is None:
            return
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            # Expected: stop() is how the loop is told to end.
            logger.debug("mailbox polling task cancelled")
        except Exception:  # noqa: BLE001 - shutdown must not raise
            logger.warning("mailbox polling task ended with an error")


def _single_chunk(payload: bytes):
    """Adapt one byte blob to the async-chunk iterator the pipeline expects."""

    async def _iterator():
        yield payload

    return _iterator()


def _is_permanent_ingest_failure(exc: Exception) -> bool:
    """True when retrying the same message can never succeed.

    Payload and parse rejections are permanent; infrastructure errors are not.
    """
    from app.core.exceptions import (
        EmptyPayloadError,
        ParsingNotCompleteError,
        PayloadTooLargeError,
        UnsupportedMediaTypeError,
    )

    return isinstance(
        exc,
        (
            PayloadTooLargeError,
            EmptyPayloadError,
            UnsupportedMediaTypeError,
            ParsingNotCompleteError,
        ),
    )


__all__ = ["MailboxPoller", "TRANSIENT_REASONS"]
