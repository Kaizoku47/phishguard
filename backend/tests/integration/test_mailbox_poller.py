"""Mailbox polling: cursor, duplicates, skips and background lifecycle.

``app.services.mailbox.poller.client.session`` is replaced by a scripted fake, so
no network is touched. The database is the real isolated test database, because
the cursor and the audit trail are the point of these tests.
"""

from __future__ import annotations

import contextlib
from typing import Any

import pytest
from app.core.config import get_settings
from app.db.target import validate_test_target
from app.models import AuditEvent, EmailEvidence, MailboxCursor
from app.services.evidence import EvidenceStore
from app.services.mailbox import client as mailbox_client
from app.services.mailbox import poller as poller_module
from app.services.mailbox.client import MailboxError
from app.services.mailbox.poller import MailboxPoller
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

pytestmark = pytest.mark.integration

MESSAGE = (
    b"From: Alice <alice@example.com>\r\n"
    b"To: analyst@example.com\r\n"
    b"Subject: mailbox message\r\n"
    b"Date: Wed, 03 Dec 2026 10:00:00 +0000\r\n"
    b"Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\r\n"
    b"Message-ID: <m1@example.com>\r\n\r\n"
    b"Hello\r\n"
)


def mailbox_settings(tmp_path: Any):
    """Deterministic settings: no intel, no agent, no RDAP, mailbox on."""
    return get_settings().model_copy(
        update={
            "agent_enabled": False,
            "agent_api_key": None,
            "ai_scoring_enabled": False,
            "otx_api_key": None,
            "otx_enabled": False,
            "vt_enabled": False,
            "rdap_enabled": False,
            "dns_checks_enabled": False,
            "geo_enabled": False,
            "mailbox_enabled": True,
            "mailbox_host": "imap.example.com",
            "mailbox_user": "analyst@example.com",
            "mailbox_password": None,
            "mailbox_auth_mode": "oauth2",
            "mailbox_oauth_access_token": None,
            "mailbox_authserv_ids": "mx.google.com",
            "mailbox_folder": "INBOX",
            "mailbox_max_per_poll": 10,
            # These tests exercise the walk itself, so keep the historical
            # behaviour; the skip-history default has its own test.
            "mailbox_import_history": True,
            "evidence_root": tmp_path / "evidence",
        }
    )


class FakeLive:
    """Scripted stand-in for client.ImapSession."""

    def __init__(self, uidvalidity: int = 42, uids: list[int] | None = None) -> None:
        self.uidvalidity_value = uidvalidity
        self.uids = list(uids or [])
        self.sizes: dict[int, int] = {}
        self.messages: dict[int, bytes] = {}
        self.size_errors: dict[int, MailboxError] = {}
        self.fetch_errors: dict[int, MailboxError] = {}
        self.search_error: MailboxError | None = None
        self.searched_after: int | None = None

    def uidvalidity(self) -> int:
        return self.uidvalidity_value

    def max_uid(self) -> int:
        return max(self.uids) if self.uids else 0

    @contextlib.contextmanager
    def read_only(self):
        yield

    def uids_after(self, last_uid: int) -> list[int]:
        self.searched_after = last_uid
        if self.search_error is not None:
            raise self.search_error
        return [uid for uid in self.uids if uid > last_uid]

    def size_of(self, uid: int) -> int:
        if uid in self.size_errors:
            raise self.size_errors[uid]
        return self.sizes.get(uid, len(self.messages.get(uid, b"")))

    def fetch(self, uid: int):
        if uid in self.fetch_errors:
            raise self.fetch_errors[uid]
        payload = self.messages[uid]
        return mailbox_client.FetchedMessage(uid=uid, size_bytes=len(payload), payload=payload)


def install_fake(monkeypatch: pytest.MonkeyPatch, live: FakeLive) -> None:
    @contextlib.contextmanager
    def _session(_settings: Any):
        yield live

    monkeypatch.setattr(poller_module.client, "session", _session)


async def make_poller(tmp_path: Any) -> tuple[MailboxPoller, async_sessionmaker[Any], Any]:
    settings = mailbox_settings(tmp_path)
    validate_test_target(settings.database_url_test)
    engine = create_async_engine(settings.database_url_test, pool_pre_ping=True)
    factory: async_sessionmaker[Any] = async_sessionmaker(
        engine, expire_on_commit=False, autoflush=False
    )
    store = EvidenceStore(settings.evidence_root, settings.max_upload_bytes)
    return MailboxPoller(settings, store, factory), factory, engine


async def cursor_of(factory: async_sessionmaker[Any], folder: str = "INBOX") -> MailboxCursor:
    async with factory() as session:
        row = await session.scalar(select(MailboxCursor).where(MailboxCursor.folder == folder))
    assert row is not None
    return row


# -- cursor and transport ---------------------------------------------------


@pytest.mark.asyncio
async def test_ingests_new_messages_and_advances_the_cursor(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, clean_tables: None
) -> None:
    poller, factory, engine = await make_poller(tmp_path)
    live = FakeLive(uids=[3, 4])
    live.messages = {3: MESSAGE, 4: MESSAGE.replace(b"m1@", b"m2@")}
    install_fake(monkeypatch, live)
    try:
        counters = await poller.poll_once()

        assert counters["ingested"] == 2
        assert live.searched_after == 0
        row = await cursor_of(factory)
        assert row.last_uid == 4
        assert row.uidvalidity == 42

        async with factory() as session:
            stored = await session.scalar(select(func.count()).select_from(EmailEvidence))
            sources = (await session.execute(select(EmailEvidence.source))).scalars().all()
        assert stored == 2
        assert set(sources) == {"mailbox"}
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_a_second_cycle_only_asks_for_newer_uids(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, clean_tables: None
) -> None:
    poller, factory, engine = await make_poller(tmp_path)
    live = FakeLive(uids=[5])
    live.messages = {5: MESSAGE}
    install_fake(monkeypatch, live)
    try:
        await poller.poll_once()
        await poller.poll_once()

        assert live.searched_after == 5
        async with factory() as session:
            assert await session.scalar(select(func.count()).select_from(EmailEvidence)) == 1
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_same_digest_is_skipped_and_never_stored_twice(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, clean_tables: None
) -> None:
    poller, factory, engine = await make_poller(tmp_path)
    live = FakeLive(uids=[1, 2])
    # Two different UIDs carrying identical bytes: one message, delivered twice.
    live.messages = {1: MESSAGE, 2: MESSAGE}
    install_fake(monkeypatch, live)
    try:
        counters = await poller.poll_once()

        assert counters["ingested"] == 1
        assert counters["duplicates"] == 1
        async with factory() as session:
            assert await session.scalar(select(func.count()).select_from(EmailEvidence)) == 1
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_uidvalidity_change_resets_the_cursor_and_rescans(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, clean_tables: None
) -> None:
    poller, factory, engine = await make_poller(tmp_path)
    live = FakeLive(uidvalidity=42, uids=[1])
    live.messages = {1: MESSAGE}
    install_fake(monkeypatch, live)
    try:
        await poller.poll_once()
        # The server renumbered the folder: old UIDs mean nothing now.
        live.uidvalidity_value = 77
        live.uids = [1]
        counters = await poller.poll_once()

        # Re-scanned from zero, but the digest already exists, so nothing new.
        assert live.searched_after == 0
        assert counters["ingested"] == 0
        assert counters["duplicates"] == 1
        row = await cursor_of(factory)
        assert row.uidvalidity == 77
        async with factory() as session:
            events = (await session.execute(select(AuditEvent.event_type))).scalars().all()
        assert "mailbox_uidvalidity_changed" in events
    finally:
        await engine.dispose()
