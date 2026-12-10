"""Poller failure behaviour: skips, retries, overlap and shutdown.

Appended to the polling suite as a separate module so each file stays readable.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest
from app.models import AuditEvent, EmailEvidence, MailboxCursor
from app.services.mailbox import poller as poller_module
from app.services.mailbox.client import MailboxError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker

from tests.integration.test_mailbox_poller import (
    MESSAGE,
    FakeLive,
    install_fake,
    make_poller,
)

pytestmark = pytest.mark.integration


async def audit_types(factory: async_sessionmaker[Any]) -> list[str]:
    async with factory() as session:
        return list((await session.execute(select(AuditEvent.event_type))).scalars().all())


async def count_evidence(factory: async_sessionmaker[Any]) -> int:
    async with factory() as session:
        return await session.scalar(select(func.count()).select_from(EmailEvidence)) or 0


@pytest.mark.asyncio
async def test_an_oversized_message_is_audited_and_skipped_without_download(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, clean_tables: None
) -> None:
    poller, factory, engine = await make_poller(tmp_path)
    live = FakeLive(uids=[1, 2])
    live.messages = {1: MESSAGE, 2: MESSAGE}
    # Bigger than max_upload_bytes: it must never be fetched.
    live.sizes[1] = poller._settings.max_upload_bytes + 1
    install_fake(monkeypatch, live)
    try:
        counters = await poller.poll_once()

        assert counters["skipped"] == 1
        assert counters["ingested"] == 1
        # The oversized UID did not stop the cycle: UID 2 was still ingested.
        assert await count_evidence(factory) == 1
        assert "mailbox_message_skipped" in await audit_types(factory)
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_a_transient_fetch_failure_does_not_advance_the_cursor(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, clean_tables: None
) -> None:
    poller, factory, engine = await make_poller(tmp_path)
    live = FakeLive(uids=[1, 2])
    live.messages = {1: MESSAGE, 2: MESSAGE.replace(b"m1@", b"m2@")}
    live.fetch_errors[2] = MailboxError("fetch_failed")
    install_fake(monkeypatch, live)
    try:
        first = await poller.poll_once()

        assert first["ingested"] == 1
        async with factory() as session:
            cursor = await session.scalar(select(MailboxCursor))
        assert cursor is not None
        # UID 2 failed transiently, so the cursor stops at 1 and retries later.
        assert cursor.last_uid == 1
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_a_connection_failure_leaves_everything_untouched(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, clean_tables: None
) -> None:
    poller, factory, engine = await make_poller(tmp_path)

    import contextlib

    @contextlib.contextmanager
    def _broken(_settings: Any):
        raise MailboxError("connect_failed")
        yield  # pragma: no cover

    monkeypatch.setattr(poller_module.client, "session", _broken)
    try:
        counters = await poller.poll_once()

        assert counters["failed"] == 1
        assert await count_evidence(factory) == 0
        async with factory() as session:
            cursor = await session.scalar(select(MailboxCursor))
        assert cursor is not None
        assert cursor.last_uid == 0
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_a_newer_uid_stops_at_the_first_transient_failure(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, clean_tables: None
) -> None:
    """Messages must be ingested in order: a gap cannot be skipped over."""
    poller, factory, engine = await make_poller(tmp_path)
    live = FakeLive(uids=[1, 2, 3])
    for uid in (1, 2, 3):
        live.messages[uid] = MESSAGE.replace(b"m1@", f"m{uid}@".encode())
    live.fetch_errors[2] = MailboxError("fetch_failed")
    install_fake(monkeypatch, live)
    try:
        counters = await poller.poll_once()

        assert counters["ingested"] == 1
        # UID 3 was NOT fetched: it would leave a hole in the cursor.
        assert await count_evidence(factory) == 1
        async with factory() as session:
            cursor = await session.scalar(select(MailboxCursor))
        assert cursor is not None
        assert cursor.last_uid == 1
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_overlapping_cycles_do_not_run_twice(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, clean_tables: None
) -> None:
    poller, factory, engine = await make_poller(tmp_path)
    live = FakeLive(uids=[1])
    live.messages = {1: MESSAGE}
    install_fake(monkeypatch, live)
    try:
        results = await asyncio.gather(poller.poll_once(), poller.poll_once())

        assert sum(1 for item in results if item.get("skipped_overlap")) == 1
        assert await count_evidence(factory) == 1
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_the_background_task_starts_and_stops_cleanly(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, clean_tables: None
) -> None:
    poller, factory, engine = await make_poller(tmp_path)
    live = FakeLive(uids=[])
    install_fake(monkeypatch, live)
    try:
        poller.start()
        assert poller._task is not None
        await asyncio.sleep(0.05)
        await poller.stop()
        assert poller._task is None
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_disabled_mailbox_starts_no_task(tmp_path: Any) -> None:
    poller, factory, engine = await make_poller(tmp_path)
    try:
        poller._settings = poller._settings.model_copy(update={"mailbox_enabled": False})
        poller.start()
        assert poller._task is None
    finally:
        await engine.dispose()
