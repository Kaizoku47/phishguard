"""First-run behaviour: do not crawl a decade of mail before today's."""

from __future__ import annotations

from typing import Any

import pytest
from app.models import EmailEvidence, MailboxCursor
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker

from tests.integration.test_mailbox_poller import (
    MESSAGE,
    FakeLive,
    install_fake,
    make_poller,
)

pytestmark = pytest.mark.integration


class CountingLive(FakeLive):
    """Records every SEARCH so the test can assert what was asked for."""

    def __init__(self, uidvalidity: int = 42, uids: list[int] | None = None) -> None:
        super().__init__(uidvalidity=uidvalidity, uids=uids)
        self.searches: list[int] = []
        self.max_uid_calls = 0

    def uids_after(self, last_uid: int) -> list[int]:
        self.searches.append(last_uid)
        return super().uids_after(last_uid)

    def max_uid(self) -> int:
        self.max_uid_calls += 1
        return super().max_uid()


async def _cursor(factory: async_sessionmaker) -> MailboxCursor:
    async with factory() as session:
        row = await session.scalar(select(MailboxCursor))
    assert row is not None
    return row


@pytest.mark.asyncio
async def test_first_run_skips_existing_history_when_history_is_off(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, clean_tables: None
) -> None:
    poller, factory, engine = await make_poller(tmp_path)
    poller._settings = poller._settings.model_copy(update={"mailbox_import_history": False})
    # A mailbox that already holds a decade of mail.
    live = CountingLive(uids=[1, 2, 3, 4000])
    for uid in (1, 2, 3, 4000):
        live.messages[uid] = MESSAGE.replace(b"m1@", f"old-{uid}@".encode())
    install_fake(monkeypatch, live)
    try:
        counters = await poller.poll_once()

        # Nothing historical is ingested, and the first search starts above the
        # newest existing UID, so only mail arriving afterwards is seen.
        assert counters["ingested"] == 0
        assert live.searches == [4000]
        assert (await _cursor(factory)).last_uid == 4000
        async with factory() as session:
            stored = await session.scalar(select(func.count()).select_from(EmailEvidence))
        assert stored == 0
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_import_history_walks_from_the_oldest_message(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, clean_tables: None
) -> None:
    poller, factory, engine = await make_poller(tmp_path)
    poller._settings = poller._settings.model_copy(update={"mailbox_import_history": True})
    live = CountingLive(uids=[1, 2])
    live.messages = {1: MESSAGE, 2: MESSAGE.replace(b"m1@", b"m2@")}
    install_fake(monkeypatch, live)
    try:
        await poller.poll_once()

        assert live.searches == [0]
        assert live.max_uid_calls == 0
        async with factory() as session:
            stored = await session.scalar(select(func.count()).select_from(EmailEvidence))
        assert stored == 2
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_history_import_is_on_by_default(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, clean_tables: None
) -> None:
    """The default backfills: a first connection collects the whole folder.

    Without this, an operator connects and sees an empty inbox while the
    mailbox holds years of mail.
    """
    poller, factory, engine = await make_poller(tmp_path)
    assert poller._settings.mailbox_import_history is True
    live = CountingLive(uids=[1, 2])
    live.messages = {1: MESSAGE, 2: MESSAGE.replace(b"m1@", b"m2@")}
    install_fake(monkeypatch, live)
    try:
        counters = await poller.poll_once()

        assert counters["ingested"] == 2
        assert live.max_uid_calls == 0
        async with factory() as session:
            stored = await session.scalar(select(func.count()).select_from(EmailEvidence))
        assert stored == 2
    finally:
        await engine.dispose()
