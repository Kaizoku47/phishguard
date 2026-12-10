"""End-to-end: a mailbox message scores on verified authentication only.

Polling itself no longer investigates: collection and detection are separate, so
each test here runs the operator-driven step (``run_investigation``) explicitly.
What is under test is the *scoring rule*, not the trigger.
"""

from __future__ import annotations

from typing import Any

import pytest
from sqlalchemy import select

from tests.integration.test_mailbox_poller import (
    MESSAGE,
    FakeLive,
    install_fake,
    make_poller,
)

pytestmark = pytest.mark.integration

SPOOFED_INBOX_MESSAGE = (
    b"From: Microsoft Account Team <security@ms-account-verify.com>\r\n"
    b"To: analyst@example.com\r\n"
    b"Subject: Verify your account\r\n"
    b"Date: Wed, 03 Dec 2026 10:00:00 +0000\r\n"
    b"Authentication-Results: mx.google.com; spf=fail; dkim=fail; dmarc=fail\r\n"
    b"Message-ID: <spoof@example.com>\r\n\r\n"
    b"Click here to verify https://ms-account-verify.com/verify\r\n"
)


async def investigate_after_poll(poller: Any, factory: Any) -> None:
    """Run the operator-triggered investigation for the one collected message."""
    from app.models import EmailEvidence
    from app.services.analysis.service import run_investigation

    async with factory() as session:
        evidence_id = await session.scalar(select(EmailEvidence.id))
    assert evidence_id is not None
    await run_investigation(evidence_id, factory, poller._settings)


async def ingest_one(tmp_path: Any, monkeypatch: pytest.MonkeyPatch, payload: bytes) -> Any:
    poller, factory, engine = await make_poller(tmp_path)
    live = FakeLive(uids=[1])
    live.messages = {1: payload}
    install_fake(monkeypatch, live)
    counters = await poller.poll_once()
    assert counters["ingested"] == 1
    await investigate_after_poll(poller, factory)
    return factory, engine


@pytest.mark.asyncio
async def test_mailbox_message_with_three_failures_is_capped_at_30(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, clean_tables: None
) -> None:
    from app.models import AnalysisResult

    factory, engine = await ingest_one(tmp_path, monkeypatch, SPOOFED_INBOX_MESSAGE)
    try:
        async with factory() as session:
            analysis = await session.scalar(select(AnalysisResult))
        assert analysis is not None
        signal_ids = {item["id"]: item for item in analysis.signals}
        assert "auth_results_unverifiable" not in signal_ids
        assert "auth_results_verified" in signal_ids
        auth_points = sum(
            signal_ids[key]["contribution"]
            for key in ("dmarc_fail", "spf_fail", "dkim_fail")
            if key in signal_ids
        )
        assert auth_points == 30
        assert analysis.risk_band in {"high", "critical"}
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_mailbox_message_with_passing_auth_gains_zero_points_from_auth(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, clean_tables: None
) -> None:
    from app.models import AnalysisResult

    factory, engine = await ingest_one(tmp_path, monkeypatch, MESSAGE)
    try:
        async with factory() as session:
            analysis = await session.scalar(select(AnalysisResult))
        assert analysis is not None
        signal_ids = {item["id"]: item for item in analysis.signals}
        assert "auth_results_verified" in signal_ids
        assert "dmarc_fail" not in signal_ids
        assert signal_ids["auth_results_verified"]["contribution"] == 0
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_an_uploaded_message_never_scores_from_its_auth_header(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, clean_tables: None
) -> None:
    """Same bytes, uploaded instead of pulled: authentication stays unverified."""
    from app.models import AnalysisResult

    poller, factory, engine = await make_poller(tmp_path)
    from app.services.evidence import EvidenceStore
    from app.services.ingestion import ingest_message

    async def chunks():
        yield SPOOFED_INBOX_MESSAGE

    try:
        await ingest_message(
            chunks(),
            "message/rfc822",
            poller._settings,
            EvidenceStore(poller._settings.evidence_root, poller._settings.max_upload_bytes),
            factory,
        )
        async with factory() as session:
            analysis = await session.scalar(select(AnalysisResult))
        assert analysis is not None
        signal_ids = {item["id"]: item for item in analysis.signals}
        # The forged dmarc=fail header is ignored, so the honest signal remains.
        assert "dmarc_fail" not in signal_ids
        assert signal_ids["auth_results_unverifiable"]["evaluated"] is False
        assert signal_ids["auth_results_unverifiable"]["contribution"] == 0
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_an_unvalidated_authserv_id_keeps_authentication_unverified(
    tmp_path: Any, monkeypatch: pytest.MonkeyPatch, clean_tables: None
) -> None:
    from app.models import AnalysisResult

    poller, factory, engine = await make_poller(tmp_path)
    # The operator trusts their own server, but this build has not validated it.
    poller._settings = poller._settings.model_copy(
        update={"mailbox_authserv_ids": "mx.example.com"}
    )
    payload = SPOOFED_INBOX_MESSAGE.replace(b"mx.google.com", b"mx.example.com")
    live = FakeLive(uids=[1])
    live.messages = {1: payload}
    install_fake(monkeypatch, live)
    try:
        await poller.poll_once()
        await investigate_after_poll(poller, factory)
        async with factory() as session:
            analysis = await session.scalar(select(AnalysisResult))
        assert analysis is not None
        signal_ids = {item["id"]: item for item in analysis.signals}
        assert "dmarc_fail" not in signal_ids
        assert signal_ids["auth_results_unverifiable"]["evaluated"] is False
    finally:
        await engine.dispose()
