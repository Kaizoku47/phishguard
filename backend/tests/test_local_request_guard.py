"""Regression tests for local Host and browser-origin guards."""

from __future__ import annotations

from typing import Any

import pytest
from app.api.v1 import emails as emails_module
from app.core.config import Settings
from app.core.request_guard import canonical_origin
from app.main import create_app
from fastapi.testclient import TestClient

LOCAL_HOST = "127.0.0.1:8000"
TRUSTED_ORIGIN = "http://localhost:5173"
MISSING_UUID = "00000000-0000-0000-0000-000000000000"


def _client(*, origins: tuple[str, ...] = (TRUSTED_ORIGIN,)) -> TestClient:
    settings = Settings(
        _env_file=None,
        PHISHGUARD_ENVIRONMENT="test",
        PHISHGUARD_CORS_ORIGINS=list(origins),
    )
    return TestClient(create_app(settings))


def _upload(client: TestClient, headers: dict[str, str]) -> Any:
    return client.post(
        "/api/v1/emails",
        headers={"Content-Type": "message/rfc822", **headers},
        content=b"",
    )


@pytest.mark.parametrize(
    "host",
    ["127.0.0.1:8000", "localhost:8000", "[::1]:8000", "testserver"],
)
def test_accepted_host_authorities(host: str) -> None:
    headers = {} if host == "testserver" else {"Host": host}
    with _client() as client:
        response = client.get("/health", headers=headers)

    assert response.status_code == 200


@pytest.mark.parametrize(
    "host",
    [
        "evil.example:8000",
        "localhost.attacker.example:8000",
        "127.0.0.1:9000",
        "127.0.0.1",
        "127.0.0.1:abc",
        "127.0.0.1:08000",
        "127.0.0.1:8000:9000",
        "[::1]:bad",
    ],
)
def test_rejected_host_authorities(host: str) -> None:
    with _client() as client:
        response = client.get("/health", headers={"Host": host})

    assert response.status_code == 403
    assert response.json() == {"detail": "Request rejected."}


def test_rejected_response_keeps_security_headers() -> None:
    with _client() as client:
        response = client.get("/health", headers={"Host": "evil.example:8000"})

    assert response.status_code == 403
    assert response.headers["X-Content-Type-Options"] == "nosniff"


def test_duplicate_host_header_is_rejected() -> None:
    with _client() as client:
        response = client.get(
            "/health",
            headers=[("host", LOCAL_HOST), ("host", "evil.example:8000")],
        )

    assert response.status_code == 403


def test_forwarded_host_cannot_override_validated_host() -> None:
    with _client() as client:
        valid_host = client.get(
            "/health",
            headers={"Host": LOCAL_HOST, "X-Forwarded-Host": "evil.example"},
        )
        attacker_host = client.get(
            "/health",
            headers={"Host": "evil.example:8000", "X-Forwarded-Host": LOCAL_HOST},
        )

    assert valid_host.status_code == 200
    assert attacker_host.status_code == 403


def test_rejected_host_never_reaches_upload_handler(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called: dict[str, bool] = {"value": False}

    async def fake_ingest(*args: Any, **kwargs: Any) -> dict[str, Any]:
        called["value"] = True
        return {}

    monkeypatch.setattr(emails_module, "ingest_message", fake_ingest)
    with _client() as client:
        response = _upload(client, {"Host": "evil.example:8000"})

    assert response.status_code == 403
    assert called["value"] is False


def test_trusted_origin_reaches_upload_validation() -> None:
    with _client() as client:
        response = _upload(client, {"Host": LOCAL_HOST, "Origin": TRUSTED_ORIGIN})

    assert response.status_code == 422
    assert response.json() == {"detail": "Request could not be processed."}


def test_request_without_origin_is_supported() -> None:
    with _client() as client:
        response = _upload(client, {"Host": LOCAL_HOST})

    assert response.status_code == 422


@pytest.mark.parametrize(
    "origin",
    [
        "http://evil.example:8000",
        "null",
        "not-an-origin",
        "http://localhost:9999",
        "ftp://localhost:5173",
        "http://evil.localhost:5173",
        "http://localhost:5173/",
    ],
)
def test_rejected_origins_never_reach_upload(origin: str) -> None:
    with _client() as client:
        response = _upload(client, {"Host": LOCAL_HOST, "Origin": origin})

    assert response.status_code == 403
    assert response.json() == {"detail": "Request rejected."}


def test_read_request_with_untrusted_origin_is_allowed() -> None:
    with _client() as client:
        response = client.get(
            "/health",
            headers={"Host": LOCAL_HOST, "Origin": "http://evil.example:8000"},
        )

    assert response.status_code == 200


def test_untrusted_origin_never_reaches_delete(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called: dict[str, bool] = {"value": False}

    async def fake_delete(*args: Any, **kwargs: Any) -> dict[str, Any]:
        called["value"] = True
        return {}

    monkeypatch.setattr(emails_module, "delete_evidence", fake_delete)
    with _client() as client:
        response = client.delete(
            f"/api/v1/emails/{MISSING_UUID}",
            headers={"Host": LOCAL_HOST, "Origin": "http://evil.example:8000"},
        )

    assert response.status_code == 403
    assert called["value"] is False


@pytest.mark.parametrize(
    "origin",
    [
        " http://localhost:5173",
        "http://localhost:5173 ",
        "http://localhost:5173\t",
        "http://local host:5173",
        "http://localhost:5173\n",
    ],
)
def test_rejected_origin_whitespace(origin: str) -> None:
    with _client() as client:
        response = _upload(client, {"Host": LOCAL_HOST, "Origin": origin})

    assert response.status_code == 403
    assert response.json() == {"detail": "Request rejected."}


@pytest.mark.parametrize(
    "origin",
    [
        " http://localhost:5173",
        "http://localhost:5173 ",
        "http://localhost:5173\t",
        "http://localhost:5173\n",
        "http://localhost:5173\r\n",
        "http://local host:5173",
        "http://localhost:5173 /",
    ],
)
def test_canonical_origin_rejects_all_whitespace(origin: str) -> None:
    assert canonical_origin(origin) is None


def test_valid_trusted_origin_still_accepted() -> None:
    assert canonical_origin(TRUSTED_ORIGIN) == TRUSTED_ORIGIN
    with _client() as client:
        response = _upload(client, {"Host": LOCAL_HOST, "Origin": TRUSTED_ORIGIN})

    assert response.status_code == 422


def test_missing_origin_still_accepted_for_non_browser() -> None:
    with _client() as client:
        response = _upload(client, {"Host": LOCAL_HOST})

    assert response.status_code == 422


def test_duplicate_identical_origin_header_is_rejected() -> None:
    with _client() as client:
        response = client.post(
            "/api/v1/emails",
            headers=[
                ("host", LOCAL_HOST),
                ("origin", TRUSTED_ORIGIN),
                ("origin", TRUSTED_ORIGIN),
                ("content-type", "message/rfc822"),
            ],
            content=b"",
        )

    assert response.status_code == 403
    assert response.json() == {"detail": "Request rejected."}


def test_duplicate_conflicting_origin_header_is_rejected() -> None:
    with _client() as client:
        response = client.post(
            "/api/v1/emails",
            headers=[
                ("host", LOCAL_HOST),
                ("origin", TRUSTED_ORIGIN),
                ("origin", "http://evil.example:8000"),
                ("content-type", "message/rfc822"),
            ],
            content=b"",
        )

    assert response.status_code == 403
    assert response.json() == {"detail": "Request rejected."}


@pytest.mark.parametrize(
    "origin",
    [
        " http://localhost:5173",
        "http://localhost:5173 ",
        "http://localhost:5173\t",
        "http://localhost:5173\n",
    ],
)
def test_rejected_origin_never_reaches_upload_handler(
    origin: str,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called: dict[str, bool] = {"value": False}

    async def fake_ingest(*args: Any, **kwargs: Any) -> dict[str, Any]:
        called["value"] = True
        return {}

    monkeypatch.setattr(emails_module, "ingest_message", fake_ingest)
    with _client() as client:
        response = _upload(client, {"Host": LOCAL_HOST, "Origin": origin})

    assert response.status_code == 403
    assert called["value"] is False


def test_duplicate_origin_never_reaches_upload_handler(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    called: dict[str, bool] = {"value": False}

    async def fake_ingest(*args: Any, **kwargs: Any) -> dict[str, Any]:
        called["value"] = True
        return {}

    monkeypatch.setattr(emails_module, "ingest_message", fake_ingest)
    with _client() as client:
        response = client.post(
            "/api/v1/emails",
            headers=[
                ("host", LOCAL_HOST),
                ("origin", TRUSTED_ORIGIN),
                ("origin", TRUSTED_ORIGIN),
                ("content-type", "message/rfc822"),
            ],
            content=b"",
        )

    assert response.status_code == 403
    assert called["value"] is False
