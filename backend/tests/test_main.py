"""Application startup and wiring tests."""

from __future__ import annotations

import pytest
from app.core.config import Settings
from app.main import create_app
from fastapi import FastAPI
from fastapi.testclient import TestClient


def test_create_app_returns_fastapi_instance() -> None:
    assert isinstance(create_app(), FastAPI)


def test_app_starts_and_serves_requests() -> None:
    """Startup and shutdown must complete cleanly with no external services."""
    with TestClient(create_app()) as client:
        assert client.get("/health").status_code == 200


def test_app_is_not_in_debug_mode_by_default() -> None:
    assert create_app().debug is False


def test_factory_produces_independent_instances() -> None:
    """A factory, not a module-level singleton: each call yields a fresh app."""
    assert create_app() is not create_app()


def test_openapi_schema_is_generated() -> None:
    schema = create_app().openapi()

    assert schema["info"]["title"] == "PHISHGUARD API"
    assert "/health" in schema["paths"]
    assert "/api/v1/health" in schema["paths"]


def test_cors_is_not_wildcard(client_headers: dict[str, str] | None = None) -> None:
    """With no configured origins, no permissive CORS header is emitted."""
    with TestClient(create_app()) as client:
        response = client.get("/health", headers={"Origin": "https://evil.example"})

    assert response.headers.get("access-control-allow-origin") is None


def _cors_app() -> FastAPI:
    """Application with one explicitly approved cross-origin dashboard."""
    settings = Settings(
        _env_file=None,
        PHISHGUARD_ENVIRONMENT="test",
        PHISHGUARD_CORS_ORIGINS=["http://localhost:5173"],
    )
    return create_app(settings)


def test_approved_origin_can_preflight_content_type() -> None:
    with TestClient(_cors_app()) as client:
        response = client.options(
            "/api/v1/emails",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "POST" in response.headers["access-control-allow-methods"]
    assert response.headers.get("access-control-allow-headers") is not None
    assert "*" not in response.headers["access-control-allow-origin"]


def test_approved_origin_can_preflight_delete_for_website_history() -> None:
    """Deleting a website scan sends DELETE with a JSON body from the UI."""
    with TestClient(_cors_app()) as client:
        response = client.options(
            "/api/v1/websites/2be4ac10-85bd-447b-8ef2-c8f7f1a3ad03",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "DELETE",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "DELETE" in response.headers["access-control-allow-methods"]


def test_unapproved_origin_gets_no_permission() -> None:
    with TestClient(_cors_app()) as client:
        response = client.options(
            "/api/v1/emails",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
    assert response.headers.get("access-control-allow-origin") is None


def test_trusted_origin_preflight_permits_only_content_type() -> None:
    """The local upload UI needs no credential header from the frontend origin."""
    with TestClient(_cors_app()) as client:
        response = client.options(
            "/api/v1/emails",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:5173"
    assert "POST" in response.headers["access-control-allow-methods"]
    allowed = response.headers["access-control-allow-headers"].lower()
    assert "content-type" in allowed
    assert "authorization" not in allowed
    assert "*" not in response.headers["access-control-allow-origin"]


def test_untrusted_origin_gets_no_permission_for_local_headers() -> None:
    with TestClient(_cors_app()) as client:
        response = client.options(
            "/api/v1/emails",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
    assert response.headers.get("access-control-allow-origin") is None


def test_cors_preflight_does_not_bypass_upload_validation() -> None:
    """Approved CORS origins still pass through normal request validation."""
    origin = "http://localhost:5173"
    with TestClient(_cors_app()) as client:
        preflight = client.options(
            "/api/v1/emails",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
        assert preflight.status_code == 200

        no_header = client.post(
            "/api/v1/emails",
            headers={"Origin": origin, "Content-Type": "message/rfc822"},
            content=b"",
        )
        stale_header = client.post(
            "/api/v1/emails",
            headers={
                "Origin": origin,
                "Authorization": "Bearer stale-local-token",
                "Content-Type": "message/rfc822",
            },
            content=b"",
        )
    # Empty bodies are rejected by upload validation, not by authentication.
    assert no_header.status_code == stale_header.status_code == 422
    assert no_header.json() == stale_header.json() == {"detail": "Request could not be processed."}
    assert stale_header.headers.get("access-control-allow-origin") == origin


def test_security_headers_are_emitted_without_hsts() -> None:
    with TestClient(_cors_app()) as client:
        response = client.get("/health")

    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "camera=()" in response.headers["Permissions-Policy"]
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy-Report-Only"]
    assert "Content-Security-Policy" not in response.headers
    assert "Strict-Transport-Security" not in response.headers


def test_security_headers_do_not_weaken_cors_or_validation() -> None:
    origin = "http://localhost:5173"
    with TestClient(_cors_app()) as client:
        preflight = client.options(
            "/api/v1/emails",
            headers={
                "Origin": origin,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
        untrusted = client.options(
            "/api/v1/emails",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Content-Type",
            },
        )
        invalid_uuid = client.get("/api/v1/emails/not-a-uuid/report")

    assert preflight.status_code == 200
    assert preflight.headers["Access-Control-Allow-Origin"] == origin
    allowed = preflight.headers["Access-Control-Allow-Headers"].lower()
    assert "content-type" in allowed
    assert "authorization" not in allowed
    assert untrusted.headers.get("access-control-allow-origin") is None
    assert invalid_uuid.status_code == 422
    assert invalid_uuid.headers["X-Content-Type-Options"] == "nosniff"


def test_unhandled_error_logs_class_only(capsys: pytest.CaptureFixture[str]) -> None:
    """Exception messages can quote URLs or evidence; only the class is logged."""
    app = create_app()

    @app.get("/__unhandled")
    async def _unhandled() -> None:
        raise RuntimeError("sensitive.example.invalid secret-path?q=token")

    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/__unhandled")

    captured = capsys.readouterr().err
    assert response.status_code == 500
    assert "unhandled error: RuntimeError" in captured
    assert "sensitive.example.invalid" not in captured
    assert "Traceback" not in captured


@pytest.mark.parametrize(
    "path",
    [
        "/api/v1/emails/not-a-uuid/report",
        "/api/v1/emails/not-a-uuid/attachments",
    ],
)
def test_validation_errors_do_not_echo_input(path: str) -> None:
    """Malformed request input must produce the architecture's fixed 422 body."""
    with TestClient(create_app()) as client:
        response = client.get(path)

    assert response.status_code == 422
    assert response.json() == {"detail": "Request could not be processed."}
    assert "not-a-uuid" not in response.text
    assert "uuid_parsing" not in response.text
