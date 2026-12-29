"""Application factory and lifespan.

The factory pattern keeps the app importable without side effects: constructing
it opens no database connection and starts no background work. That is what lets
tests build a throwaway instance per test.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.health import router as root_health_router
from app.api.v1.router import api_v1_router
from app.core.config import Settings, get_settings
from app.core.exceptions import (
    AnalysisNotPerformedError,
    EmptyPayloadError,
    EvidenceStorageError,
    InvestigationBlockedError,
    InvestigationFailedError,
    NotFoundError,
    ParsingNotCompleteError,
    PayloadTooLargeError,
    PhishGuardError,
    UnsupportedMediaTypeError,
)
from app.core.logging import configure_logging
from app.core.request_guard import local_request_guard
from app.db.session import create_engine, create_session_factory, dispose_engine
from app.services import runtime_settings
from app.services.analysis.preflight import blocked_detail
from app.services.evidence import EvidenceStore
from app.services.ingestion import run_startup_recovery
from app.services.mailbox import credentials as mailbox_credentials
from app.services.mailbox.poller import MailboxPoller
from app.services.mailbox.settings_bridge import (
    credentials_path,
    settings_with_credentials,
)

logger = logging.getLogger(__name__)

# API responses are JSON, not documents, but the same conservative browser
# protections are emitted for consistency. HSTS is deliberately absent: local
# development is HTTP and no production TLS terminator exists in this milestone.
REPORT_ONLY_CSP = "; ".join(
    [
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "font-src 'self'",
        "img-src 'self' data:",
        "connect-src 'self'",
        "object-src 'none'",
        "base-uri 'self'",
        "form-action 'self'",
        "frame-ancestors 'none'",
        "frame-src 'none'",
        "worker-src 'none'",
    ]
)
PERMISSIONS_POLICY = ", ".join(
    [
        "accelerometer=()",
        "autoplay=()",
        "camera=()",
        "clipboard-read=()",
        "clipboard-write=(self)",
        "encrypted-media=()",
        "fullscreen=(self)",
        "geolocation=()",
        "gyroscope=()",
        "magnetometer=()",
        "microphone=()",
        "payment=()",
        "usb=()",
    ]
)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Startup and shutdown hooks.

    The engine is created here without opening a connection, so an unavailable
    database never blocks startup. Connection attempts happen on first use.
    """
    settings = app.state.settings
    engine = create_engine(settings)
    app.state.engine = engine
    app.state.session_factory = create_session_factory(engine)
    app.state.evidence_store = EvidenceStore(settings.evidence_root, settings.max_upload_bytes)
    # Process-local only: the MVP runs one Uvicorn worker.
    app.state.upload_semaphore = asyncio.Semaphore(settings.max_concurrent_uploads)

    # Runs before the server accepts requests. It is idempotent and never
    # removes orphan evidence files.
    await run_startup_recovery(settings, app.state.evidence_store, app.state.session_factory)

    # A mailbox connected from the UI keeps its credentials in a 0600 file
    # outside the repository. When present it overrides the environment, so a
    # restart reconnects without the operator editing .env.
    effective = settings
    # A test run must never reach a real mailbox through the *default* file:
    # that credential belongs to the operator, not to the suite. An explicitly
    # configured path is still honoured, which is what the tests use.
    stored = None
    uses_default_file = settings.mailbox_credentials_path is None
    if not (settings.environment == "test" and uses_default_file):
        try:
            stored = mailbox_credentials.load(credentials_path(settings))
        except mailbox_credentials.CredentialsError:
            logger.warning("stored mailbox credentials are unreadable; ignoring them")
            stored = None
    if stored is not None:
        effective = settings_with_credentials(settings, stored)

    # Provider keys saved from the Settings page live in their own 0600 file.
    # The same test guard applies: a test run never reads the operator's real
    # file through the default path.
    app.state.base_settings = effective
    uses_default_settings_file = settings.runtime_settings_path is None
    if not (settings.environment == "test" and uses_default_settings_file):
        try:
            runtime = runtime_settings.load(runtime_settings.settings_path(settings))
        except runtime_settings.RuntimeSettingsError:
            logger.warning("stored settings are unreadable; using defaults")
            runtime = runtime_settings.RuntimeSettings()
        effective = runtime_settings.apply_runtime(effective, runtime)
    app.state.settings = effective

    # Optional mailbox ingestion. It never blocks startup: the first cycle runs
    # in the background, and a failed connection is retried on the next tick.
    app.state.mailbox_poller = MailboxPoller(
        effective,
        app.state.evidence_store,
        app.state.session_factory,
        app.state.upload_semaphore,
    )
    app.state.mailbox_poller.start()

    async def apply_mailbox_settings(updated: Settings) -> None:
        """Swap the live mailbox configuration without restarting the process."""
        app.state.settings = updated
        await app.state.mailbox_poller.stop()
        app.state.mailbox_poller = MailboxPoller(
            updated,
            app.state.evidence_store,
            app.state.session_factory,
            app.state.upload_semaphore,
        )
        app.state.mailbox_poller.start()

    app.state.apply_mailbox_settings = apply_mailbox_settings

    logger.info("service starting: %s", settings.service_name)
    try:
        yield
    finally:
        await app.state.mailbox_poller.stop()
        await dispose_engine(engine)
        logger.info("service stopping: %s", settings.service_name)


def create_app(settings: Settings | None = None) -> FastAPI:
    """Build a configured application instance."""
    resolved = settings or get_settings()
    configure_logging(resolved.log_level)

    app = FastAPI(
        title="PHISHGUARD API",
        description="Autonomous phishing investigation platform.",
        version=resolved.version,
        debug=resolved.debug,
        lifespan=lifespan,
    )
    app.state.settings = resolved

    # CORS is added only when explicit origins are configured. An empty list
    # installs no middleware at all, so no permissive header is ever emitted.
    if resolved.cors_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=resolved.cors_origins,
            allow_credentials=False,
            allow_methods=["GET", "POST", "PUT", "DELETE"],
            allow_headers=["Content-Type"],
        )

    @app.middleware("http")
    async def local_guard(request: Request, call_next: Any) -> Response:
        return await local_request_guard(request, call_next)

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> JSONResponse:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Permissions-Policy", PERMISSIONS_POLICY)
        response.headers.setdefault("Content-Security-Policy-Report-Only", REPORT_ONLY_CSP)
        return response

    app.include_router(root_health_router)
    app.include_router(api_v1_router)

    _register_exception_handlers(app)
    return app


def _register_exception_handlers(app: FastAPI) -> None:
    def _fixed(status: int, detail: str, headers: dict[str, str] | None = None) -> JSONResponse:
        return JSONResponse(status_code=status, content={"detail": detail}, headers=headers)

    @app.exception_handler(NotFoundError)
    async def _handle_not_found(_: Request, exc: Exception) -> JSONResponse:
        return _fixed(404, "Not found.")

    @app.exception_handler(ParsingNotCompleteError)
    async def _handle_not_parsed(_: Request, exc: Exception) -> JSONResponse:
        return _fixed(409, "Parsed data is not available.")

    @app.exception_handler(AnalysisNotPerformedError)
    async def _handle_not_analysed(_: Request, exc: Exception) -> JSONResponse:
        return _fixed(409, "Analysis has not been performed yet.")

    @app.exception_handler(InvestigationFailedError)
    async def _handle_investigation_failed(_: Request, exc: Exception) -> JSONResponse:
        logger.warning("investigation failed: a scoring engine did not complete")
        return _fixed(503, "Investigation failed.")

    @app.exception_handler(InvestigationBlockedError)
    async def _handle_investigation_blocked(
        _: Request, exc: InvestigationBlockedError
    ) -> JSONResponse:
        logger.warning("investigation blocked by preflight: %s:%s", exc.provider, exc.reason)
        return _fixed(503, blocked_detail(exc.provider, exc.reason))

    @app.exception_handler(PayloadTooLargeError)
    async def _handle_too_large(_: Request, exc: Exception) -> JSONResponse:
        return _fixed(413, "Message exceeds the maximum allowed size.")

    @app.exception_handler(UnsupportedMediaTypeError)
    async def _handle_bad_media_type(_: Request, exc: Exception) -> JSONResponse:
        return _fixed(415, "Unsupported media type.")

    @app.exception_handler(EmptyPayloadError)
    async def _handle_empty(_: Request, exc: Exception) -> JSONResponse:
        return _fixed(422, "Request could not be processed.")

    @app.exception_handler(EvidenceStorageError)
    async def _handle_storage_error(_: Request, exc: Exception) -> JSONResponse:
        logger.warning("evidence storage failure")
        return _fixed(503, "Service temporarily unavailable.")

    @app.exception_handler(PhishGuardError)
    async def _handle_domain_error(_: Request, exc: PhishGuardError) -> JSONResponse:
        # Domain errors are safe to describe; unknown errors are not.
        logger.warning("domain error: %s", type(exc).__name__)
        return _fixed(400, "Request could not be processed.")

    @app.exception_handler(RequestValidationError)
    async def _handle_validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
        # FastAPI's default 422 body echoes the attacker-controlled input and
        # internal parser messages. Log only that validation failed.
        logger.warning("request validation failed")
        return _fixed(422, "Request could not be processed.")

    @app.exception_handler(Exception)
    async def _handle_unexpected_error(_: Request, exc: Exception) -> JSONResponse:
        # Log the class only. A traceback would include exception messages that
        # can quote URLs, evidence identifiers or other untrusted input.
        logger.error("unhandled error: %s", type(exc).__name__)
        return _fixed(500, "Internal server error.")
