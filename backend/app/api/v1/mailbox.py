"""Mailbox connection endpoints used by the UI panel.

Three operations, deliberately small:

* ``GET  /api/v1/mailbox/status``     - is a mailbox connected, and to what
* ``POST /api/v1/mailbox/connect``    - prove the login works, then store it
* ``POST /api/v1/mailbox/disconnect`` - forget the credential and stop polling

The password is accepted, used once to test the login, written to a ``0600`` file
outside the repository, and never returned, echoed in an error, or logged. The
stored file is the only place it lives; the running process keeps it in a
``SecretStr``.
"""

from __future__ import annotations

import asyncio
import contextlib
from typing import Any, Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, Field

from app.api.dependencies import SettingsDep
from app.core.config import Settings
from app.services.mailbox import client
from app.services.mailbox import credentials as store
from app.services.mailbox.settings_bridge import credentials_path, settings_with_credentials

router = APIRouter()

#: Reasons the UI explains in plain language. Anything else becomes a generic
#: "could not connect" so a server reply string can never reach the browser.
ERROR_DETAILS: dict[str, str] = {
    "authentication_failed": "The mail server rejected that address and password.",
    "tls_failed": "The mail server's certificate could not be verified.",
    "connect_failed": "The mail server could not be reached.",
    "connect_timeout": "The mail server did not answer in time.",
    "plaintext_refused": "Plaintext IMAP is not supported. Use IMAPS on port 993.",
}


class MailboxStatus(BaseModel):
    enabled: bool
    connected: bool
    host: str | None = None
    port: int | None = None
    user: str | None = None
    folder: str | None = None
    authserv_ids: str | None = None
    poll_seconds: int


class ConnectRequest(BaseModel):
    """What the operator types into the panel.

    ``app_password`` is the provider-generated password, not the account
    password, for every provider that requires one. It is required and never
    returned.
    """

    host: str = Field(min_length=1, max_length=255)
    user: str = Field(min_length=1, max_length=320)
    app_password: str = Field(min_length=1, max_length=512)
    port: int = Field(default=993, ge=1, le=65535)
    folder: str = Field(default="INBOX", min_length=1, max_length=255)
    authserv_ids: str = Field(default="", max_length=1024)
    auth_mode: Literal["password", "oauth2"] = "password"


class DisconnectResponse(BaseModel):
    connected: bool


def _status(settings: Settings, connected: bool, stored: Any = None) -> MailboxStatus:
    source = stored or settings
    # Unset string settings default to "", which means "not configured" - report
    # null instead of an empty string so the panel can tell the difference.
    return MailboxStatus(
        enabled=bool(getattr(settings, "mailbox_enabled", False)),
        connected=connected,
        host=getattr(source, "host", None) or getattr(source, "mailbox_host", None) or None,
        port=getattr(source, "port", None) or getattr(source, "mailbox_port", None) or None,
        user=getattr(source, "user", None) or getattr(source, "mailbox_user", None) or None,
        folder=getattr(source, "folder", None) or getattr(source, "mailbox_folder", None) or None,
        authserv_ids=getattr(source, "authserv_ids", None)
        or getattr(source, "mailbox_authserv_ids", None)
        or None,
        poll_seconds=settings.mailbox_poll_seconds,
    )


@router.get("/mailbox/status", response_model=MailboxStatus)
async def mailbox_status(request: Request, settings: SettingsDep) -> MailboxStatus:
    """Report the stored connection, never the secret."""
    try:
        stored = store.load(credentials_path(settings))
    except store.CredentialsError:
        return _status(settings, connected=False)
    return _status(settings, connected=stored is not None, stored=stored)


@router.post("/mailbox/connect", response_model=MailboxStatus)
async def connect_mailbox(
    payload: ConnectRequest, request: Request, settings: SettingsDep
) -> MailboxStatus:
    """Test one IMAPS login, then persist the mailbox and start polling."""
    if payload.port == 143:
        return _fail(400, "plaintext_refused")

    candidate = settings.model_copy(
        update={
            "mailbox_enabled": True,
            "mailbox_host": payload.host,
            "mailbox_port": payload.port,
            "mailbox_user": payload.user,
            "mailbox_folder": payload.folder,
            "mailbox_authserv_ids": payload.authserv_ids,
            "mailbox_auth_mode": payload.auth_mode,
        }
    )
    # The secret is attached only to this throwaway object used for the login
    # test; it is never stored in app state or returned.
    candidate = candidate.model_copy(
        update={
            "mailbox_password": _secret(payload.app_password),
            "mailbox_oauth_access_token": None,
        }
    )

    try:
        await asyncio.to_thread(_probe, candidate)
    except client.MailboxError as exc:
        return _fail(400, exc.reason)

    stored = store.MailboxCredentials(
        host=payload.host,
        port=payload.port,
        user=payload.user,
        password=payload.app_password,
        folder=payload.folder,
        authserv_ids=payload.authserv_ids,
        auth_mode=payload.auth_mode,
    )
    try:
        store.save(stored, credentials_path(settings))
    except store.CredentialsError:
        return _fail(503, "credentials_unwritable")

    updated = settings_with_credentials(settings, stored)
    await request.app.state.apply_mailbox_settings(updated)
    return _status(updated, connected=True, stored=stored)


@router.post("/mailbox/disconnect", response_model=DisconnectResponse)
async def disconnect_mailbox(request: Request, settings: SettingsDep) -> DisconnectResponse:
    """Forget the stored credential and stop the poller."""
    try:
        store.delete(credentials_path(settings))
    except store.CredentialsError:
        return _fail(503, "credentials_unwritable")
    await request.app.state.apply_mailbox_settings(
        settings.model_copy(update={"mailbox_enabled": False})
    )
    return DisconnectResponse(connected=False)


def _secret(value: str):
    from pydantic import SecretStr

    return SecretStr(value)


def _probe(settings: Settings) -> None:
    """One login and logout. Raises MailboxError on failure."""
    connection = client.connect(settings)
    with contextlib.suppress(client.IMAP_ERROR, OSError):
        connection.connection.logout()


def _fail(status: int, reason: str):
    from fastapi.responses import JSONResponse

    detail = ERROR_DETAILS.get(reason, "The mailbox could not be connected.")
    return JSONResponse(status_code=status, content={"detail": detail})


__all__ = ["router"]
