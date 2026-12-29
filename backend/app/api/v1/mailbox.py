"""Mailbox connection endpoints used by the UI panel.

Four operations, deliberately small:

* ``GET  /api/v1/mailbox/status``     - is a mailbox connected, and to what
* ``POST /api/v1/mailbox/test``       - prove the login works, store nothing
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
    "folder_not_found": "The selected folder is not available on this mail server.",
    "not_connected": "No mailbox is connected.",
}

#: Plain sentences for the states the panel has to distinguish. A reason that is
#: not listed here falls back to a generic line rather than leaking an internal
#: code into the interface.
FAILURE_DETAILS: dict[str, str] = {
    "not_configured": (
        "No mailbox is configured. Connect one to start collecting mail for investigation."
    ),
    "credentials_unreadable": (
        "The stored mailbox credential could not be read. Its file may be unreadable "
        "or was created by another user account. Reconnect the mailbox to replace it."
    ),
    "credentials_malformed": (
        "The stored mailbox credential is damaged or incomplete. Reconnect the mailbox "
        "to replace it."
    ),
    "last_poll_failed": (
        "The last collection attempt failed. The stored mailbox is unchanged and the "
        "next attempt will retry."
    ),
}


def _failure(reason: str | None) -> tuple[str | None, str | None]:
    """Map a reason code to the code and the sentence the panel shows.

    An unlisted code is not invented into a sentence: it falls back to the
    generic line, because the code itself is internal and a provider reply must
    never reach the browser.
    """
    if not reason:
        return None, None
    return reason, FAILURE_DETAILS.get(reason, FAILURE_DETAILS["last_poll_failed"])


class MailboxStatus(BaseModel):
    enabled: bool
    connected: bool
    host: str | None = None
    port: int | None = None
    user: str | None = None
    folder: str | None = None
    authserv_ids: str | None = None
    poll_seconds: int
    # Why the connection is not usable, when it is not. `connected` alone cannot
    # tell "never set up" from "stored credential unreadable" from "the server
    # rejected us", and the panel has to say which, or the operator is left
    # guessing why collection stopped.
    failure_reason: str | None = None
    failure_detail: str | None = None


class ConnectRequest(BaseModel):
    """What the operator types into the panel.

    ``app_password`` is the provider-generated password, not the account
    password, for every provider that requires one. It is required and never
    returned.

    ``folder`` must be one returned by the successful credential test. The
    operator picks from the server's actual list, never a guessed folder name.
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


class TestResponse(BaseModel):
    """The outcome of a credential test. No secret is ever echoed back."""

    ok: bool
    host: str | None = None
    port: int | None = None
    user: str | None = None
    folders: list[str] = []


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


#: Plain sentences for the states the panel has to distinguish. A reason that is
#: not listed here falls back to a generic line rather than leaking an internal
#: code into the interface.
FAILURE_DETAILS: dict[str, str] = {
    "not_configured": (
        "No mailbox is configured. Connect one to start collecting mail for investigation."
    ),
    "credentials_unreadable": (
        "The stored mailbox credential could not be read. Its file may be unreadable "
        "or was created by another user account. Reconnect the mailbox to replace it."
    ),
    "credentials_malformed": (
        "The stored mailbox credential is damaged or incomplete. Reconnect the mailbox "
        "to replace it."
    ),
    "last_poll_failed": (
        "The last collection attempt failed. The stored mailbox is unchanged and the "
        "next attempt will retry; the reason is shown beside it."
    ),
}


@router.get("/mailbox/status", response_model=MailboxStatus)
async def mailbox_status(request: Request, settings: SettingsDep) -> MailboxStatus:
    """Report the stored connection, never the secret.

    Three states have to stay distinguishable, because the panel says why it is
    not collecting: nothing configured, a stored credential that cannot be used,
    and a stored credential whose last poll failed. Collapsing them into one
    "not connected" leaves the operator guessing.
    """
    try:
        stored = store.load(credentials_path(settings))
    except store.CredentialsError as exc:
        status = _status(settings, connected=False)
        status.failure_reason, status.failure_detail = _failure(exc.reason)
        return status

    if stored is None:
        status = _status(settings, connected=False)
        status.failure_reason, status.failure_detail = _failure("not_configured")
        return status

    status = _status(settings, connected=True, stored=stored)
    poller = getattr(request.app.state, "mailbox_poller", None)
    last_failure = getattr(poller, "last_failure", None)
    if last_failure:
        # Still "connected": the credential is stored and accepted at startup.
        # The failure is about collection, so the panel can show both facts. The
        # reason goes through the curated table, never a raw server reply.
        status.failure_reason = "last_poll_failed"
        status.failure_detail = (
            f"{FAILURE_DETAILS['last_poll_failed']} {ERROR_DETAILS.get(last_failure, '')}".strip()
        )
    return status


#: Initial choice only; a successful test returns the server's folder list.
DEFAULT_FOLDER = "INBOX"


def _candidate_settings(payload: ConnectRequest, settings: Settings) -> Settings:
    """Build the throwaway settings object used for one login attempt."""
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
    return candidate.model_copy(
        update={
            "mailbox_password": _secret(payload.app_password),
            "mailbox_oauth_access_token": None,
        }
    )


@router.post("/mailbox/test", response_model=TestResponse)
async def test_mailbox(
    payload: ConnectRequest, request: Request, settings: SettingsDep
) -> TestResponse:
    """Try one IMAPS login and throw the credentials away.

    This never writes the credential file. The operator can check a password
    without leaving it stored, which is the point of a test button: a wrong
    password should not end up on disk.
    """
    if payload.port == 143:
        return _fail(400, "plaintext_refused")
    candidate = _candidate_settings(payload, settings)
    try:
        folders = await asyncio.to_thread(_probe, candidate)
    except client.MailboxError as exc:
        return _fail(400, exc.reason)
    if payload.folder not in folders:
        return _fail(400, "folder_not_found")
    return TestResponse(
        ok=True,
        host=payload.host,
        port=payload.port,
        user=payload.user,
        folders=folders,
    )


@router.post("/mailbox/connect", response_model=MailboxStatus)
async def connect_mailbox(
    payload: ConnectRequest, request: Request, settings: SettingsDep
) -> MailboxStatus:
    """Test one IMAPS login, then persist the mailbox and start polling."""
    if payload.port == 143:
        return _fail(400, "plaintext_refused")
    candidate = _candidate_settings(payload, settings)

    try:
        folders = await asyncio.to_thread(_probe, candidate)
    except client.MailboxError as exc:
        return _fail(400, exc.reason)
    if payload.folder not in folders:
        return _fail(400, "folder_not_found")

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


class FolderRequest(BaseModel):
    """Change the folder PHISHGUARD reads, keeping the stored login."""

    folder: str = Field(min_length=1, max_length=255)


class FolderListResponse(BaseModel):
    """Folders the connected mailbox offers.

    ``folders`` is empty when the server could not be reached or refused the
    listing; ``error`` then carries the curated sentence to show instead.
    """

    folders: list[str] = []
    current: str | None = None
    error: str | None = None


@router.get("/mailbox/folders", response_model=FolderListResponse)
async def mailbox_folders(settings: SettingsDep) -> FolderListResponse:
    """List the folders of the connected mailbox, using the stored credential."""
    try:
        stored = store.load(credentials_path(settings))
    except store.CredentialsError:
        return FolderListResponse(error=ERROR_DETAILS["credentials_unwritable"])
    if stored is None:
        return FolderListResponse(error="No mailbox is connected.")

    candidate = settings_with_credentials(settings, stored)
    try:
        folders = await asyncio.to_thread(_probe, candidate)
    except client.MailboxError as exc:
        return FolderListResponse(
            current=stored.folder,
            error=ERROR_DETAILS.get(exc.reason, "The mail server could not be reached."),
        )
    return FolderListResponse(folders=folders, current=stored.folder)


@router.post("/mailbox/folder", response_model=MailboxStatus)
async def set_mailbox_folder(
    payload: FolderRequest, request: Request, settings: SettingsDep
) -> MailboxStatus:
    """Point the poller at another folder, keeping the stored login.

    The folder is checked against the server's own list before it is saved, so
    a typo cannot silently collect nothing.
    """
    try:
        stored = store.load(credentials_path(settings))
    except store.CredentialsError:
        return _fail(503, "credentials_unwritable")
    if stored is None:
        return _fail(409, "not_connected")

    candidate = settings_with_credentials(settings, stored)
    try:
        folders = await asyncio.to_thread(_probe, candidate)
    except client.MailboxError as exc:
        return _fail(400, exc.reason)
    if payload.folder not in folders:
        return _fail(400, "folder_not_found")

    updated_credentials = store.MailboxCredentials(
        host=stored.host,
        port=stored.port,
        user=stored.user,
        password=stored.password,
        folder=payload.folder,
        authserv_ids=stored.authserv_ids,
        auth_mode=stored.auth_mode,
    )
    try:
        store.save(updated_credentials, credentials_path(settings))
    except store.CredentialsError:
        return _fail(503, "credentials_unwritable")

    updated = settings_with_credentials(settings, updated_credentials)
    await request.app.state.apply_mailbox_settings(updated)
    # Collect once before answering. The poller collects in the background, so
    # without this the browser refetches an empty folder and the operator has
    # to reload the page minutes later to see the mail that did arrive.
    await request.app.state.mailbox_poller.poll_once()
    return _status(updated, connected=True, stored=updated_credentials)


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


def _probe(settings: Settings) -> list[str]:
    """One login, folder listing and logout. Raises MailboxError on failure."""
    connection = client.connect(settings)
    try:
        return connection.list_folders()
    finally:
        with contextlib.suppress(client.IMAP_ERROR, OSError):
            connection.connection.logout()


def _fail(status: int, reason: str):
    from fastapi.responses import JSONResponse

    detail = ERROR_DETAILS.get(reason, "The mailbox could not be connected.")
    return JSONResponse(status_code=status, content={"detail": detail})


__all__ = ["router"]
