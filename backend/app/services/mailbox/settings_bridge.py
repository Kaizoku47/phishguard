"""Fold a stored mailbox credential into a live Settings object.

Kept separate from :mod:`app.core.config` so the Settings class stays free of
imports from the mailbox package, and separate from the API layer so the
"apply stored credentials" rule is testable without an HTTP client.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from pydantic import SecretStr

from app.services.mailbox.credentials import MailboxCredentials, default_credentials_path

if TYPE_CHECKING:  # pragma: no cover - typing only
    from app.core.config import Settings


def credentials_path(settings: Settings):
    """The configured credential path, or the XDG default."""
    return settings.mailbox_credentials_path or default_credentials_path()


def settings_with_credentials(settings: Settings, credentials: MailboxCredentials) -> Settings:
    """Return a Settings copy that polls the given mailbox.

    ``model_copy`` skips validation by design: the API validates the submitted
    values (including refusing port 143) before anything is stored, and this
    function is also used at startup where an invalid stored file must fail
    loudly rather than silently fall back to the environment.
    """
    return settings.model_copy(
        update={
            "mailbox_enabled": True,
            "mailbox_host": credentials.host,
            "mailbox_port": credentials.port,
            "mailbox_user": credentials.user,
            "mailbox_password": SecretStr(credentials.password),
            "mailbox_oauth_access_token": None,
            "mailbox_auth_mode": credentials.auth_mode,
            "mailbox_folder": credentials.folder,
            "mailbox_authserv_ids": credentials.authserv_ids,
        }
    )


__all__ = ["credentials_path", "settings_with_credentials"]
