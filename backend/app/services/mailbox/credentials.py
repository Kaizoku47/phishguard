"""Local credential file for mailbox ingestion configured from the UI.

The environment remains the authoritative source for everything else. This file
exists only so an operator can connect a mailbox without editing ``.env`` and
restarting: the UI posts host, address and app password, the backend proves the
login works, then stores the values here.

Why a file and not the database: a password in a JSONB row is readable by anyone
who can read the database, and the database has no at-rest encryption in this
project. A ``0600`` file outside the repository is the same trust level as
``.env`` and is trivial to inspect, back up or shred.

Security properties, all enforced below:
  * the directory is created ``0700`` and the file written ``0600``;
  * the write is atomic (temp file in the same directory, then rename);
  * no symlink is followed and the parent must not be a world-writable path;
  * the payload is a tiny, fixed schema - unknown keys are ignored on read;
  * nothing here ever logs or returns the password.
"""

from __future__ import annotations

import json
import os
import stat
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

CREDENTIALS_FILENAME = "mailbox.json"


def default_credentials_path() -> Path:
    """``$XDG_CONFIG_HOME/phishguard/mailbox.json`` or the home fallback."""
    base = os.environ.get("XDG_CONFIG_HOME")
    root = Path(base) if base else Path.home() / ".config"
    return root / "phishguard" / CREDENTIALS_FILENAME


@dataclass(frozen=True, slots=True)
class MailboxCredentials:
    """Everything needed to poll one mailbox, including the secret."""

    host: str
    port: int
    user: str
    password: str
    folder: str = "INBOX"
    authserv_ids: str = ""
    auth_mode: str = "password"

    def as_public_dict(self) -> dict[str, object]:
        """Safe for an API response: the password is never included."""
        return {
            "host": self.host,
            "port": self.port,
            "user": self.user,
            "folder": self.folder,
            "authserv_ids": self.authserv_ids,
            "auth_mode": self.auth_mode,
        }


class CredentialsError(Exception):
    """A safe, non-secret reason why the credential file could not be used."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def load(path: Path | None = None) -> MailboxCredentials | None:
    """Read the credential file, or None when it does not exist.

    A malformed file raises rather than silently half-configuring the poller.
    """
    target = path or default_credentials_path()
    try:
        raw = target.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError:
        raise CredentialsError("credentials_unreadable") from None

    try:
        data = json.loads(raw)
    except ValueError:
        raise CredentialsError("credentials_malformed") from None
    if not isinstance(data, dict):
        raise CredentialsError("credentials_malformed")

    try:
        host = str(data["host"])
        port = int(data["port"])
        user = str(data["user"])
        password = str(data["password"])
    except (KeyError, TypeError, ValueError):
        raise CredentialsError("credentials_malformed") from None
    if not host or not user or not password:
        raise CredentialsError("credentials_malformed")

    return MailboxCredentials(
        host=host,
        port=port,
        user=user,
        password=password,
        folder=str(data.get("folder") or "INBOX"),
        authserv_ids=str(data.get("authserv_ids") or ""),
        auth_mode=str(data.get("auth_mode") or "password"),
    )


def save(credentials: MailboxCredentials, path: Path | None = None) -> Path:
    """Write the file atomically with ``0600`` permissions."""
    target = path or default_credentials_path()
    directory = target.parent
    try:
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        _harden_directory(directory)
    except OSError:
        raise CredentialsError("credentials_unwritable") from None

    payload = json.dumps(asdict(credentials), separators=(",", ":")).encode("utf-8")
    handle = None
    temp_name = ""
    try:
        descriptor, temp_name = tempfile.mkstemp(prefix=".mailbox-", suffix=".tmp", dir=directory)
        os.fchmod(descriptor, 0o600)
        handle = os.fdopen(descriptor, "wb")
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
        handle.close()
        handle = None
        os.replace(temp_name, target)
        temp_name = ""
    except OSError:
        raise CredentialsError("credentials_unwritable") from None
    finally:
        if handle is not None:
            handle.close()
        if temp_name:
            Path(temp_name).unlink(missing_ok=True)
    return target


def delete(path: Path | None = None) -> None:
    """Remove the credential file. Missing is not an error."""
    target = path or default_credentials_path()
    try:
        target.unlink(missing_ok=True)
    except OSError:
        raise CredentialsError("credentials_unwritable") from None


def _harden_directory(directory: Path) -> None:
    """Refuse a world-writable directory and tighten permissions to 0700."""
    info = directory.lstat()
    if stat.S_ISLNK(info.st_mode):
        raise CredentialsError("credentials_unwritable")
    if not stat.S_ISDIR(info.st_mode):
        raise CredentialsError("credentials_unwritable")
    if info.st_mode & 0o002:  # world-writable
        raise CredentialsError("credentials_unwritable")
    os.chmod(directory, 0o700)


__all__ = [
    "CREDENTIALS_FILENAME",
    "CredentialsError",
    "MailboxCredentials",
    "default_credentials_path",
    "delete",
    "load",
    "save",
]
