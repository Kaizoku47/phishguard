"""IMAPS transport for mailbox ingestion.

One responsibility: open an authenticated, certificate-verified IMAPS session and
read messages by UID. No database, no parsing, no scoring.

Security decisions in this module:
  * ``IMAP4_SSL`` only. There is no ``STARTTLS`` and no plaintext path, so port
    143 is refused by the settings validator and there is nothing here to
    downgrade to.
  * Certificates and hostnames are verified by ``ssl.create_default_context()``.
    No ``CERT_NONE``, no ``check_hostname=False`` anywhere in this file.
  * A whole-message fetch is size-checked first (``RFC822.SIZE``) so an
    oversized message is never downloaded.
  * ``BODY.PEEK[]`` is used instead of ``RFC822``/``BODY[]`` so reading a
    message never sets the ``\\Seen`` flag.
  * Credentials and OAuth tokens are never logged and never included in an
    exception message.
"""

from __future__ import annotations

import base64
import imaplib
import re
import ssl
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field

from app.core.config import Settings

# IMAP protocol errors we translate into our own type instead of leaking detail.
IMAP_ERROR = imaplib.IMAP4.error

_SIZE_RE = re.compile(rb"RFC822\.SIZE\s+(\d+)")
_UID_RE = re.compile(rb"UID\s+(\d+)")


class MailboxError(Exception):
    """A bounded, credential-free description of an IMAP failure.

    ``reason`` is a stable machine code; it is logged and stored, never shown to
    a browser.
    """

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class FetchedMessage:
    """One message read from the mailbox, plus what the fetch cost."""

    uid: int
    size_bytes: int
    payload: bytes


@dataclass
class ImapSession:
    """A live session. Use :func:`session` rather than building this directly."""

    connection: imaplib.IMAP4_SSL
    folder: str
    _selected: bool = field(default=False, repr=False)

    def _folder(self) -> str:
        """The folder name quoted for IMAP.

        Names such as ``[Gmail]/All Mail`` contain characters the IMAP grammar
        treats as special, so they must be sent as a quoted string. INBOX
        happens to work unquoted, which is why this stayed hidden until a
        non-default folder was configured.
        """
        return quote_mailbox(self.folder)

    def list_folders(self) -> list[str]:
        """Return selectable folder names, decoded from IMAP modified UTF-7."""
        try:
            typ, data = self.connection.list()
        except (IMAP_ERROR, OSError):
            raise MailboxError("folder_list_failed") from None
        if typ != "OK":
            raise MailboxError("folder_list_failed")

        folders: set[str] = set()
        for raw in data or []:
            if not isinstance(raw, bytes):
                continue
            parsed = _parse_list_entry(raw)
            if parsed is None:
                continue
            flags, name = parsed
            if not name or "\\noselect" in flags.lower():
                continue
            folders.add(name)
            # Keep a broken provider from producing an unbounded picker.
            if len(folders) >= 500:
                break
        return sorted(folders, key=lambda name: (name.casefold() != "inbox", name.casefold()))

    def max_uid(self) -> int:
        """The highest UID currently in the folder, or 0 when it is empty."""
        try:
            typ, data = self.connection.uid("SEARCH", None, "ALL")  # type: ignore[arg-type]
        except (IMAP_ERROR, OSError):
            raise MailboxError("search_failed") from None
        if typ != "OK":
            raise MailboxError("search_failed")
        highest = 0
        for chunk in data or []:
            if not isinstance(chunk, bytes):
                continue
            for token in chunk.split():
                if token.isdigit():
                    highest = max(highest, int(token))
        return highest

    def uidvalidity(self) -> int:
        """The folder's UIDVALIDITY value."""
        try:
            typ, data = self.connection.status(self._folder(), "(UIDVALIDITY)")
        except (IMAP_ERROR, OSError):
            raise MailboxError("uidvalidity_failed") from None
        if typ != "OK" or not data or not data[0]:
            raise MailboxError("uidvalidity_failed")
        raw = data[0]
        text = raw.decode("ascii", "replace") if isinstance(raw, bytes) else str(raw)
        match = re.search(r"UIDVALIDITY\s+(\d+)", text, re.IGNORECASE)
        if match is None:
            raise MailboxError("uidvalidity_failed")
        return int(match.group(1))

    @contextmanager
    def read_only(self) -> Iterator[None]:
        """Select the folder read-only for the duration of the block."""
        try:
            typ, _ = self.connection.select(self._folder(), readonly=True)
        except (IMAP_ERROR, OSError):
            raise MailboxError("select_failed") from None
        if typ != "OK":
            raise MailboxError("select_failed")
        try:
            yield
        finally:
            self._selected = False

    def uids_after(self, last_uid: int) -> list[int]:
        """UIDs strictly greater than ``last_uid``, oldest first."""
        criteria = f"UID {last_uid + 1}:*" if last_uid >= 0 else "ALL"
        try:
            # imaplib explicitly supports a None charset argument for SEARCH.
            typ, data = self.connection.uid("SEARCH", None, criteria)  # type: ignore[arg-type]
        except (IMAP_ERROR, OSError):
            raise MailboxError("search_failed") from None
        if typ != "OK":
            raise MailboxError("search_failed")
        found: set[int] = set()
        for chunk in data or []:
            if not isinstance(chunk, bytes):
                continue
            for token in chunk.split():
                if token.isdigit():
                    value = int(token)
                    if value > last_uid:
                        found.add(value)
        return sorted(found)

    def size_of(self, uid: int) -> int:
        """The message's RFC822.SIZE, without downloading it."""
        try:
            typ, data = self.connection.uid("FETCH", str(uid), "(RFC822.SIZE)")
        except (IMAP_ERROR, OSError):
            raise MailboxError("size_fetch_failed") from None
        if typ != "OK":
            raise MailboxError("size_fetch_failed")
        for chunk in data or []:
            if not isinstance(chunk, bytes):
                continue
            match = _SIZE_RE.search(chunk)
            if match is not None:
                return int(match.group(1))
        raise MailboxError("size_unavailable")

    def fetch(self, uid: int) -> FetchedMessage:
        """Download one whole message with BODY.PEEK[] (never sets \\Seen)."""
        try:
            typ, data = self.connection.uid("FETCH", str(uid), "(BODY.PEEK[])")
        except (IMAP_ERROR, OSError):
            raise MailboxError("fetch_failed") from None
        if typ != "OK":
            raise MailboxError("fetch_failed")
        for chunk in data or []:
            # A literal response arrives as (b'1 (UID 5 BODY[] {1234}', b'<bytes>').
            if isinstance(chunk, tuple) and len(chunk) == 2 and isinstance(chunk[1], bytes):
                header, payload = chunk
                match = _UID_RE.search(header or b"")
                returned_uid = int(match.group(1)) if match else uid
                if returned_uid != uid:
                    # A server answering the wrong UID is not trusted.
                    raise MailboxError("fetch_uid_mismatch")
                if not payload:
                    raise MailboxError("empty_message")
                return FetchedMessage(uid=uid, size_bytes=len(payload), payload=payload)
        raise MailboxError("fetch_failed")


def _parse_list_entry(raw: bytes) -> tuple[str, str] | None:
    """Split one ``LIST`` response into (flags, folder name).

    A IMAP LIST reply looks like ``(\\HasChildren \\Noselect) "/" "[Gmail]/All Mail"``.
    Splitting on whitespace is wrong: the flag list itself contains spaces, so
    the delimiter and the quoted name end up glued together and every folder
    renders as ``/" [Gmail]/All Mail``. This walks the reply instead: the flag
    list is parenthesised, the delimiter is quoted, and the name is either a
    quoted string (with backslash escapes) or an unquoted atom.
    """
    text = raw.decode("utf-8", "replace").strip()
    if not text.startswith("("):
        return None
    closing = text.find(")")
    if closing == -1:
        return None
    flags = text[1:closing]
    rest = text[closing + 1 :].lstrip()

    # Delimiter: either a quoted string ("/" or ".") or NIL.
    if rest.startswith('"'):
        end = rest.find('"', 1)
        if end == -1:
            return None
        rest = rest[end + 1 :].lstrip()
    elif rest[:3].upper() == "NIL":
        rest = rest[3:].lstrip()
    else:
        return None

    if not rest:
        return None

    if rest.startswith('"'):
        name, _ = _unquote(rest)
    else:
        # Unquoted atom: everything up to the first space.
        name = rest.split(None, 1)[0]

    return flags, _decode_mailbox(name)


def _unquote(text: str) -> tuple[str, str]:
    """Read one quoted string, honouring ``\\"`` and ``\\\\`` escapes."""
    out: list[str] = []
    index = 1
    while index < len(text):
        char = text[index]
        if char == "\\" and index + 1 < len(text):
            out.append(text[index + 1])
            index += 2
            continue
        if char == '"':
            return "".join(out), text[index + 1 :]
        out.append(char)
        index += 1
    return "".join(out), ""


def _decode_mailbox(value: str) -> str:
    """Decode modified UTF-7, used by providers for non-ASCII folder names."""

    def decode_match(match: re.Match[str]) -> str:
        encoded = match.group(1)
        if encoded == "-":
            return "&"
        try:
            raw = base64.b64decode(encoded + "=" * (-len(encoded) % 4), validate=True)
            return raw.decode("utf-16-be")
        except (ValueError, UnicodeDecodeError):
            # Never let a malformed server name break the connection.
            return ""

    return re.sub(r"&([^-]*)-", decode_match, value)


def quote_mailbox(name: str) -> str:
    """Quote an IMAP mailbox name.

    A quoted string is always valid, so this is applied unconditionally rather
    than guessing which characters need it. Backslash and double quote are the
    only characters the quoted form requires escaping.
    """
    escaped = name.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _build_ssl_context() -> ssl.SSLContext:
    """Certificate and hostname verification, with no way to disable it."""
    return ssl.create_default_context()


def connect(settings: Settings) -> ImapSession:
    """Open an authenticated IMAPS session. Raises :class:`MailboxError`."""
    if not settings.mailbox_enabled:
        raise MailboxError("mailbox_disabled")
    if settings.mailbox_port == 143:
        # Belt and braces: settings validation already refuses this.
        raise MailboxError("plaintext_refused")

    context = _build_ssl_context()
    try:
        connection = imaplib.IMAP4_SSL(
            host=settings.mailbox_host,
            port=settings.mailbox_port,
            ssl_context=context,
            timeout=settings.mailbox_timeout_seconds,
        )
    except ssl.SSLError:
        raise MailboxError("tls_failed") from None
    except TimeoutError:
        raise MailboxError("connect_timeout") from None
    except (OSError, IMAP_ERROR):
        raise MailboxError("connect_failed") from None

    try:
        if settings.mailbox_auth_mode == "oauth2":
            _login_oauth2(connection, settings)
        else:
            password = (
                settings.mailbox_password.get_secret_value() if settings.mailbox_password else ""
            )
            connection.login(settings.mailbox_user, password)
    except (IMAP_ERROR, OSError):
        # Never include the server's reply text: it can echo the credential.
        with _suppress_logout(connection):
            raise MailboxError("authentication_failed") from None

    return ImapSession(connection=connection, folder=settings.mailbox_folder)


@contextmanager
def _suppress_logout(connection: imaplib.IMAP4_SSL) -> Iterator[None]:
    try:
        yield
    finally:
        # A failed logout must not mask the original error.
        with suppress(IMAP_ERROR, OSError):
            connection.logout()


def _login_oauth2(connection: imaplib.IMAP4_SSL, settings: Settings) -> None:
    """Gmail-style XOAUTH2 with an existing access token.

    The token is supplied by the operator (``PHISHGUARD_MAILBOX_OAUTH_ACCESS_TOKEN``).
    PHISHGUARD does not obtain, refresh or store refresh tokens, and a normal
    Gmail password does not work here. The SASL payload is built locally and
    never logged.
    """
    token = (
        settings.mailbox_oauth_access_token.get_secret_value()
        if settings.mailbox_oauth_access_token
        else ""
    )
    if not token:
        raise MailboxError("oauth_token_missing")
    user = settings.mailbox_user
    payload = f"user={user}\x01auth=Bearer {token}\x01\x01".encode()
    connection.authenticate("XOAUTH2", lambda _challenge: payload)


@contextmanager
def session(settings: Settings) -> Iterator[ImapSession]:
    """Open a session and always close it cleanly."""
    live = connect(settings)
    try:
        yield live
    finally:
        with suppress(IMAP_ERROR, OSError):
            live.connection.logout()


__all__ = [
    "FetchedMessage",
    "IMAP_ERROR",
    "ImapSession",
    "MailboxError",
    "connect",
    "quote_mailbox",
    "session",
]
