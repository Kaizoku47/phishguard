"""IMAPS transport tests: TLS, auth, size check, fetch semantics.

``imaplib.IMAP4_SSL`` is monkeypatched throughout. These tests prove the client's
own behaviour (what commands it sends, what it refuses), not that any real
provider behaves as configured.
"""

from __future__ import annotations

import imaplib
import ssl
from typing import Any

import pytest
from app.core.config import Settings
from app.services.mailbox import client


class FakeImap:
    """Minimal scripted IMAP4_SSL replacement."""

    instances: list[FakeImap] = []

    def __init__(self, *, host: str, port: int, ssl_context: Any, timeout: float) -> None:
        self.host = host
        self.port = port
        self.ssl_context = ssl_context
        self.timeout = timeout
        self.commands: list[tuple[str, ...]] = []
        self.logged_out = False
        self.login_args: tuple[str, str] | None = None
        self.selected_readonly: bool | None = None
        self.uidvalidity = 42
        self.search_result: list[bytes] = []
        self.sizes: dict[int, int] = {}
        self.messages: dict[int, bytes] = {}
        self.fail: dict[str, Exception] = {}
        FakeImap.instances.append(self)

    # -- scripted protocol replies --------------------------------------
    def login(self, user: str, password: str) -> tuple[str, list[bytes]]:
        self.login_args = (user, password)
        self.commands.append(("LOGIN",))
        if "login" in self.fail:
            raise self.fail["login"]
        return "OK", [b"logged in"]

    def authenticate(self, mechanism: str, callback: Any) -> tuple[str, list[bytes]]:
        self.commands.append(("AUTHENTICATE", mechanism, callback(b"").decode()))
        return "OK", [b"ok"]

    def list(self, directory: str = "", pattern: str = "*") -> tuple[str, list[bytes]]:
        self.commands.append(("LIST", directory, pattern))
        if "list" in self.fail:
            raise self.fail["list"]
        return "OK", [
            b'(\\HasNoChildren) "/" "Archive"',
            b'(\\HasChildren \\Noselect) "/" "[Gmail]"',
            b'(\\HasNoChildren \\Important) "/" "[Gmail]/All Mail"',
            b'(\\HasNoChildren) "/" "INBOX"',
            b'(\\HasNoChildren) "." "Sent Items"',
            b'(\\HasNoChildren) "/" "&ACY-"',
        ]

    def status(self, folder: str, what: str) -> tuple[str, list[bytes]]:
        self.commands.append(("STATUS", folder, what))
        if "status" in self.fail:
            raise self.fail["status"]
        return "OK", [f'"{folder}" (UIDVALIDITY {self.uidvalidity})'.encode()]

    def select(self, folder: str, readonly: bool = False) -> tuple[str, list[bytes]]:
        self.commands.append(("SELECT", folder, str(readonly)))
        self.selected_readonly = readonly
        if "select" in self.fail:
            raise self.fail["select"]
        return "OK", [b"1"]

    def uid(self, command: str, *args: Any) -> tuple[str, list[Any]]:
        self.commands.append(("UID", command, *[str(a) for a in args if a is not None]))
        key = f"uid_{command.lower()}"
        if key in self.fail:
            raise self.fail[key]
        if command.upper() == "SEARCH":
            return "OK", self.search_result
        if command.upper() == "FETCH":
            uid = int(str(args[0]))
            if "(RFC822.SIZE)" in str(args[1]):
                return "OK", [f"1 (RFC822.SIZE {self.sizes.get(uid, 0)})".encode()]
            payload = self.messages.get(uid)
            if payload is None:
                return "NO", [None]
            return "OK", [(b"1 (UID %d BODY[] {%d}" % (uid, len(payload)), payload)]
        return "OK", []

    def logout(self) -> tuple[str, list[bytes]]:
        self.logged_out = True
        return "BYE", [b"bye"]


def make_settings(**overrides: Any) -> Settings:
    values: dict[str, Any] = {
        "PHISHGUARD_ENVIRONMENT": "test",
        "PHISHGUARD_MAILBOX_ENABLED": True,
        "PHISHGUARD_MAILBOX_HOST": "imap.example.com",
        "PHISHGUARD_MAILBOX_USER": "analyst@example.com",
        "PHISHGUARD_MAILBOX_PASSWORD": "mailbox-password",
        "PHISHGUARD_MAILBOX_AUTHSERV_IDS": "mx.google.com",
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[arg-type]


@pytest.fixture(autouse=True)
def _reset_instances() -> None:
    FakeImap.instances.clear()


def patch_imap(monkeypatch: pytest.MonkeyPatch, fake_cls: Any = FakeImap) -> None:
    monkeypatch.setattr(client.imaplib, "IMAP4_SSL", fake_cls)


# -- connection -------------------------------------------------------------


def test_connection_uses_a_verified_tls_context_and_configured_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    patch_imap(monkeypatch)
    settings = make_settings()

    session = client.connect(settings)

    live = FakeImap.instances[0]
    assert live.host == "imap.example.com"
    assert live.port == 993
    assert live.timeout == settings.mailbox_timeout_seconds
    assert isinstance(live.ssl_context, ssl.SSLContext)
    # Verification defaults must not be relaxed.
    assert live.ssl_context.verify_mode is ssl.CERT_REQUIRED
    assert live.ssl_context.check_hostname is True
    assert session.folder == "INBOX"


def test_password_authentication_uses_the_configured_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    patch_imap(monkeypatch)

    client.connect(make_settings())

    assert FakeImap.instances[0].login_args == ("analyst@example.com", "mailbox-password")


def test_a_tls_failure_is_reported_without_leaking_detail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def broken(**kwargs: Any) -> None:
        raise ssl.SSLCertVerificationError("certificate verify failed: hostname mismatch")

    monkeypatch.setattr(client.imaplib, "IMAP4_SSL", broken)

    with pytest.raises(client.MailboxError) as excinfo:
        client.connect(make_settings())

    assert excinfo.value.reason == "tls_failed"
    assert "certificate" not in str(excinfo.value)


def test_a_connection_timeout_is_reported(monkeypatch: pytest.MonkeyPatch) -> None:
    def slow(**kwargs: Any) -> None:
        raise TimeoutError("timed out")

    monkeypatch.setattr(client.imaplib, "IMAP4_SSL", slow)

    with pytest.raises(client.MailboxError) as excinfo:
        client.connect(make_settings())

    assert excinfo.value.reason == "connect_timeout"


def test_authentication_failure_reason_does_not_echo_the_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Rejecting(FakeImap):
        def login(self, user: str, password: str) -> tuple[str, list[bytes]]:
            raise imaplib.IMAP4.error(f"NO [AUTHENTICATIONFAILED] {user} {password}")

    patch_imap(monkeypatch, Rejecting)

    with pytest.raises(client.MailboxError) as excinfo:
        client.connect(make_settings())

    assert excinfo.value.reason == "authentication_failed"
    assert "mailbox-password" not in str(excinfo.value)
    # The failed session was still closed.
    assert Rejecting.instances[0].logged_out is True


def test_disabled_mailbox_cannot_be_connected() -> None:
    with pytest.raises(client.MailboxError) as excinfo:
        client.connect(make_settings(PHISHGUARD_MAILBOX_ENABLED=False))

    assert excinfo.value.reason == "mailbox_disabled"


def test_plaintext_imap_is_refused_at_the_settings_boundary() -> None:
    with pytest.raises(ValueError, match="plaintext IMAP"):
        make_settings(PHISHGUARD_MAILBOX_PORT=143)


def test_oauth2_sends_an_xoauth2_bearer_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    patch_imap(monkeypatch)
    settings = make_settings(
        PHISHGUARD_MAILBOX_AUTH_MODE="oauth2",
        PHISHGUARD_MAILBOX_OAUTH_ACCESS_TOKEN="synthetic-access-token-not-real",
        PHISHGUARD_MAILBOX_PASSWORD=None,
    )

    client.connect(settings)

    live = FakeImap.instances[0]
    mechanism = live.commands[0][1]
    payload = live.commands[0][2]
    assert mechanism == "XOAUTH2"
    expected = "user=analyst@example.com\x01auth=Bearer synthetic-access-token-not-real\x01\x01"
    assert payload == expected
    assert live.login_args is None


def test_oauth2_mode_requires_a_token() -> None:
    with pytest.raises(ValueError, match="mailbox_oauth_access_token"):
        make_settings(PHISHGUARD_MAILBOX_AUTH_MODE="oauth2", PHISHGUARD_MAILBOX_PASSWORD=None)


# -- reading messages -------------------------------------------------------


def test_uid_search_returns_only_uids_above_the_cursor(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    patch_imap(monkeypatch)
    session = client.connect(make_settings())
    session.connection.search_result = [b"3 4 5 9"]  # type: ignore[attr-defined]

    assert session.uids_after(4) == [5, 9]
    assert ("UID", "SEARCH", "UID 5:*") in session.connection.commands  # type: ignore[attr-defined]


def test_message_size_is_checked_before_any_body_fetch(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    patch_imap(monkeypatch)
    session = client.connect(make_settings())
    live = session.connection
    live.sizes[7] = 2048  # type: ignore[attr-defined]

    assert session.size_of(7) == 2048
    # Only the size fetch ran: no BODY.PEEK[] command was issued.
    assert not any("BODY.PEEK[]" in str(cmd) for cmd in live.commands)  # type: ignore[attr-defined]


def test_fetch_uses_body_peek_so_messages_are_not_marked_seen(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    patch_imap(monkeypatch)
    session = client.connect(make_settings())
    live = session.connection
    live.sizes[7] = 10  # type: ignore[attr-defined]
    live.messages[7] = b"Subject: hi\r\n\r\nbody"  # type: ignore[attr-defined]

    fetched = session.fetch(7)

    assert fetched.uid == 7
    assert fetched.payload.startswith(b"Subject: hi")
    command_text = " ".join(str(cmd) for cmd in live.commands)  # type: ignore[attr-defined]
    assert "BODY.PEEK[]" in command_text
    assert "RFC822" not in command_text.replace("RFC822.SIZE", "")
    assert "\\Seen" not in command_text


def test_a_server_returning_a_different_uid_is_not_trusted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class WrongUid(FakeImap):
        def uid(self, command: str, *args: Any) -> tuple[str, list[Any]]:
            if command.upper() == "FETCH" and "BODY.PEEK[]" in str(args[1]):
                return "OK", [(b"1 (UID 999 BODY[] {4}", b"data")]
            return super().uid(command, *args)

    patch_imap(monkeypatch, WrongUid)
    session = client.connect(make_settings())

    with pytest.raises(client.MailboxError) as excinfo:
        session.fetch(7)

    assert excinfo.value.reason == "fetch_uid_mismatch"


def test_mailbox_names_are_quoted_for_imap() -> None:
    """``[Gmail]/All Mail`` contains characters IMAP treats as special."""
    assert client.quote_mailbox("INBOX") == '"INBOX"'
    assert client.quote_mailbox("[Gmail]/All Mail") == '"[Gmail]/All Mail"'
    assert client.quote_mailbox('we"ird') == '"we\\"ird"'
    assert client.quote_mailbox("back\\slash") == '"back\\\\slash"'


def test_folder_is_selected_read_only(monkeypatch: pytest.MonkeyPatch) -> None:
    patch_imap(monkeypatch)
    session = client.connect(make_settings())

    with session.read_only():
        pass

    assert session.connection.selected_readonly is True  # type: ignore[attr-defined]


def test_folder_listing_decodes_names_and_excludes_noselect(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    patch_imap(monkeypatch)
    session = client.connect(make_settings())

    assert session.list_folders() == [
        "INBOX",
        "&",
        "[Gmail]/All Mail",
        "Archive",
        "Sent Items",
    ]
    assert ("LIST", "", "*") in FakeImap.instances[0].commands


def test_folder_listing_failure_is_bounded(monkeypatch: pytest.MonkeyPatch) -> None:
    class Broken(FakeImap):
        def list(self, directory: str = "", pattern: str = "*") -> tuple[str, list[bytes]]:
            raise imaplib.IMAP4.error("server detail")

    patch_imap(monkeypatch, Broken)
    session = client.connect(make_settings())
    with pytest.raises(client.MailboxError) as excinfo:
        session.list_folders()
    assert excinfo.value.reason == "folder_list_failed"
    assert "server detail" not in str(excinfo.value)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (b'(\\HasNoChildren) "/" "INBOX"', ("\\HasNoChildren", "INBOX")),
        # The flag list contains a space; a naive split glued the delimiter on.
        (b'(\\HasChildren \\Noselect) "/" "[Gmail]"', ("\\HasChildren \\Noselect", "[Gmail]")),
        (b'(\\HasNoChildren) "." "Sent Items"', ("\\HasNoChildren", "Sent Items")),
        (b'(\\HasNoChildren) "/" Archive', ("\\HasNoChildren", "Archive")),
        (b'(\\Noselect) NIL "Top"', ("\\Noselect", "Top")),
        (b"not a list reply", None),
    ],
)
def test_list_reply_parsing(raw: bytes, expected: tuple[str, str] | None) -> None:
    assert client._parse_list_entry(raw) == expected
