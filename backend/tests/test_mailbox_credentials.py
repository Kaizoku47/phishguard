"""Credential file: permissions, atomicity and refusal paths.

The file holds a mailbox app password, so these tests are as much about the
filesystem contract as about parsing.
"""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
from app.services.mailbox import credentials


def make(tmp_path: Path, **overrides: object) -> credentials.MailboxCredentials:
    values: dict[str, object] = {
        "host": "imap.example.com",
        "port": 993,
        "user": "analyst@example.com",
        "password": "app-password-value",
        "folder": "INBOX",
        "authserv_ids": "mx.google.com",
        "auth_mode": "password",
    }
    values.update(overrides)
    return credentials.MailboxCredentials(**values)  # type: ignore[arg-type]


def test_round_trip(tmp_path: Path) -> None:
    target = tmp_path / "config" / "phishguard" / "mailbox.json"

    credentials.save(make(tmp_path), target)
    loaded = credentials.load(target)

    assert loaded is not None
    assert loaded.host == "imap.example.com"
    assert loaded.password == "app-password-value"
    assert loaded.authserv_ids == "mx.google.com"


def test_file_is_0600_and_directory_is_0700(tmp_path: Path) -> None:
    target = tmp_path / "cfg" / "mailbox.json"

    credentials.save(make(tmp_path), target)

    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700


def test_no_temporary_file_is_left_behind(tmp_path: Path) -> None:
    target = tmp_path / "cfg" / "mailbox.json"

    credentials.save(make(tmp_path), target)

    leftovers = [path.name for path in target.parent.iterdir() if path.name != "mailbox.json"]
    assert leftovers == []


def test_a_missing_file_is_not_an_error(tmp_path: Path) -> None:
    assert credentials.load(tmp_path / "nothing.json") is None


def test_a_malformed_file_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "mailbox.json"
    target.write_text("{not json", encoding="utf-8")

    with pytest.raises(credentials.CredentialsError, match="credentials_malformed"):
        credentials.load(target)


def test_a_file_missing_required_fields_is_refused(tmp_path: Path) -> None:
    target = tmp_path / "mailbox.json"
    target.write_text(json.dumps({"host": "imap.example.com"}), encoding="utf-8")

    with pytest.raises(credentials.CredentialsError, match="credentials_malformed"):
        credentials.load(target)


def test_unknown_keys_are_ignored(tmp_path: Path) -> None:
    target = tmp_path / "mailbox.json"
    target.write_text(
        json.dumps(
            {
                "host": "imap.example.com",
                "port": 993,
                "user": "a@example.com",
                "password": "p",
                "unexpected": "ignored",
            }
        ),
        encoding="utf-8",
    )

    loaded = credentials.load(target)

    assert loaded is not None
    assert loaded.folder == "INBOX"


def test_a_world_writable_directory_is_refused(tmp_path: Path) -> None:
    directory = tmp_path / "open"
    directory.mkdir()
    # Deliberately world-writable: the refusal path is what is under test.
    os.chmod(directory, 0o777)  # noqa: S103

    with pytest.raises(credentials.CredentialsError, match="credentials_unwritable"):
        credentials.save(make(tmp_path), directory / "mailbox.json")


def test_delete_is_idempotent(tmp_path: Path) -> None:
    target = tmp_path / "cfg" / "mailbox.json"
    credentials.save(make(tmp_path), target)

    credentials.delete(target)
    credentials.delete(target)

    assert not target.exists()


def test_public_view_never_contains_the_password(tmp_path: Path) -> None:
    public = make(tmp_path).as_public_dict()

    assert "password" not in public
    assert "app-password-value" not in json.dumps(public)
