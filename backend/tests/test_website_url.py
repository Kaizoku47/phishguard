"""URL validation and normalization for the website scanner."""

from __future__ import annotations

import pytest
from app.services.analysis.website_url import (
    MAX_URL_LENGTH,
    InvalidWebsiteUrlError,
    host_for_intel,
    normalize_website_url,
)


def test_bare_host_defaults_to_https() -> None:
    target = normalize_website_url("example.com/login")
    assert target.url == "https://example.com/login"
    assert target.scheme == "https"
    assert target.host == "example.com"
    assert target.port is None
    assert target.path == "/login"


def test_host_is_lowercased_and_trailing_dot_removed() -> None:
    target = normalize_website_url("HTTPS://EXAMPLE.COM./Path?A=1")
    assert target.host == "example.com"
    assert target.url == "https://example.com/Path?A=1"
    assert target.query == "A=1"


def test_fragment_is_removed() -> None:
    target = normalize_website_url("https://example.com/page#section")
    assert target.url == "https://example.com/page"


def test_default_ports_are_removed() -> None:
    assert normalize_website_url("https://example.com:443/").port is None
    assert normalize_website_url("http://example.com:80/").port is None
    assert normalize_website_url("https://example.com:443/").url == "https://example.com/"


def test_non_standard_port_is_kept_and_flagged() -> None:
    target = normalize_website_url("https://example.com:8443/")
    assert target.port == 8443
    assert target.url == "https://example.com:8443/"


def test_credentials_are_stripped_before_storage_and_flagged() -> None:
    target = normalize_website_url("https://user:secret@example.com/login")
    assert target.has_userinfo is True
    assert "secret" not in target.url
    assert "user" not in target.url
    assert target.url == "https://example.com/login"


def test_ipv4_and_ipv6_hosts_are_ip_literals() -> None:
    v4 = normalize_website_url("http://93.184.216.34/path")
    assert v4.is_ip_literal is True
    assert v4.host == "93.184.216.34"
    assert host_for_intel(v4) is None

    v6 = normalize_website_url("https://[2001:db8::1]/")
    assert v6.is_ip_literal is True
    assert v6.host == "2001:db8::1"
    assert v6.url == "https://[2001:db8::1]/"


def test_unicode_host_is_idna_encoded() -> None:
    target = normalize_website_url("https://exämple.com/")
    assert target.host == "xn--exmple-cua.com"
    assert target.is_ip_literal is False
    assert host_for_intel(target) == "xn--exmple-cua.com"


def test_host_with_port_and_no_scheme_is_accepted() -> None:
    target = normalize_website_url("example.com:8080/a")
    assert target.scheme == "https"
    assert target.host == "example.com"
    assert target.port == 8080


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "ftp://example.com/file",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "mailto:user@example.com",
        "https://",
        "https://exa_mple.com/",
        "https://example.com:99999/",
        "https://example.com:abc/",
        "https://exam ple.com/",
        "https://example.com/\nnext",
    ],
)
def test_invalid_urls_are_refused(raw: str) -> None:
    with pytest.raises(InvalidWebsiteUrlError):
        normalize_website_url(raw)


def test_too_long_url_is_refused() -> None:
    with pytest.raises(InvalidWebsiteUrlError):
        normalize_website_url("https://example.com/" + "a" * MAX_URL_LENGTH)


def test_non_text_input_is_refused() -> None:
    with pytest.raises(InvalidWebsiteUrlError):
        normalize_website_url(None)  # type: ignore[arg-type]
