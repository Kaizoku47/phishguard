"""Hardened page fetch: bounds, address rules, parser and error gaps."""

from __future__ import annotations

import socket
import ssl
import time
from typing import Any

import pytest
from app.core.config import Settings
from app.services.analysis import website_fetch
from app.services.analysis.intel import IntelligenceUnavailableError
from app.services.analysis.website_fetch import (
    MAX_REDIRECTS,
    PageEvidence,
    _FetchError,
    _page_from_html,
    _redirect_target,
    _tls_details_from_certificate,
    fetch_website_page,
)
from app.services.analysis.website_url import normalize_website_url


def _settings(**overrides: object) -> Settings:
    values: dict[str, object] = {"PHISHGUARD_WEBSITE_FETCH_ENABLED": True}
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[arg-type]


def _explode(*args: Any, **kwargs: Any) -> Any:
    raise AssertionError("socket work must not run for this case")


class _FakeResponse:
    def __init__(
        self, status: int, headers: dict[str, str] | None = None, body: bytes = b""
    ) -> None:
        self.status = status
        self.headers = {key.lower(): value for key, value in (headers or {}).items()}
        self.body = body

    def getheader(self, name: str, default: Any = None) -> Any:
        return self.headers.get(name.lower(), default)

    def read1(self, size: int) -> bytes:
        chunk, self.body = self.body[:size], self.body[size:]
        return chunk


class _FakeConnection:
    def __init__(self, response: _FakeResponse) -> None:
        self.response = response
        self.sock = None
        self.calls: list[dict[str, Any]] = []
        self.peer_certificate: dict[str, Any] | None = None

    def request(self, method: str, path: str, headers: dict[str, str] | None = None) -> None:
        self.calls.append({"method": method, "path": path, "headers": headers or {}})

    def getresponse(self) -> _FakeResponse:
        return self.response

    def close(self) -> None:
        return None


def _fake_network(
    monkeypatch: pytest.MonkeyPatch, responses: list[_FakeResponse]
) -> list[_FakeConnection]:
    remaining = iter(responses)
    created: list[_FakeConnection] = []

    def factory(*args: Any, **kwargs: Any) -> _FakeConnection:
        connection = _FakeConnection(next(remaining))
        created.append(connection)
        return connection

    monkeypatch.setattr(
        website_fetch, "_address_for", lambda target, settings: (socket.AF_INET, "93.184.216.34")
    )
    monkeypatch.setattr(website_fetch, "_PinnedHTTPConnection", factory)
    return created


def test_disabled_switch_returns_before_any_socket(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "socket", _explode)
    monkeypatch.setattr(socket, "getaddrinfo", _explode)
    page = fetch_website_page(
        normalize_website_url("https://example.com/"),
        _settings(PHISHGUARD_WEBSITE_FETCH_ENABLED=False),
    )
    assert page.fetched is False
    assert page.error == "disabled"


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/login",
        "http://[::1]/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/",
    ],
)
def test_private_and_internal_addresses_are_refused_before_any_socket(
    monkeypatch: pytest.MonkeyPatch, url: str
) -> None:
    monkeypatch.setattr(socket, "socket", _explode)
    monkeypatch.setattr(socket, "getaddrinfo", _explode)
    page = fetch_website_page(normalize_website_url(url), _settings())
    assert page.fetched is False
    assert page.error == "blocked_private_address"
    assert page.as_dict()["fetched"] is False


def test_unsafe_dns_answer_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    def unsafe(host: str, settings: Settings) -> tuple[int, str]:
        raise IntelligenceUnavailableError("unsafe_dns_answer")

    monkeypatch.setattr(website_fetch, "_validate_dns", unsafe)
    page = fetch_website_page(normalize_website_url("https://example.com/"), _settings())
    assert page.error == "blocked_private_address"


@pytest.mark.parametrize(
    ("reason", "expected"),
    [
        ("provider_timeout", "timeout"),
        ("provider_error", "dns_resolution_failed"),
    ],
)
def test_dns_failure_is_a_recorded_gap(
    monkeypatch: pytest.MonkeyPatch, reason: str, expected: str
) -> None:
    def fail(host: str, settings: Settings) -> tuple[int, str]:
        raise IntelligenceUnavailableError(reason)

    monkeypatch.setattr(website_fetch, "_validate_dns", fail)
    page = fetch_website_page(normalize_website_url("https://example.com/"), _settings())
    assert page.fetched is False
    assert page.error == expected


def test_adjacent_links_keep_spaces_in_the_text_excerpt() -> None:
    html = (
        b"<html><body><nav><a href='/'>Home</a><a href='/release'>Release</a>"
        b"<a href='/index'>Index</a></nav></body></html>"
    )
    page = _page_from_html(html.decode(), "https://example.com/", 200, "text/html")
    assert page.text_excerpt == "Home Release Index"


def test_block_elements_keep_line_breaks_in_the_text_excerpt() -> None:
    html = (
        b"<html><body><h1>Sign in</h1><p>Use your password to continue.</p>"
        b"<div>Need help?</div></body></html>"
    )
    page = _page_from_html(html.decode(), "https://example.com/", 200, "text/html")
    assert page.text_excerpt == "Sign in\nUse your password to continue.\nNeed help?"


def test_inline_links_keep_spaces_after_the_closing_tag() -> None:
    html = b"<html><body><p>Read the <a href='/guide'>guide</a>before you start.</p></body></html>"
    page = _page_from_html(html.decode(), "https://example.com/", 200, "text/html")
    assert page.text_excerpt == "Read the guide before you start."


def test_inline_code_keeps_source_spaces_around_it() -> None:
    html = b"<html><body><p>Use <code>example.com</code> now.</p></body></html>"
    page = _page_from_html(html.decode(), "https://example.com/", 200, "text/html")
    assert page.text_excerpt == "Use example.com now."


def test_fetch_sends_one_get_and_extracts_bounded_facts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    html = (
        b"<html><head><title> Sign in </title>"
        b'<meta http-equiv="Refresh" content="0; url=https://evil.example/">'
        b"</head><body><form action='https://evil.example/post' method='post'>"
        b"<input type='password'><input type='hidden' name='x'>"
        b"<script>steal()</script></form>Welcome to the portal</body></html>"
    )
    created = _fake_network(
        monkeypatch,
        [_FakeResponse(200, {"Content-Type": "text/html; charset=utf-8"}, html)],
    )
    page = fetch_website_page(normalize_website_url("http://example.com/login"), _settings())

    assert page.fetched is True
    assert page.final_url == "http://example.com/login"
    assert page.status_code == 200
    assert page.content_type == "text/html"
    assert page.title == "Sign in"
    assert "Welcome to the portal" in page.text_excerpt
    assert "steal" not in page.text_excerpt
    assert page.form_count == 1
    assert page.form_actions == ("https://evil.example/post",)
    assert page.has_password_field is True
    assert page.meta_refresh is True
    assert page.script_count == 1
    assert page.hidden_field_count == 1
    assert page.has_password_get_form is False
    assert page.external_script_count == 0
    assert page.iframe_count == 0
    assert page.redirect_count == 0
    assert page.error is None
    assert len(created) == 1
    call = created[0].calls[0]
    assert call["method"] == "GET"
    assert call["path"] == "/login"
    assert set(call["headers"]) == {"User-Agent", "Accept", "Connection"}
    assert not any("cookie" in key.lower() for key in call["headers"])
    assert not any("authorization" in key.lower() for key in call["headers"])


def test_non_html_and_error_status_are_recorded_gaps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _fake_network(
        monkeypatch,
        [_FakeResponse(200, {"Content-Type": "application/pdf"}, b"%PDF-1.7")],
    )
    not_html = fetch_website_page(normalize_website_url("http://example.com/doc"), _settings())
    assert not_html.fetched is False
    assert not_html.error == "not_html"
    assert not_html.content_type == "application/pdf"

    _fake_network(monkeypatch, [_FakeResponse(404, {"Content-Type": "text/html"}, b"no")])
    missing = fetch_website_page(normalize_website_url("http://example.com/x"), _settings())
    assert missing.fetched is False
    assert missing.status_code == 404
    assert missing.error == "http_status"


def test_redirect_limit_is_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    responses = [_FakeResponse(302, {"Location": "/again"}) for _ in range(MAX_REDIRECTS + 1)]
    created = _fake_network(monkeypatch, responses)
    page = fetch_website_page(normalize_website_url("http://example.com/a"), _settings())
    assert page.fetched is False
    assert page.error == "redirect_limit"
    assert len(created) == MAX_REDIRECTS + 1


def test_redirect_to_another_scheme_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_network(monkeypatch, [_FakeResponse(302, {"Location": "javascript:alert(1)"})])
    page = fetch_website_page(normalize_website_url("http://example.com/a"), _settings())
    assert page.fetched is False
    assert page.error == "invalid_redirect"


def test_redirect_target_resolves_relative_links() -> None:
    assert _redirect_target("https://example.com/a", "/next") == "https://example.com/next"
    assert (
        _redirect_target("https://example.com/a", "https://other.example/b")
        == "https://other.example/b"
    )
    with pytest.raises(_FetchError):
        _redirect_target("https://example.com/a", "data:text/html,hi")


def test_read_timeout_is_a_recorded_gap(monkeypatch: pytest.MonkeyPatch) -> None:
    class _SlowResponse(_FakeResponse):
        def read1(self, size: int) -> bytes:
            raise TimeoutError

    _fake_network(monkeypatch, [_SlowResponse(200, {"Content-Type": "text/html"})])
    page = fetch_website_page(normalize_website_url("http://example.com/"), _settings())
    assert page.fetched is False
    assert page.error == "timeout"


def test_page_parser_bounds_and_ignores_scripts_and_nested_forms() -> None:
    html = "<script>var x = '<form>'</script><form><form><input type='password'></form>"
    page = _page_from_html(html, "https://example.com/", 200, "text/html")
    assert page.fetched is True
    assert page.form_count == 1
    assert page.has_password_field is True
    assert page.script_count == 1
    assert page.meta_refresh is False
    assert isinstance(page, PageEvidence)
    assert page.as_dict()["form_count"] == 1


def test_parser_records_hidden_fields_password_get_frames_and_external_scripts() -> None:
    html = (
        '<form method="get"><input type="password">'
        "<input type='hidden'><input type='hidden'><input type='hidden'></form>"
        '<script src="https://cdn.other.test/a.js"></script>'
        '<script src="/local.js"></script>'
        '<iframe src="https://video.other.test/"></iframe>'
    )
    page = _page_from_html(html, "https://example.com/", 200, "text/html")
    assert page.hidden_field_count == 3
    assert page.has_password_get_form is True
    assert page.script_count == 2
    assert page.external_script_count == 1
    assert page.iframe_count == 1
    assert page.as_dict()["hidden_field_count"] == 3


def test_redirect_count_is_recorded(monkeypatch: pytest.MonkeyPatch) -> None:
    html = b"<html><title>Done</title><body>ok</body></html>"
    _fake_network(
        monkeypatch,
        [
            _FakeResponse(302, {"Location": "/next"}),
            _FakeResponse(302, {"Location": "/final"}),
            _FakeResponse(200, {"Content-Type": "text/html"}, html),
        ],
    )
    page = fetch_website_page(normalize_website_url("http://example.com/a"), _settings())
    assert page.fetched is True
    assert page.redirect_count == 2
    assert page.final_url == "http://example.com/final"


def test_tls_certificate_details_are_bounded_and_checked() -> None:
    not_before = "Dec 20 00:00:00 2026 GMT"
    now = ssl.cert_time_to_seconds(not_before) + 6 * 86400
    cert = {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("organizationName", "Test CA"),),),
        "subjectAltName": (("DNS", "example.com"),),
        "notBefore": not_before,
    }
    details = _tls_details_from_certificate(cert, "example.com", now)
    assert details == {
        "tls_issuer": "Test CA",
        "tls_cert_age_days": 6,
        "tls_hostname_mismatch": False,
    }
    mismatch = _tls_details_from_certificate(cert, "other.test", now)
    assert mismatch["tls_hostname_mismatch"] is True
    wildcard = {**cert, "subjectAltName": (("DNS", "*.example.com"),)}
    assert (
        _tls_details_from_certificate(wildcard, "login.example.com", now)["tls_hostname_mismatch"]
        is False
    )
    assert (
        _tls_details_from_certificate(wildcard, "a.b.example.com", now)["tls_hostname_mismatch"]
        is True
    )


def test_https_fetch_records_tls_certificate_facts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    html = b"<html><title>Secure</title><body>ok</body></html>"
    certificate = {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("organizationName", "Test CA"),),),
        "subjectAltName": (("DNS", "example.com"),),
        "notBefore": time.strftime("%b %d %H:%M:%S %Y GMT", time.gmtime(time.time() - 5 * 86400)),
    }
    created: list[_FakeConnection] = []

    def factory(*args: Any, **kwargs: Any) -> _FakeConnection:
        response = _FakeResponse(200, {"Content-Type": "text/html"}, html)
        connection = _FakeConnection(response)
        connection.peer_certificate = certificate
        created.append(connection)
        return connection

    monkeypatch.setattr(
        website_fetch, "_address_for", lambda target, settings: (socket.AF_INET, "93.184.216.34")
    )
    monkeypatch.setattr(website_fetch, "_PinnedHTTPSConnection", factory)
    page = fetch_website_page(normalize_website_url("https://example.com/"), _settings())
    assert page.fetched is True
    assert page.tls_issuer == "Test CA"
    assert page.tls_cert_age_days is not None and page.tls_cert_age_days >= 4
    assert page.tls_hostname_mismatch is False
    assert len(created) == 1
