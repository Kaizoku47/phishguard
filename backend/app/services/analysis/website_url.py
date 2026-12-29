"""URL validation and normalization for the website scanner.

Passive only: this module reads the URL string and never connects to it.
Every rule here shapes what the operator is allowed to submit and what the
report shows. Credentials are removed before storage so a pasted password is
not kept; the fact that they were present becomes a signal input instead.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

MAX_URL_LENGTH = 2048
MAX_HOST_LENGTH = 253

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*://")
_OTHER_SCHEME_RE = re.compile(r"^[a-z][a-z0-9+.-]*:(?!\d)")


class InvalidWebsiteUrlError(ValueError):
    """The submitted value cannot be used as an http(s) website URL."""


@dataclass(frozen=True, slots=True)
class WebsiteTarget:
    """One validated, normalized URL. Pure data; no network handle."""

    url: str
    scheme: str
    host: str
    port: int | None
    path: str
    query: str
    has_userinfo: bool
    is_ip_literal: bool


def _has_control_or_space(value: str) -> bool:
    return any(ord(char) < 0x20 or ord(char) == 0x7F or char.isspace() for char in value)


def normalize_website_url(raw: str) -> WebsiteTarget:
    """Validate and normalize one submitted URL.

    Missing scheme defaults to https, because an operator pasting a bare host
    means the public web address. Any other scheme is refused: this scanner is
    for http and https only. Fragments, credentials and default ports are
    removed. The host is lowercased and IDNA-encoded so later checks compare
    one canonical form.
    """
    if not isinstance(raw, str):
        raise InvalidWebsiteUrlError("URL must be text.")
    value = raw.strip()
    if not value:
        raise InvalidWebsiteUrlError("Add a URL to scan.")
    if len(value) > MAX_URL_LENGTH:
        raise InvalidWebsiteUrlError("URL is too long.")
    if _has_control_or_space(value):
        raise InvalidWebsiteUrlError("URL must not contain spaces or control characters.")

    lowered = value.lower()
    if not (lowered.startswith("http://") or lowered.startswith("https://")):
        if _SCHEME_RE.match(lowered) or _OTHER_SCHEME_RE.match(lowered):
            raise InvalidWebsiteUrlError("Only http and https URLs are accepted.")
        value = f"https://{value}"

    try:
        parts = urlsplit(value)
    except ValueError:
        raise InvalidWebsiteUrlError("That URL could not be read.") from None

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"}:
        raise InvalidWebsiteUrlError("Only http and https URLs are accepted.")

    raw_host = parts.hostname
    if not raw_host:
        raise InvalidWebsiteUrlError("URL has no host name.")
    host = raw_host.strip().lower().rstrip(".")
    if not host or "%" in host:
        raise InvalidWebsiteUrlError("URL host name is not valid.")

    is_ip_literal = False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        is_ip_literal = True
        host = str(address)
    else:
        try:
            host = host.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            raise InvalidWebsiteUrlError("URL host name is not valid.") from None
        if len(host) > MAX_HOST_LENGTH:
            raise InvalidWebsiteUrlError("URL host name is too long.")
        if any(not _LABEL_RE.fullmatch(label) for label in host.split(".")):
            raise InvalidWebsiteUrlError("URL host name is not valid.")

    try:
        port = parts.port
    except ValueError:
        raise InvalidWebsiteUrlError("URL port is not valid.") from None
    if port is not None and not (1 <= port <= 65535):
        raise InvalidWebsiteUrlError("URL port is not valid.")
    if port is not None and (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        port = None

    netloc_host = f"[{host}]" if is_ip_literal and ":" in host else host
    netloc = f"{netloc_host}:{port}" if port is not None else netloc_host
    path = parts.path or ""
    query = parts.query or ""
    normalized = urlunsplit((scheme, netloc, path, query, ""))
    if len(normalized) > MAX_URL_LENGTH:
        raise InvalidWebsiteUrlError("URL is too long.")

    return WebsiteTarget(
        url=normalized,
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        query=query,
        has_userinfo=bool(parts.username or parts.password),
        is_ip_literal=is_ip_literal,
    )


def host_for_intel(target: WebsiteTarget) -> str | None:
    """The host to send to domain intelligence providers, or None for an IP.

    An IP literal has no domain registration or DNS name to ask about, so
    domain providers are skipped instead of receiving an address they cannot
    answer for.
    """
    if target.is_ip_literal:
        return None
    return target.host


__all__ = [
    "InvalidWebsiteUrlError",
    "MAX_URL_LENGTH",
    "WebsiteTarget",
    "host_for_intel",
    "normalize_website_url",
]
