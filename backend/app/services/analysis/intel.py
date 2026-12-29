"""LevelBlue OTX threat-intelligence integration.

This module is the only outbound network boundary in PHISHGUARD. It uses the
Python standard library exclusively: DNS addresses are validated, one validated
address is pinned, TLS keeps the original hostname for SNI and certificate
verification, redirects are refused, and responses are streamed under a hard
size cap.

Provider responses are untrusted data. They never affect deterministic scoring.
"""

from __future__ import annotations

import base64
import contextlib
import ipaddress
import json
import math
import re
import socket
import ssl
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any
from urllib.parse import quote, unquote, urlencode, urlparse, urlsplit

from pydantic import SecretStr

from app.core.config import Settings
from app.services.analysis.progress import (
    STAGE_INTELLIGENCE_DNS,
    STAGE_INTELLIGENCE_FILES,
    STAGE_INTELLIGENCE_GEO,
    STAGE_INTELLIGENCE_REGISTRATION,
    STAGE_INTELLIGENCE_REPUTATION,
)
from app.services.analysis.signals import registrable_domain

PROVIDER_ID = "otx"
OTX_HOST = "otx.alienvault.com"
OTX_PORT = 443
OTX_API_HEADER = "X-OTX-API-KEY"

# Verified against the official OTX API documentation and OTX Python SDK:
# https://otx.alienvault.com/api/
# https://github.com/AlienVault-OTX/OTX-Python-SDK
OTX_ENDPOINTS = {
    "domain": "/api/v1/indicators/domain/{indicator}/general",
    "hash": "/api/v1/indicators/file/{indicator}/general",
    "url": "/api/v1/indicators/url/{indicator}/general",
}

# VirusTotal is a second digest provider, never a file provider: the request path
# carries a SHA-256 and nothing else. The API documents 4 requests/minute on the
# public tier, so lookups are paced to that rate and capped per message.
VT_PROVIDER_ID = "virustotal"
VT_HOST = "www.virustotal.com"
VT_PORT = 443
VT_API_HEADER = "x-apikey"
VT_HASH_PATH = "/api/v3/files/{indicator}"
# URL report read only: GET an existing report. No URL submission path exists.
VT_URL_PATH = "/api/v3/urls/{indicator}"
VT_MAX_LOOKUPS = 2
# The documented public-tier limit is four requests per minute; the settings
# default matches this and can only be raised toward the documented ceiling.
VT_MIN_INTERVAL_SECONDS = 15.0

# RDAP: public registration data, no API key. The IANA bootstrap file is the
# only fixed host; every other host is taken from that file, never from message
# content, so a lookalike domain cannot steer the request at an arbitrary host.
RDAP_BOOTSTRAP_HOST = "data.iana.org"
RDAP_BOOTSTRAP_PATH = "/rdap/dns.json"
RDAP_BOOTSTRAP_TTL_SECONDS = 24 * 60 * 60
RDAP_MAX_LOOKUPS = 3
RDAP_MIN_INTERVAL_SECONDS = 1.0
RDAP_NEW_DOMAIN_DAYS = 30
RDAP_RECENT_DOMAIN_DAYS = 90

# Sender DNS checks. ``socket.getaddrinfo`` can only ask for address records, so
# the mail-exchanger question needs a resolver interface the standard library
# does not expose. DNS-over-HTTPS answers it as JSON over the same pinned,
# capped, redirect-refusing client that OTX and RDAP already use: no new
# dependency, no second socket code path, and one fixed host. The sender domain
# is the only value sent, and it is already sent to OTX and RDAP.
DNS_DOH_HOST = "cloudflare-dns.com"
DNS_DOH_PATH = "/dns-query"
DNS_DOH_ACCEPT = "application/dns-json"
DNS_MX_RECORD_TYPE = 15
DNS_RCODE_NOERROR = 0
DNS_RCODE_NXDOMAIN = 3
DNS_MAX_MAIL_EXCHANGERS = 5

# IP geolocation of the primary mail host, keyless over HTTPS. Only that
# address is sent: a public address the resolver already returned. Never the
# recipient, the sender's own client, or any part of the message body. Latitude
# and longitude are deliberately not kept: a country and a network answer the
# analyst's question, and precise coordinates of a shared server are noise.
GEO_HOST = "openipdata.org"
GEO_PATH_PREFIX = "/json/"
GEO_PROVIDER = "openipdata"
GEO_MAX_TEXT = 64
GEO_MAX_NETWORK = 96

_RDAP_BOOTSTRAP: tuple[float, dict[str, str]] | None = None
_RDAP_BOOTSTRAP_LOCK = threading.Lock()
_RDAP_LAST_REQUEST: float | None = None
_RDAP_PACING_LOCK = threading.Lock()

CACHE_TTL_SECONDS = 24 * 60 * 60
CACHE_CAPACITY = 256
MIN_REQUEST_INTERVAL_SECONDS = 1.0
MAX_RETRY_AFTER_SECONDS = 60
MAX_LOOKUPS_PER_OPERATION = 5
READ_CHUNK_BYTES = 8192
MAX_HEX_FIELD_LENGTH = 16
MAX_DECIMAL_FIELD_LENGTH = 16

# HTTP token characters, used for chunk-extension and trailer field names.
_TOKEN_BYTES = re.compile(rb"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

# Distinguishes an absent Retry-After header from a supplied but invalid one.
_RETRY_INVALID = object()

METADATA_ADDRESSES: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "100.100.100.200",
        "fd00:ec2::254",
    }
)

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_CACHE: OrderedDict[tuple[str, str, str], tuple[float, dict[str, Any]]] = OrderedDict()
_CACHE_LOCK = threading.Lock()
_PACING_LOCK = threading.Lock()
_LAST_REQUEST_MONOTONIC: float | None = None
# VirusTotal has its own quota and its own clock. Sharing the OTX pacer would
# let an OTX burst consume the digest budget and vice versa.
_VT_PACING_LOCK = threading.Lock()
_VT_LAST_REQUEST_MONOTONIC: float | None = None
_DNS_EXECUTOR: ThreadPoolExecutor | None = None
_DNS_LOCK = threading.Lock()


class IntelligenceUnavailableError(Exception):
    """A safe, bounded reason why provider intelligence is unavailable."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True, slots=True)
class IntelligenceResult:
    """Supplementary intelligence data for one parsed record."""

    domains: dict[str, dict[str, Any]] = field(default_factory=dict)
    hashes: dict[str, dict[str, Any]] = field(default_factory=dict)
    vt_hashes: dict[str, dict[str, Any]] = field(default_factory=dict)
    urls: dict[str, dict[str, Any]] = field(default_factory=dict)
    registrations: dict[str, dict[str, Any]] = field(default_factory=dict)
    dns: dict[str, dict[str, Any]] = field(default_factory=dict)
    geo: dict[str, dict[str, Any]] = field(default_factory=dict)
    missing: list[dict[str, str]] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "domains": deepcopy(self.domains),
            "hashes": deepcopy(self.hashes),
            "vt_hashes": deepcopy(self.vt_hashes),
            "urls": deepcopy(self.urls),
            "registrations": deepcopy(self.registrations),
            "dns": deepcopy(self.dns),
            "geo": deepcopy(self.geo),
            "missing": list(self.missing),
        }


def _normalize_domain(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise IntelligenceUnavailableError("invalid_indicator")
    host = value.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    if not host or len(host) > 253 or any(char.isspace() for char in host):
        raise IntelligenceUnavailableError("invalid_indicator")
    if "/" in host or "\\" in host or "@" in host or ":" in host:
        raise IntelligenceUnavailableError("invalid_indicator")
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    else:
        raise IntelligenceUnavailableError("invalid_indicator")
    try:
        host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise IntelligenceUnavailableError("invalid_indicator") from None
    labels = host.split(".")
    if any(not _DOMAIN_LABEL_RE.match(label) for label in labels):
        raise IntelligenceUnavailableError("invalid_indicator")
    return host


def _normalize_hash(value: str) -> str:
    if not isinstance(value, str) or not _SHA256_RE.match(value.strip()):
        raise IntelligenceUnavailableError("invalid_indicator")
    return value.strip().lower()


def _is_unsafe_address(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    candidate = address
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        candidate = address.ipv4_mapped
    return (
        candidate.is_private
        or candidate.is_loopback
        or candidate.is_link_local
        or candidate.is_multicast
        or candidate.is_reserved
        or candidate.is_unspecified
        # is_private/is_reserved do not cover shared CGNAT space (100.64/10)
        # on supported Python versions. Reject every non-global address.
        or not candidate.is_global
        or str(candidate) in METADATA_ADDRESSES
        or str(address) in METADATA_ADDRESSES
    )


def _dns_executor() -> ThreadPoolExecutor:
    """Shared resolver pool, created once.

    ponytail: two workers bound how many stalled resolver calls can pile up;
    raise the ceiling if a deployment ever resolves more than two providers at
    once.
    """
    global _DNS_EXECUTOR
    with _DNS_LOCK:
        if _DNS_EXECUTOR is None:
            _DNS_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="intel-dns")
        return _DNS_EXECUTOR


def _validate_dns(
    host: str, settings: Settings
) -> tuple[int, ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Resolve and validate every answer, then pin one deterministic address.

    socket.getaddrinfo() has no standard-library timeout and a running resolver
    call cannot be cancelled from Python, so a hung nameserver would otherwise
    hold the request open indefinitely. The call runs on a bounded pool and the
    caller waits no longer than ``intel_timeout_seconds``; a late answer is
    discarded, never used.
    """
    deadline = time.monotonic() + settings.intel_timeout_seconds
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise IntelligenceUnavailableError("provider_timeout")
    future = _dns_executor().submit(socket.getaddrinfo, host, OTX_PORT, type=socket.SOCK_STREAM)
    try:
        answers = future.result(timeout=remaining)
    except TimeoutError:
        future.cancel()  # best effort only; cannot stop getaddrinfo
        raise IntelligenceUnavailableError("provider_timeout") from None
    except OSError:
        raise IntelligenceUnavailableError("dns_resolution_failed") from None

    validated: list[tuple[int, ipaddress.IPv4Address | ipaddress.IPv6Address]] = []
    for answer in answers:
        raw_address = answer[4][0]
        if isinstance(raw_address, bytes):
            raw_address = raw_address.decode("ascii", "replace")
        raw_address = raw_address.split("%", 1)[0]
        try:
            address = ipaddress.ip_address(raw_address)
        except ValueError:
            raise IntelligenceUnavailableError("unsafe_dns_answer") from None
        if _is_unsafe_address(address):
            raise IntelligenceUnavailableError("unsafe_dns_answer")
        validated.append((int(answer[0]), address))

    if not validated:
        raise IntelligenceUnavailableError("dns_resolution_failed")
    validated.sort(key=lambda item: (item[0], item[1].packed))
    return validated[0]


def _wait_for_pace() -> None:
    """Conservative process-local pacing; no quota claim is made."""
    global _LAST_REQUEST_MONOTONIC
    with _PACING_LOCK:
        now = time.monotonic()
        if _LAST_REQUEST_MONOTONIC is not None:
            remaining = MIN_REQUEST_INTERVAL_SECONDS - (now - _LAST_REQUEST_MONOTONIC)
            if remaining > 0:
                time.sleep(remaining)
        _LAST_REQUEST_MONOTONIC = time.monotonic()


def _wait_for_vt_pace(settings: Settings) -> None:
    """Pace VirusTotal lookups to the operator's configured interval.

    The public tier allows four requests per minute, so the default interval is
    fifteen seconds. Pacing is process-local: it protects the quota of one
    running API process, and makes no claim about other clients on the key.
    """
    global _VT_LAST_REQUEST_MONOTONIC
    interval = getattr(settings, "vt_min_interval_seconds", VT_MIN_INTERVAL_SECONDS)
    with _VT_PACING_LOCK:
        now = time.monotonic()
        if _VT_LAST_REQUEST_MONOTONIC is not None:
            remaining = interval - (now - _VT_LAST_REQUEST_MONOTONIC)
            if remaining > 0:
                time.sleep(remaining)
        _VT_LAST_REQUEST_MONOTONIC = time.monotonic()


def _retry_after_seconds(value: str | None, now: datetime | None = None) -> object:
    """Return a bounded delay, ``None`` for absent, or ``_RETRY_INVALID``."""
    if not value or not value.strip():
        return None
    text = value.strip()

    try:
        seconds = int(text)
    except ValueError:
        try:
            retry_at = parsedate_to_datetime(text)
        except (TypeError, ValueError, IndexError):
            return _RETRY_INVALID
        if retry_at.tzinfo is None:
            retry_at = retry_at.replace(tzinfo=UTC)
        reference = now or datetime.now(UTC)
        if reference.tzinfo is None:
            reference = reference.replace(tzinfo=UTC)
        seconds = math.ceil((retry_at.astimezone(UTC) - reference.astimezone(UTC)).total_seconds())

    if seconds < 0:
        return 0
    if seconds > MAX_RETRY_AFTER_SECONDS:
        return _RETRY_INVALID
    return seconds


def _validate_api_key(key: str) -> None:
    """Reject anything that is not a printable ASCII HTTP header value."""
    if not key or any(not 0x21 <= ord(char) <= 0x7E for char in key):
        raise IntelligenceUnavailableError("invalid_api_key")


def _build_request(
    path: str,
    api_key: SecretStr | None,
    host: str = OTX_HOST,
    extra_headers: tuple[tuple[str, str], ...] = (),
    accept: str = "application/json",
    auth_header: str = OTX_API_HEADER,
) -> bytes:
    key = api_key.get_secret_value() if api_key is not None else ""
    if key:
        # Keyless callers (RDAP) legitimately send no credential header.
        _validate_api_key(key)
    lines = [f"GET {path} HTTP/1.1", f"Host: {host}"]
    if key:
        lines.append(f"{auth_header}: {key}")
    for name, value in extra_headers:
        lines.append(f"{name}: {value}")
    lines.extend(
        [
            f"Accept: {accept}",
            "User-Agent: phishguard-backend/2.3.6",
            "Connection: close",
            "",
            "",
        ]
    )
    return "\r\n".join(lines).encode("ascii")


def _read_capped(connection: ssl.SSLSocket, maximum: int, deadline: float) -> bytes:
    """Read up to ``maximum`` bytes without extending the total deadline."""
    chunks: list[bytes] = []
    total = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise IntelligenceUnavailableError("provider_timeout")
        connection.settimeout(remaining)
        chunk = connection.recv(READ_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        if total > maximum:
            raise IntelligenceUnavailableError("response_too_large")
        chunks.append(chunk)
    return b"".join(chunks)


def _valid_field_name(name: bytes) -> bool:
    return bool(_TOKEN_BYTES.match(name))


def _valid_field_value(value: bytes) -> bool:
    return all(char >= 0x20 and char != 0x7F for char in value)


def _valid_chunk_extension(extension: bytes) -> bool:
    """Validate RFC-style ``;name`` or ``;name=value`` chunk extensions."""
    if not extension:
        return False
    for segment in extension.split(b";"):
        segment = segment.strip()
        if not segment:
            return False
        name, separator, value = segment.partition(b"=")
        if not _valid_field_name(name.strip()):
            return False
        if not separator:
            continue
        value = value.strip()
        if value.startswith(b'"'):
            if len(value) < 2 or not value.endswith(b'"'):
                return False
            inner = value[1:-1]
            if not _valid_field_value(inner) or b'"' in inner:
                return False
        elif not _valid_field_name(value):
            return False
    return True


def _decode_chunked(body: bytes, maximum: int) -> bytes:
    """Decode valid HTTP chunked framing without an HTTP client dependency."""
    decoded = bytearray()
    position = 0
    hex_digits = b"0123456789abcdefABCDEF"

    while True:
        line_end = body.find(b"\r\n", position)
        if line_end < 0:
            raise IntelligenceUnavailableError("malformed_response")
        size_part, separator, extension = body[position:line_end].partition(b";")
        if separator and not _valid_chunk_extension(extension):
            raise IntelligenceUnavailableError("malformed_response")
        size_field = size_part.strip()
        if (
            not size_field
            or len(size_field) > MAX_HEX_FIELD_LENGTH
            or any(char not in hex_digits for char in size_field)
        ):
            raise IntelligenceUnavailableError("malformed_response")
        try:
            size = int(size_field, 16)
        except (ValueError, OverflowError):
            raise IntelligenceUnavailableError("malformed_response") from None
        position = line_end + 2

        if size == 0:
            while True:
                trailer_end = body.find(b"\r\n", position)
                if trailer_end < 0:
                    raise IntelligenceUnavailableError("malformed_response")
                trailer = body[position:trailer_end]
                position = trailer_end + 2
                if not trailer:
                    break
                name, delimiter, value = trailer.partition(b":")
                if (
                    not delimiter
                    or not _valid_field_name(name.strip())
                    or name != name.strip()
                    or not _valid_field_value(value)
                ):
                    raise IntelligenceUnavailableError("malformed_response")
            if position != len(body):
                raise IntelligenceUnavailableError("malformed_response")
            break

        chunk_end = position + size
        if chunk_end + 2 > len(body) or body[chunk_end : chunk_end + 2] != b"\r\n":
            raise IntelligenceUnavailableError("malformed_response")
        decoded.extend(body[position:chunk_end])
        if len(decoded) > maximum:
            raise IntelligenceUnavailableError("response_too_large")
        position = chunk_end + 2

    return bytes(decoded)


def _parse_http_response(raw: bytes, maximum: int) -> tuple[int, dict[str, str], bytes]:
    if len(raw) > maximum:
        raise IntelligenceUnavailableError("response_too_large")
    head, separator, raw_body = raw.partition(b"\r\n\r\n")
    if not separator:
        raise IntelligenceUnavailableError("malformed_response")
    stripped_head = head.replace(b"\r\n", b"")
    if b"\r" in stripped_head or b"\n" in stripped_head:
        raise IntelligenceUnavailableError("malformed_response")

    lines = head.split(b"\r\n")
    if not lines:
        raise IntelligenceUnavailableError("malformed_response")
    try:
        status_line = lines[0].decode("ascii")
    except UnicodeDecodeError:
        raise IntelligenceUnavailableError("malformed_response") from None
    status_parts = status_line.split(" ", 2)
    if (
        len(status_parts) < 2
        or status_parts[0] not in {"HTTP/1.0", "HTTP/1.1"}
        or len(status_parts[1]) != 3
        or not status_parts[1].isdigit()
    ):
        raise IntelligenceUnavailableError("malformed_response")
    status = int(status_parts[1])

    headers: dict[str, str] = {}
    for line in lines[1:]:
        try:
            text = line.decode("ascii")
        except UnicodeDecodeError:
            raise IntelligenceUnavailableError("malformed_response") from None
        name, delimiter, value = text.partition(":")
        if not delimiter or not name.strip() or name != name.strip():
            raise IntelligenceUnavailableError("malformed_response")
        if any(ord(char) < 0x20 or ord(char) == 0x7F for char in name + value):
            raise IntelligenceUnavailableError("malformed_response")
        key = name.strip().lower()
        if key in headers:
            raise IntelligenceUnavailableError("malformed_response")
        headers[key] = value.strip()

    transfer_encoding = headers.get("transfer-encoding")
    content_length = headers.get("content-length")
    if transfer_encoding:
        if transfer_encoding.lower() != "chunked" or content_length is not None:
            raise IntelligenceUnavailableError("malformed_response")
        body = _decode_chunked(raw_body, maximum)
    elif content_length is not None:
        if (
            not content_length
            or len(content_length) > MAX_DECIMAL_FIELD_LENGTH
            or not content_length.isdigit()
        ):
            raise IntelligenceUnavailableError("malformed_response")
        try:
            expected_length = int(content_length)
        except (ValueError, OverflowError):
            raise IntelligenceUnavailableError("malformed_response") from None
        if len(raw_body) != expected_length:
            raise IntelligenceUnavailableError("malformed_response")
        body = raw_body
    else:
        body = raw_body

    if len(body) > maximum:
        raise IntelligenceUnavailableError("response_too_large")
    return status, headers, body


def _pinned_https_get(
    path: str,
    api_key: SecretStr | None,
    settings: Settings,
    pinned: tuple[int, ipaddress.IPv4Address | ipaddress.IPv6Address],
    host: str = OTX_HOST,
    port: int = OTX_PORT,
    accept: str = "application/json",
    auth_header: str = OTX_API_HEADER,
) -> bytes:
    """Make one request over a socket pinned to a previously validated IP."""
    family, address = pinned
    deadline = time.monotonic() + settings.intel_timeout_seconds
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        sock.settimeout(remaining)
        sock.connect((str(address), port))
        context = ssl.create_default_context()
        connection = context.wrap_socket(sock, server_hostname=host)
    except TimeoutError:
        with contextlib.suppress(OSError):
            sock.close()
        raise IntelligenceUnavailableError("provider_timeout") from None
    except (ssl.SSLError, OSError):
        with contextlib.suppress(OSError):
            sock.close()
        raise IntelligenceUnavailableError("tls_failure") from None

    try:
        connection.sendall(
            _build_request(path, api_key, host=host, accept=accept, auth_header=auth_header)
        )
        raw = _read_capped(connection, settings.intel_max_response_bytes, deadline)
    except TimeoutError:
        raise IntelligenceUnavailableError("provider_timeout") from None
    except IntelligenceUnavailableError:
        raise
    except OSError:
        raise IntelligenceUnavailableError("provider_connection_failed") from None
    finally:
        with contextlib.suppress(OSError):
            connection.close()
    return raw


def _request_json(
    path: str,
    api_key: SecretStr | None,
    settings: Settings,
    *,
    host: str = OTX_HOST,
    auth_header: str = OTX_API_HEADER,
    pace: Callable[[], None] | None = None,
    extract: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    # Resolved here rather than as a default argument: the OTX extractor is
    # defined below this function, so a def-time default would not exist yet.
    extractor = extract or _extract_minimal_fields
    pinned = _validate_dns(host, settings)
    wait = pace or _wait_for_pace
    for attempt in range(2):
        wait()
        raw = _pinned_https_get(path, api_key, settings, pinned, host=host, auth_header=auth_header)
        status, headers, body = _parse_http_response(raw, settings.intel_max_response_bytes)

        if 300 <= status < 400:
            raise IntelligenceUnavailableError("redirect_refused")
        if status == 429:
            if attempt == 0:
                retry_after = _retry_after_seconds(headers.get("retry-after"))
                if retry_after is _RETRY_INVALID:
                    raise IntelligenceUnavailableError("provider_rate_limited")
                if retry_after is not None:
                    time.sleep(retry_after)
                continue
            raise IntelligenceUnavailableError("provider_rate_limited")
        if status in (401, 403):
            raise IntelligenceUnavailableError("unauthorized")
        # A provider that answers "I have no record" is giving an answer, not
        # failing. The caller decides whether absence is informative.
        if status == 404:
            raise IntelligenceUnavailableError("not_found")
        if status >= 500:
            raise IntelligenceUnavailableError("provider_server_error")
        if status != 200:
            raise IntelligenceUnavailableError("provider_http_error")

        try:
            payload = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise IntelligenceUnavailableError("malformed_response") from None
        if not isinstance(payload, dict):
            raise IntelligenceUnavailableError("malformed_response")
        return extractor(payload)
    raise IntelligenceUnavailableError("provider_rate_limited")  # pragma: no cover


def _extract_minimal_fields(payload: dict[str, Any]) -> dict[str, Any]:
    """Extract only finite, typed fields from a recognized OTX response."""
    recognized = False
    result: dict[str, Any] = {
        "provider": PROVIDER_ID,
        "reputation": None,
        "pulse_count": None,
    }

    if "reputation" in payload:
        recognized = True
        reputation = payload["reputation"]
        if (
            isinstance(reputation, bool)
            or not isinstance(reputation, (int, float))
            or not math.isfinite(reputation)
        ):
            raise IntelligenceUnavailableError("malformed_response")
        result["reputation"] = reputation

    if "pulse_info" in payload:
        recognized = True
        pulse_info = payload["pulse_info"]
        if not isinstance(pulse_info, dict):
            raise IntelligenceUnavailableError("malformed_response")
        if "count" in pulse_info:
            count = pulse_info["count"]
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                raise IntelligenceUnavailableError("malformed_response")
            result["pulse_count"] = count

    # Whitelist / popularity observations. Included only when the provider sends
    # them, so responses without these fields keep their previous shape.
    if "validation" in payload:
        validation = payload["validation"]
        if isinstance(validation, list):
            names = [
                str(item.get("name"))[:64]
                for item in validation
                if isinstance(item, dict) and isinstance(item.get("name"), str)
            ]
            result["validation"] = names[:8]

    if "false_positive" in payload:
        false_positive = payload["false_positive"]
        if isinstance(false_positive, bool):
            result["false_positive"] = false_positive

    if not recognized:
        raise IntelligenceUnavailableError("malformed_response")
    return result


def _extract_vt_fields(payload: dict[str, Any]) -> dict[str, Any]:
    """Extract only typed counts and dates from a VirusTotal file report.

    The response shape is ``{"data": {"attributes": {...}}}``. Only the fields
    the report can explain are kept: engine counts, first submission, submit
    count and the suggested family label. Nothing here is a verdict, and a
    response without ``data.attributes`` is treated as malformed rather than
    being read as "clean".
    """
    data = payload.get("data")
    if not isinstance(data, dict):
        raise IntelligenceUnavailableError("malformed_response")
    attributes = data.get("attributes")
    if not isinstance(attributes, dict):
        raise IntelligenceUnavailableError("malformed_response")

    result: dict[str, Any] = {"provider": VT_PROVIDER_ID, "found": True}

    stats = attributes.get("last_analysis_stats")
    if isinstance(stats, dict):
        counts: dict[str, int] = {}
        for name in ("malicious", "suspicious", "harmless", "undetected"):
            value = stats.get(name)
            if value is None:
                continue
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise IntelligenceUnavailableError("malformed_response")
            counts[name] = value
        if counts:
            result.update(counts)
            result["engines_total"] = sum(counts.values())

    submitted = attributes.get("first_submission_date")
    if isinstance(submitted, int) and not isinstance(submitted, bool) and submitted > 0:
        # A Unix timestamp is the documented shape; anything outside the range
        # datetime accepts is malformed, not a date to guess at.
        try:
            moment = datetime.fromtimestamp(submitted, tz=UTC)
        except (OverflowError, OSError, ValueError):
            raise IntelligenceUnavailableError("malformed_response") from None
        result["first_submission_at"] = moment.isoformat().replace("+00:00", "Z")

    times = attributes.get("times_submitted")
    if isinstance(times, int) and not isinstance(times, bool) and times >= 0:
        result["times_submitted"] = times

    reputation = attributes.get("reputation")
    if isinstance(reputation, int) and not isinstance(reputation, bool):
        result["reputation"] = reputation

    classification = attributes.get("popular_threat_classification")
    if isinstance(classification, dict):
        label = classification.get("suggested_threat_label")
        if isinstance(label, str) and label.strip():
            result["suggested_threat_label"] = label.strip()[:80]

    return result


def _cache_key(operation: str, indicator: str, provider: str = PROVIDER_ID) -> tuple[str, str, str]:
    return (provider, operation, indicator)


def _purge_expired(now: float) -> None:
    """Drop every expired entry; caller holds ``_CACHE_LOCK``."""
    expired = [
        key for key, (stored_at, _) in _CACHE.items() if now - stored_at >= CACHE_TTL_SECONDS
    ]
    for key in expired:
        _CACHE.pop(key, None)


def _cache_get(key: tuple[str, str, str]) -> dict[str, Any] | None:
    now = time.monotonic()
    with _CACHE_LOCK:
        entry = _CACHE.get(key)
        if entry is None:
            return None
        stored_at, value = entry
        if now - stored_at >= CACHE_TTL_SECONDS:
            _CACHE.pop(key, None)
            return None
        _CACHE.move_to_end(key)
        return deepcopy(value)


def _cache_put(key: tuple[str, str, str], value: dict[str, Any]) -> None:
    with _CACHE_LOCK:
        now = time.monotonic()
        _purge_expired(now)
        _CACHE[key] = (now, deepcopy(value))
        _CACHE.move_to_end(key)
        while len(_CACHE) > CACHE_CAPACITY:
            _CACHE.popitem(last=False)


def _lookup(operation: str, indicator: str, settings: Settings) -> dict[str, Any]:
    # The switch stops new OTX requests without deleting the stored key.
    if not getattr(settings, "otx_enabled", True):
        raise IntelligenceUnavailableError("provider_disabled")
    # An unconfigured provider must report as unconfigured even when a cached
    # result exists, otherwise removing the key silently keeps serving provider
    # data that can no longer be refreshed or justified.
    api_key = settings.otx_api_key
    if api_key is None:
        raise IntelligenceUnavailableError("api_key_not_configured")

    key = _cache_key(operation, indicator)
    cached = _cache_get(key)
    if cached is not None:
        return cached

    path = OTX_ENDPOINTS[operation].format(indicator=indicator)
    value = _request_json(path, api_key, settings)
    _cache_put(key, value)
    return value


def lookup_domain(domain: str, settings: Settings) -> dict[str, Any]:
    """Look up one normalized domain indicator through the shared guard."""
    return _lookup("domain", _normalize_domain(domain), settings)


def lookup_hash(sha256: str, settings: Settings) -> dict[str, Any]:
    """Look up one normalized SHA-256 indicator through the shared guard."""
    return _lookup("hash", _normalize_hash(sha256), settings)


def lookup_url(url: str, settings: Settings) -> dict[str, Any]:
    """Look up one URL indicator at OTX without ever visiting the URL."""
    return _lookup("url", _normalize_url(url), settings)


def lookup_vt_hash(digest: str, settings: Settings) -> dict[str, Any]:
    """Ask VirusTotal about one SHA-256 digest, never about a file.

    The request path carries the digest and the request body is empty: no
    attachment byte is sent, and the response is only ever counts and dates.
    A 404 means the provider has no record of this digest, which is a normal
    answer and is cached like any other; it is never read as "clean".
    """
    api_key = settings.vt_api_key
    if api_key is None:
        raise IntelligenceUnavailableError("api_key_not_configured")

    indicator = _normalize_hash(digest)
    key = _cache_key("hash", indicator, provider=VT_PROVIDER_ID)
    cached = _cache_get(key)
    if cached is not None:
        return cached

    path = VT_HASH_PATH.format(indicator=quote(indicator, safe=""))
    try:
        value = _request_json(
            path,
            api_key,
            settings,
            host=VT_HOST,
            auth_header=VT_API_HEADER,
            pace=lambda: _wait_for_vt_pace(settings),
            extract=_extract_vt_fields,
        )
    except IntelligenceUnavailableError as exc:
        if exc.reason != "not_found":
            raise
        # Absence is an answer: the provider holds no record of this digest.
        value = {"provider": VT_PROVIDER_ID, "found": False}
    _cache_put(key, value)
    return value


def _vt_url_id(url: str) -> str:
    """VirusTotal URL identifier: URL-safe base64 of the URL, padding removed."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def lookup_vt_url(url: str, settings: Settings) -> dict[str, Any]:
    """Read an existing VirusTotal URL report, never submit the URL.

    The path carries a base64 identifier, the key travels in a header and the
    request body is empty. A 404 is an answer ("no record"), cached like any
    other, and is never read as clean. POST /api/v3/urls is deliberately absent:
    it would make the provider visit the URL and publish it to the community.
    """
    api_key = settings.vt_api_key
    if api_key is None:
        raise IntelligenceUnavailableError("api_key_not_configured")

    plain = unquote(_normalize_url(url))
    key = _cache_key("vt_url", plain, provider=VT_PROVIDER_ID)
    cached = _cache_get(key)
    if cached is not None:
        return cached

    path = VT_URL_PATH.format(indicator=quote(_vt_url_id(plain), safe=""))
    try:
        value = _request_json(
            path,
            api_key,
            settings,
            host=VT_HOST,
            auth_header=VT_API_HEADER,
            pace=lambda: _wait_for_vt_pace(settings),
            extract=_extract_vt_fields,
        )
    except IntelligenceUnavailableError as exc:
        if exc.reason != "not_found":
            raise
        value = {"provider": VT_PROVIDER_ID, "found": False}
    _cache_put(key, value)
    return value


# Fixed probes used only to check a key the operator pastes into Settings. The
# OTX probe is its public example domain; the VirusTotal probe is a syntactically
# valid digest that no real file uses, so no lookup reveals anything about the
# operator's mail. The path still carries a digest only, never a file.
OTX_VERIFY_PATH = "/api/v1/indicators/domain/example.com/general"
VT_VERIFY_DIGEST = "0" * 64


def _verify_key(
    path: str,
    api_key: SecretStr,
    settings: Settings,
    *,
    host: str,
    auth_header: str,
    allow_not_found: bool,
) -> None:
    """Check one provider key with a single bounded request.

    Raises ``IntelligenceUnavailableError`` with ``unauthorized`` when the
    provider refuses the key, and another reason when the check itself could
    not complete. A 401/403 is the only answer that means the key is wrong.
    """
    _validate_api_key(api_key.get_secret_value())
    pinned = _validate_dns(host, settings)
    raw = _pinned_https_get(path, api_key, settings, pinned, host=host, auth_header=auth_header)
    status, _, _ = _parse_http_response(raw, settings.intel_max_response_bytes)
    if status in (401, 403):
        raise IntelligenceUnavailableError("unauthorized")
    if 300 <= status < 400:
        raise IntelligenceUnavailableError("redirect_refused")
    if status == 429:
        raise IntelligenceUnavailableError("provider_rate_limited")
    if status >= 500:
        raise IntelligenceUnavailableError("provider_server_error")
    if status == 200 or (allow_not_found and status == 404):
        return
    raise IntelligenceUnavailableError("provider_http_error")


def verify_otx_key(api_key: SecretStr, settings: Settings) -> None:
    """Check an OTX key against the provider before it is stored."""
    _verify_key(
        OTX_VERIFY_PATH,
        api_key,
        settings,
        host=OTX_HOST,
        auth_header=OTX_API_HEADER,
        allow_not_found=False,
    )


def verify_vt_key(api_key: SecretStr, settings: Settings) -> None:
    """Check a VirusTotal key against the provider before it is stored.

    A 404 is accepted: VirusTotal has no record of the probe digest, which is
    an answer from an authenticated request, not a failure.
    """
    _verify_key(
        VT_HASH_PATH.format(indicator=VT_VERIFY_DIGEST),
        api_key,
        settings,
        host=VT_HOST,
        auth_header=VT_API_HEADER,
        allow_not_found=True,
    )


def _normalize_url(value: str) -> str:
    """Normalize a body URL into a safe OTX indicator.

    Only http(s), no fragment, bounded length. The indicator is percent-encoded
    before it is placed in a URL path.
    """
    if not isinstance(value, str) or not value.strip():
        raise IntelligenceUnavailableError("invalid_indicator")
    candidate = value.strip()
    if len(candidate) > 2048:
        raise IntelligenceUnavailableError("invalid_indicator")
    try:
        parts = urlsplit(candidate)
    except ValueError:
        raise IntelligenceUnavailableError("invalid_indicator") from None
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        raise IntelligenceUnavailableError("invalid_indicator")
    if any(character.isspace() for character in candidate):
        raise IntelligenceUnavailableError("invalid_indicator")
    rebuilt = urlsplit(candidate)._replace(fragment="").geturl()
    if len(rebuilt) > 2048:
        raise IntelligenceUnavailableError("invalid_indicator")
    return quote(rebuilt, safe="")


def _rdap_pace() -> None:
    """Conservative RDAP pacing, independent of OTX pacing."""
    global _RDAP_LAST_REQUEST
    with _RDAP_PACING_LOCK:
        now = time.monotonic()
        if _RDAP_LAST_REQUEST is not None:
            remaining = RDAP_MIN_INTERVAL_SECONDS - (now - _RDAP_LAST_REQUEST)
            if remaining > 0:
                time.sleep(remaining)
        _RDAP_LAST_REQUEST = time.monotonic()


def _rdap_bootstrap_hosts(settings: Settings) -> dict[str, str]:
    """Return {tld: rdap base url} from the IANA bootstrap file.

    The bootstrap host is the only fixed external dependency here. Every RDAP
    endpoint is taken from that file, so message content can never steer a
    request at an arbitrary host.
    """
    global _RDAP_BOOTSTRAP
    with _RDAP_BOOTSTRAP_LOCK:
        stored = _RDAP_BOOTSTRAP
        if stored is not None and time.monotonic() - stored[0] < RDAP_BOOTSTRAP_TTL_SECONDS:
            return stored[1]

    pinned = _validate_dns(RDAP_BOOTSTRAP_HOST, settings)
    raw = _pinned_https_get(
        RDAP_BOOTSTRAP_PATH,
        None,
        settings,
        pinned,
        host=RDAP_BOOTSTRAP_HOST,
        port=443,
    )
    status, _, body = _parse_http_response(raw, settings.intel_max_response_bytes)
    if status != 200:
        raise IntelligenceUnavailableError("provider_http_error")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise IntelligenceUnavailableError("malformed_response") from None
    services = payload.get("services") if isinstance(payload, dict) else None
    if not isinstance(services, list):
        raise IntelligenceUnavailableError("malformed_response")

    mapping: dict[str, str] = {}
    for service in services:
        if not isinstance(service, list) or len(service) != 2:
            continue
        tlds, endpoints = service
        if not isinstance(tlds, list) or not isinstance(endpoints, list):
            continue
        endpoint = next(
            (
                url
                for url in endpoints
                if isinstance(url, str)
                and url.startswith("https://")
                and not urlparse(url).query
                and not urlparse(url).fragment
            ),
            None,
        )
        if endpoint is None:
            continue
        for tld in tlds:
            if isinstance(tld, str) and tld:
                mapping.setdefault(tld.lower(), endpoint.rstrip("/"))

    if not mapping:
        raise IntelligenceUnavailableError("malformed_response")
    with _RDAP_BOOTSTRAP_LOCK:
        _RDAP_BOOTSTRAP = (time.monotonic(), mapping)
    return mapping


def _rdap_entity_name(payload: dict[str, Any], role: str) -> str | None:
    """Formatted name (or organisation) of the first entity with ``role``.

    This is the WHOIS registrant field. Most gTLDs redact it now, so absence is
    normal and is reported as "not published", never as a failure.
    """
    for entity in payload.get("entities") or []:
        if not isinstance(entity, dict) or role not in (entity.get("roles") or []):
            continue
        vcard = entity.get("vcardArray")
        if not isinstance(vcard, list) or len(vcard) != 2 or not isinstance(vcard[1], list):
            continue
        for entry in vcard[1]:
            if (
                isinstance(entry, list)
                and entry[:1] in (["fn"], ["org"])
                and isinstance(entry[3], str)
                and entry[3].strip()
            ):
                return entry[3].strip()[:96]
    return None


def _rdap_event(payload: dict[str, Any], action: str) -> datetime | None:
    """One registry event date, parsed as ISO 8601 or an RFC 5322 date."""
    for event in payload.get("events") or []:
        if not isinstance(event, dict) or event.get("eventAction") != action:
            continue
        raw_date = event.get("eventDate")
        if not isinstance(raw_date, str):
            return None
        try:
            # RDAP publishes ISO 8601, e.g. "1997-09-15T04:00:00Z".
            value = datetime.fromisoformat(raw_date.replace("Z", "+00:00"))
        except ValueError:
            try:
                value = parsedate_to_datetime(raw_date)
            except (TypeError, ValueError):
                return None
        if value.tzinfo is None:
            value = value.replace(tzinfo=UTC)
        return value.astimezone(UTC)
    return None


def _iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def _rdap_nameservers(payload: dict[str, Any]) -> list[str]:
    names: list[str] = []
    for server in payload.get("nameservers") or []:
        if not isinstance(server, dict):
            continue
        name = server.get("ldhName")
        if not isinstance(name, str):
            continue
        try:
            normalized = _normalize_domain(name)
        except IntelligenceUnavailableError:
            continue
        if normalized not in names:
            names.append(normalized)
    return names[:8]


def _rdap_status(payload: dict[str, Any]) -> list[str]:
    return [item.strip()[:48] for item in payload.get("status") or [] if isinstance(item, str)][:8]


def lookup_registration(domain: str, settings: Settings) -> dict[str, Any]:
    """Registration date and registrar for one registrable domain, via RDAP.

    Only hosts listed in the IANA bootstrap are contacted. The registrable
    domain comes from the already-normalized message data, never raw input.
    """
    normalized = _normalize_domain(domain)
    tld = normalized.rsplit(".", 1)[-1]
    hosts = _rdap_bootstrap_hosts(settings)
    base = hosts.get(tld)
    if not base:
        raise IntelligenceUnavailableError("rdap_not_supported")

    parts = urlparse(base)
    if parts.scheme != "https" or not parts.hostname:
        raise IntelligenceUnavailableError("invalid_indicator")
    pinned = _validate_dns(parts.hostname, settings)
    _rdap_pace()
    path = f"{parts.path.rstrip('/')}/domain/{normalized}"
    raw = _pinned_https_get(
        path,
        None,
        settings,
        pinned,
        host=parts.hostname,
        port=parts.port or 443,
    )
    status, _, body = _parse_http_response(raw, settings.intel_max_response_bytes)
    if 300 <= status < 400:
        raise IntelligenceUnavailableError("redirect_refused")
    if status == 404:
        raise IntelligenceUnavailableError("not_found")
    if status == 429:
        raise IntelligenceUnavailableError("provider_rate_limited")
    if status in (401, 403):
        raise IntelligenceUnavailableError("unauthorized")
    if status >= 500:
        raise IntelligenceUnavailableError("provider_server_error")
    if status != 200:
        raise IntelligenceUnavailableError("provider_http_error")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise IntelligenceUnavailableError("malformed_response") from None
    if not isinstance(payload, dict):
        raise IntelligenceUnavailableError("malformed_response")

    registered_at = _rdap_event(payload, "registration")
    if registered_at is None:
        raise IntelligenceUnavailableError("no_registration_event")
    expires_at = _rdap_event(payload, "expiration")

    age_days = (datetime.now(UTC) - registered_at).days
    return {
        "provider": "rdap",
        "registered_at": _iso(registered_at),
        "age_days": max(0, age_days),
        "registrar": _rdap_entity_name(payload, "registrar"),
        "registrant": _rdap_entity_name(payload, "registrant"),
        "expires_at": _iso(expires_at) if expires_at is not None else None,
        "status": _rdap_status(payload),
        "nameservers": _rdap_nameservers(payload),
    }


def _doh_mx(domain: str, settings: Settings) -> tuple[bool, list[str]]:
    """Ask one DNS-over-HTTPS question; return (domain_exists, mail exchangers).

    ``domain_exists`` is false only for NXDOMAIN, which is an answer, not a
    failure: the domain publishes no records at all. Every other non-zero return
    code is recorded as a failed lookup so the report shows a gap instead of
    implying "no mail exchanger".
    """
    pinned = _validate_dns(DNS_DOH_HOST, settings)
    _wait_for_pace()
    raw = _pinned_https_get(
        f"{DNS_DOH_PATH}?{urlencode({'name': domain, 'type': 'MX'})}",
        None,
        settings,
        pinned,
        host=DNS_DOH_HOST,
        port=443,
        accept=DNS_DOH_ACCEPT,
    )
    status, _, body = _parse_http_response(raw, settings.intel_max_response_bytes)
    if 300 <= status < 400:
        raise IntelligenceUnavailableError("redirect_refused")
    if status == 429:
        raise IntelligenceUnavailableError("provider_rate_limited")
    if status in (401, 403):
        raise IntelligenceUnavailableError("unauthorized")
    if status >= 500:
        raise IntelligenceUnavailableError("provider_server_error")
    if status != 200:
        raise IntelligenceUnavailableError("provider_http_error")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise IntelligenceUnavailableError("malformed_response") from None
    if not isinstance(payload, dict):
        raise IntelligenceUnavailableError("malformed_response")

    rcode = payload.get("Status")
    if isinstance(rcode, bool) or not isinstance(rcode, int):
        raise IntelligenceUnavailableError("malformed_response")
    if rcode not in (DNS_RCODE_NOERROR, DNS_RCODE_NXDOMAIN):
        raise IntelligenceUnavailableError("dns_query_failed")
    answers = payload.get("Answer", [])
    if not isinstance(answers, list):
        raise IntelligenceUnavailableError("malformed_response")

    exchanges: list[tuple[int, str]] = []
    for answer in answers:
        if not isinstance(answer, dict):
            raise IntelligenceUnavailableError("malformed_response")
        if answer.get("type") != DNS_MX_RECORD_TYPE:
            continue
        data = answer.get("data")
        if not isinstance(data, str):
            raise IntelligenceUnavailableError("malformed_response")
        preference_text, _, exchange = data.strip().partition(" ")
        try:
            preference = int(preference_text)
            name = _normalize_domain(exchange)
        except (ValueError, IntelligenceUnavailableError):
            continue
        if 0 <= preference <= 65535 and all(name != existing for _, existing in exchanges):
            exchanges.append((preference, name))

    # Deterministic order, and the lowest preference is the primary mail host the
    # reverse lookup asks about.
    exchanges.sort()
    names = [name for _, name in exchanges[:DNS_MAX_MAIL_EXCHANGERS]]
    return rcode == DNS_RCODE_NOERROR, names


def _reverse_names(address: str, settings: Settings) -> list[str] | None:
    """Reverse (PTR) name for one already-validated public address.

    ``None`` means the answer was not determined (timeout or resolver error);
    ``[]`` means the address was asked about and publishes no reverse record.
    The two must stay apart: an undetermined lookup is a gap, not a finding.
    """
    remaining = settings.intel_timeout_seconds
    future = _dns_executor().submit(socket.gethostbyaddr, address)
    try:
        name = future.result(timeout=remaining)[0]
    except TimeoutError:
        future.cancel()  # best effort only; cannot stop gethostbyaddr
        return None
    except OSError:
        # socket.herror is an OSError: the address has no PTR record.
        return []
    except (IndexError, TypeError):
        return None
    if not isinstance(name, str):
        return []
    normalized = name.strip().lower().rstrip(".")
    return [normalized[:253]] if normalized else []


def lookup_dns(domain: str, settings: Settings) -> dict[str, Any]:
    """Mail-exchanger, address and reverse-DNS facts for the sender domain.

    Read-only: one DNS question is asked about a name the message claims, and no
    host from the message is contacted. The real sending host is unknowable here
    because Received headers are sender-controlled claims, so the reverse lookup
    asks about the domain's primary mail host and says so in the report.
    ``primary_address`` is the validated address everything else keys off; it is
    ``None`` when the mail host did not resolve to a public address.
    """
    normalized = _normalize_domain(domain)
    exists, exchangers = _doh_mx(normalized, settings)
    address: str | None = None
    reverse: list[str] | None = None
    if exchangers:
        try:
            _, resolved = _validate_dns(exchangers[0], settings)
        except IntelligenceUnavailableError:
            resolved = None
        if resolved is not None:
            address = str(resolved)
            reverse = _reverse_names(address, settings)
    return {
        "provider": "dns",
        "exists": exists,
        "mail_exchangers": exchangers,
        "primary_address": address,
        "reverse_names": reverse,
    }


def _text_field(payload: dict[str, Any], name: str, maximum: int) -> str | None:
    value = payload.get(name)
    if not isinstance(value, str) or not value.strip():
        return None
    return value.strip()[:maximum]


def lookup_geo(address: str, settings: Settings) -> dict[str, Any]:
    """Country and network for one validated public address, keyless.

    The address must already be a global one: a private or reserved address is
    refused here as well, so a future caller cannot turn this into a probe of an
    internal network. The answer is context about a mail server, never a claim
    about the person who sent the message.
    """
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        raise IntelligenceUnavailableError("invalid_indicator") from None
    if _is_unsafe_address(parsed):
        raise IntelligenceUnavailableError("invalid_indicator")
    canonical = str(parsed)

    key = _cache_key("geo", canonical)
    cached = _cache_get(key)
    if cached is not None:
        return cached

    pinned = _validate_dns(GEO_HOST, settings)
    _wait_for_pace()
    raw = _pinned_https_get(
        f"{GEO_PATH_PREFIX}{canonical}",
        None,
        settings,
        pinned,
        host=GEO_HOST,
        port=443,
    )
    status, _, body = _parse_http_response(raw, settings.intel_max_response_bytes)
    if 300 <= status < 400:
        raise IntelligenceUnavailableError("redirect_refused")
    if status == 404:
        raise IntelligenceUnavailableError("not_found")
    if status == 429:
        raise IntelligenceUnavailableError("provider_rate_limited")
    if status >= 500:
        raise IntelligenceUnavailableError("provider_server_error")
    if status != 200:
        raise IntelligenceUnavailableError("provider_http_error")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise IntelligenceUnavailableError("malformed_response") from None
    if not isinstance(payload, dict):
        raise IntelligenceUnavailableError("malformed_response")
    # A reply about a different address is not an answer to this question.
    if payload.get("ip") != canonical:
        raise IntelligenceUnavailableError("malformed_response")

    asn = payload.get("asn")
    if isinstance(asn, bool) or not isinstance(asn, int):
        asn = None
    value = {
        "provider": GEO_PROVIDER,
        "ip": canonical,
        "country_code": _text_field(payload, "country_code", 2),
        "country_name": _text_field(payload, "country_name", GEO_MAX_TEXT),
        "city": _text_field(payload, "city_name", GEO_MAX_TEXT),
        "asn": asn,
        "network": _text_field(payload, "org", GEO_MAX_NETWORK)
        or _text_field(payload, "as_name", GEO_MAX_NETWORK),
    }
    if not (value["country_code"] or value["country_name"] or value["network"]):
        raise IntelligenceUnavailableError("malformed_response")
    _cache_put(key, value)
    return value


def _sender_domain(parsed: Any) -> str | None:
    """The normalized domain part of the From address, or ``None``."""
    from_address = getattr(parsed, "from_address", None)
    if not isinstance(from_address, str) or "@" not in from_address:
        return None
    with contextlib.suppress(IntelligenceUnavailableError):
        return _normalize_domain(from_address.rsplit("@", 1)[1])
    return None


def _missing(target: str, reason: str) -> dict[str, str]:
    return {"target": target, "reason": reason[:64]}


def collect_intelligence(
    parsed: Any,
    attachments: Any,
    settings: Settings,
    on_stage: Callable[[str], None] | None = None,
) -> IntelligenceResult:
    """Collect supplementary OTX data without changing deterministic scoring.

    Provider failures are recorded as missing intelligence and never raised to
    the caller. No URL from the message is fetched: normalized domains, URL
    indicators and attachment digests are sent to the fixed OTX endpoint, and
    no connection is ever made to a host taken from message content.

    ``on_stage`` is an optional progress callback used by the UI. A callback
    failure must never stop the investigation, so it is swallowed.
    """

    def report_stage(stage: str) -> None:
        if on_stage is None:
            return
        try:
            on_stage(stage)
        except Exception:
            return

    result = IntelligenceResult()

    domains: list[str] = []
    sender = _sender_domain(parsed)
    if sender:
        domains.append(sender)
    for link in getattr(parsed, "links", []) or []:
        host = link.get("host") if isinstance(link, dict) else getattr(link, "host", None)
        if not isinstance(host, str):
            continue
        with contextlib.suppress(IntelligenceUnavailableError):
            domains.append(_normalize_domain(host))

    hashes: list[str] = []
    for item in attachments or []:
        digest = getattr(item, "sha256", None)
        if not isinstance(digest, str):
            continue
        with contextlib.suppress(IntelligenceUnavailableError):
            hashes.append(_normalize_hash(digest))

    urls: list[str] = []
    encoded_urls: dict[str, str] = {}
    for link in getattr(parsed, "links", []) or []:
        url = link.get("url") if isinstance(link, dict) else getattr(link, "url", None)
        if not isinstance(url, str):
            continue
        try:
            indicator = _normalize_url(url)
        except IntelligenceUnavailableError:
            continue
        # The bucket is keyed by the plain URL so the report can match a link
        # against its result without re-implementing the percent-encoding; the
        # encoded form is only for the request path.
        rebuilt = unquote(indicator)
        if rebuilt in encoded_urls:
            continue
        urls.append(rebuilt)
        encoded_urls[rebuilt] = indicator

    # OTX has its own environment flag. Off skips every OTX lookup without a
    # missing entry, like the other flags, so turning it off does not flood a
    # report with "not checked" lines.
    report_stage(STAGE_INTELLIGENCE_REPUTATION)
    otx_enabled = getattr(settings, "otx_enabled", True)
    if otx_enabled:
        for operation, indicators, target_bucket, result_bucket in (
            ("domain", dict.fromkeys(domains), "domains", result.domains),
            ("hash", dict.fromkeys(hashes), "hashes", result.hashes),
        ):
            ordered = list(indicators)
            for indicator in ordered[:MAX_LOOKUPS_PER_OPERATION]:
                target = f"{PROVIDER_ID}:{target_bucket}:{indicator}"
                try:
                    value = _lookup(operation, indicator, settings)
                except IntelligenceUnavailableError as exc:
                    result.missing.append(_missing(target, exc.reason))
                    continue
                result_bucket[indicator] = value
            for indicator in ordered[MAX_LOOKUPS_PER_OPERATION:]:
                target = f"{PROVIDER_ID}:{target_bucket}:{indicator}"
                result.missing.append(_missing(target, "lookup_limit_reached"))

    # Digest reputation from a second provider. VirusTotal receives a SHA-256
    # digest and nothing else: no file byte, no filename, no message content.
    # Its own switch is deliberate, because a digest lookup tells a third party
    # that this operator holds that exact file.
    if getattr(settings, "vt_enabled", False):
        report_stage(STAGE_INTELLIGENCE_FILES)
        unique_hashes = list(dict.fromkeys(hashes))
        for digest in unique_hashes[:VT_MAX_LOOKUPS]:
            target = f"{VT_PROVIDER_ID}:hashes:{digest}"
            try:
                value = lookup_vt_hash(digest, settings)
            except IntelligenceUnavailableError as exc:
                result.missing.append(_missing(target, exc.reason))
                continue
            result.vt_hashes[digest] = value
        for digest in unique_hashes[VT_MAX_LOOKUPS:]:
            result.missing.append(
                _missing(f"{VT_PROVIDER_ID}:hashes:{digest}", "lookup_limit_reached")
            )

    # URL lookups use the same shared guard; the URL itself is never visited.
    if otx_enabled:
        if urls:
            report_stage(STAGE_INTELLIGENCE_REPUTATION)
        for plain in urls[:MAX_LOOKUPS_PER_OPERATION]:
            target = f"{PROVIDER_ID}:urls:{plain}"
            try:
                value = _lookup("url", encoded_urls[plain], settings)
            except IntelligenceUnavailableError as exc:
                result.missing.append(_missing(target, exc.reason))
                continue
            result.urls[plain] = value
        for plain in urls[MAX_LOOKUPS_PER_OPERATION:]:
            result.missing.append(_missing(f"{PROVIDER_ID}:urls:{plain}", "lookup_limit_reached"))

    # Sender DNS: does the claimed domain publish a mail exchanger, and does its
    # primary mail host answer a reverse lookup? One bounded lookup, sender only,
    # and no signal reads it yet: a send-only domain legitimately has no MX, so
    # scoring it needs its own owner decision.
    if sender and getattr(settings, "dns_checks_enabled", True):
        report_stage(STAGE_INTELLIGENCE_DNS)
        target = f"dns:mail_exchangers:{sender}"
        cache_key = _cache_key("dns", sender)
        cached = _cache_get(cache_key)
        if cached is not None:
            result.dns[sender] = cached
        else:
            try:
                value = lookup_dns(sender, settings)
            except IntelligenceUnavailableError as exc:
                result.missing.append(_missing(target, exc.reason))
            except (OSError, ValueError, KeyError, TypeError):
                result.missing.append(_missing(target, "provider_error"))
            else:
                _cache_put(cache_key, value)
                result.dns[sender] = value

    # Geolocation of the primary mail host. It needs the DNS result above, and
    # it has its own switch because it sends a mail server address to a public
    # service that neither OTX nor the registry sees.
    address = result.dns.get(sender, {}).get("primary_address") if sender else None
    if sender and isinstance(address, str) and getattr(settings, "geo_enabled", True):
        report_stage(STAGE_INTELLIGENCE_GEO)
        target = f"geo:mail_host:{sender}"
        cache_key = _cache_key("geo", address)
        cached = _cache_get(cache_key)
        if cached is not None:
            result.geo[sender] = cached
        else:
            try:
                geo_value = lookup_geo(address, settings)
            except IntelligenceUnavailableError as exc:
                result.missing.append(_missing(target, exc.reason))
            except (OSError, ValueError, KeyError, TypeError):
                result.missing.append(_missing(target, "provider_error"))
            else:
                result.geo[sender] = geo_value

    if not getattr(settings, "rdap_enabled", True):
        return result

    report_stage(STAGE_INTELLIGENCE_REGISTRATION)

    # Registration age via RDAP (no API key). The sender domain goes first: it
    # is the domain the message claims to come from.
    registrable: list[str] = []
    if sender and registrable_domain(sender):
        registrable.append(registrable_domain(sender))
    for host in domains:
        candidate = registrable_domain(host)
        if candidate and candidate not in registrable:
            registrable.append(candidate)

    for candidate in registrable[:RDAP_MAX_LOOKUPS]:
        target = f"rdap:registrations:{candidate}"
        cache_key = _cache_key("registration", candidate)
        cached = _cache_get(cache_key)
        if cached is not None:
            result.registrations[candidate] = cached
            continue
        try:
            value = lookup_registration(candidate, settings)
        except IntelligenceUnavailableError as exc:
            result.missing.append(_missing(target, exc.reason))
            continue
        except (OSError, ValueError, KeyError, TypeError):
            result.missing.append(_missing(target, "provider_error"))
            continue
        _cache_put(cache_key, value)
        result.registrations[candidate] = value

    for candidate in registrable[RDAP_MAX_LOOKUPS:]:
        result.missing.append(_missing(f"rdap:registrations:{candidate}", "lookup_limit_reached"))
    return result
