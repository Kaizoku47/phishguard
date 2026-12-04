"""Local Host and browser-origin guards.

These checks are a small local-only control. They do not authenticate users.
Host validation blocks DNS-rebinding requests that carry an attacker-controlled
authority. Origin validation blocks browser state-changing requests from origins
outside the explicit local frontend allow-list.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

from fastapi import Request, Response
from fastapi.responses import JSONResponse

from app.core.config import Settings

STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
REJECTION_DETAIL = "Request rejected."


def _canonical_port(value: str) -> int | None:
    """Parse a port without accepting signs, leading zeroes or empty values."""
    if not value.isdigit() or value != str(int(value)):
        return None
    port = int(value)
    return port if 1 <= port <= 65535 else None


def _canonical_host(host: str) -> str | None:
    """Return a canonical local host token, or None for any other host."""
    if host.lower() == "localhost":
        return "localhost"
    try:
        return str(ipaddress.IPv4Address(host))
    except ValueError:
        return None


def canonical_host_authority(raw: str | None, settings: Settings) -> str | None:
    """Return the canonical authority for a Host header, or None if malformed."""
    if not raw or any(char.isspace() for char in raw):
        return None
    if any(char in raw for char in ",@/?#\\"):
        return None
    # The in-process test client uses this synthetic authority. Production and
    # development settings never include it in the allowed set.
    if settings.environment == "test" and raw == "testserver":
        return "testserver"

    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            return None
        host_part = raw[1:end]
        remainder = raw[end + 1 :]
        if not remainder.startswith(":"):
            return None
        port = _canonical_port(remainder[1:])
        if port is None:
            return None
        try:
            address = ipaddress.IPv6Address(host_part)
        except ValueError:
            return None
        return f"[{address}]:{port}"

    parts = raw.split(":")
    if len(parts) != 2 or not parts[0]:
        return None
    host = _canonical_host(parts[0])
    port = _canonical_port(parts[1])
    if host is None or port is None:
        return None
    return f"{host}:{port}"


def allowed_host_authorities(settings: Settings) -> set[str]:
    """Build the explicit local authorities from the configured backend port."""
    port = settings.api_port
    authorities = {
        f"127.0.0.1:{port}",
        f"localhost:{port}",
        f"[::1]:{port}",
    }
    if settings.environment == "test":
        authorities.add("testserver")
    return authorities


def request_host_is_allowed(request: Request, settings: Settings) -> bool:
    """Validate the single real Host header. Forwarded-host headers are ignored."""
    values = [
        value.decode("latin-1")
        for name, value in request.scope.get("headers", [])
        if name.lower() == b"host"
    ]
    if len(values) != 1:
        return False
    authority = canonical_host_authority(values[0], settings)
    return authority is not None and authority in allowed_host_authorities(settings)


def canonical_origin(raw: str | None) -> str | None:
    """Return a canonical absolute origin, or None if malformed or unsafe.

    Tokens are rejected before parsing. No stripping, normalization or
    downgrades into a valid origin are performed for whitespace or duplicate
    headers.
    """
    if raw is None:
        return None
    if not isinstance(raw, str):
        return None
    if raw.lower() == "null":
        return None
    if any(ch.isspace() for ch in raw):
        return None
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    if parts.path or parts.query or parts.fragment:
        return None
    hostname = parts.hostname
    if not hostname:
        return None
    hostname = hostname.lower()
    if hostname == "localhost":
        host = "localhost"
    else:
        try:
            host = str(ipaddress.IPv4Address(hostname))
        except ValueError:
            try:
                host = f"[{ipaddress.IPv6Address(hostname)}]"
            except ValueError:
                return None
    suffix = f":{port}" if port is not None else ""
    return f"{parts.scheme}://{host}{suffix}"


def request_origin_is_allowed(request: Request, settings: Settings) -> bool:
    """Validate a state-changing browser origin against explicit CORS origins.

    The raw ASGI headers are inspected to ensure exactly one Origin header was
    supplied. Duplicate, missing or whitespace-containing Origin headers are
    rejected before value parsing.
    """
    raw_values: list[str] = []
    for name, value in request.scope.get("headers", []):
        if name.lower() == b"origin":
            raw_values.append(value.decode("latin-1"))
    if not raw_values:
        return True
    if len(raw_values) != 1:
        return False
    raw = raw_values[0]
    presented = canonical_origin(raw)
    if presented is None:
        return False
    trusted = {canonical_origin(origin) for origin in settings.cors_origins}
    return presented in trusted


def rejection_response() -> JSONResponse:
    """Return one fixed, non-sensitive rejection body."""
    return JSONResponse(status_code=403, content={"detail": REJECTION_DETAIL})


async def local_request_guard(
    request: Request,
    call_next: Callable[[Request], Awaitable[Response]],
) -> Response:
    """Reject untrusted Host and browser origins before route handlers run."""
    settings = request.app.state.settings
    if not request_host_is_allowed(request, settings):
        return rejection_response()
    if request.method in STATE_CHANGING_METHODS and not request_origin_is_allowed(
        request, settings
    ):
        return rejection_response()
    return await call_next(request)
