"""Validation helpers for the operator-configured AI endpoint.

The base URL now comes from the Settings page, not only the environment, so it
is checked in one place. Only HTTPS is accepted, except plain HTTP on the
loopback host for a local model server. Credentials in the URL, query strings
and fragments are refused so the stored base URL cannot hide another target.
"""

from __future__ import annotations

from urllib.parse import urlparse

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
MAX_BASE_URL_CHARS = 512

AI_MODES = ("auto", "openai", "claude")


def normalize_base_url(value: str) -> str:
    """Return the trimmed base URL, or raise ``ValueError`` when unsafe."""
    text = (value or "").strip()
    if not text or len(text) > MAX_BASE_URL_CHARS:
        raise ValueError("agent_base_url is not valid")
    if any(ord(char) < 0x21 or ord(char) > 0x7E for char in text):
        raise ValueError("agent_base_url is not valid")

    parsed = urlparse(text)
    host = (parsed.hostname or "").lower()
    if parsed.scheme not in ("https", "http"):
        raise ValueError("agent_base_url must use HTTPS")
    if parsed.scheme == "http" and host not in LOOPBACK_HOSTS:
        raise ValueError("agent_base_url must use HTTPS except on localhost")
    if not host:
        raise ValueError("agent_base_url must have a host")
    if parsed.username or parsed.password:
        raise ValueError("agent_base_url must not contain credentials")
    if parsed.query or parsed.fragment:
        raise ValueError("agent_base_url must not contain a query or fragment")
    if parsed.port is not None and not (1 <= parsed.port <= 65535):
        raise ValueError("agent_base_url has an invalid port")
    if ".." in parsed.path.split("/"):
        raise ValueError("agent_base_url path is not valid")

    return text.rstrip("/")


def resolve_api_mode(configured: str, base_url: str) -> str:
    """Turn ``auto`` into the wire shape to use for this endpoint.

    Auto-detect is URL based, as in Hermes: an anthropic.com host uses the
    Anthropic Messages shape; every other endpoint uses OpenAI chat completions.
    """
    if configured in ("openai", "claude"):
        return configured
    host = (urlparse(base_url).hostname or "").lower()
    if host == "anthropic.com" or host.endswith(".anthropic.com"):
        return "claude"
    return "openai"


__all__ = [
    "AI_MODES",
    "LOOPBACK_HOSTS",
    "MAX_BASE_URL_CHARS",
    "normalize_base_url",
    "resolve_api_mode",
]
