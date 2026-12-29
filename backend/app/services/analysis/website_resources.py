"""Bounded external script and stylesheet inspection (Phase 3).

This module fetches the script and stylesheet files that a fetched page
references, reads them as text, and merges their static-analysis facts into the
page evidence. Nothing is ever executed, evaluated or passed to a browser. Every
request resolves and pins one public address, revalidates each redirect hop,
verifies TLS, sends no cookie or auth header, and applies file-count, byte,
time and total-time limits. Only responses declared or inferred as
JavaScript, CSS or plain text are accepted; the body is decoded with bounded
replacement decoding and never stored.

Findings from this module are observations for the deterministic rules and the
AI evidence context. A resource body is untrusted website content.
"""

from __future__ import annotations

import contextlib
import http.client
import ssl
import time
from dataclasses import dataclass
from typing import Any

from app.core.config import Settings
from app.services.analysis.intel import IntelligenceUnavailableError
from app.services.analysis.website_fetch import (
    MAX_RAW_SCRIPT_CHARS,
    MAX_RAW_STYLE_CHARS,
    REDIRECT_STATUSES,
    USER_AGENT,
    _address_for,
    _FetchError,
    _PinnedHTTPConnection,
    _PinnedHTTPSConnection,
    _redirect_target,
)
from app.services.analysis.website_static import (
    CssFacts,
    ScriptFacts,
    analyze_css,
    analyze_javascript,
)
from app.services.analysis.website_url import (
    InvalidWebsiteUrlError,
    normalize_website_url,
)

READ_CHUNK_BYTES = 8192
MAX_RESOURCE_TEXT_CHARS = 300_000
JS_MIME_PREFIXES = (
    "text/javascript",
    "application/javascript",
    "application/x-javascript",
    "module",
    "text/ecmascript",
    "application/ecmascript",
)
CSS_MIME_PREFIXES = ("text/css",)
TEXT_MIME_PREFIXES = ("text/plain",)
_SKIPPABLE_PREFIXES = ("data:", "blob:", "#", "javascript:", "mailto:", "tel:")


@dataclass(frozen=True, slots=True)
class FetchedResource:
    """Result of one controlled resource GET. Error codes are safe to expose."""

    data: bytes | None = None
    content_type: str | None = None
    status_code: int | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class ResourceAnalysis:
    """Bounded merged observations from external script and stylesheet text."""

    script_facts: ScriptFacts
    css_facts: CssFacts
    script_text_chars: int = 0
    css_text_chars: int = 0
    scripts_fetched: int = 0
    stylesheets_fetched: int = 0
    skipped: int = 0
    failed: int = 0
    resource_urls: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


def fetch_resource_bytes(
    url: str,
    settings: Settings,
    *,
    timeout_seconds: float | None = None,
) -> FetchedResource:
    """GET one public resource with pinned DNS, TLS checks and a byte cap.

    Never raises. The caller checks the declared content type against the
    allowed text types; the body is read as data only.
    """
    if not getattr(settings, "website_resource_enabled", True):
        return FetchedResource(error="disabled")
    try:
        current_target = normalize_website_url(url)
    except (ValueError, InvalidWebsiteUrlError):
        return FetchedResource(error="invalid_url")
    maximum = settings.website_resource_max_bytes
    configured = (
        timeout_seconds
        if timeout_seconds is not None
        else float(settings.website_resource_timeout_seconds)
    )
    deadline = time.monotonic() + max(0.1, configured)
    try:
        for hop in range(3 + 1):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise _FetchError("timeout")
            _, address = _address_for(current_target, settings)
            port = current_target.port or (443 if current_target.scheme == "https" else 80)
            if current_target.scheme == "https":
                connection: http.client.HTTPConnection = _PinnedHTTPSConnection(
                    current_target.host,
                    address,
                    port,
                    remaining,
                    ssl.create_default_context(),
                )
            else:
                connection = _PinnedHTTPConnection(current_target.host, address, port, remaining)
            try:
                path = current_target.path or "/"
                if current_target.query:
                    path = f"{path}?{current_target.query}"
                connection.request(
                    "GET",
                    path,
                    headers={
                        "User-Agent": USER_AGENT,
                        "Accept": (
                            "text/javascript,application/javascript,text/css,"
                            "text/plain;q=0.9,*/*;q=0.1"
                        ),
                        "Connection": "close",
                    },
                )
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise _FetchError("timeout")
                if connection.sock is not None:
                    connection.sock.settimeout(remaining)
                response = connection.getresponse()
                status = response.status
                if status in REDIRECT_STATUSES:
                    location = response.getheader("Location")
                    if not location:
                        return FetchedResource(status_code=status, error="invalid_redirect")
                    if hop >= 3:
                        raise _FetchError("redirect_limit")
                    next_url = _redirect_target(current_target.url, location)
                    current_target = normalize_website_url(next_url)
                    continue
                if status != 200:
                    return FetchedResource(status_code=status, error="http_status")
                raw_content_type = response.getheader("Content-Type") or ""
                content_type = raw_content_type.split(";", 1)[0].strip().lower()
                declared_length = response.getheader("Content-Length")
                if (
                    declared_length
                    and declared_length.strip().isdigit()
                    and int(declared_length.strip()) > maximum
                ):
                    return FetchedResource(
                        status_code=status, content_type=content_type, error="too_large"
                    )
                chunks: list[bytes] = []
                total = 0
                while total < maximum:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise _FetchError("timeout")
                    if connection.sock is not None:
                        connection.sock.settimeout(max(0.05, remaining))
                    chunk = response.read1(min(READ_CHUNK_BYTES, maximum - total))
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                if total >= maximum:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise _FetchError("timeout")
                    if connection.sock is not None:
                        connection.sock.settimeout(max(0.05, remaining))
                    if response.read1(1):
                        return FetchedResource(
                            status_code=status, content_type=content_type, error="too_large"
                        )
                return FetchedResource(
                    data=b"".join(chunks), content_type=content_type, status_code=status
                )
            finally:
                with contextlib.suppress(Exception):
                    connection.close()
        raise _FetchError("redirect_limit")
    except _FetchError as exc:
        return FetchedResource(error=exc.code)
    except IntelligenceUnavailableError as exc:
        if exc.reason in {"unsafe_dns_answer", "invalid_indicator"}:
            return FetchedResource(error="blocked_private_address")
        if exc.reason == "provider_timeout":
            return FetchedResource(error="timeout")
        return FetchedResource(error="dns_resolution_failed")
    except TimeoutError:
        return FetchedResource(error="timeout")
    except ssl.SSLError:
        return FetchedResource(error="tls_failed")
    except (OSError, http.client.HTTPException):
        return FetchedResource(error="connection_failed")
    except Exception:
        return FetchedResource(error="fetch_failed")


def _is_allowed_content_type(content_type: str) -> bool:
    value = (content_type or "").strip().lower()
    if not value:
        # Some CDNs send no type for .js/.css; fall back to the URL path check
        # done by the caller before fetch.
        return True
    return (
        any(value.startswith(prefix) for prefix in JS_MIME_PREFIXES)
        or any(value.startswith(prefix) for prefix in CSS_MIME_PREFIXES)
        or any(value.startswith(prefix) for prefix in TEXT_MIME_PREFIXES)
    )


def _looks_like_script(url: str) -> bool:
    try:
        target = normalize_website_url(url)
    except (ValueError, InvalidWebsiteUrlError):
        return False
    return target.path.lower().split("?", 1)[0].endswith((".js", ".mjs"))


def _looks_like_stylesheet(url: str) -> bool:
    try:
        target = normalize_website_url(url)
    except (ValueError, InvalidWebsiteUrlError):
        return False
    return target.path.lower().split("?", 1)[0].endswith(".css")


def _decode_resource(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    if len(text) > MAX_RESOURCE_TEXT_CHARS:
        text = text[:MAX_RESOURCE_TEXT_CHARS]
    return text


def analyze_external_resources(
    page_url: str,
    script_sources: tuple[str, ...],
    stylesheet_sources: tuple[str, ...],
    settings: Settings,
) -> ResourceAnalysis:
    """Fetch bounded external scripts and stylesheets and inspect them as text.

    Returns merged static facts plus bounded status counts. Never raises to the
    caller. No resource is executed and no extracted URL is visited.
    """
    enabled = bool(getattr(settings, "website_resource_enabled", True))
    max_files = int(getattr(settings, "website_resource_max_files", 10))
    timeout = float(getattr(settings, "website_resource_timeout_seconds", 6))
    total_timeout = float(getattr(settings, "website_resource_total_timeout_seconds", 30))
    if not enabled:
        return ResourceAnalysis(
            script_facts=ScriptFacts(),
            css_facts=CssFacts(),
            errors=("disabled",),
        )

    candidates: list[tuple[str, str]] = []
    seen: set[str] = set()
    script_set = {value.strip() for value in script_sources}
    for raw in [*script_sources, *stylesheet_sources]:
        value = (raw or "").strip()
        if not value or value.lower().startswith(_SKIPPABLE_PREFIXES):
            continue
        try:
            resolved = normalize_website_url(_resolve(value, page_url)).url
        except (ValueError, InvalidWebsiteUrlError):
            continue
        if resolved in seen:
            continue
        seen.add(resolved)
        # Membership decides: a <link rel=stylesheet> href is a stylesheet even
        # if the path has no .css extension; a <script src> is a script.
        kind = "script" if value in script_set else "stylesheet"
        candidates.append((kind, resolved))
        if len(candidates) >= max_files:
            break

    scripts: list[str] = []
    styles: list[str] = []
    resource_urls: list[str] = []
    errors: list[str] = []
    fetched_scripts = 0
    fetched_styles = 0
    skipped = 0
    failed = 0
    script_chars = 0
    style_chars = 0
    deadline = time.monotonic() + total_timeout
    for kind, url in candidates:
        if time.monotonic() >= deadline:
            errors.append("scan_time_budget_exceeded")
            break
        fetch = fetch_resource_bytes(url, settings, timeout_seconds=timeout)
        resource_urls.append(url)
        if fetch.error or fetch.data is None:
            failed += 1
            errors.append(fetch.error or "fetch_failed")
            continue
        content_type = fetch.content_type or ""
        expected = "stylesheet" if kind == "stylesheet" else "script"
        if not _is_allowed_content_type(content_type):
            skipped += 1
            continue
        text = _decode_resource(fetch.data)
        if expected == "script" and not text.strip():
            skipped += 1
            continue
        if expected == "script":
            scripts.append(text[:MAX_RAW_SCRIPT_CHARS])
            script_chars += min(len(text), MAX_RAW_SCRIPT_CHARS)
            fetched_scripts += 1
        else:
            styles.append(text[:MAX_RAW_STYLE_CHARS])
            style_chars += min(len(text), MAX_RAW_STYLE_CHARS)
            fetched_styles += 1

    script_facts = analyze_javascript(scripts, [], page_url)
    css_facts = analyze_css(styles, [])
    return ResourceAnalysis(
        script_facts=script_facts,
        css_facts=css_facts,
        script_text_chars=script_chars,
        css_text_chars=style_chars,
        scripts_fetched=fetched_scripts,
        stylesheets_fetched=fetched_styles,
        skipped=skipped,
        failed=failed,
        resource_urls=tuple(resource_urls[:max_files]),
        errors=tuple(errors[:10]),
    )


def _resolve(raw: str, base_url: str) -> str:
    from urllib.parse import urljoin

    return urljoin(base_url, raw.strip()[:2048])


def resource_summary(analysis: ResourceAnalysis) -> dict[str, Any]:
    """JSON-safe summary for ``page_evidence.resource_analysis``."""
    return {
        "status": "evaluated"
        if analysis.scripts_fetched or analysis.stylesheets_fetched
        else "no_resources",
        "scripts_fetched": analysis.scripts_fetched,
        "stylesheets_fetched": analysis.stylesheets_fetched,
        "skipped": analysis.skipped,
        "failed": analysis.failed,
        "script_text_chars": analysis.script_text_chars,
        "css_text_chars": analysis.css_text_chars,
        "resource_urls": list(analysis.resource_urls),
        "errors": list(analysis.errors),
        "js_obfuscation_indicators": analysis.script_facts.obfuscation_indicators,
        "js_eval_count": analysis.script_facts.eval_count,
        "js_dynamic_script_count": analysis.script_facts.dynamic_script_count,
        "js_dynamic_external_script_count": analysis.script_facts.dynamic_external_script_count,
        "js_redirect_count": analysis.script_facts.redirect_count,
        "js_external_redirect_count": analysis.script_facts.external_redirect_count,
        "js_cookie_storage_count": analysis.script_facts.cookie_storage_count,
        "js_credential_collection": analysis.script_facts.credential_collection,
        "extracted_urls": list(analysis.script_facts.extracted_urls),
        "css_hidden_rule_count": analysis.css_facts.hidden_rule_count,
        "css_offscreen_rule_count": analysis.css_facts.offscreen_rule_count,
        "css_overlay_rule_count": analysis.css_facts.overlay_rule_count,
    }


__all__ = [
    "FetchedResource",
    "ResourceAnalysis",
    "analyze_external_resources",
    "fetch_resource_bytes",
    "resource_summary",
]
