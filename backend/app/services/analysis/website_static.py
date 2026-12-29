"""Bounded static inspection of HTML text, CSS and JavaScript source.

Nothing in this module executes, evaluates, imports, decodes-into-code or
fetches submitted content. JavaScript is read as plain text with small regular
expressions, bounded input slices and capped result lists. Base64 candidates are
decoded only to look for plain http(s) URLs; the decoded text is never executed
or stored. CSS is parsed as declarations to find hiding, overlay and background
image facts. All functions are pure and safe to call from tests.
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field
from urllib.parse import unquote, urljoin

from app.services.analysis.signals import registrable_domain
from app.services.analysis.website_url import (
    InvalidWebsiteUrlError,
    normalize_website_url,
)

MAX_INPUT_CHARS = 120000
MAX_CSS_CHARS = 60000
MAX_URLS = 30
MAX_DECODED_CANDIDATES = 20
MAX_DECODED_CHARS = 4096
MAX_CSS_RULES = 600
MAX_CSS_BACKGROUNDS = 30
MAX_EXTRACTED_CANDIDATES = 80
MAX_EMBEDDED_IMAGE_BYTES = 512 * 1024
MAX_SCRIPT_FORM_URLS = 10

_ABSOLUTE_URL_RE = re.compile(r"https?://[^\s\"'<>\\)\]}]+", re.IGNORECASE)
_PROTOCOL_RELATIVE_URL_RE = re.compile(
    r"(?<![:\w/])(//(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d{1,5})?(?:/[^\s\"'<>\\)\]}]*)?)",
    re.IGNORECASE,
)
_ENCODED_URL_RE = re.compile(r"https?%3a%2f%2f[^\s\"'<>\\)\]}]+", re.IGNORECASE)
_CSS_URL_RE = re.compile(r"url\(\s*['\"]?([^)'\"\s]{1,65000})['\"]?\s*\)", re.IGNORECASE)
_CSS_RULE_RE = re.compile(r"([^{}]{1,200})\{([^{}]{0,2000})\}")
_BASE64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_ESCAPE_RE = re.compile(r"\\x[0-9a-fA-F]{2}")
_UNICODE_ESCAPE_RE = re.compile(r"\\u[0-9a-fA-F]{4}")
_STRING_CONCAT_RE = re.compile(r"['\"]\s*\+\s*['\"]")
_FROM_CHAR_CODE_RE = re.compile(r"fromCharCode\s*\(", re.IGNORECASE)
_EVAL_RE = re.compile(r"\beval\s*\(", re.IGNORECASE)
_FUNCTION_CTOR_RE = re.compile(r"\b(?:new\s+)?Function\s*\(")
_DOCUMENT_WRITE_RE = re.compile(r"document\s*\.\s*write(?:ln)?\s*\(", re.IGNORECASE)
_ATOB_BTOA_RE = re.compile(r"\b(?:atob|btoa)\s*\(", re.IGNORECASE)
_DYNAMIC_SCRIPT_RE = re.compile(
    r"createElement\s*\(\s*['\"]script['\"]\s*\)|document\s*\.\s*write\s*\(\s*['\"]<script",
    re.IGNORECASE,
)
_DYNAMIC_IMPORT_RE = re.compile(r"\bimport\s*\(", re.IGNORECASE)
_REDIRECT_RE = re.compile(
    r"(?:window\s*\.\s*)?location(?:\s*\.\s*href)?\s*=\s*[^;\n]{1,300}"
    r"|location\s*\.\s*(?:replace|assign)\s*\([^)]{0,300}\)",
    re.IGNORECASE,
)
_COOKIE_RE = re.compile(r"document\s*\.\s*cookie", re.IGNORECASE)
_STORAGE_RE = re.compile(r"\b(?:localStorage|sessionStorage)\b")
_SEND_RE = re.compile(
    r"\bfetch\s*\(|XMLHttpRequest|sendBeacon\s*\(|FormData\s*\(|axios\.|new\s+Image\s*\(|\.submit\s*\(",
    re.IGNORECASE,
)
_PASSWORD_READ_RES = (
    re.compile(r"type\s*=\s*['\"]?password", re.IGNORECASE),
    re.compile(r"getElementsByName\s*\(\s*['\"](?:password|passwd|pwd)", re.IGNORECASE),
    re.compile(r"(?:password|passwd|pwd)[^\n;]{0,80}\.value\b", re.IGNORECASE),
    re.compile(r"name\s*=\s*['\"](?:password|passwd|pwd)['\"]", re.IGNORECASE),
)
_DANGEROUS_HANDLER_RE = re.compile(
    r"\beval\s*\(|new\s+Function\s*\(|atob\s*\(|fromCharCode\s*\(|document\s*\.\s*cookie"
    r"|localStorage|sessionStorage|location(?:\s*\.\s*href)?\s*=|location\s*\.\s*(?:replace|assign)"
    r"|XMLHttpRequest|fetch\s*\(",
    re.IGNORECASE,
)
_A11Y_SELECTOR_RE = re.compile(
    r"sr-only|visually[-_]hidden|screen[-_]reader|a11y|skip[-_]link", re.IGNORECASE
)
# Text clues only: the scanner never runs this code or sends a form request.
_FORM_DESTINATION_RE = re.compile(
    r"(?:\.\s*action\s*=|\[\s*['\"]action['\"]\s*\]\s*=|setAttribute\s*\(\s*['\"]"
    r"(?:action|formaction)['\"]\s*,|\.\s*formAction\s*=)\s*['\"]([^'\"\s]{1,2048})['\"]",
    re.IGNORECASE,
)
_SUBMIT_URL_RES = (
    re.compile(r"\bfetch\s*\(\s*['\"]([^'\"\s]{1,2048})['\"]", re.IGNORECASE),
    re.compile(r"\bsendBeacon\s*\(\s*['\"]([^'\"\s]{1,2048})['\"]", re.IGNORECASE),
    re.compile(
        r"\.\s*open\s*\(\s*['\"](?:POST|PUT|PATCH)['\"]\s*,\s*['\"]([^'\"\s]{1,2048})['\"]",
        re.IGNORECASE,
    ),
    re.compile(
        r"\baxios\s*\.\s*(?:post|put|patch)\s*\(\s*['\"]([^'\"\s]{1,2048})['\"]",
        re.IGNORECASE,
    ),
)

_IMAGE_MIME_BY_EXTENSION = {
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
    "gif": "image/gif",
    "webp": "image/webp",
    "svg": "image/svg+xml",
    "ico": "image/x-icon",
    "bmp": "image/bmp",
    "avif": "image/avif",
}


@dataclass(slots=True)
class ScriptFacts:
    """Bounded observations from inline and attribute JavaScript source."""

    obfuscation_indicators: int = 0
    encoded_string_count: int = 0
    string_concat_count: int = 0
    eval_count: int = 0
    function_constructor_count: int = 0
    document_write_count: int = 0
    atob_btoa_count: int = 0
    from_char_code_count: int = 0
    dynamic_script_count: int = 0
    dynamic_external_script_count: int = 0
    dynamic_import_count: int = 0
    redirect_count: int = 0
    external_redirect_count: int = 0
    cookie_storage_count: int = 0
    credential_pattern_count: int = 0
    credential_collection: bool = False
    extracted_urls: tuple[str, ...] = ()
    decoded_urls: tuple[str, ...] = ()
    decoded_url_count: int = 0
    suspicious_event_handlers: int = 0
    form_destination_urls: tuple[str, ...] = ()
    submit_urls: tuple[str, ...] = ()


@dataclass(slots=True)
class CssFacts:
    """Bounded observations from style blocks and inline style attributes."""

    hidden_rule_count: int = 0
    offscreen_rule_count: int = 0
    overlay_rule_count: int = 0
    tiny_rule_count: int = 0
    hidden_classes: set[str] = field(default_factory=set)
    hidden_ids: set[str] = field(default_factory=set)
    hidden_tags: set[str] = field(default_factory=set)
    offscreen_classes: set[str] = field(default_factory=set)
    offscreen_ids: set[str] = field(default_factory=set)
    offscreen_tags: set[str] = field(default_factory=set)
    background_refs: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class StyleFlags:
    """Context flags for one CSS declaration block."""

    hidden: bool = False
    offscreen: bool = False
    tiny: bool = False
    overlay: bool = False
    accessibility: bool = False


def _positive_int(value: str | None) -> int | None:
    if value is None:
        return None
    digits = re.match(r"\s*(\d{1,4})", value)
    if not digits:
        return None
    number = int(digits.group(1))
    return number if 0 < number <= 8192 else None


def _negative_offset(declarations: str) -> bool:
    patterns = (
        r"(?:left|top|margin-left|margin-top|text-indent)\s*:\s*-\d{3,}px",
        r"transform\s*:\s*translate(?:x|y|3d)?\s*\([^)]*-\d{3,}px",
    )
    return any(re.search(pattern, declarations) for pattern in patterns)


def classify_css_declarations(declarations: str) -> StyleFlags:
    """Classify CSS declarations as hiding, off-screen, overlay or accessibility.

    The flags are observations only. A hidden element can be a normal dialog,
    so scoring rules must combine context (for example a hidden password form).
    Accessibility patterns such as ``clip: rect(0 0 0 0)`` are tracked but do
    not count as deceptive hiding.
    """
    text = " ".join(declarations.lower().split())[:2000]
    if not text:
        return StyleFlags()
    accessibility = bool(
        re.search(r"clip\s*:\s*rect\(\s*0(?:px)?[\s,]+0(?:px)?", text)
        or re.search(r"clip-path\s*:\s*inset\(\s*50%", text)
        or (
            re.search(r"overflow\s*:\s*hidden", text)
            and re.search(r"(?:width|height)\s*:\s*1px", text)
            and re.search(r"position\s*:\s*absolute", text)
            and not re.search(r"display\s*:\s*none", text)
        )
    )
    display_none = bool(re.search(r"display\s*:\s*none\b", text))
    visibility_hidden = bool(re.search(r"visibility\s*:\s*(?:hidden|collapse)\b", text))
    opacity_zero = bool(re.search(r"opacity\s*:\s*0(?:\.0+)?(?:\s*;|\s*$)", text))
    zero_font = bool(re.search(r"font-size\s*:\s*0(?:px|em|rem|%)?(?:\s*;|\s*$)", text))
    transparent = bool(
        re.search(r"(?:^|;)\s*color\s*:\s*transparent\s*(?:;|$)", text)
        or re.search(r"color\s*:\s*rgba\([^)]*,\s*0(?:\.0+)?\s*\)", text)
    )
    offscreen = _negative_offset(text)
    tiny = bool(
        (
            re.search(r"(?:width|height)\s*:\s*[01](?:\.\d+)?px", text)
            or re.search(r"(?:width|height)\s*:\s*0(?:\s*;|\s*$)", text)
        )
        and re.search(r"overflow\s*:\s*hidden|position\s*:\s*absolute|position\s*:\s*fixed", text)
        and not accessibility
    )
    hidden = (
        display_none or visibility_hidden or opacity_zero or zero_font or transparent or offscreen
    )
    positioned = bool(re.search(r"position\s*:\s*(?:absolute|fixed)", text))
    high_z = bool(re.search(r"z-index\s*:\s*[1-9]\d{3,}", text))
    transparent_box = bool(
        re.search(
            r"background(?:-color)?\s*:\s*(?:transparent|rgba\([^)]*,\s*0(?:\.0+)?\s*\))",
            text,
        )
        or re.search(r"(?:inset|top|left)\s*:\s*0", text)
    )
    overlay = positioned and high_z and (opacity_zero or transparent_box) and not accessibility
    if accessibility and not (display_none or visibility_hidden):
        return StyleFlags(accessibility=True)
    return StyleFlags(
        hidden=hidden or tiny,
        offscreen=offscreen,
        tiny=tiny,
        overlay=overlay,
        accessibility=accessibility,
    )


def normalize_extracted_url(raw: str, page_url: str, *, allow_relative: bool = False) -> str | None:
    """Return one normalized http(s) URL from text, or None. Never fetches.

    Credentials and fragments are removed by the normalizer. Relative references
    are resolved only for HTML/CSS resource attributes by the fetcher; free text
    extraction accepts absolute and protocol-relative URLs so quoted labels and
    script paths do not become fake destinations.
    """
    if not isinstance(raw, str):
        return None
    value = raw.strip().strip("\"'").replace("\\/", "/")
    value = value.rstrip(".,;:!?)]}>\"'")
    if len(value) > 2048:
        return None
    if value.startswith("//"):
        value = "https:" + value
    if value.lower().startswith(("http://", "https://")):
        try:
            return normalize_website_url(value).url
        except (ValueError, InvalidWebsiteUrlError):
            return None
    if page_url and (value.startswith("/") or allow_relative):
        if value.startswith(("#", "?", "mailto:", "tel:", "data:", "javascript:", "blob:")):
            return None
        try:
            return normalize_website_url(urljoin(page_url, value)).url
        except (ValueError, InvalidWebsiteUrlError):
            return None
    return None


def extract_raw_urls(text: str, limit: int = MAX_EXTRACTED_CANDIDATES) -> list[str]:
    """Find bounded URL-like strings in text. No URL is requested."""
    if not isinstance(text, str) or not text:
        return []
    sample = text[:MAX_INPUT_CHARS].replace("\\/", "/")
    found: list[str] = []
    for pattern in (_ABSOLUTE_URL_RE, _PROTOCOL_RELATIVE_URL_RE):
        for match in pattern.finditer(sample):
            found.append(match.group(0))
            if len(found) >= limit:
                return found
    return found


def extract_urls_from_text(text: str, page_url: str, limit: int = MAX_URLS) -> tuple[str, ...]:
    """Extract and normalize absolute http(s) URLs from plain text."""
    result: list[str] = []
    seen: set[str] = set()
    for raw in extract_raw_urls(text, limit=MAX_EXTRACTED_CANDIDATES):
        normalized = normalize_extracted_url(raw, page_url)
        if normalized and normalized not in seen:
            seen.add(normalized)
            result.append(normalized)
            if len(result) >= limit:
                break
    return tuple(result)


def extract_encoded_urls(text: str, page_url: str) -> tuple[str, ...]:
    """Decode percent-encoded URL spellings only to extract their URL text."""
    result: list[str] = []
    for match in _ENCODED_URL_RE.finditer(text[:MAX_INPUT_CHARS]):
        decoded = unquote(match.group(0))
        normalized = normalize_extracted_url(decoded, page_url)
        if normalized and normalized not in result:
            result.append(normalized)
            if len(result) >= MAX_URLS:
                break
    return tuple(result)


def _is_printable_text(data: bytes) -> bool:
    if not data or len(data) > MAX_DECODED_CHARS:
        return False
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if not text:
        return False
    printable = sum(char.isprintable() or char in "\r\n\t" for char in text)
    return printable / len(text) >= 0.85


def decode_base64_candidates(text: str, page_url: str) -> tuple[list[str], int]:
    """Safely decode bounded printable base64 candidates to look for URLs.

    Returns (URLs found, number of printable candidates). The decoded bytes are
    never interpreted as code or written anywhere.
    """
    urls: list[str] = []
    seen: set[str] = set()
    printable_candidates = 0
    for match in _BASE64_RE.finditer(text[:MAX_INPUT_CHARS]):
        candidate = match.group(0)
        if len(candidate) < 24 or len(candidate) > MAX_DECODED_CHARS * 2:
            continue
        padded = candidate + "=" * (-len(candidate) % 4)
        try:
            data = base64.b64decode(padded, validate=True)
        except (binascii.Error, ValueError):
            continue
        if not _is_printable_text(data):
            continue
        printable_candidates += 1
        try:
            decoded = data.decode("utf-8", errors="ignore")
        except Exception:
            decoded = ""
        for raw in extract_raw_urls(decoded, limit=5):
            normalized = normalize_extracted_url(raw, page_url)
            if normalized and normalized not in seen:
                seen.add(normalized)
                urls.append(normalized)
                if len(urls) >= MAX_URLS:
                    return urls, printable_candidates
        if printable_candidates >= MAX_DECODED_CANDIDATES:
            break
    return urls, printable_candidates


def _collect_script_clue_urls(
    text: str,
    patterns: tuple[re.Pattern[str], ...],
    page_url: str,
) -> tuple[str, ...]:
    """Collect bounded normalized URLs from script text clues. Never fetches."""
    found: list[str] = []
    seen: set[str] = set()
    for pattern in patterns:
        for match in pattern.finditer(text):
            normalized = normalize_extracted_url(match.group(1), page_url, allow_relative=True)
            if normalized and normalized not in seen:
                seen.add(normalized)
                found.append(normalized)
                if len(found) >= MAX_SCRIPT_FORM_URLS:
                    return tuple(found)
    return tuple(found)


def _host_domain(url: str) -> str:
    try:
        target = normalize_website_url(url)
    except (ValueError, InvalidWebsiteUrlError):
        return ""
    return target.host if target.is_ip_literal else registrable_domain(target.host)


def _is_external_url(url: str, page_url: str) -> bool:
    page_domain = _host_domain(page_url)
    url_domain = _host_domain(url)
    if not page_domain or not url_domain:
        return False
    return page_domain != url_domain


def _count(pattern: re.Pattern[str], text: str, cap: int = 500) -> int:
    total = 0
    for _ in pattern.finditer(text):
        total += 1
        if total >= cap:
            break
    return total


def analyze_javascript(
    scripts: list[str],
    event_handlers: list[str],
    page_url: str,
) -> ScriptFacts:
    """Inspect bounded JavaScript source as plain text. Never executes it."""
    script_text = "\n".join(part[:MAX_INPUT_CHARS] for part in scripts if part)[:MAX_INPUT_CHARS]
    handler_text = "\n".join(part[:400] for part in event_handlers[:80] if part)[:12000]
    combined = f"{script_text}\n{handler_text}"[:MAX_INPUT_CHARS]

    hex_count = _count(_HEX_ESCAPE_RE, combined)
    unicode_count = _count(_UNICODE_ESCAPE_RE, combined)
    concat_count = _count(_STRING_CONCAT_RE, combined)
    from_char_count = _count(_FROM_CHAR_CODE_RE, combined)
    eval_count = _count(_EVAL_RE, combined)
    function_ctor_count = _count(_FUNCTION_CTOR_RE, combined)
    document_write_count = _count(_DOCUMENT_WRITE_RE, combined)
    atob_count = _count(_ATOB_BTOA_RE, combined)
    dynamic_scripts = _count(_DYNAMIC_SCRIPT_RE, combined)
    dynamic_imports = _count(_DYNAMIC_IMPORT_RE, combined)
    cookie_storage = _count(_COOKIE_RE, combined) + _count(_STORAGE_RE, combined)

    decoded_urls, printable_candidates = decode_base64_candidates(combined, page_url)
    encoded_urls = extract_encoded_urls(combined, page_url)
    plain_urls = extract_urls_from_text(combined, page_url)
    urls: list[str] = []
    seen_urls: set[str] = set()
    for url in [*plain_urls, *encoded_urls, *decoded_urls]:
        if url not in seen_urls:
            seen_urls.add(url)
            urls.append(url)
            if len(urls) >= MAX_URLS:
                break

    redirect_matches = [match.group(0) for match in _REDIRECT_RE.finditer(combined)][:40]
    external_redirects = 0
    for snippet in redirect_matches:
        snippet_urls = extract_raw_urls(snippet, limit=5)
        if any(
            (normalized := normalize_extracted_url(raw, page_url))
            and _is_external_url(normalized, page_url)
            for raw in snippet_urls
        ):
            external_redirects += 1

    dynamic_external = 0
    for match in _DYNAMIC_SCRIPT_RE.finditer(combined):
        window = combined[match.end() : match.end() + 500]
        window_urls = extract_raw_urls(window, limit=3)
        if any(
            (normalized := normalize_extracted_url(raw, page_url))
            and _is_external_url(normalized, page_url)
            for raw in window_urls
        ):
            dynamic_external += 1

    password_read = any(pattern.search(combined) for pattern in _PASSWORD_READ_RES)
    send_present = bool(_SEND_RE.search(combined))
    has_external_url = any(_is_external_url(url, page_url) for url in urls)
    obfuscation_types = 0
    for present in (
        hex_count >= 8,
        unicode_count >= 8,
        from_char_count >= 1,
        printable_candidates >= 1,
        concat_count >= 6,
        eval_count >= 1,
        function_ctor_count >= 1,
        document_write_count >= 1,
        atob_count >= 1,
    ):
        if present:
            obfuscation_types += 1
    credential_collection = bool(
        password_read
        and send_present
        and (has_external_url or obfuscation_types >= 2 or bool(decoded_urls))
    )
    credential_patterns = int(password_read) + int(send_present) + int(cookie_storage > 0)
    suspicious_handlers = sum(
        1
        for handler in event_handlers[:80]
        if handler and (_DANGEROUS_HANDLER_RE.search(handler) or _FUNCTION_CTOR_RE.search(handler))
    )
    form_destinations = _collect_script_clue_urls(combined, (_FORM_DESTINATION_RE,), page_url)
    submit_urls = _collect_script_clue_urls(combined, _SUBMIT_URL_RES, page_url)

    return ScriptFacts(
        obfuscation_indicators=obfuscation_types,
        encoded_string_count=printable_candidates,
        string_concat_count=concat_count,
        eval_count=eval_count,
        function_constructor_count=function_ctor_count,
        document_write_count=document_write_count,
        atob_btoa_count=atob_count,
        from_char_code_count=from_char_count,
        dynamic_script_count=dynamic_scripts,
        dynamic_external_script_count=dynamic_external,
        dynamic_import_count=dynamic_imports,
        redirect_count=len(redirect_matches),
        external_redirect_count=external_redirects,
        cookie_storage_count=cookie_storage,
        credential_pattern_count=credential_patterns if password_read or send_present else 0,
        credential_collection=credential_collection,
        extracted_urls=tuple(urls),
        decoded_urls=tuple(decoded_urls),
        decoded_url_count=len(decoded_urls),
        suspicious_event_handlers=suspicious_handlers,
        form_destination_urls=form_destinations,
        submit_urls=submit_urls,
    )


def analyze_css(style_blocks: list[str], inline_styles: list[str]) -> CssFacts:
    """Inspect bounded CSS text and style attributes without rendering."""
    blocks = "\n".join(part[:MAX_CSS_CHARS] for part in style_blocks if part)[:MAX_CSS_CHARS]
    inline = "\n".join(part[:500] for part in inline_styles[:400] if part)[:MAX_CSS_CHARS]
    facts = CssFacts()
    backgrounds: list[str] = []
    seen_backgrounds: set[str] = set()
    for raw in _CSS_URL_RE.findall(f"{blocks}\n{inline}")[:MAX_CSS_BACKGROUNDS]:
        if raw not in seen_backgrounds:
            seen_backgrounds.add(raw)
            backgrounds.append(raw)
    facts.background_refs = tuple(backgrounds)

    for match in _CSS_RULE_RE.finditer(blocks):
        if facts.hidden_rule_count >= MAX_CSS_RULES:
            break
        selector = " ".join(match.group(1).split())[:200]
        declarations = match.group(2)
        flags = classify_css_declarations(declarations)
        if flags.accessibility or _A11Y_SELECTOR_RE.search(selector):
            continue
        if selector.lstrip().startswith("@"):
            continue
        counted = False
        if flags.hidden:
            facts.hidden_rule_count += 1
            counted = True
        if flags.offscreen:
            facts.offscreen_rule_count += 1
        if flags.overlay:
            facts.overlay_rule_count += 1
        if flags.tiny:
            facts.tiny_rule_count += 1
        if counted:
            for css_class in re.findall(r"\.([A-Za-z_][\w-]{0,64})", selector):
                facts.hidden_classes.add(css_class.lower())
                if flags.offscreen:
                    facts.offscreen_classes.add(css_class.lower())
            for css_id in re.findall(r"#([A-Za-z_][\w-]{0,64})", selector):
                facts.hidden_ids.add(css_id.lower())
                if flags.offscreen:
                    facts.offscreen_ids.add(css_id.lower())
            for part in selector.split(","):
                simple = part.strip().lower()
                if re.fullmatch(r"[a-z][a-z0-9]{0,15}", simple):
                    facts.hidden_tags.add(simple)
                    if flags.offscreen:
                        facts.offscreen_tags.add(simple)

    for declaration in inline_styles[:400]:
        flags = classify_css_declarations(declaration)
        if flags.accessibility:
            continue
        if flags.hidden:
            facts.hidden_rule_count += 1
        if flags.offscreen:
            facts.offscreen_rule_count += 1
        if flags.overlay:
            facts.overlay_rule_count += 1
        if flags.tiny:
            facts.tiny_rule_count += 1
    return facts


def decode_embedded_image(raw_url: str) -> bytes | None:
    """Decode one bounded base64 data-URI image. Bytes are data, never rendered."""
    value = (raw_url or "").strip()
    if value[:5].lower() != "data:":
        return None
    header, separator, payload = value[5:].partition(",")
    if not separator or "base64" not in header.lower():
        return None
    if not header.split(";", 1)[0].strip().lower().startswith("image/"):
        return None
    compact = "".join(payload.split())
    if not compact or len(compact) > (MAX_EMBEDDED_IMAGE_BYTES * 4 // 3) + 8:
        return None
    try:
        data = base64.b64decode(compact, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not data or len(data) > MAX_EMBEDDED_IMAGE_BYTES:
        return None
    return data


def image_metadata(
    raw_url: str,
    page_url: str,
    *,
    source: str,
    width: str | None = None,
    height: str | None = None,
) -> dict[str, object] | None:
    """Build bounded metadata for one image reference. The image is not fetched."""
    reference = (raw_url or "").strip()
    if not reference:
        return None
    width_value = _positive_int(width)
    height_value = _positive_int(height)
    if reference[:5].lower() == "data:":
        mime = reference[5:].split(",", 1)[0].split(";", 1)[0].strip().lower()[:64]
        if not mime.startswith("image/"):
            return None
        extension = mime.split("/", 1)[1][:12] if "/" in mime else ""
        return {
            "url": "",
            "domain": "",
            "mime_type": mime,
            "extension": extension,
            "width": width_value,
            "height": height_value,
            "embedded": True,
            "source": source,
        }
    if reference.lower().startswith(("javascript:", "vbscript:")):
        return None
    resolved = normalize_extracted_url(reference, page_url, allow_relative=True)
    if resolved is None:
        return None
    try:
        target = normalize_website_url(resolved)
    except (ValueError, InvalidWebsiteUrlError):
        return None
    domain = target.host if target.is_ip_literal else registrable_domain(target.host)
    path = target.path.lower()
    extension = ""
    if "." in path.rsplit("/", 1)[-1]:
        extension = path.rsplit(".", 1)[-1][:12]
    return {
        "url": target.url,
        "domain": domain,
        "mime_type": _IMAGE_MIME_BY_EXTENSION.get(extension, ""),
        "extension": extension,
        "width": width_value,
        "height": height_value,
        "embedded": False,
        "source": source,
    }


__all__ = [
    "CssFacts",
    "ScriptFacts",
    "StyleFlags",
    "analyze_css",
    "analyze_javascript",
    "classify_css_declarations",
    "decode_base64_candidates",
    "decode_embedded_image",
    "extract_encoded_urls",
    "extract_raw_urls",
    "extract_urls_from_text",
    "image_metadata",
    "normalize_extracted_url",
]
