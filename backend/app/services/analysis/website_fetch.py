"""Hardened, bounded fetch of one public web page (Option B).

This is the only code path that opens a connection to a host the operator
supplied. It is on by default (``PHISHGUARD_WEBSITE_FETCH_ENABLED``); set the
switch to false to turn it off. Every
hop resolves to validated public addresses only, pins one address, keeps TLS
certificate and hostname verification on, refuses credentials, sends no cookie
or auth header, follows at most three redirects, and applies one absolute
deadline and a body cap. The page is parsed as text only: no script runs, no
cookie is kept, and only bounded facts are returned. The raw body never leaves
this function.
"""

from __future__ import annotations

import contextlib
import hashlib
import http.client
import ipaddress
import re
import socket
import ssl
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin

from app.core.config import Settings
from app.services.analysis.intel import (
    IntelligenceUnavailableError,
    _is_unsafe_address,
    _validate_dns,
)
from app.services.analysis.signals import registrable_domain
from app.services.analysis.website_static import (
    CssFacts,
    StyleFlags,
    analyze_css,
    analyze_javascript,
    classify_css_declarations,
    decode_embedded_image,
    image_metadata,
    normalize_extracted_url,
)
from app.services.analysis.website_url import (
    InvalidWebsiteUrlError,
    WebsiteTarget,
    normalize_website_url,
)

MAX_REDIRECTS = 3
MAX_TEXT_CHARS = 6000
MAX_TITLE_CHARS = 200
MAX_FORMS = 10
MAX_FORM_ACTIONS = 10
MAX_FORM_ACTION_CHARS = 512
MAX_SCRIPT_SOURCES = 50
MAX_IFRAMES = 50
MAX_HIDDEN_FIELDS = 200
MAX_RAW_SCRIPTS = 40
MAX_RAW_SCRIPT_CHARS = 120000
MAX_RAW_STYLES = 40
MAX_RAW_STYLE_CHARS = 60000
MAX_ELEMENTS = 5000
MAX_EVENT_HANDLERS = 80
MAX_IMAGE_REFS = 200
MAX_IMAGE_RECORDS = 25
MAX_EMBEDDED_IMAGE_REFS = 5
MAX_EMBEDDED_REF_CHARS = 700000
MAX_RELATIONSHIPS = 50
MAX_ATTRIBUTE_URLS = 100
MAX_META_TARGET_CHARS = 512
READ_CHUNK_BYTES = 8192
USER_AGENT = "phishguard-website-scanner/1.0"
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
HTML_TYPES = ("text/html", "application/xhtml+xml")
BLOCK_TAGS = frozenset(
    {"p", "br", "div", "li", "tr", "td", "th", "h1", "h2", "h3", "h4", "h5", "h6", "section"}
)
# Inline elements that hold separate visible text. Without a space between them,
# adjacent menu links run together ("HomeRelease") in the stored excerpt.
SEPARATOR_TAGS = frozenset({"a", "button"})


@dataclass(frozen=True, slots=True)
class PageEvidence:
    """Bounded facts extracted from one fetched HTML page. Never raw bytes."""

    fetched: bool
    final_url: str | None = None
    status_code: int | None = None
    content_type: str | None = None
    title: str = ""
    text_excerpt: str = ""
    form_count: int = 0
    form_actions: tuple[str, ...] = ()
    # Script text clues only: never submitted, fetched or proven at run time.
    script_form_destinations: tuple[str, ...] = ()
    script_submit_urls: tuple[str, ...] = ()
    has_password_field: bool = False
    meta_refresh: bool = False
    script_count: int = 0
    redirect_count: int = 0
    hidden_field_count: int = 0
    has_password_get_form: bool = False
    external_script_count: int = 0
    iframe_count: int = 0
    tls_issuer: str = ""
    tls_cert_age_days: int | None = None
    tls_hostname_mismatch: bool = False
    error: str | None = None
    # Likely browser-built content that static analysis could not observe.
    # This is a report warning only and never changes score.
    rendered_content_gap: bool = False
    rendered_content_gap_reason: str = ""
    # Static analysis facts. All are bounded observations from page text only:
    # no script was run, no image was downloaded and no raw content is stored.
    password_field_count: int = 0
    email_field_count: int = 0
    username_field_count: int = 0
    hidden_element_count: int = 0
    offscreen_element_count: int = 0
    tiny_element_count: int = 0
    hidden_auth_form: bool = False
    external_iframe_count: int = 0
    meta_refresh_target: str = ""
    event_handler_count: int = 0
    suspicious_event_handler_count: int = 0
    inline_script_count: int = 0
    external_css_count: int = 0
    js_obfuscation_count: int = 0
    js_encoded_string_count: int = 0
    js_decoded_url_count: int = 0
    js_eval_count: int = 0
    js_document_write_count: int = 0
    js_dynamic_script_count: int = 0
    js_dynamic_external_script_count: int = 0
    js_redirect_count: int = 0
    js_external_redirect_count: int = 0
    js_cookie_storage_count: int = 0
    js_credential_collection: bool = False
    extracted_urls: tuple[str, ...] = ()
    image_count: int = 0
    external_image_count: int = 0
    image_domains: tuple[str, ...] = ()
    images: tuple[dict[str, Any], ...] = ()
    resource_relationships: tuple[dict[str, Any], ...] = ()
    external_resource_domains: tuple[str, ...] = ()
    css_hidden_rule_count: int = 0
    css_offscreen_rule_count: int = 0
    css_overlay_rule_count: int = 0
    # Phase 2 visual analysis summary. Empty until the visual stage runs.
    visual_analysis: dict[str, Any] = field(default_factory=dict)
    # Bounded external script/stylesheet source references from the raw HTML.
    # Text references only; never fetched by the parser itself.
    script_sources: tuple[str, ...] = ()
    stylesheet_sources: tuple[str, ...] = ()
    # Phase 3 external-resource analysis summary. Empty until that stage runs.
    resource_analysis: dict[str, Any] = field(default_factory=dict)
    # Transient decoded embedded-image bytes for the visual stage. Never
    # serialized by as_dict and never written to the database.
    embedded_payloads: tuple[bytes | None, ...] = field(default=(), repr=False)

    def as_dict(self) -> dict[str, Any]:
        return {
            "fetched": self.fetched,
            "final_url": self.final_url,
            "status_code": self.status_code,
            "content_type": self.content_type,
            "title": self.title,
            "text_excerpt": self.text_excerpt,
            "form_count": self.form_count,
            "form_actions": list(self.form_actions),
            "script_form_destinations": list(self.script_form_destinations),
            "script_submit_urls": list(self.script_submit_urls),
            "has_password_field": self.has_password_field,
            "meta_refresh": self.meta_refresh,
            "script_count": self.script_count,
            "redirect_count": self.redirect_count,
            "hidden_field_count": self.hidden_field_count,
            "has_password_get_form": self.has_password_get_form,
            "external_script_count": self.external_script_count,
            "iframe_count": self.iframe_count,
            "tls_issuer": self.tls_issuer,
            "tls_cert_age_days": self.tls_cert_age_days,
            "tls_hostname_mismatch": self.tls_hostname_mismatch,
            "error": self.error,
            "rendered_content_gap": self.rendered_content_gap,
            "rendered_content_gap_reason": self.rendered_content_gap_reason,
            "password_field_count": self.password_field_count,
            "email_field_count": self.email_field_count,
            "username_field_count": self.username_field_count,
            "hidden_element_count": self.hidden_element_count,
            "offscreen_element_count": self.offscreen_element_count,
            "tiny_element_count": self.tiny_element_count,
            "hidden_auth_form": self.hidden_auth_form,
            "external_iframe_count": self.external_iframe_count,
            "meta_refresh_target": self.meta_refresh_target,
            "event_handler_count": self.event_handler_count,
            "suspicious_event_handler_count": self.suspicious_event_handler_count,
            "inline_script_count": self.inline_script_count,
            "external_css_count": self.external_css_count,
            "js_obfuscation_count": self.js_obfuscation_count,
            "js_encoded_string_count": self.js_encoded_string_count,
            "js_decoded_url_count": self.js_decoded_url_count,
            "js_eval_count": self.js_eval_count,
            "js_document_write_count": self.js_document_write_count,
            "js_dynamic_script_count": self.js_dynamic_script_count,
            "js_dynamic_external_script_count": self.js_dynamic_external_script_count,
            "js_redirect_count": self.js_redirect_count,
            "js_external_redirect_count": self.js_external_redirect_count,
            "js_cookie_storage_count": self.js_cookie_storage_count,
            "js_credential_collection": self.js_credential_collection,
            "extracted_urls": list(self.extracted_urls),
            "image_count": self.image_count,
            "external_image_count": self.external_image_count,
            "image_domains": list(self.image_domains),
            "images": [dict(item) for item in self.images],
            "resource_relationships": [dict(item) for item in self.resource_relationships],
            "external_resource_domains": list(self.external_resource_domains),
            "css_hidden_rule_count": self.css_hidden_rule_count,
            "css_offscreen_rule_count": self.css_offscreen_rule_count,
            "css_overlay_rule_count": self.css_overlay_rule_count,
            "visual_analysis": dict(self.visual_analysis),
            "script_sources": list(self.script_sources),
            "stylesheet_sources": list(self.stylesheet_sources),
            "resource_analysis": dict(self.resource_analysis),
        }


class _FetchError(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class _PageParser(HTMLParser):
    """Collect bounded visible text and static page facts without rendering.

    HTML is parsed as text. Inline scripts and styles are collected only as
    bounded text for static inspection; they are never run or written out.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self.text_parts: list[str] = []
        self._title_size = 0
        self._text_size = 0
        self._skip = 0
        self._in_title = False
        self._form: dict[str, Any] | None = None
        self.forms: list[dict[str, Any]] = []
        self.meta_refresh = False
        self.meta_refresh_target = ""
        self.script_count = 0
        self.script_sources: list[str] = []
        self.iframe_count = 0
        self.iframe_sources: list[str] = []
        self.hidden_fields_total = 0
        self.password_field_count = 0
        self.email_field_count = 0
        self.username_field_count = 0
        self.event_handler_count = 0
        self.event_handlers: list[str] = []
        self.inline_scripts: list[str] = []
        self.raw_script_chars = 0
        self.inline_script_count = 0
        self.style_blocks: list[str] = []
        self.raw_style_chars = 0
        self.inline_styles: list[str] = []
        self._raw_stack: list[tuple[str, list[str], bool]] = []
        self._script_had_source: list[bool] = []
        self.elements: list[dict[str, Any]] = []
        self.hidden_fields_total = 0
        self.image_refs: list[tuple[str, str, str | None, str | None]] = []
        self.stylesheet_sources: list[str] = []
        self.attribute_urls: list[str] = []
        self.options: list[str] = []

    def _add_element(self, name: str, values: dict[str, str], flags: StyleFlags) -> int | None:
        if len(self.elements) >= MAX_ELEMENTS:
            return None
        index = len(self.elements)
        aria_hidden = values.get("aria-hidden", "").strip().lower() == "true"
        self.elements.append(
            {
                "tag": name,
                "id": values.get("id", "").strip()[:128],
                "classes": values.get("class", "").lower()[:512],
                "hidden": ("hidden" in values) or (flags.hidden and not flags.accessibility),
                "offscreen": flags.offscreen,
                "tiny": flags.tiny,
                "a11y": flags.accessibility or aria_hidden,
                "kind": "other",
                "form_index": None,
            }
        )
        return index

    def _add_image_ref(
        self, raw: str, source: str, width: str | None = None, height: str | None = None
    ) -> None:
        reference = (raw or "").strip()
        is_embedded = reference[:5].lower() == "data:"
        if is_embedded:
            embedded_count = sum(1 for item in self.image_refs if item[0][:5].lower() == "data:")
            if embedded_count >= MAX_EMBEDDED_IMAGE_REFS:
                return
        value = reference[: MAX_EMBEDDED_REF_CHARS if is_embedded else 1024]
        if value and len(self.image_refs) < MAX_IMAGE_REFS:
            self.image_refs.append((value, source, width, height))

    def _add_attribute_url(self, raw: str) -> None:
        value = (raw or "").strip()[:1024]
        if value and len(self.attribute_urls) < MAX_ATTRIBUTE_URLS:
            self.attribute_urls.append(value)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        name = tag.lower()
        values = {key.lower(): (value or "") for key, value in attrs}
        if name in {"script", "style"}:
            self._skip += 1
            buffer: list[str] = []
            had_source = bool(values.get("src", "").strip())
            if name == "script":
                self.script_count += 1
                source = values.get("src", "").strip()[:MAX_FORM_ACTION_CHARS]
                if source:
                    if len(self.script_sources) < MAX_SCRIPT_SOURCES:
                        self.script_sources.append(source)
                    self._add_attribute_url(source)
                self._script_had_source.append(had_source)
            self._raw_stack.append((name, buffer, had_source))
            return
        for key, value in values.items():
            if key.startswith("on") and len(key) > 2 and value.strip():
                if self.event_handler_count < 500:
                    self.event_handler_count += 1
                if len(self.event_handlers) < MAX_EVENT_HANDLERS:
                    self.event_handlers.append(value.strip()[:400])

        flags = classify_css_declarations(values.get("style", ""))
        if values.get("style") and len(self.inline_styles) < 400:
            self.inline_styles.append(values["style"][:500])
        if name in {"meta", "link", "base", "br", "hr", "wbr"} or (
            name == "input" and values.get("type", "").strip().lower() == "hidden"
        ):
            element_index = None
        else:
            element_index = self._add_element(name, values, flags)

        if name == "title":
            self._in_title = True
            return
        if name == "meta":
            http_equiv = values.get("http-equiv", "").strip().lower()
            content = values.get("content", "")
            if http_equiv == "refresh" and "url=" in content.lower():
                self.meta_refresh = True
                match = re.search(r"url\s*=\s*['\"]?([^'\";]+)", content, re.IGNORECASE)
                if match:
                    target = match.group(1).strip()[:MAX_META_TARGET_CHARS]
                    self.meta_refresh_target = target
                    self._add_attribute_url(target)
            prop = values.get("property", "").strip().lower()
            if prop in {"og:image", "og:image:secure_url"}:
                self._add_image_ref(content, "og")
            return
        if name in {"iframe", "frame"}:
            if self.iframe_count < MAX_IFRAMES:
                self.iframe_count += 1
            source = values.get("src", "").strip()[:MAX_FORM_ACTION_CHARS]
            if source and len(self.iframe_sources) < MAX_IFRAMES:
                self.iframe_sources.append(source)
                self._add_attribute_url(source)
            return
        if name == "form" and self._form is None and len(self.forms) < MAX_FORMS:
            self._form = {
                "action": values.get("action", "").strip()[:MAX_FORM_ACTION_CHARS],
                "method": values.get("method", "get").strip().lower()[:8],
                "has_password": False,
                "hidden_fields": 0,
                "element_hidden": False,
                "password_hidden": False,
            }
            self.forms.append(self._form)
            form_index = len(self.forms) - 1
            if element_index is not None:
                self.elements[element_index]["kind"] = "form"
                self.elements[element_index]["form_index"] = form_index
            self._add_attribute_url(values.get("action", ""))
            return
        if name == "input":
            input_type = values.get("type", "").strip().lower()
            if input_type == "password":
                self.password_field_count += 1
                if self._form is not None:
                    self._form["has_password"] = True
                if element_index is not None:
                    self.elements[element_index]["kind"] = "password"
                    self.elements[element_index]["form_index"] = (
                        len(self.forms) - 1 if self._form is not None else None
                    )
            elif input_type == "email":
                self.email_field_count += 1
            elif input_type in {"text", "search", "tel"}:
                hint = " ".join(
                    values.get(key, "") for key in ("name", "id", "autocomplete", "placeholder")
                ).lower()
                if any(word in hint for word in ("user", "email", "login", "account")) or (
                    "username" in values.get("autocomplete", "").lower()
                ):
                    self.username_field_count += 1
            if (
                input_type == "hidden"
                and self._form is not None
                and self._form["hidden_fields"] < 50
            ):
                self._form["hidden_fields"] += 1
                if self.hidden_fields_total < MAX_HIDDEN_FIELDS:
                    self.hidden_fields_total += 1
            return
        if name == "img":
            source = (
                values.get("src", "").strip()
                or values.get("data-src", "").strip()
                or values.get("data-original", "").strip()
            )
            srcset = values.get("srcset", "").strip()
            if not source and srcset:
                source = srcset.split(",", 1)[0].strip().split(" ", 1)[0]
            self._add_image_ref(source, "img", values.get("width"), values.get("height"))
            return
        if name == "source" and values.get("srcset"):
            first = values["srcset"].split(",", 1)[0].strip().split(" ", 1)[0]
            self._add_image_ref(first, "img", values.get("width"), values.get("height"))
            return
        if name in {"image", "use"}:
            href = values.get("href") or values.get("xlink:href") or ""
            self._add_image_ref(href, "svg", values.get("width"), values.get("height"))
            return
        if name == "link":
            rel = values.get("rel", "").strip().lower().split()
            href = values.get("href", "").strip()[:MAX_FORM_ACTION_CHARS]
            if "stylesheet" in rel and href:
                if len(self.stylesheet_sources) < MAX_SCRIPT_SOURCES:
                    self.stylesheet_sources.append(href)
                self._add_attribute_url(href)
            return
        if name == "a":
            self._add_attribute_url(values.get("href", ""))
            self._append_separator(" ")
            return
        if name == "option":
            return
        if name in BLOCK_TAGS:
            self._append_separator("\n")
        elif name in SEPARATOR_TAGS:
            self._append_separator(" ")

    def handle_endtag(self, tag: str) -> None:
        name = tag.lower()
        if name in {"script", "style"}:
            if self._raw_stack and self._raw_stack[-1][0] == name:
                raw_name, buffer, had_source = self._raw_stack.pop()
                text = "".join(buffer)
                if raw_name == "script":
                    if (
                        self.raw_script_chars < MAX_RAW_SCRIPT_CHARS
                        and len(self.inline_scripts) < MAX_RAW_SCRIPTS
                    ):
                        take = text[: MAX_RAW_SCRIPT_CHARS - self.raw_script_chars]
                        if take.strip():
                            self.inline_scripts.append(take)
                            self.raw_script_chars += len(take)
                    if text.strip() and not had_source:
                        self.inline_script_count += 1
                    if self._script_had_source:
                        self._script_had_source.pop()
                else:
                    if (
                        self.raw_style_chars < MAX_RAW_STYLE_CHARS
                        and len(self.style_blocks) < MAX_RAW_STYLES
                    ):
                        take = text[: MAX_RAW_STYLE_CHARS - self.raw_style_chars]
                        if take.strip():
                            self.style_blocks.append(take)
                            self.raw_style_chars += len(take)
            if self._skip > 0:
                self._skip -= 1
            return
        if name == "title":
            self._in_title = False
            return
        if name == "form":
            self._form = None
            return
        if name in SEPARATOR_TAGS:
            self._append_separator(" ")

    def handle_data(self, data: str) -> None:
        if self._raw_stack:
            raw_name, buffer, _ = self._raw_stack[-1]
            current = sum(len(part) for part in buffer)
            cap = MAX_RAW_SCRIPT_CHARS if raw_name == "script" else MAX_RAW_STYLE_CHARS
            if current < cap:
                buffer.append(data[: cap - current])
            return
        if self._in_title:
            if self._title_size < MAX_TITLE_CHARS:
                take = data[: MAX_TITLE_CHARS - self._title_size]
                self.title_parts.append(take)
                self._title_size += len(take)
            return
        if self._skip:
            return
        self._append_text(data)

    def _append_separator(self, separator: str = " ") -> None:
        """Keep a boundary between elements; _append_text drops blank chunks.

        Block elements get a newline so headings and paragraphs keep their shape.
        Inline links get a space so adjacent words do not run together.
        """
        if self._text_size >= MAX_TEXT_CHARS:
            return
        if not self.text_parts:
            return
        previous = self.text_parts[-1][-1]
        if separator == "\n":
            if previous == "\n":
                return
            if previous == " ":
                self.text_parts[-1] = self.text_parts[-1][:-1]
                if not self.text_parts[-1]:
                    self.text_parts.pop()
        elif previous in {" ", "\n"}:
            return
        self.text_parts.append(separator)
        self._text_size += 1

    def _append_text(self, data: str) -> None:
        if self._text_size >= MAX_TEXT_CHARS:
            return
        chunk = " ".join(data.split())
        if not chunk:
            self._append_separator(" ")
            return
        if data[:1].isspace():
            self._append_separator(" ")
        room = MAX_TEXT_CHARS - self._text_size
        if room <= 0:
            return
        take = chunk[:room]
        self.text_parts.append(take)
        self._text_size += len(take)
        if data[-1:].isspace():
            self._append_separator(" ")

    def title(self) -> str:
        return " ".join("".join(self.title_parts).split())[:MAX_TITLE_CHARS]

    def text(self) -> str:
        lines = [" ".join(line.split()) for line in "".join(self.text_parts).splitlines()]
        return "\n".join(line for line in lines if line)[:MAX_TEXT_CHARS]


def _rendered_content_gap(html: str, parser: _PageParser) -> tuple[bool, str]:
    """Flag likely browser-built content that static parsing could not observe.

    Heuristic only: it warns when raw HTML has a known app shell or several
    scripts but almost no visible text or form/image evidence. It never scores.
    """
    text_size = len(parser.text().strip())
    framework_shell = bool(
        re.search(
            r"(?:id|class)\s*=\s*['\"][^'\"]*(?:root|app|__next|__nuxt|svelte)[^'\"]*['\"]"
            r"|data-reactroot\b|ng-version\s*=",
            html[:120000],
            re.IGNORECASE,
        )
    )
    script_heavy = parser.script_count >= 2
    no_static_content = (
        text_size <= 80 and not parser.forms and not parser.image_refs and not parser.iframe_sources
    )
    if no_static_content and (framework_shell or script_heavy):
        if framework_shell:
            return True, "The page contains an application shell but little visible HTML content."
        return True, "The page contains several scripts but little visible HTML content."
    return False, ""


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """Plain HTTP to one pre-validated address."""

    def __init__(self, host: str, address: str, port: int, timeout: float) -> None:
        super().__init__(host, port=port, timeout=timeout)
        self._address = address

    def connect(self) -> None:
        family = socket.AF_INET6 if ":" in self._address else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            if family == socket.AF_INET6:
                sock.connect((self._address, self.port, 0, 0))
            else:
                sock.connect((self._address, self.port))
            self.sock = sock
        except BaseException:
            with contextlib.suppress(OSError):
                sock.close()
            raise


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS to one pre-validated address, with SNI and certificate checks."""

    def __init__(
        self, host: str, address: str, port: int, timeout: float, context: ssl.SSLContext
    ) -> None:
        super().__init__(host, port=port, timeout=timeout, context=context)
        self._address = address
        self.peer_certificate: dict[str, Any] | None = None

    def connect(self) -> None:
        family = socket.AF_INET6 if ":" in self._address else socket.AF_INET
        raw = socket.socket(family, socket.SOCK_STREAM)
        tls: Any = None
        try:
            raw.settimeout(self.timeout)
            if family == socket.AF_INET6:
                raw.connect((self._address, self.port, 0, 0))
            else:
                raw.connect((self._address, self.port))
            tls = self._context.wrap_socket(raw, server_hostname=self.host)
            raw = None  # type: ignore[assignment]
            self.sock = tls
            with contextlib.suppress(Exception):
                self.peer_certificate = tls.getpeercert()
        except BaseException:
            failing = tls if tls is not None else raw
            if failing is not None:
                with contextlib.suppress(OSError):
                    failing.close()
            raise


def _address_for(target: WebsiteTarget, settings: Settings) -> tuple[int, str]:
    if target.is_ip_literal:
        try:
            address = ipaddress.ip_address(target.host)
        except ValueError:
            raise _FetchError("invalid_url") from None
        if _is_unsafe_address(address):
            raise _FetchError("blocked_private_address")
        return (socket.AF_INET6 if address.version == 6 else socket.AF_INET, str(address))
    try:
        family, address = _validate_dns(target.host, settings)
    except IntelligenceUnavailableError as exc:
        if exc.reason in {"unsafe_dns_answer", "invalid_indicator"}:
            raise _FetchError("blocked_private_address") from None
        if exc.reason == "provider_timeout":
            raise _FetchError("timeout") from None
        raise _FetchError("dns_resolution_failed") from None
    return int(family), str(address)


def _redirect_target(current_url: str, location: str) -> str:
    """Resolve one redirect target and refuse anything that is not http(s)."""
    try:
        joined = urljoin(current_url, location)
        normalize_website_url(joined)
    except (ValueError, InvalidWebsiteUrlError):
        raise _FetchError("invalid_redirect") from None
    return joined


def _charset_from_content_type(value: str) -> str | None:
    for part in value.split(";")[1:]:
        name, _, setting = part.strip().partition("=")
        if name.lower() == "charset" and setting.strip():
            return setting.strip().strip('"').lower()
    return None


def _decode_html(raw: bytes, header: str) -> str:
    charset = _charset_from_content_type(header) or "utf-8"
    try:
        return raw.decode(charset, errors="replace")
    except LookupError:
        return raw.decode("utf-8", errors="replace")


def _certificate_hostnames(certificate: dict[str, Any]) -> list[str]:
    """Collect bounded DNS names from a verified peer certificate."""
    names: list[str] = []
    san = certificate.get("subjectAltName")
    if isinstance(san, (list, tuple)):
        for item in san:
            if (
                isinstance(item, tuple)
                and len(item) == 2
                and item[0] == "DNS"
                and isinstance(item[1], str)
                and item[1].strip()
            ):
                names.append(item[1].strip().lower().rstrip(".")[:253])
    subject = certificate.get("subject")
    if isinstance(subject, (list, tuple)):
        for rdn in subject:
            if not isinstance(rdn, (list, tuple)):
                continue
            for pair in rdn:
                if (
                    isinstance(pair, tuple)
                    and len(pair) == 2
                    and pair[0] == "commonName"
                    and isinstance(pair[1], str)
                    and pair[1].strip()
                ):
                    names.append(pair[1].strip().lower().rstrip(".")[:253])
    return names


def _certificate_issuer(certificate: dict[str, Any]) -> str:
    issuer = certificate.get("issuer")
    if not isinstance(issuer, (list, tuple)):
        return ""
    for key in ("organizationName", "commonName"):
        for rdn in issuer:
            if not isinstance(rdn, (list, tuple)):
                continue
            for pair in rdn:
                if (
                    isinstance(pair, tuple)
                    and len(pair) == 2
                    and pair[0] == key
                    and isinstance(pair[1], str)
                    and pair[1].strip()
                ):
                    return pair[1].strip()[:128]
    return ""


def _hostname_matches(host: str, names: list[str]) -> bool:
    target = host.strip().lower().rstrip(".")
    for name in names:
        if name == target:
            return True
        if name.startswith("*."):
            suffix = name[1:]
            if target.endswith(suffix) and target.count(".") == name.count("."):
                return True
    return False


def _tls_details_from_certificate(
    certificate: dict[str, Any], host: str, now_timestamp: float
) -> dict[str, Any]:
    """Extract bounded certificate facts after TLS verification already passed."""
    names = _certificate_hostnames(certificate)
    age_days: int | None = None
    not_before = certificate.get("notBefore")
    if isinstance(not_before, str) and not_before.strip():
        with contextlib.suppress(ValueError, OverflowError):
            issued = ssl.cert_time_to_seconds(not_before)
            age_days = max(0, int((now_timestamp - issued) // 86400))
    return {
        "tls_issuer": _certificate_issuer(certificate),
        "tls_cert_age_days": age_days,
        "tls_hostname_mismatch": not _hostname_matches(host, names),
    }


def _external_script_count(sources: list[str], final_url: str) -> int:
    try:
        page = normalize_website_url(final_url)
    except InvalidWebsiteUrlError:
        return 0
    page_domain = page.host if page.is_ip_literal else registrable_domain(page.host)
    total = 0
    for source in sources:
        try:
            resolved = normalize_website_url(urljoin(final_url, source))
        except InvalidWebsiteUrlError:
            continue
        if resolved.is_ip_literal:
            source_domain = resolved.host
        else:
            source_domain = registrable_domain(resolved.host)
        if source_domain and page_domain and source_domain != page_domain:
            total += 1
    return min(total, MAX_SCRIPT_SOURCES)


def _domain_for_url(url: str) -> str:
    try:
        target = normalize_website_url(url)
    except (ValueError, InvalidWebsiteUrlError):
        return ""
    return target.host if target.is_ip_literal else registrable_domain(target.host)


def _resolve_reference(raw: str, base_url: str) -> str | None:
    """Resolve one resource reference and return its normalized URL, or None."""
    value = (raw or "").strip()[:2048]
    if not value or value.startswith(("#", "?", "data:", "javascript:", "mailto:", "tel:")):
        return None
    try:
        return normalize_website_url(urljoin(base_url, value)).url
    except (ValueError, InvalidWebsiteUrlError):
        return None


def _static_page_facts(parser: _PageParser, final_url: str, page_domain: str) -> dict[str, Any]:
    """Build bounded static-analysis facts from the parsed page and its CSS/JS."""
    css_facts: CssFacts = analyze_css(parser.style_blocks, parser.inline_styles)
    hidden_classes = css_facts.hidden_classes
    hidden_ids = css_facts.hidden_ids
    hidden_tags = css_facts.hidden_tags
    offscreen_classes = css_facts.offscreen_classes
    offscreen_ids = css_facts.offscreen_ids
    offscreen_tags = css_facts.offscreen_tags

    hidden_count = 0
    offscreen_count = 0
    tiny_count = 0
    hidden_standalone_password = False
    for element in parser.elements:
        if element.get("a11y"):
            continue
        tag = str(element.get("tag") or "")
        classes = {part.lower() for part in str(element.get("classes") or "").split() if part}
        css_hidden = bool(
            (element.get("id") and str(element["id"]).lower() in hidden_ids)
            or (classes & hidden_classes)
            or (tag in hidden_tags)
        )
        hidden = bool(element.get("hidden")) or css_hidden
        element_id = str(element.get("id") or "").lower()
        css_offscreen = bool(
            (element_id and element_id in offscreen_ids)
            or bool(classes & offscreen_classes)
            or (tag in offscreen_tags)
        )
        offscreen = bool(element.get("offscreen")) or css_offscreen
        tiny = bool(element.get("tiny"))
        if hidden:
            hidden_count += 1
        if offscreen:
            offscreen_count += 1
        if tiny:
            tiny_count += 1
        form_index = element.get("form_index")
        kind = element.get("kind")
        if hidden and form_index is not None:
            form = parser.forms[form_index]
            if kind == "form":
                form["element_hidden"] = True
            elif kind == "password":
                form["password_hidden"] = True
                hidden_standalone_password = True
        elif hidden and kind == "password":
            hidden_standalone_password = True

    hidden_auth_form = hidden_standalone_password or any(
        form.get("has_password") and (form.get("element_hidden") or form.get("password_hidden"))
        for form in parser.forms
    )

    script_facts = analyze_javascript(parser.inline_scripts, parser.event_handlers, final_url)

    images: list[dict[str, Any]] = []
    embedded_payloads: list[bytes | None] = []
    seen_images: set[tuple[object, ...]] = set()
    image_refs: list[tuple[str, str, str | None, str | None]] = [*parser.image_refs]
    for raw in css_facts.background_refs:
        image_refs.append((raw, "css", None, None))
    external_images = 0
    image_domains: list[str] = []
    for raw, source, width, height in image_refs:
        record = image_metadata(raw, final_url, source=source, width=width, height=height)
        if record is None:
            continue
        key = (
            record.get("url"),
            record.get("embedded"),
            record.get("mime_type"),
            record.get("width"),
            record.get("height"),
        )
        if record.get("embedded"):
            # Embedded images have no URL. Include the raw data digest so two
            # different data-URI images with equal declared dimensions both stay.
            key = (*key, hashlib.sha256(raw.encode("utf-8", "ignore")).hexdigest())
        if key in seen_images:
            continue
        seen_images.add(key)
        domain = str(record.get("domain") or "")
        if not record.get("embedded") and domain and page_domain and domain != page_domain:
            external_images += 1
        if domain and domain not in image_domains:
            image_domains.append(domain)
        if len(images) < MAX_IMAGE_RECORDS:
            images.append(record)
            embedded_payloads.append(decode_embedded_image(raw) if record.get("embedded") else None)

    relationships: list[dict[str, Any]] = []
    seen_relationships: set[tuple[str, str, bool]] = set()
    external_domains: list[str] = []
    external_iframes = 0
    external_css = 0

    def add_relationship(kind: str, raw: str) -> None:
        nonlocal external_iframes, external_css
        resolved = _resolve_reference(raw, final_url)
        if resolved is None:
            return
        domain = _domain_for_url(resolved)
        if not domain:
            return
        external = bool(page_domain and domain != page_domain)
        if kind == "iframe" and external:
            external_iframes += 1
        if kind == "stylesheet" and external:
            external_css += 1
        key = (kind, domain, external)
        if key in seen_relationships or len(relationships) >= MAX_RELATIONSHIPS:
            return
        seen_relationships.add(key)
        relationships.append({"kind": kind, "domain": domain, "external": external})
        if (
            kind in {"script", "stylesheet", "iframe", "image"}
            and external
            and domain not in external_domains
        ):
            external_domains.append(domain)

    for raw in parser.script_sources:
        add_relationship("script", raw)
    for raw in parser.stylesheet_sources:
        add_relationship("stylesheet", raw)
    for raw in parser.iframe_sources:
        add_relationship("iframe", raw)
    for form in parser.forms:
        action = str(form.get("action") or "")
        if action:
            add_relationship("form", action)
    if parser.meta_refresh_target:
        add_relationship("redirect", parser.meta_refresh_target)
    for record in images:
        url = str(record.get("url") or "")
        if url:
            add_relationship("image", url)

    extracted: list[str] = []
    seen_extracted: set[str] = set()
    for url in script_facts.extracted_urls:
        if url not in seen_extracted:
            seen_extracted.add(url)
            extracted.append(url)
    resource_candidates = [
        *parser.attribute_urls,
        *[raw for raw, _, _, _ in parser.image_refs],
        *css_facts.background_refs,
    ]
    for raw in resource_candidates:
        normalized = normalize_extracted_url(raw, final_url, allow_relative=True)
        if normalized and normalized not in seen_extracted:
            seen_extracted.add(normalized)
            extracted.append(normalized)
            if len(extracted) >= 30:
                break
    extracted = extracted[:30]

    actions = tuple(
        form["action"] for form in parser.forms if form.get("action") and len(form["action"]) > 0
    )
    return {
        "form_actions": actions[:MAX_FORM_ACTIONS],
        "script_form_destinations": script_facts.form_destination_urls[:MAX_FORM_ACTIONS],
        "script_submit_urls": script_facts.submit_urls[:MAX_FORM_ACTIONS],
        "password_field_count": parser.password_field_count,
        "email_field_count": parser.email_field_count,
        "username_field_count": parser.username_field_count,
        "hidden_element_count": hidden_count,
        "offscreen_element_count": offscreen_count,
        "tiny_element_count": tiny_count,
        "hidden_auth_form": hidden_auth_form,
        "external_iframe_count": external_iframes,
        "meta_refresh_target": parser.meta_refresh_target,
        "event_handler_count": parser.event_handler_count,
        "suspicious_event_handler_count": script_facts.suspicious_event_handlers,
        "inline_script_count": parser.inline_script_count,
        "external_css_count": external_css,
        "js_obfuscation_count": script_facts.obfuscation_indicators,
        "js_encoded_string_count": script_facts.encoded_string_count,
        "js_decoded_url_count": script_facts.decoded_url_count,
        "js_eval_count": script_facts.eval_count,
        "js_document_write_count": script_facts.document_write_count,
        "js_dynamic_script_count": script_facts.dynamic_script_count,
        "js_dynamic_external_script_count": script_facts.dynamic_external_script_count,
        "js_redirect_count": script_facts.redirect_count,
        "js_external_redirect_count": script_facts.external_redirect_count,
        "js_cookie_storage_count": script_facts.cookie_storage_count,
        "js_credential_collection": script_facts.credential_collection,
        "extracted_urls": tuple(extracted),
        "image_count": len(parser.image_refs) + len(css_facts.background_refs),
        "external_image_count": external_images,
        "image_domains": tuple(image_domains[:20]),
        "images": tuple(images),
        "embedded_payloads": tuple(embedded_payloads),
        "resource_relationships": tuple(relationships),
        "external_resource_domains": tuple(external_domains[:20]),
        "css_hidden_rule_count": css_facts.hidden_rule_count,
        "css_offscreen_rule_count": css_facts.offscreen_rule_count,
        "css_overlay_rule_count": css_facts.overlay_rule_count,
    }


def _page_from_html(
    html: str,
    final_url: str,
    status: int,
    content_type: str,
    *,
    redirect_count: int = 0,
    tls: dict[str, Any] | None = None,
) -> PageEvidence:
    parser = _PageParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        return PageEvidence(
            fetched=False,
            final_url=final_url,
            status_code=status,
            content_type=content_type,
            error="invalid_response",
        )
    page_domain = _domain_for_url(final_url)
    static = _static_page_facts(parser, final_url, page_domain)
    rendered_gap, rendered_gap_reason = _rendered_content_gap(html, parser)
    tls_facts = tls or {}
    return PageEvidence(
        fetched=True,
        final_url=final_url,
        status_code=status,
        content_type=content_type,
        title=parser.title(),
        text_excerpt=parser.text(),
        form_count=len(parser.forms),
        has_password_field=any(form["has_password"] for form in parser.forms),
        meta_refresh=parser.meta_refresh,
        script_count=parser.script_count,
        redirect_count=redirect_count,
        hidden_field_count=parser.hidden_fields_total,
        has_password_get_form=any(
            form["has_password"] and form.get("method") == "get" for form in parser.forms
        ),
        external_script_count=_external_script_count(parser.script_sources, final_url),
        iframe_count=parser.iframe_count,
        tls_issuer=str(tls_facts.get("tls_issuer") or ""),
        tls_cert_age_days=tls_facts.get("tls_cert_age_days"),
        tls_hostname_mismatch=bool(tls_facts.get("tls_hostname_mismatch")),
        rendered_content_gap=rendered_gap,
        rendered_content_gap_reason=rendered_gap_reason,
        script_sources=tuple(parser.script_sources[:MAX_SCRIPT_SOURCES]),
        stylesheet_sources=tuple(parser.stylesheet_sources[:MAX_SCRIPT_SOURCES]),
        **static,
    )


def fetch_website_page(target: WebsiteTarget, settings: Settings) -> PageEvidence:
    """Fetch one HTML page with hard limits. Never raises to the caller."""
    if not getattr(settings, "website_fetch_enabled", True):
        return PageEvidence(fetched=False, error="disabled")

    deadline = time.monotonic() + settings.website_fetch_timeout_seconds
    current_url = target.url
    current_target = target
    redirect_count = 0
    try:
        for hop in range(MAX_REDIRECTS + 1):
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
                        "Accept": "text/html,application/xhtml+xml",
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
                raw_content_type = response.getheader("Content-Type") or ""
                content_type = raw_content_type.split(";", 1)[0].strip().lower()

                if status in REDIRECT_STATUSES:
                    location = response.getheader("Location")
                    if not location:
                        return PageEvidence(
                            fetched=False,
                            final_url=current_url,
                            status_code=status,
                            content_type=content_type or None,
                            error="invalid_redirect",
                        )
                    if hop >= MAX_REDIRECTS:
                        raise _FetchError("redirect_limit")
                    next_url = _redirect_target(current_url, location)
                    current_url = next_url
                    current_target = normalize_website_url(next_url)
                    redirect_count += 1
                    continue
                if status != 200:
                    return PageEvidence(
                        fetched=False,
                        final_url=current_url,
                        status_code=status,
                        content_type=content_type or None,
                        error="http_status",
                    )
                if content_type not in HTML_TYPES:
                    return PageEvidence(
                        fetched=False,
                        final_url=current_url,
                        status_code=status,
                        content_type=content_type or None,
                        error="not_html",
                    )

                chunks: list[bytes] = []
                total = 0
                maximum = settings.website_fetch_max_bytes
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
                html = _decode_html(b"".join(chunks), raw_content_type)
                tls_facts: dict[str, Any] = {}
                if current_target.scheme == "https":
                    certificate = getattr(connection, "peer_certificate", None)
                    if isinstance(certificate, dict):
                        tls_facts = _tls_details_from_certificate(
                            certificate, current_target.host, time.time()
                        )
                return _page_from_html(
                    html,
                    current_url,
                    status,
                    content_type,
                    redirect_count=redirect_count,
                    tls=tls_facts,
                )
            finally:
                with contextlib.suppress(Exception):
                    connection.close()
        raise _FetchError("redirect_limit")
    except _FetchError as exc:
        return PageEvidence(fetched=False, final_url=current_url, error=exc.code)
    except TimeoutError:
        return PageEvidence(fetched=False, final_url=current_url, error="timeout")
    except ssl.SSLError:
        return PageEvidence(fetched=False, final_url=current_url, error="tls_failed")
    except (OSError, http.client.HTTPException):
        return PageEvidence(fetched=False, final_url=current_url, error="connection_failed")
    except Exception:
        return PageEvidence(fetched=False, final_url=current_url, error="provider_error")


__all__ = ["MAX_REDIRECTS", "PageEvidence", "fetch_website_page"]
