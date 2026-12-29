"""Deterministic phishing signals for Milestone 2.3.5.

Every function here is pure over the parsed record and attachment metadata.
No function fetches URLs, resolves DNS, opens sockets, renders HTML, executes
attachments, writes files, calls a model, or interprets sender-controlled
authentication headers.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from email.utils import parseaddr
from html.parser import HTMLParser
from typing import Any
from urllib.parse import unquote, urlsplit

from app.services.analysis.score import SIGNAL_WEIGHTS

SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
SEVERITY_LOW = "low"
SEVERITY_NONE = "none"

# Deliberately small, fixed v1 heuristic lists. They are never downloaded or
# dynamically updated.
BRAND_DOMAINS: frozenset[str] = frozenset(
    {
        "microsoft.com",
        "google.com",
        "apple.com",
        "amazon.com",
        "paypal.com",
        "netflix.com",
    }
)
FREE_MAIL_DOMAINS: frozenset[str] = frozenset(
    {
        "gmail.com",
        "googlemail.com",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "yahoo.com",
        "icloud.com",
        "proton.me",
        "protonmail.com",
        "aol.com",
    }
)
SUSPICIOUS_TLDS: frozenset[str] = frozenset({"top", "xyz", "click", "work", "country", "gq", "tk"})

ZIP_EXTENSIONS: frozenset[str] = frozenset({".zip"})
RAR_EXTENSIONS: frozenset[str] = frozenset({".rar"})
ZIP_MIME_TYPES: frozenset[str] = frozenset(
    {
        "application/zip",
        "application/x-zip-compressed",
        "application/zip-compressed",
        "application/x-zip",
    }
)
RAR_MIME_TYPES: frozenset[str] = frozenset(
    {
        "application/vnd.rar",
        "application/x-rar-compressed",
        "application/rar",
        "application/x-rar",
    }
)

AUTH_UNVERIFIABLE_TARGET = "auth:spf_dkim_dmarc"
AUTH_UNVERIFIABLE_REASON = (
    "Uploaded Authentication-Results headers are sender-controlled/untrusted; "
    "PHISHGUARD has no trusted receiving infrastructure, so no SPF, DKIM or "
    "DMARC outcome can be established. This is not an authentication verdict."
)

# Tier 1 heuristic lists. Fixed like the rest of this module: never downloaded,
# never dynamically updated. ponytail: the registrable-domain suffix list below
# is a heuristic, not a public-suffix-list parser. A two-label mistake only
# costs one brand-comparison signal, not a verdict.
BRAND_TOKENS: frozenset[str] = frozenset(domain.split(".", 1)[0] for domain in BRAND_DOMAINS)
BRAND_DOMAIN_BY_TOKEN: dict[str, str] = {
    domain.split(".", 1)[0]: domain for domain in BRAND_DOMAINS
}

SHORTENER_HOSTS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "t.co",
        "tinyurl.com",
        "goo.gl",
        "ow.ly",
        "is.gd",
        "buff.ly",
        "cutt.ly",
        "rb.gy",
        "shorturl.at",
        "rebrand.ly",
        "tiny.cc",
        "lnkd.in",
    }
)

CREDENTIAL_PATH_KEYWORDS: frozenset[str] = frozenset(
    {
        "signin",
        "sign-in",
        "login",
        "log-in",
        "verify",
        "verification",
        "account",
        "secure",
        "security",
        "update",
        "password",
        "credential",
        "auth",
        "authenticate",
    }
)

MACRO_EXTENSIONS: frozenset[str] = frozenset({"docm", "xlsm", "pptm", "dotm", "xlam", "potm"})
EXECUTABLE_EXTENSIONS: frozenset[str] = frozenset(
    {
        "exe",
        "scr",
        "com",
        "pif",
        "bat",
        "cmd",
        "js",
        "jse",
        "vbs",
        "vbe",
        "wsf",
        "wsh",
        "msi",
        "hta",
        "lnk",
        "iso",
        "img",
        "jar",
        "ps1",
        "reg",
        "cpl",
    }
)
# Engine consensus is correlated, not independent, and one to three flags are
# routinely adware/PUA noise on legitimate files. Five is the lowest count that
# is worth scoring as evidence rather than research curiosity.
VT_DETECTION_THRESHOLD = 5

DECOY_EXTENSIONS: frozenset[str] = frozenset(
    {
        "pdf",
        "doc",
        "docx",
        "xls",
        "xlsx",
        "ppt",
        "pptx",
        "txt",
        "rtf",
        "jpg",
        "jpeg",
        "png",
        "gif",
        "html",
        "htm",
        "csv",
        "zip",
    }
)

LIST_MARKER_HEADERS: frozenset[str] = frozenset(
    {"list-unsubscribe", "list-unsubscribe-post", "list-id"}
)

_MULTI_PART_SUFFIXES: frozenset[str] = frozenset(
    {
        "co.uk",
        "org.uk",
        "gov.uk",
        "ac.uk",
        "com.au",
        "net.au",
        "com.my",
        "co.id",
        "com.sg",
        "com.hk",
        "co.jp",
        "co.za",
        "com.br",
        "com.mx",
        "com.tr",
        "co.in",
    }
)


def registrable_domain(host: str | None) -> str:
    """Best-effort registrable domain: last two labels, or three for known
    multi-part suffixes. ponytail: heuristic, not a public-suffix-list parser;
    an exotic suffix only costs a brand comparison, never a verdict."""
    normalized = normalize_domain(host)
    if normalized.count(".") < 1:
        return normalized
    labels = normalized.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_PART_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _brand_claims(text: str | None) -> set[str]:
    """Brand tokens a piece of text claims. Word-bounded, never substring."""
    if not text:
        return set()
    lowered = text.lower()
    claims: set[str] = set()
    for token in BRAND_TOKENS:
        if re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", lowered):
            claims.add(token)
    return claims


def _host_of(url: str) -> str:
    try:
        hostname = urlsplit(url).hostname
    except ValueError:
        return ""
    return normalize_domain(hostname)


class _AnchorCollector(HTMLParser):
    """Collect (visible text, href) pairs from <a> tags. Bounded, no rendering."""

    MAX_ANCHORS = 200

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.pairs: list[tuple[str, str]] = []
        self._href: str | None = None
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() != "a" or len(self.pairs) >= self.MAX_ANCHORS:
            return
        href = ""
        for name, value in attrs:
            if name.lower() == "href" and value:
                href = value.strip()
                break
        self._href = href
        self._parts = []

    def handle_data(self, data: str) -> None:
        if self._href is not None:
            self._parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() != "a" or self._href is None:
            return
        text = " ".join("".join(self._parts).split())
        if self._href:
            self.pairs.append((text, self._href))
        self._href = None
        self._parts = []


def _anchors(html: str | None) -> list[tuple[str, str]]:
    if not isinstance(html, str) or not html:
        return []
    collector = _AnchorCollector()
    try:
        collector.feed(html)
        collector.close()
    except Exception:
        return []
    return collector.pairs


def _path_keywords(url: str) -> bool:
    """Credential-shaped words in the URL path. Bounded work, no network."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if parts.scheme.lower() not in {"http", "https"}:
        return False
    path = parts.path.lower()
    segments = {segment for segment in re.split(r"[/_\-]", path) if segment}
    return bool(CREDENTIAL_PATH_KEYWORDS & segments)


def _filename_extensions(filename: str | None) -> list[str]:
    name = (filename or "").strip().lower()
    if not name or "." not in name:
        return []
    return name.split(".")[-2:]


# The human-facing group per signal id, shown as a chip filter on the Detection
# Findings card. A signal id missing from this table falls back to
# DEFAULT_CATEGORY at read time; the invariant test
# test_signal_category_covers_every_weighted_signal fails in review when a new
# SIGNAL_WEIGHTS id has not been filed here yet.
SIGNAL_CATEGORY: dict[str, str] = {
    "reply_to_mismatch": "sender",
    "lookalike_sender_domain": "sender",
    "free_mail_sender": "sender",
    "display_name_brand_mismatch": "sender",
    "auth_results_unverifiable": "authentication",
    "dmarc_fail": "authentication",
    "spf_fail": "authentication",
    "dkim_fail": "authentication",
    "auth_results_verified": "authentication",
    "link_host_count": "url",
    "url_credential_scheme": "url",
    "url_credential_path": "url",
    "url_ip_literal": "url",
    "url_shortener": "url",
    "url_reputation_hit": "url",
    "vt_url_reputation_hit": "url",
    "punycode_host": "url",
    "suspicious_tld": "url",
    "deceptive_domain_keyword": "url",
    "anchor_text_brand_mismatch": "url",
    # Website-scanner ids. Shared with the email table so Signal.category works
    # for both scanners without a second dataclass.
    "userinfo_in_url": "url",
    "lookalike_domain": "url",
    "many_subdomains": "url",
    "unusual_port": "url",
    "http_scheme": "url",
    "long_url": "url",
    "lookalike_mixed_script": "url",
    "url_encoded_trick": "url",
    "url_open_redirect_parameter": "url",
    "url_suspicious_download": "url",
    "page_login_form": "page",
    "page_external_form_action": "page",
    "page_meta_refresh": "page",
    "page_brand_claim_mismatch": "page",
    "page_hidden_form_fields": "page",
    "page_password_form_get": "page",
    "page_many_external_scripts_frames": "page",
    "page_redirect_cross_domain": "page",
    "page_redirect_to_ip": "page",
    "page_redirect_shortener": "page",
    "page_hidden_login_form": "page",
    "page_external_iframe": "page",
    "page_suspicious_event_handler": "page",
    "page_script_obfuscation": "page",
    "page_script_dynamic_loading": "page",
    "page_script_redirect": "page",
    "page_script_credential_collection": "page",
    "page_embedded_suspicious_url": "page",
    "page_brand_external_resources": "page",
    "page_css_deceptive_content": "page",
    "image_brand_impersonation": "image",
    "image_credential_request": "image",
    "image_payment_request": "image",
    "image_security_alert": "image",
    "image_suspicious_instruction": "image",
    "tls_cert_new": "page",
    "tls_hostname_mismatch": "page",
    "domain_nxdomain": "domain",
    "domain_no_mail_records": "domain",
    "free_hosting_platform": "domain",
    "random_domain_label": "domain",
    "corroborated_website_risk": "domain",
    "attachment_type_mismatch": "attachment",
    "archive_attachment": "attachment",
    "attachment_risky_extension": "attachment",
    "attachment_hash_reputation_hit": "attachment",
    "html_form_count": "content",
    "missing_date": "content",
    "newly_registered_domain": "domain",
    "recently_registered_domain": "domain",
    "benign_list_unsubscribe": "benign",
    "benign_domain_whitelisted": "benign",
}

DEFAULT_CATEGORY = "other"


@dataclass(frozen=True, slots=True)
class Signal:
    """One deterministic signal observation.

    ``reason`` is mandatory and non-empty. An unevaluated signal must carry a
    zero contribution, so it can never affect the score.
    """

    id: str
    severity: str
    contribution: int
    reason: str
    evaluated: bool

    def __post_init__(self) -> None:
        if not self.reason or not self.reason.strip():
            raise ValueError("a signal reason is mandatory")
        if not self.evaluated and self.contribution != 0:
            raise ValueError("an unevaluated signal must contribute zero")

    @property
    def category(self) -> str:
        """The human-facing group this rule belongs to.

        Category is a function of the id, not a constructor argument: the id
        already uniquely identifies the rule, and a second argument that must
        stay in sync with it is a future bug. An unfiled id falls back to
        ``other`` instead of raising, so a new rule can ship before its
        category is filed (the invariant test then fails in review).
        """
        return SIGNAL_CATEGORY.get(self.id, DEFAULT_CATEGORY)

    def as_dict(self) -> dict[str, object]:
        return {
            "id": self.id,
            "severity": self.severity,
            "contribution": self.contribution,
            "reason": self.reason,
            "evaluated": self.evaluated,
            "category": self.category,
        }


def _get(value: Any, name: str, default: Any = None) -> Any:
    return getattr(value, name, default)


def normalize_domain(value: str | None) -> str:
    """Normalize a hostname consistently: lowercase, trim, dot and IDNA."""
    if not value:
        return ""
    host = value.strip().lower()
    if host.endswith("."):
        host = host[:-1]
    if not host:
        return ""
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def domain_from_address(value: str | None) -> str:
    """Extract and normalize the domain from an address string."""
    if not value:
        return ""
    _, address = parseaddr(value)
    if "@" not in address:
        return ""
    return normalize_domain(address.rsplit("@", 1)[1])


def _link_hosts(parsed: Any) -> list[str]:
    hosts: list[str] = []
    for link in _get(parsed, "links", []) or []:
        host = normalize_domain(link.get("host") if isinstance(link, dict) else _get(link, "host"))
        if host:
            hosts.append(host)
    return hosts


def _link_urls(parsed: Any) -> list[str]:
    urls: list[str] = []
    for link in _get(parsed, "links", []) or []:
        url = link.get("url") if isinstance(link, dict) else _get(link, "url")
        if isinstance(url, str) and url:
            urls.append(url)
    return urls


def _levenshtein_distance(left: str, right: str) -> int:
    """Compute Levenshtein distance with a bounded dynamic-programming table."""
    previous = list(range(len(right) + 1))
    for i, left_char in enumerate(left, start=1):
        current = [i] + [0] * len(right)
        for j, right_char in enumerate(right, start=1):
            current[j] = min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + (left_char != right_char),
            )
        previous = current
    return previous[-1]


def _normalized_content_type(value: str | None) -> str:
    if not value:
        return ""
    return value.split(";", 1)[0].strip().lower()


def reply_to_mismatch_signal(parsed: Any, attachments: Any = None) -> Signal | None:
    from_domain = domain_from_address(_get(parsed, "from_address"))
    reply_domains = {
        domain_from_address(address) for address in (_get(parsed, "reply_to_addresses", []) or [])
    }
    reply_domains.discard("")
    if not from_domain or not reply_domains:
        return None
    if all(domain == from_domain for domain in reply_domains):
        return None
    return Signal(
        id="reply_to_mismatch",
        severity=SEVERITY_MEDIUM,
        contribution=SIGNAL_WEIGHTS["reply_to_mismatch"],
        reason=(
            "Reply-To uses a different domain from the sender-claimed From address. "
            "Both values are sender-claimed, so this shows an inconsistency in what "
            "the message claims, not proof of spoofing."
        ),
        evaluated=True,
    )


def lookalike_sender_domain_signal(parsed: Any, attachments: Any = None) -> Signal | None:
    claimed = domain_from_address(_get(parsed, "from_address"))
    if not claimed or claimed in BRAND_DOMAINS:
        return None
    if not any(_levenshtein_distance(claimed, brand) == 1 for brand in BRAND_DOMAINS):
        return None
    return Signal(
        id="lookalike_sender_domain",
        severity=SEVERITY_LOW,
        contribution=SIGNAL_WEIGHTS["lookalike_sender_domain"],
        reason=(
            "The sender-claimed From domain is one character edit away from a listed "
            "brand domain. The value is sender-claimed, so this is a lure indicator, "
            "not proof of impersonation."
        ),
        evaluated=True,
    )


def auth_results_unverifiable_signal(parsed: Any = None, attachments: Any = None) -> Signal:
    """Always emit an unevaluated authentication signal.

    Used for every message that does not carry *verified* authentication
    evidence. An uploaded header is never parsed or interpreted: its presence or
    absence proves nothing because the uploader controls it.
    """
    return Signal(
        id="auth_results_unverifiable",
        severity=SEVERITY_NONE,
        contribution=SIGNAL_WEIGHTS["auth_results_unverifiable"],
        reason=AUTH_UNVERIFIABLE_REASON,
        evaluated=False,
    )


# ---------------------------------------------------------------------------
# Verified authentication results (mailbox ingestion only).
#
# These run only when the evidence row came from the configured mailbox AND the
# topmost Authentication-Results header matched a configured, validated
# receiving provider (see app/services/mailbox/trusted.py). Anything else keeps
# the unevaluated signal above, so an uploaded header can never award or remove
# points.
# ---------------------------------------------------------------------------

#: Combined ceiling for all three authentication failures. A message can fail
#: SPF, DKIM and DMARC at once - they are correlated observations of one delivery
#: - so the total is capped instead of stacked to 35.
AUTH_FAILURE_CAP = 30


def _verified_auth(auth: Any) -> Any:
    """Return a :class:`TrustedAuth`-shaped object, or None when not verified."""
    if auth is None or not getattr(auth, "verified", False):
        return None
    if not getattr(auth, "results", None):
        return None
    return auth


def verified_auth_signals(auth: Any) -> list[Signal]:
    """Emit one signal per explicitly failed authentication method.

    ``pass``, ``softfail``, ``neutral``, ``none``, ``temperror`` and
    ``permerror`` never appear here: only an explicit ``fail`` is scored, an
    absent method is not a failure, and the combined contribution is capped at
    :data:`AUTH_FAILURE_CAP`.

    Returns an empty list when authentication was not verified, so the caller
    keeps the honest unevaluated signal instead.
    """
    checked = _verified_auth(auth)
    if checked is None:
        return []

    order = ("dmarc", "spf", "dkim")
    emitted: list[Signal] = []
    total = 0
    for method in order:
        if (checked.results or {}).get(method) != "fail":
            continue
        weight = SIGNAL_WEIGHTS[f"{method}_fail"]
        remaining = max(0, AUTH_FAILURE_CAP - total)
        # The failure is still reported when the cap is already reached; it just
        # carries no further points, so nothing is silently dropped.
        contribution = min(weight, remaining)
        total += contribution
        emitted.append(
            Signal(
                id=f"{method}_fail",
                severity=SEVERITY_HIGH if method == "dmarc" else SEVERITY_MEDIUM,
                contribution=contribution,
                reason=(
                    f"The receiving server {checked.authserv_id} recorded an explicit "
                    f"{method.upper()} failure for this delivery. This result came from "
                    "the mailbox PHISHGUARD authenticated to, not from a header inside "
                    "the message."
                ),
                evaluated=True,
            )
        )

    ordered = checked.results or {}
    summary = ", ".join(
        f"{method.upper()}={ordered[method]}"
        for method in ("spf", "dkim", "dmarc")
        if method in ordered
    )
    # A zero-weight marker so the report and the list view can say "authentication
    # was checked" without inventing points for a passing result.
    emitted.append(
        Signal(
            id="auth_results_verified",
            severity=SEVERITY_NONE,
            contribution=SIGNAL_WEIGHTS["auth_results_verified"],
            reason=(
                f"Authentication results were verified from {checked.authserv_id}: {summary}. "
                "A passing result is treated as neutral, not as proof of legitimacy."
            ),
            evaluated=True,
        )
    )
    return emitted


def link_host_count_signal(parsed: Any, attachments: Any = None) -> Signal | None:
    if len(set(_link_hosts(parsed))) < 5:
        return None
    return Signal(
        id="link_host_count",
        severity=SEVERITY_MEDIUM,
        contribution=SIGNAL_WEIGHTS["link_host_count"],
        reason="The message body contains at least five distinct non-empty link hosts.",
        evaluated=True,
    )


def url_credential_scheme_signal(parsed: Any, attachments: Any = None) -> Signal | None:
    for url in _link_urls(parsed):
        try:
            parts = urlsplit(url)
            if parts.scheme.lower() not in {"http", "https"}:
                continue
            if parts.username and parts.password:
                return Signal(
                    id="url_credential_scheme",
                    severity=SEVERITY_HIGH,
                    contribution=SIGNAL_WEIGHTS["url_credential_scheme"],
                    reason="An HTTP(S) URL in the body contains both a username and a password.",
                    evaluated=True,
                )
        except ValueError:
            continue
    return None


def punycode_host_signal(parsed: Any, attachments: Any = None) -> Signal | None:
    for host in _link_hosts(parsed):
        if any(label.startswith("xn--") for label in host.split(".")):
            return Signal(
                id="punycode_host",
                severity=SEVERITY_MEDIUM,
                contribution=SIGNAL_WEIGHTS["punycode_host"],
                reason="A link host uses an IDNA punycode label.",
                evaluated=True,
            )
    return None


def free_mail_sender_signal(parsed: Any, attachments: Any = None) -> Signal | None:
    claimed = domain_from_address(_get(parsed, "from_address"))
    if claimed not in FREE_MAIL_DOMAINS:
        return None
    return Signal(
        id="free_mail_sender",
        severity=SEVERITY_LOW,
        contribution=SIGNAL_WEIGHTS["free_mail_sender"],
        reason=(
            "The sender-claimed From domain matches a listed free-mail provider. "
            "The value is sender-claimed, not verified."
        ),
        evaluated=True,
    )


def attachment_type_mismatch_signal(parsed: Any, attachments: Any) -> Signal | None:
    for item in attachments or []:
        declared = _normalized_content_type(_get(item, "declared_content_type"))
        detected = _normalized_content_type(_get(item, "detected_content_type"))
        if declared and detected and declared != detected:
            return Signal(
                id="attachment_type_mismatch",
                severity=SEVERITY_MEDIUM,
                contribution=SIGNAL_WEIGHTS["attachment_type_mismatch"],
                reason="An attachment's declared type differs from its detected type.",
                evaluated=True,
            )
    return None


def archive_attachment_signal(parsed: Any, attachments: Any) -> Signal | None:
    for item in attachments or []:
        filename = (_get(item, "filename") or "").strip().lower()
        suffix = "." + filename.rsplit(".", 1)[1] if "." in filename else ""
        declared = _normalized_content_type(_get(item, "declared_content_type"))
        detected = _normalized_content_type(_get(item, "detected_content_type"))
        types = {declared, detected} - {""}
        if suffix in ZIP_EXTENSIONS or types & ZIP_MIME_TYPES:
            return Signal(
                id="archive_attachment",
                severity=SEVERITY_MEDIUM,
                contribution=SIGNAL_WEIGHTS["archive_attachment"],
                reason="An attachment maps to ZIP using the fixed type/extension list.",
                evaluated=True,
            )
        if suffix in RAR_EXTENSIONS or types & RAR_MIME_TYPES:
            return Signal(
                id="archive_attachment",
                severity=SEVERITY_MEDIUM,
                contribution=SIGNAL_WEIGHTS["archive_attachment"],
                reason="An attachment maps to RAR using the fixed type/extension list.",
                evaluated=True,
            )
    return None


class _FormCounter(HTMLParser):
    """Count form start tags without rendering or executing HTML."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.count = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "form":
            self.count += 1


def html_form_count_signal(parsed: Any, attachments: Any = None) -> Signal | None:
    html = _get(parsed, "html_body")
    if not isinstance(html, str) or not html:
        return None
    counter = _FormCounter()
    try:
        counter.feed(html)
        counter.close()
    except Exception:
        return None
    if counter.count < 1:
        return None
    return Signal(
        id="html_form_count",
        severity=SEVERITY_HIGH,
        contribution=SIGNAL_WEIGHTS["html_form_count"],
        reason="The stored HTML body contains at least one form.",
        evaluated=True,
    )


def suspicious_tld_signal(parsed: Any, attachments: Any = None) -> Signal | None:
    hosts = [domain_from_address(_get(parsed, "from_address")), *_link_hosts(parsed)]
    for host in hosts:
        if host and host.rsplit(".", 1)[-1] in SUSPICIOUS_TLDS:
            return Signal(
                id="suspicious_tld",
                severity=SEVERITY_LOW,
                contribution=SIGNAL_WEIGHTS["suspicious_tld"],
                reason=(
                    "A sender-claimed domain or link host uses a listed suspicious TLD. "
                    "The value is sender-claimed, not verified."
                ),
                evaluated=True,
            )
    return None


def missing_date_signal(parsed: Any, attachments: Any = None) -> Signal | None:
    if _get(parsed, "date_header") and _get(parsed, "date_parsed") is not None:
        return None
    return Signal(
        id="missing_date",
        severity=SEVERITY_HIGH,
        contribution=SIGNAL_WEIGHTS["missing_date"],
        reason="The Date header is absent or could not be parsed.",
        evaluated=True,
    )


def display_name_brand_mismatch_signal(parsed: Any, attachments: Any = None) -> Signal | None:
    """The display name claims a brand the sender domain does not belong to.

    Both values are sender-claimed, so this reports an inconsistency in what the
    message claims about itself, not proof of impersonation.
    """
    claims = _brand_claims(_get(parsed, "from_display_name"))
    if not claims:
        return None
    sender_domain = registrable_domain(domain_from_address(_get(parsed, "from_address")))
    if not sender_domain:
        return None
    expected = {BRAND_DOMAIN_BY_TOKEN[token] for token in claims}
    if sender_domain in expected:
        return None
    claimed = ", ".join(sorted(claims))
    return Signal(
        id="display_name_brand_mismatch",
        severity=SEVERITY_HIGH,
        contribution=SIGNAL_WEIGHTS["display_name_brand_mismatch"],
        reason=(
            f"The display name claims the brand {claimed} while the sender-claimed From "
            f"domain is {sender_domain}. Both values come from the message itself, so this "
            "is an inconsistency in its claims, not proof of impersonation."
        ),
        evaluated=True,
    )


def anchor_text_brand_mismatch_signal(parsed: Any, attachments: Any = None) -> Signal | None:
    """Visible link text names a brand that the href does not resolve to."""
    for text, href in _anchors(_get(parsed, "html_body")):
        claims = _brand_claims(text)
        if not claims:
            continue
        host = registrable_domain(_host_of(href))
        if not host:
            continue
        if host in {BRAND_DOMAIN_BY_TOKEN[token] for token in claims}:
            continue
        return Signal(
            id="anchor_text_brand_mismatch",
            severity=SEVERITY_HIGH,
            contribution=SIGNAL_WEIGHTS["anchor_text_brand_mismatch"],
            reason=(
                "Link text claims the brand "
                f"{', '.join(sorted(claims))} but the link target is {host}. "
                "The displayed label and the destination disagree."
            ),
            evaluated=True,
        )
    return None


def url_credential_path_signal(parsed: Any, attachments: Any = None) -> Signal | None:
    """A link path names a credential action on a host that is not the brand."""
    for url in _link_urls(parsed):
        if not _path_keywords(url):
            continue
        host = registrable_domain(_host_of(url))
        if not host or host in BRAND_DOMAINS:
            continue
        return Signal(
            id="url_credential_path",
            severity=SEVERITY_HIGH,
            contribution=SIGNAL_WEIGHTS["url_credential_path"],
            reason=(
                f"A body link path names a credential action on {host}, which is not a "
                "listed brand domain. This is a lure pattern, not proof of intent."
            ),
            evaluated=True,
        )
    return None


def url_ip_literal_signal(parsed: Any, attachments: Any = None) -> Signal | None:
    """A body link points at a bare IP address instead of a domain name."""
    for host in _link_hosts(parsed):
        candidate = host.strip("[]").split("%", 1)[0]
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            continue
        return Signal(
            id="url_ip_literal",
            severity=SEVERITY_HIGH,
            contribution=SIGNAL_WEIGHTS["url_ip_literal"],
            reason="A body link points at a bare IP address instead of a domain name.",
            evaluated=True,
        )
    return None


def deceptive_domain_keyword_signal(parsed: Any, attachments: Any = None) -> Signal | None:
    """The sender domain is built from credential words it has no claim to."""
    sender_domain = registrable_domain(domain_from_address(_get(parsed, "from_address")))
    if not sender_domain or sender_domain in BRAND_DOMAINS:
        return None
    labels = {label for label in re.split(r"[-.]", sender_domain) if label}
    matched = CREDENTIAL_PATH_KEYWORDS & labels
    if not matched:
        return None
    return Signal(
        id="deceptive_domain_keyword",
        severity=SEVERITY_MEDIUM,
        contribution=SIGNAL_WEIGHTS["deceptive_domain_keyword"],
        reason=(
            f"The sender-claimed domain {sender_domain} is built from credential wording "
            f"({', '.join(sorted(matched))}), a common impersonation pattern. The domain is "
            "sender-claimed, not verified."
        ),
        evaluated=True,
    )


def url_shortener_signal(parsed: Any, attachments: Any = None) -> Signal | None:
    """A body link uses a URL shortener, hiding its destination."""
    for host in _link_hosts(parsed):
        if registrable_domain(host) in SHORTENER_HOSTS:
            return Signal(
                id="url_shortener",
                severity=SEVERITY_MEDIUM,
                contribution=SIGNAL_WEIGHTS["url_shortener"],
                reason=(
                    "A body link uses a known URL-shortening host, so the final destination "
                    "is not visible in the message."
                ),
                evaluated=True,
            )
    return None


def attachment_risky_extension_signal(parsed: Any, attachments: Any) -> Signal | None:
    """An attachment name is executable, macro-enabled, or double-extensioned."""
    for item in attachments or []:
        extensions = _filename_extensions(_get(item, "filename"))
        if not extensions:
            continue
        final = extensions[-1]
        if final in EXECUTABLE_EXTENSIONS or final in MACRO_EXTENSIONS:
            return Signal(
                id="attachment_risky_extension",
                severity=SEVERITY_HIGH,
                contribution=SIGNAL_WEIGHTS["attachment_risky_extension"],
                reason=(
                    f"An attachment filename ends in .{final}, an executable or macro-enabled type."
                ),
                evaluated=True,
            )
        if len(extensions) == 2 and extensions[0] in DECOY_EXTENSIONS:
            return Signal(
                id="attachment_risky_extension",
                severity=SEVERITY_HIGH,
                contribution=SIGNAL_WEIGHTS["attachment_risky_extension"],
                reason=(
                    f"An attachment filename uses a double extension "
                    f"(.{extensions[0]}.{final}) that disguises a .{extensions[0]} file "
                    f"as .{final}."
                ),
                evaluated=True,
            )
    return None


def benign_list_unsubscribe_signal(parsed: Any, attachments: Any = None) -> Signal | None:
    """A mailing-list header is present. Benign context; cancels false positives."""
    headers = _get(parsed, "headers") or {}
    if not isinstance(headers, dict):
        return None
    present = {str(key).lower() for key in headers}
    matched = LIST_MARKER_HEADERS & present
    if not matched:
        return None
    return Signal(
        id="benign_list_unsubscribe",
        severity=SEVERITY_NONE,
        contribution=SIGNAL_WEIGHTS["benign_list_unsubscribe"],
        reason=(
            f"The message carries the standard bulk-mail marker "
            f"{', '.join(sorted(matched))}. This is context that reduces risk; it is not "
            "proof of legitimacy."
        ),
        evaluated=True,
    )


def url_reputation_signal(
    parsed: Any, intelligence: Any = None, attachments: Any = None
) -> Signal | None:
    """A body URL is recorded in active threat-intelligence pulses."""
    entries = _get(intelligence, "urls") or {}
    if not isinstance(entries, dict):
        return None
    for indicator, entry in entries.items():
        if not isinstance(entry, dict):
            continue
        count = entry.get("pulse_count")
        if isinstance(count, int) and not isinstance(count, bool) and count > 0:
            shown = unquote(str(indicator))[:120]
            return Signal(
                id="url_reputation_hit",
                severity=SEVERITY_HIGH,
                contribution=SIGNAL_WEIGHTS["url_reputation_hit"],
                reason=(
                    f"The link {shown} appears in {count} threat-intelligence pulse(s). "
                    "This is provider evidence about the link itself, not a heuristic."
                ),
                evaluated=True,
            )
    return None


def attachment_hash_reputation_signal(
    parsed: Any, intelligence: Any = None, attachments: Any = None
) -> Signal | None:
    """An attachment's recorded SHA-256 digest is known to a provider.

    Two digest providers are read here and they answer different questions. OTX
    reports community pulses. VirusTotal reports how many independent engines
    flagged the file, which is the stronger evidence when the file is known and
    proves nothing when it is not.

    Only the digest that parsing already computed is looked up. The file itself
    is never opened, decoded, executed or uploaded here, and the message is not
    modified. Neither provider gives a verdict: a match is provider evidence
    about the exact digest, and a message can carry bytes no provider has seen.
    """
    pulses = _get(intelligence, "hashes") or {}
    if not isinstance(pulses, dict):
        pulses = {}
    consensus = _get(intelligence, "vt_hashes") or {}
    if not isinstance(consensus, dict):
        consensus = {}

    matches: list[tuple[str, str, int, int, int]] = []
    for item in attachments or []:
        digest = _get(item, "sha256")
        if not isinstance(digest, str):
            continue
        normalized = digest.strip().lower()
        pulse_count = 0
        entry = pulses.get(normalized)
        if isinstance(entry, dict):
            count = entry.get("pulse_count")
            if isinstance(count, int) and not isinstance(count, bool) and count > 0:
                pulse_count = count
        malicious = total = 0
        engine_entry = consensus.get(normalized)
        if isinstance(engine_entry, dict):
            flagged = engine_entry.get("malicious")
            engines = engine_entry.get("engines_total")
            if (
                isinstance(flagged, int)
                and not isinstance(flagged, bool)
                and flagged >= VT_DETECTION_THRESHOLD
                and isinstance(engines, int)
                and not isinstance(engines, bool)
                and engines > 0
            ):
                malicious, total = flagged, engines
        if pulse_count or malicious:
            matches.append(
                (
                    normalized,
                    (_get(item, "filename") or "").strip(),
                    pulse_count,
                    malicious,
                    total,
                )
            )
    if not matches:
        return None
    # Deterministic: the digest sort makes the reported attachment independent of
    # the order the attachment rows happened to be read in.
    matches.sort()
    digest, filename, pulse_count, malicious, total = matches[0]
    label = f"the attachment {filename}" if filename else f"an attachment with digest {digest}"
    others = (
        f" ({len(matches) - 1} other attachment(s) in this message also matched)"
        if len(matches) > 1
        else ""
    )
    # Engine consensus is named first when both providers matched, because it is
    # the stronger evidence; the pulse count then adds campaign context.
    findings: list[str] = []
    if malicious:
        findings.append(f"{malicious} of {total} engines flagged its digest")
    if pulse_count:
        findings.append(f"it appears in {pulse_count} threat-intelligence pulse(s)")
    entry = consensus.get(digest) if malicious else None
    detail = ""
    if isinstance(entry, dict):
        first_seen = entry.get("first_submission_at")
        if isinstance(first_seen, str) and first_seen:
            detail += f" It was first submitted to the engine set on {first_seen[:10]}."
        submitted = entry.get("times_submitted")
        if isinstance(submitted, int) and not isinstance(submitted, bool) and submitted > 0:
            detail += f" It has been submitted {submitted} time(s)."
        family = entry.get("suggested_threat_label")
        if isinstance(family, str) and family:
            detail += f" The provider's suggested label is {family[:80]}."
    return Signal(
        id="attachment_hash_reputation_hit",
        severity=SEVERITY_HIGH,
        contribution=SIGNAL_WEIGHTS["attachment_hash_reputation_hit"],
        reason=(
            f"The SHA-256 digest of {label}{others}: {' and '.join(findings)}. Only the "
            "digest recorded during parsing was looked up; the file was not opened, "
            "executed or uploaded. This is provider evidence that the exact digest was "
            f"reported in threat data, not a malware verdict.{detail}"
        ),
        evaluated=True,
    )


def newly_registered_domain_signal(
    parsed: Any, intelligence: Any = None, attachments: Any = None
) -> Signal | None:
    """The sender's registrable domain was registered very recently."""
    registrations = _get(intelligence, "registrations") or {}
    if not isinstance(registrations, dict):
        return None
    sender = registrable_domain(domain_from_address(_get(parsed, "from_address")))
    if not sender:
        return None
    entry = registrations.get(sender)
    if not isinstance(entry, dict):
        return None
    age_days = entry.get("age_days")
    if not isinstance(age_days, int) or isinstance(age_days, bool):
        return None
    if age_days <= 30:
        return Signal(
            id="newly_registered_domain",
            severity=SEVERITY_HIGH,
            contribution=SIGNAL_WEIGHTS["newly_registered_domain"],
            reason=(
                f"The sender domain {sender} was registered {age_days} day(s) ago. "
                "Registration age comes from public registry data, not from the message."
            ),
            evaluated=True,
        )
    if age_days <= 90:
        return Signal(
            id="recently_registered_domain",
            severity=SEVERITY_MEDIUM,
            contribution=SIGNAL_WEIGHTS["recently_registered_domain"],
            reason=(
                f"The sender domain {sender} was registered {age_days} days ago. "
                "Registration age comes from public registry data, not from the message."
            ),
            evaluated=True,
        )
    return None


def benign_domain_whitelisted_signal(
    parsed: Any, intelligence: Any = None, attachments: Any = None
) -> Signal | None:
    """The sender domain is listed as a whitelisted/popular domain by the provider."""
    domains = _get(intelligence, "domains") or {}
    if not isinstance(domains, dict):
        return None
    sender = registrable_domain(domain_from_address(_get(parsed, "from_address")))
    if not sender:
        return None
    entry = domains.get(sender)
    if not isinstance(entry, dict):
        return None
    validation = entry.get("validation")
    if not isinstance(validation, list):
        return None
    hits = [
        str(name) for name in validation if isinstance(name, str) and "whitelist" in name.lower()
    ]
    if not hits:
        return None
    return Signal(
        id="benign_domain_whitelisted",
        severity=SEVERITY_NONE,
        contribution=SIGNAL_WEIGHTS["benign_domain_whitelisted"],
        reason=(
            f"The sender domain {sender} is listed by the provider as "
            f"{', '.join(sorted(set(hits))[:2])}. External corroboration lowers risk; "
            "it is not proof of legitimacy."
        ),
        evaluated=True,
    )


# Evidence-backed signals. They read collected provider data, so they run after
# intelligence collection and before scoring. A failed lookup leaves the entry
# absent, which means no contribution at all.
INTELLIGENCE_SIGNAL_FUNCTIONS = (
    url_reputation_signal,
    attachment_hash_reputation_signal,
    newly_registered_domain_signal,
    benign_domain_whitelisted_signal,
)


def evaluate_intelligence_signals(
    parsed: Any, intelligence: Any, attachments: Any = None
) -> list[Signal]:
    """Evaluate provider-evidence signals in deterministic order."""
    signals: list[Signal] = []
    for function in INTELLIGENCE_SIGNAL_FUNCTIONS:
        signal = function(parsed, intelligence, attachments)
        if signal is not None:
            signals.append(signal)
    return signals


# Ordered like the architecture's signal table. Evaluation order is deterministic.
SIGNAL_FUNCTIONS = (
    reply_to_mismatch_signal,
    lookalike_sender_domain_signal,
    auth_results_unverifiable_signal,
    link_host_count_signal,
    url_credential_scheme_signal,
    punycode_host_signal,
    free_mail_sender_signal,
    attachment_type_mismatch_signal,
    archive_attachment_signal,
    html_form_count_signal,
    suspicious_tld_signal,
    missing_date_signal,
    display_name_brand_mismatch_signal,
    anchor_text_brand_mismatch_signal,
    url_credential_path_signal,
    url_ip_literal_signal,
    deceptive_domain_keyword_signal,
    url_shortener_signal,
    attachment_risky_extension_signal,
    benign_list_unsubscribe_signal,
)


def evaluate_signals(parsed: Any, attachments: Any) -> list[Signal]:
    """Evaluate all signals in deterministic order."""
    signals: list[Signal] = []
    for function in SIGNAL_FUNCTIONS:
        signal = function(parsed, attachments)
        if signal is not None:
            signals.append(signal)
    return signals


def missing_evidence(signals: Any) -> list[dict[str, str]]:
    """Represent unevaluated evidence for the future report endpoint.

    Only the authentication signal has a missing-evidence target in the
    approved architecture.
    """
    result: list[dict[str, str]] = []
    for signal in signals:
        if not signal.evaluated and signal.id == "auth_results_unverifiable":
            result.append({"target": AUTH_UNVERIFIABLE_TARGET, "reason": signal.reason})
    return result
