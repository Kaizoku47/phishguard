"""Deterministic phishing signals for one website URL.

Every function is pure over a normalized :class:`WebsiteTarget`. No function
fetches the URL, resolves DNS, opens a socket, renders HTML or calls a model.
Provider-backed signals live in a later phase and read collected intelligence.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urljoin

from app.services.analysis.signals import (
    BRAND_DOMAINS,
    BRAND_TOKENS,
    CREDENTIAL_PATH_KEYWORDS,
    SEVERITY_HIGH,
    SEVERITY_LOW,
    SEVERITY_MEDIUM,
    SEVERITY_NONE,
    SHORTENER_HOSTS,
    SUSPICIOUS_TLDS,
    Signal,
    _levenshtein_distance,
    registrable_domain,
)
from app.services.analysis.website_score import WEBSITE_SIGNAL_WEIGHTS
from app.services.analysis.website_url import (
    InvalidWebsiteUrlError,
    WebsiteTarget,
    normalize_website_url,
)
from app.services.analysis.website_visual import BRAND_OFFICIAL_DOMAINS

LONG_URL_LENGTH = 120
MANY_SUBDOMAINS_LIMIT = 3
# Fewer engines than this are routinely one heuristic false positive on URLs.
VT_URL_DETECTION_THRESHOLD = 2

_DIGIT_LOOKALIKES = str.maketrans(
    {"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b"}
)
_MIXED_SCRIPT_RE = re.compile(r"[\u0370-\u03ff\u0400-\u04ff]")
_ENCODED_TRICK_RE = re.compile(r"%(?:2f|3f|40|3a|5c|2e|25)", re.IGNORECASE)
_OPEN_REDIRECT_PARAMETERS = frozenset(
    {
        "url",
        "uri",
        "redirect",
        "redirect_uri",
        "next",
        "target",
        "dest",
        "destination",
        "return",
        "returnurl",
        "return_url",
        "goto",
        "link",
        "continue",
        "callback",
    }
)
_SUSPICIOUS_DOWNLOAD_EXTENSIONS = (
    ".zip",
    ".rar",
    ".7z",
    ".exe",
    ".msi",
    ".apk",
    ".scr",
    ".bat",
    ".cmd",
    ".js",
    ".vbs",
    ".jar",
    ".iso",
    ".docm",
    ".xlsm",
    ".hta",
    ".lnk",
    ".ps1",
    ".reg",
    ".wsf",
    ".msp",
    ".dmg",
    ".pkg",
)
# Website-only fixed additions. The email lists stay unchanged.
_EXTRA_SUSPICIOUS_TLDS = frozenset(
    {"zip", "mov", "cfd", "sbs", "cam", "rest", "monster", "quest", "icu", "buzz", "loan", "fit"}
)
_EXTRA_BRAND_TOKENS = frozenset(
    {
        "facebook",
        "instagram",
        "whatsapp",
        "linkedin",
        "outlook",
        "office365",
        "binance",
        "coinbase",
        "dropbox",
        "adobe",
        "steam",
        "discord",
        "dhl",
        "fedex",
        "zoom",
        "icloud",
    }
)
_EXTRA_SHORTENER_HOSTS = frozenset(
    {
        "t.ly",
        "v.gd",
        "clck.ru",
        "shorte.st",
        "adf.ly",
        "bl.ink",
        "trib.al",
        "surl.li",
        "shorturl.asia",
        "s.id",
    }
)
_ALL_BRAND_TOKENS = BRAND_TOKENS | _EXTRA_BRAND_TOKENS
_ALL_SHORTENER_HOSTS = SHORTENER_HOSTS | _EXTRA_SHORTENER_HOSTS
_ALL_SUSPICIOUS_TLDS = SUSPICIOUS_TLDS | _EXTRA_SUSPICIOUS_TLDS
_FREE_HOSTING_SUFFIXES = (
    "wixsite.com",
    "weebly.com",
    "blogspot.com",
    "github.io",
    "netlify.app",
    "vercel.app",
    "pages.dev",
    "web.app",
    "firebaseapp.com",
    "000webhostapp.com",
    "glitch.me",
    "onrender.com",
    "webflow.io",
    "herokuapp.com",
    "fly.dev",
    "surge.sh",
    "neocities.org",
    "repl.co",
    "replit.app",
    "appspot.com",
)
_EXTERNAL_SCRIPTS_FRAMES_LIMIT = 5
_HIDDEN_FIELDS_LIMIT = 3


def _registrable(target: WebsiteTarget) -> str:
    if target.is_ip_literal:
        return target.host
    return registrable_domain(target.host)


def _is_brand_domain(target: WebsiteTarget) -> bool:
    return not target.is_ip_literal and _registrable(target) in BRAND_DOMAINS


def _host_words(target: WebsiteTarget) -> set[str]:
    parts = re.split(r"[^a-z0-9]+", f"{target.host} {target.path.lower()}")
    return {part for part in parts if part}


def _claimed_brand_tokens(target: WebsiteTarget) -> set[str]:
    return {token for token in _ALL_BRAND_TOKENS if token in _host_words(target)}


def url_ip_literal_signal(target: WebsiteTarget) -> Signal | None:
    if not target.is_ip_literal:
        return None
    return Signal(
        id="url_ip_literal",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["url_ip_literal"],
        reason="The URL host is a bare IP address instead of a domain name.",
        evaluated=True,
    )


def punycode_host_signal(target: WebsiteTarget) -> Signal | None:
    if not any(label.startswith("xn--") for label in target.host.split(".")):
        return None
    return Signal(
        id="punycode_host",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["punycode_host"],
        reason=(
            "The host contains a punycode label (xn--). A punycode host can show "
            "look-alike characters in a browser address bar."
        ),
        evaluated=True,
    )


def userinfo_in_url_signal(target: WebsiteTarget) -> Signal | None:
    if not target.has_userinfo:
        return None
    return Signal(
        id="userinfo_in_url",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["userinfo_in_url"],
        reason=(
            "The submitted URL carried a username or password before the host. "
            "The credentials were removed before storage; the pattern is common in "
            "links that disguise the real host."
        ),
        evaluated=True,
    )


def http_scheme_signal(target: WebsiteTarget) -> Signal | None:
    if target.scheme != "http":
        return None
    return Signal(
        id="http_scheme",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["http_scheme"],
        reason="The URL uses plain HTTP, so the connection is not encrypted.",
        evaluated=True,
    )


def unusual_port_signal(target: WebsiteTarget) -> Signal | None:
    if target.port is None:
        return None
    return Signal(
        id="unusual_port",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["unusual_port"],
        reason=(
            f"The URL uses a non-standard port ({target.port}). Public login pages "
            "normally use the default HTTP or HTTPS port."
        ),
        evaluated=True,
    )


def suspicious_tld_signal(target: WebsiteTarget) -> Signal | None:
    if target.is_ip_literal:
        return None
    tld = target.host.rsplit(".", 1)[-1]
    if tld not in _ALL_SUSPICIOUS_TLDS:
        return None
    return Signal(
        id="suspicious_tld",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["suspicious_tld"],
        reason=f"The host uses .{tld}, a top-level domain on the fixed suspicious list.",
        evaluated=True,
    )


def url_shortener_signal(target: WebsiteTarget) -> Signal | None:
    if _registrable(target) not in _ALL_SHORTENER_HOSTS:
        return None
    return Signal(
        id="url_shortener",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["url_shortener"],
        reason=(
            "The host is a known URL-shortening service, so the final destination "
            "is not visible in the submitted address."
        ),
        evaluated=True,
    )


def deceptive_domain_keyword_signal(target: WebsiteTarget) -> Signal | None:
    if _is_brand_domain(target):
        return None
    domain = _registrable(target)
    labels = {label for label in re.split(r"[-.]", domain) if label}
    matched = CREDENTIAL_PATH_KEYWORDS & labels
    if not matched:
        return None
    return Signal(
        id="deceptive_domain_keyword",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["deceptive_domain_keyword"],
        reason=(
            f"The host domain {domain} is built from credential wording "
            f"({', '.join(sorted(matched))}), a common impersonation pattern."
        ),
        evaluated=True,
    )


def url_credential_path_signal(target: WebsiteTarget) -> Signal | None:
    if _is_brand_domain(target):
        return None
    segments = {segment for segment in re.split(r"[/_\-]", target.path.lower()) if segment}
    matched = CREDENTIAL_PATH_KEYWORDS & segments
    if not matched:
        return None
    return Signal(
        id="url_credential_path",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["url_credential_path"],
        reason=(
            f"The URL path names a credential action ({', '.join(sorted(matched))}) on "
            f"{_registrable(target)}, which is not a listed brand domain. This is a "
            "lure pattern, not proof of intent."
        ),
        evaluated=True,
    )


def lookalike_domain_signal(target: WebsiteTarget) -> Signal | None:
    if _is_brand_domain(target):
        return None
    claims = _claimed_brand_tokens(target)
    if claims:
        return Signal(
            id="lookalike_domain",
            severity=SEVERITY_HIGH,
            contribution=WEBSITE_SIGNAL_WEIGHTS["lookalike_domain"],
            reason=(
                f"The URL host or path uses the brand name {', '.join(sorted(claims))} "
                f"while the registrable domain is {_registrable(target)}. The address "
                "borrows a brand it does not belong to."
            ),
            evaluated=True,
        )
    if target.is_ip_literal:
        return None
    domain = _registrable(target)
    for brand in sorted(BRAND_DOMAINS):
        if _levenshtein_distance(domain, brand) == 1:
            return Signal(
                id="lookalike_domain",
                severity=SEVERITY_HIGH,
                contribution=WEBSITE_SIGNAL_WEIGHTS["lookalike_domain"],
                reason=(
                    f"The registrable domain {domain} is one character edit away from "
                    f"the brand domain {brand}. The address imitates a brand it does "
                    "not belong to."
                ),
                evaluated=True,
            )
    # Digit-for-letter swaps (g00gle.com, paypa1.com) and brand names embedded
    # with extra credential words (mygooglelogin.com) are common look-alikes.
    normalized = domain.translate(_DIGIT_LOOKALIKES)
    if normalized in BRAND_DOMAINS:
        return Signal(
            id="lookalike_domain",
            severity=SEVERITY_HIGH,
            contribution=WEBSITE_SIGNAL_WEIGHTS["lookalike_domain"],
            reason=(
                f"The registrable domain {domain} matches the brand domain {normalized} "
                "after replacing digits with look-alike letters. The address imitates a "
                "brand it does not belong to."
            ),
            evaluated=True,
        )
    for token in sorted(_ALL_BRAND_TOKENS):
        if len(token) < 4 or token not in normalized:
            continue
        rest = normalized.replace(token, "", 1)
        if any(keyword in rest for keyword in CREDENTIAL_PATH_KEYWORDS):
            return Signal(
                id="lookalike_domain",
                severity=SEVERITY_HIGH,
                contribution=WEBSITE_SIGNAL_WEIGHTS["lookalike_domain"],
                reason=(
                    f"The registrable domain {domain} embeds the brand name {token} with "
                    "credential wording. The address borrows a brand it does not belong "
                    "to."
                ),
                evaluated=True,
            )
    return None


def lookalike_mixed_script_signal(target: WebsiteTarget) -> Signal | None:
    if target.is_ip_literal or _is_brand_domain(target):
        return None
    try:
        decoded = target.host.encode("ascii").decode("idna")
    except UnicodeError:
        decoded = target.host
    if not _MIXED_SCRIPT_RE.search(decoded):
        return None
    return Signal(
        id="lookalike_mixed_script",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["lookalike_mixed_script"],
        reason=(
            f"The host {target.host} contains Greek or Cyrillic letters. Mixed alphabets "
            "can make a look-alike domain appear to be a brand name."
        ),
        evaluated=True,
    )


def many_subdomains_signal(target: WebsiteTarget) -> Signal | None:
    if target.is_ip_literal:
        return None
    host_labels = target.host.split(".")
    base_labels = registrable_domain(target.host).split(".")
    extra = len(host_labels) - len(base_labels)
    if extra < MANY_SUBDOMAINS_LIMIT:
        return None
    return Signal(
        id="many_subdomains",
        severity=SEVERITY_LOW,
        contribution=WEBSITE_SIGNAL_WEIGHTS["many_subdomains"],
        reason=(
            f"The host has {extra} subdomain labels before its registrable domain, "
            "a shape often used to bury the real domain in a long address."
        ),
        evaluated=True,
    )


def long_url_signal(target: WebsiteTarget) -> Signal | None:
    if len(target.url) <= LONG_URL_LENGTH:
        return None
    return Signal(
        id="long_url",
        severity=SEVERITY_LOW,
        contribution=WEBSITE_SIGNAL_WEIGHTS["long_url"],
        reason=(
            f"The URL is {len(target.url)} characters long, above the fixed "
            f"{LONG_URL_LENGTH}-character limit for ordinary public addresses."
        ),
        evaluated=True,
    )


def url_encoded_trick_signal(target: WebsiteTarget) -> Signal | None:
    value = f"{target.path}?{target.query}" if target.query else target.path
    match = _ENCODED_TRICK_RE.search(value)
    if not match:
        return None
    return Signal(
        id="url_encoded_trick",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["url_encoded_trick"],
        reason=(
            f"The URL contains the encoded sequence {match.group(0)}. Encoded separators "
            "or double encoding can hide the real address from a reader."
        ),
        evaluated=True,
    )


def url_open_redirect_parameter_signal(target: WebsiteTarget) -> Signal | None:
    for name, value in parse_qsl(target.query, keep_blank_values=True):
        if name.lower() not in _OPEN_REDIRECT_PARAMETERS:
            continue
        lowered = value.strip().lower()
        if (
            lowered.startswith(("http://", "https://", "//"))
            or "://" in lowered
            or lowered.startswith(("\\", "%2f%2f"))
        ):
            return Signal(
                id="url_open_redirect_parameter",
                severity=SEVERITY_MEDIUM,
                contribution=WEBSITE_SIGNAL_WEIGHTS["url_open_redirect_parameter"],
                reason=(
                    f"The URL parameter {name} contains another address. Open redirect "
                    "parameters can send a visitor to a different site while the link "
                    "looks local."
                ),
                evaluated=True,
            )
    return None


def url_suspicious_download_signal(target: WebsiteTarget) -> Signal | None:
    path = target.path.lower().rstrip()
    if not path:
        return None
    for extension in _SUSPICIOUS_DOWNLOAD_EXTENSIONS:
        if path.endswith(extension):
            return Signal(
                id="url_suspicious_download",
                severity=SEVERITY_MEDIUM,
                contribution=WEBSITE_SIGNAL_WEIGHTS["url_suspicious_download"],
                reason=(
                    f"The URL path ends in {extension}, a file type that can run code or "
                    "hold an executable payload."
                ),
                evaluated=True,
            )
    return None


def _page_field(page: Any, name: str, default: Any = None) -> Any:
    if page is None:
        return default
    if isinstance(page, dict):
        return page.get(name, default)
    return getattr(page, name, default)


def _page_fetched(page: Any) -> bool:
    return bool(_page_field(page, "fetched", False))


def _page_ready(target: WebsiteTarget, page: Any) -> bool:
    if not _page_fetched(page):
        return False
    return not _is_brand_domain(target)


def _text_brand_claims(text: str) -> set[str]:
    if not text:
        return set()
    lowered = text.lower()
    return {
        token
        for token in _ALL_BRAND_TOKENS
        if re.search(rf"(?<![a-z0-9]){re.escape(token)}(?![a-z0-9])", lowered)
    }


def page_login_form_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page):
        return None
    if not _page_field(page, "has_password_field", False):
        return None
    return Signal(
        id="page_login_form",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_login_form"],
        reason=(
            "The fetched page contains a password input field on a host that is not "
            "a listed brand domain. A login form is a common credential-harvesting pattern."
        ),
        evaluated=True,
    )


def page_external_form_action_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page):
        return None
    base_url = _page_field(page, "final_url", None) or target.url
    page_domain = _registrable(target)
    for action in _page_field(page, "form_actions", ()) or ():
        if not isinstance(action, str) or not action.strip():
            continue
        try:
            resolved = urljoin(base_url, action.strip())
            parsed = normalize_website_url(resolved)
        except (ValueError, InvalidWebsiteUrlError):
            continue
        action_domain = registrable_domain(parsed.host)
        if action_domain and action_domain != page_domain:
            return Signal(
                id="page_external_form_action",
                severity=SEVERITY_HIGH,
                contribution=WEBSITE_SIGNAL_WEIGHTS["page_external_form_action"],
                reason=(
                    f"A form on the page declares an action to {action_domain}, which differs "
                    f"from the page domain {page_domain}. The entered data may leave the site."
                ),
                evaluated=True,
            )
    return None


def page_meta_refresh_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page):
        return None
    if not _page_field(page, "meta_refresh", False):
        return None
    return Signal(
        id="page_meta_refresh",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_meta_refresh"],
        reason=(
            "The page carries a meta refresh that sends the browser to another address. "
            "This is often used to hide the final destination."
        ),
        evaluated=True,
    )


def page_brand_claim_mismatch_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page):
        return None
    title = str(_page_field(page, "title", "") or "")
    excerpt = str(_page_field(page, "text_excerpt", "") or "")[:1500]
    claims = _text_brand_claims(f"{title} {excerpt}")
    if not claims:
        return None
    return Signal(
        id="page_brand_claim_mismatch",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_brand_claim_mismatch"],
        reason=(
            f"The page text names the brand {', '.join(sorted(claims))} while the "
            f"registrable domain is {_registrable(target)}. The page claims a brand it "
            "does not belong to."
        ),
        evaluated=True,
    )


def page_hidden_form_fields_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page):
        return None
    count = _int_or_none(_page_field(page, "hidden_field_count", 0)) or 0
    if count < _HIDDEN_FIELDS_LIMIT:
        return None
    return Signal(
        id="page_hidden_form_fields",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_hidden_form_fields"],
        reason=(
            f"The fetched page has {count} hidden form field(s). Hidden fields can "
            "carry extra data or hide what a form really sends."
        ),
        evaluated=True,
    )


def page_hidden_login_form_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page):
        return None
    if not _page_field(page, "hidden_auth_form", False):
        return None
    password_count = _int_or_none(_page_field(page, "password_field_count", 0)) or 0
    if not _page_field(page, "has_password_field", False) and password_count < 1:
        return None
    return Signal(
        id="page_hidden_login_form",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_hidden_login_form"],
        reason=(
            "The page has a password form or password field that HTML or CSS hides "
            "from view. A hidden login interface is a strong credential-harvesting "
            "pattern. Hidden dialogs can be legitimate, so this is an indicator, not proof."
        ),
        evaluated=True,
    )


def page_external_iframe_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page):
        return None
    count = _int_or_none(_page_field(page, "external_iframe_count", 0)) or 0
    if count < 1:
        return None
    return Signal(
        id="page_external_iframe",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_external_iframe"],
        reason=(
            f"The page embeds {count} frame(s) from another domain. An outside frame "
            "can show content or collect input outside the page host."
        ),
        evaluated=True,
    )


def page_suspicious_event_handler_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page):
        return None
    count = _int_or_none(_page_field(page, "suspicious_event_handler_count", 0)) or 0
    if count < 1:
        return None
    return Signal(
        id="page_suspicious_event_handler",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_suspicious_event_handler"],
        reason=(
            f"{count} HTML event handler(s) contain a high-risk operation such as eval, "
            "an encoded decode, a redirect or a network send. The script text was read as "
            "data and was not run."
        ),
        evaluated=True,
    )


def page_script_obfuscation_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page):
        return None
    indicators = _int_or_none(_page_field(page, "js_obfuscation_count", 0)) or 0
    decoded = _int_or_none(_page_field(page, "js_decoded_url_count", 0)) or 0
    if indicators < 2 and decoded < 1:
        return None
    return Signal(
        id="page_script_obfuscation",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_script_obfuscation"],
        reason=(
            f"Inline script source has {indicators} encoding or obfuscation indicator(s)"
            + (f" and decoded text contains {decoded} address(es)." if decoded else ".")
            + " A single eval or decode can be legitimate; several together are suspicious."
        ),
        evaluated=True,
    )


def page_script_dynamic_loading_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page):
        return None
    external = _int_or_none(_page_field(page, "js_dynamic_external_script_count", 0)) or 0
    dynamic = _int_or_none(_page_field(page, "js_dynamic_script_count", 0)) or 0
    indicators = _int_or_none(_page_field(page, "js_obfuscation_count", 0)) or 0
    if external >= 1:
        detail = "load a script from another domain"
    elif dynamic >= 1 and indicators >= 2:
        detail = "create script elements alongside obfuscated code"
    else:
        return None
    return Signal(
        id="page_script_dynamic_loading",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_script_dynamic_loading"],
        reason=(
            f"Inline script source appears to {detail}. Dynamic loading can hide what "
            "code runs; the text was not executed and no dynamic script was fetched."
        ),
        evaluated=True,
    )


def page_script_redirect_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page):
        return None
    external = _int_or_none(_page_field(page, "js_external_redirect_count", 0)) or 0
    if external < 1:
        return None
    return Signal(
        id="page_script_redirect",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_script_redirect"],
        reason=(
            f"Inline script source assigns the browser location to an outside address "
            f"in {external} place(s). The destination was only read as text, never visited."
        ),
        evaluated=True,
    )


def page_script_credential_collection_signal(
    target: WebsiteTarget, page: Any = None
) -> Signal | None:
    if not _page_ready(target, page):
        return None
    if not _page_field(page, "js_credential_collection", False):
        return None
    return Signal(
        id="page_script_credential_collection",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_script_credential_collection"],
        reason=(
            "Inline script source reads a password field and sends or stores data with "
            "an outside address or encoded code present. This is static pattern evidence; "
            "the script was not executed."
        ),
        evaluated=True,
    )


def _embedded_url_issue(url: str) -> tuple[str, str] | None:
    try:
        target = normalize_website_url(url)
    except (ValueError, InvalidWebsiteUrlError):
        return None
    if target.is_ip_literal:
        return ("a bare IP address", target.host)
    if any(label.startswith("xn--") for label in target.host.split(".")):
        return ("a punycode host", target.host)
    domain = _registrable(target)
    if domain in _ALL_SHORTENER_HOSTS:
        return ("a URL shortener", domain)
    path = target.path.lower()
    # .js is often a normal external script resource, not a download lure.
    if not path.endswith(".js") and any(
        path.endswith(extension)
        for extension in _SUSPICIOUS_DOWNLOAD_EXTENSIONS
        if extension != ".js"
    ):
        return ("a risky download path", domain)
    value = f"{target.path}?{target.query}" if target.query else target.path
    if _ENCODED_TRICK_RE.search(value):
        return ("an encoded URL sequence", domain)
    if domain.rsplit(".", 1)[-1] in _ALL_SUSPICIOUS_TLDS:
        return ("a suspicious top-level domain", domain)
    for name, _value in parse_qsl(target.query, keep_blank_values=True):
        lowered = name.lower()
        if any(
            word in lowered
            for word in ("password", "passwd", "pwd", "token", "session", "credential", "secret")
        ):
            return ("an authentication parameter in the query", domain)
    return None


def page_embedded_suspicious_url_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page):
        return None
    urls = _page_field(page, "extracted_urls", ()) or ()
    if not isinstance(urls, (list, tuple)):
        return None
    for url in urls[:30]:
        if not isinstance(url, str):
            continue
        issue = _embedded_url_issue(url)
        if issue is None:
            continue
        description, host = issue
        return Signal(
            id="page_embedded_suspicious_url",
            severity=SEVERITY_MEDIUM,
            contribution=WEBSITE_SIGNAL_WEIGHTS["page_embedded_suspicious_url"],
            reason=(
                f"An address extracted from page HTML, CSS or script points to "
                f"{description} ({host}). It was extracted as text and was not fetched."
            ),
            evaluated=True,
        )
    return None


def page_brand_external_resources_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page):
        return None
    title = str(_page_field(page, "title", "") or "")
    excerpt = str(_page_field(page, "text_excerpt", "") or "")[:1500]
    claims = _text_brand_claims(f"{title} {excerpt}")
    if not claims:
        return None
    page_domain = _registrable(target)
    expected_domains = {page_domain}
    for token in claims:
        expected_domains.add(f"{token}.com")
        for brand_domain in BRAND_DOMAINS:
            if brand_domain.split(".", 1)[0] == token:
                expected_domains.add(brand_domain)
    domains = _page_field(page, "external_resource_domains", ()) or ()
    if not isinstance(domains, (list, tuple)):
        return None
    unrelated: list[str] = []
    for domain in domains[:20]:
        if not isinstance(domain, str) or not domain:
            continue
        if domain in expected_domains or domain == page_domain:
            continue
        if domain not in unrelated:
            unrelated.append(domain)
    if len(unrelated) < 2:
        return None
    return Signal(
        id="page_brand_external_resources",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_brand_external_resources"],
        reason=(
            f"The page names the brand {', '.join(sorted(claims))} but loads scripts, "
            f"styles, frames or images from {len(unrelated)} unrelated domain(s) "
            f"({', '.join(sorted(unrelated)[:3])}). This resource relationship is a "
            "lure pattern, not proof of intent."
        ),
        evaluated=True,
    )


def page_css_deceptive_content_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page):
        return None
    if _page_field(page, "hidden_auth_form", False):
        return None
    overlays = _int_or_none(_page_field(page, "css_overlay_rule_count", 0)) or 0
    hidden_rules = _int_or_none(_page_field(page, "css_hidden_rule_count", 0)) or 0
    hidden_elements = _int_or_none(_page_field(page, "hidden_element_count", 0)) or 0
    if overlays < 1 or (hidden_rules < 1 and hidden_elements < 1):
        return None
    return Signal(
        id="page_css_deceptive_content",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_css_deceptive_content"],
        reason=(
            "The page CSS combines a high-layer transparent or full-page overlay with "
            "hidden content. This pattern can hide what the visitor clicks or reads. "
            "Normal responsive and accessibility hiding is not scored."
        ),
        evaluated=True,
    )


def page_password_form_get_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page):
        return None
    if not _page_field(page, "has_password_get_form", False):
        return None
    return Signal(
        id="page_password_form_get",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_password_form_get"],
        reason=(
            "A password form on the page uses the GET method, so the password can "
            "appear in the URL and in logs."
        ),
        evaluated=True,
    )


def page_many_external_scripts_frames_signal(
    target: WebsiteTarget, page: Any = None
) -> Signal | None:
    if not _page_ready(target, page):
        return None
    scripts = _int_or_none(_page_field(page, "external_script_count", 0)) or 0
    frames = _int_or_none(_page_field(page, "iframe_count", 0)) or 0
    total = scripts + frames
    if total < _EXTERNAL_SCRIPTS_FRAMES_LIMIT:
        return None
    return Signal(
        id="page_many_external_scripts_frames",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_many_external_scripts_frames"],
        reason=(
            f"The fetched page loads {scripts} external script(s) and {frames} "
            "frame(s). Many outside resources can hide where content or data goes."
        ),
        evaluated=True,
    )


def _final_target(target: WebsiteTarget, page: Any) -> WebsiteTarget | None:
    final_url = _page_field(page, "final_url", None)
    if not isinstance(final_url, str) or not final_url.strip():
        return target
    try:
        return normalize_website_url(final_url)
    except (ValueError, InvalidWebsiteUrlError):
        return None


def page_redirect_cross_domain_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_fetched(page):
        return None
    final = _final_target(target, page)
    if final is None or final.is_ip_literal or target.is_ip_literal:
        return None
    final_domain = registrable_domain(final.host)
    page_domain = registrable_domain(target.host)
    if not final_domain or not page_domain or final_domain == page_domain:
        return None
    return Signal(
        id="page_redirect_cross_domain",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_redirect_cross_domain"],
        reason=(
            f"The page redirected from {page_domain} to {final_domain}. The final "
            "destination is a different site from the submitted address."
        ),
        evaluated=True,
    )


def page_redirect_to_ip_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_fetched(page) or target.is_ip_literal:
        return None
    final = _final_target(target, page)
    if final is None or not final.is_ip_literal:
        return None
    return Signal(
        id="page_redirect_to_ip",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_redirect_to_ip"],
        reason=(
            f"The page redirected to the bare IP address {final.host}. A named site "
            "normally does not send visitors to an address without a domain name."
        ),
        evaluated=True,
    )


def page_redirect_shortener_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_fetched(page) or target.is_ip_literal:
        return None
    final = _final_target(target, page)
    if final is None or final.is_ip_literal:
        return None
    final_domain = registrable_domain(final.host)
    if final_domain not in _ALL_SHORTENER_HOSTS or final_domain == _registrable(target):
        return None
    return Signal(
        id="page_redirect_shortener",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["page_redirect_shortener"],
        reason=(
            f"The page redirected to the link shortener {final_domain}, which hides "
            "the final destination."
        ),
        evaluated=True,
    )


def tls_cert_new_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page):
        return None
    age = _int_or_none(_page_field(page, "tls_cert_age_days", None))
    if age is None or age < 0 or age > 30:
        return None
    return Signal(
        id="tls_cert_new",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["tls_cert_new"],
        reason=(
            f"The TLS certificate is {age} day(s) old. A very new certificate can "
            "point to a recently set-up site."
        ),
        evaluated=True,
    )


def tls_hostname_mismatch_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_fetched(page):
        return None
    if not _page_field(page, "tls_hostname_mismatch", False):
        return None
    return Signal(
        id="tls_hostname_mismatch",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["tls_hostname_mismatch"],
        reason=(
            f"The TLS certificate names do not match the host {target.host}. The site "
            "is not proven to be the host in the address."
        ),
        evaluated=True,
    )


# Fixed official-domain set for all visual brand entries. The visual rules skip
# these domains so a legitimate brand page is never scored for its own logo.
_ALL_BRAND_OFFICIAL_DOMAINS = frozenset(
    domain for domains in BRAND_OFFICIAL_DOMAINS.values() for domain in domains
)
_VISUAL_CATEGORY_ORDER = (
    "credential_request",
    "mfa_request",
    "payment_request",
    "security_alert",
    "suspicious_instruction",
)


def _is_visual_brand_domain(target: WebsiteTarget) -> bool:
    return not target.is_ip_literal and _registrable(target) in _ALL_BRAND_OFFICIAL_DOMAINS


def _visual_entries(target: WebsiteTarget, page: Any) -> list[dict[str, Any]]:
    """Return only evaluated image entries for a fetched non-brand page."""
    if not _page_ready(target, page) or _is_visual_brand_domain(target):
        return []
    visual = _page_field(page, "visual_analysis", {})
    if not isinstance(visual, dict):
        return []
    images = visual.get("images")
    if not isinstance(images, (list, tuple)):
        return []
    return [item for item in images if isinstance(item, dict) and item.get("status") == "evaluated"]


def _visual_categories(entries: list[dict[str, Any]]) -> set[str]:
    categories: set[str] = set()
    for entry in entries:
        values = entry.get("ocr_categories")
        if isinstance(values, (list, tuple)):
            categories.update(str(item) for item in values if isinstance(item, str))
    return categories & set(_VISUAL_CATEGORY_ORDER)


def _visual_brand_mismatches(
    target: WebsiteTarget, entries: list[dict[str, Any]]
) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """Return one mismatch per brand name, preferring the first image."""
    page_domain = _registrable(target)
    mismatches: list[tuple[dict[str, Any], dict[str, Any]]] = []
    seen: set[str] = set()
    for entry in entries:
        brands = entry.get("brands")
        if not isinstance(brands, (list, tuple)):
            continue
        for brand in brands:
            if not isinstance(brand, dict):
                continue
            name = str(brand.get("name") or "").strip().lower()
            if not name or name in seen:
                continue
            official = BRAND_OFFICIAL_DOMAINS.get(name)
            domain_match = brand.get("domain_match")
            if official is not None:
                domain_match = any(
                    page_domain == domain or page_domain.endswith(f".{domain}")
                    for domain in official
                )
            if domain_match is not False:
                continue
            seen.add(name)
            mismatches.append((entry, brand))
    return mismatches


def _visual_page_context_suspicious(target: WebsiteTarget, page: Any) -> bool:
    """True when URL shape or Phase 1 page facts already look suspicious."""
    url_checks = (
        url_ip_literal_signal,
        punycode_host_signal,
        deceptive_domain_keyword_signal,
        url_credential_path_signal,
        lookalike_domain_signal,
        lookalike_mixed_script_signal,
        url_encoded_trick_signal,
    )
    if any(function(target) is not None for function in url_checks):
        return True
    page_checks = (
        page_brand_claim_mismatch_signal,
        page_external_form_action_signal,
        page_hidden_login_form_signal,
        page_script_credential_collection_signal,
    )
    return any(function(target, page) is not None for function in page_checks)


def _visual_layout_note(entry: dict[str, Any]) -> str:
    """Return a bounded plain-text note from local layout analysis, if present."""
    appearance = entry.get("interface_appearance")
    if not isinstance(appearance, dict):
        return ""
    indicators = appearance.get("indicators")
    if not isinstance(indicators, (list, tuple)):
        return ""
    labels = [str(item).replace("_", " ") for item in indicators[:4] if isinstance(item, str)]
    if not labels:
        return ""
    return f" Local pixel layout observations include {', '.join(labels)}."


def _ocr_category_label(categories: set[str]) -> str:
    labels = {
        "credential_request": "account sign-in or password request",
        "mfa_request": "one-time code or MFA request",
        "payment_request": "payment or card details request",
        "security_alert": "security warning",
        "suspicious_instruction": "suspicious instruction",
    }
    ordered = [labels[item] for item in _VISUAL_CATEGORY_ORDER if item in categories]
    return ", ".join(ordered)


def image_brand_impersonation_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page) or _is_visual_brand_domain(target):
        return None
    entries = _visual_entries(target, page)
    if not entries:
        return None
    mismatches = _visual_brand_mismatches(target, entries)
    if not mismatches:
        return None
    if not _visual_page_context_suspicious(target, page):
        return None
    entry, brand = mismatches[0]
    name = str(brand.get("display_name") or brand.get("name") or "a known brand")
    official = str(brand.get("official_domain") or "its official domain")
    source = str(brand.get("source") or "ocr_text")
    similarity = brand.get("similarity")
    if similarity is None and isinstance(entry.get("visual_similarity"), dict):
        data = entry["visual_similarity"]
        if data.get("brand") == brand.get("name") and data.get("matched"):
            similarity = data.get("score")
    if isinstance(similarity, (int, float)):
        prefix = "contains the brand name in OCR text and " if source != "reference_image" else ""
        basis = (
            f"{prefix}matches a local reference logo with visual similarity "
            f"{float(similarity):.2f} (supporting evidence, not proof)"
        )
    else:
        basis = "contains the brand name in OCR text"
    reference = str(entry.get("image_reference") or "an image")
    return Signal(
        id="image_brand_impersonation",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["image_brand_impersonation"],
        reason=(
            f"An analysed image ({reference}) {basis} for {name}. The page domain "
            f"{_registrable(target)} does not match the official domain {official}, and "
            "separate page evidence is suspicious. This is an indicator, not proof of "
            "ownership or impersonation."
        ),
        evaluated=True,
    )


def image_credential_request_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page) or _is_visual_brand_domain(target):
        return None
    if _page_field(page, "has_password_field", False):
        return None
    password_count = _int_or_none(_page_field(page, "password_field_count", 0)) or 0
    if password_count > 0:
        return None
    entries = _visual_entries(target, page)
    if not entries:
        return None
    categories = _visual_categories(entries)
    if not ({"credential_request", "mfa_request"} & categories):
        return None
    mismatches = _visual_brand_mismatches(target, entries)
    if not (_visual_page_context_suspicious(target, page) or mismatches):
        return None
    matching = next(
        (
            entry
            for entry in entries
            if {"credential_request", "mfa_request"} & set(entry.get("ocr_categories") or ())
        ),
        None,
    )
    reference = str((matching or {}).get("image_reference") or "an image")
    layout_note = _visual_layout_note(matching or {})
    return Signal(
        id="image_credential_request",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["image_credential_request"],
        reason=(
            f"An analysed image ({reference}) has OCR text for a "
            f"{_ocr_category_label(categories & {'credential_request', 'mfa_request'})}. "
            "The page has no HTML password field and has a brand-domain mismatch or "
            f"other suspicious page evidence.{layout_note} OCR text is untrusted website content."
        ),
        evaluated=True,
    )


def image_payment_request_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page) or _is_visual_brand_domain(target):
        return None
    entries = _visual_entries(target, page)
    if not entries:
        return None
    categories = _visual_categories(entries)
    if "payment_request" not in categories:
        return None
    if not _visual_page_context_suspicious(target, page):
        return None
    reference = next(
        (
            str(entry.get("image_reference") or "an image")
            for entry in entries
            if "payment_request" in set(entry.get("ocr_categories") or ())
        ),
        "an image",
    )
    return Signal(
        id="image_payment_request",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["image_payment_request"],
        reason=(
            f"An analysed image ({reference}) has OCR text for payment or card details. "
            "The page has a brand-domain mismatch or other suspicious page evidence, and "
            "payment text is not merely a logo on a normal page. OCR text is untrusted."
        ),
        evaluated=True,
    )


def image_security_alert_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page) or _is_visual_brand_domain(target):
        return None
    entries = _visual_entries(target, page)
    if not entries:
        return None
    categories = _visual_categories(entries)
    if "security_alert" not in categories:
        return None
    if not _visual_page_context_suspicious(target, page):
        return None
    reference = next(
        (
            str(entry.get("image_reference") or "an image")
            for entry in entries
            if "security_alert" in set(entry.get("ocr_categories") or ())
        ),
        "an image",
    )
    return Signal(
        id="image_security_alert",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["image_security_alert"],
        reason=(
            f"An analysed image ({reference}) has OCR text that presents a security alert "
            "or account warning, and separate page evidence is suspicious. OCR text is "
            "untrusted website content and the alert is not verified."
        ),
        evaluated=True,
    )


def image_suspicious_instruction_signal(target: WebsiteTarget, page: Any = None) -> Signal | None:
    if not _page_ready(target, page) or _is_visual_brand_domain(target):
        return None
    entries = _visual_entries(target, page)
    if not entries:
        return None
    categories = _visual_categories(entries)
    if "suspicious_instruction" not in categories:
        return None
    # Do not add a second image rule for the same call to action already
    # described as a credential, payment or security request.
    if categories & {"credential_request", "mfa_request", "payment_request", "security_alert"}:
        return None
    if not _visual_page_context_suspicious(target, page):
        return None
    reference = next(
        (
            str(entry.get("image_reference") or "an image")
            for entry in entries
            if "suspicious_instruction" in set(entry.get("ocr_categories") or ())
        ),
        "an image",
    )
    return Signal(
        id="image_suspicious_instruction",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["image_suspicious_instruction"],
        reason=(
            f"An analysed image ({reference}) has OCR text with a suspicious call to action, "
            "such as a phone, download or remote-access request, and separate page evidence "
            "is suspicious. OCR text is untrusted website content."
        ),
        evaluated=True,
    )


WEBSITE_PAGE_SIGNAL_FUNCTIONS = (
    page_login_form_signal,
    page_external_form_action_signal,
    page_meta_refresh_signal,
    page_brand_claim_mismatch_signal,
    page_hidden_form_fields_signal,
    page_hidden_login_form_signal,
    page_password_form_get_signal,
    page_external_iframe_signal,
    page_suspicious_event_handler_signal,
    page_script_obfuscation_signal,
    page_script_dynamic_loading_signal,
    page_script_redirect_signal,
    page_script_credential_collection_signal,
    page_embedded_suspicious_url_signal,
    page_brand_external_resources_signal,
    page_css_deceptive_content_signal,
    image_brand_impersonation_signal,
    image_credential_request_signal,
    image_payment_request_signal,
    image_security_alert_signal,
    image_suspicious_instruction_signal,
    page_many_external_scripts_frames_signal,
    page_redirect_cross_domain_signal,
    page_redirect_to_ip_signal,
    page_redirect_shortener_signal,
    tls_cert_new_signal,
    tls_hostname_mismatch_signal,
)


def evaluate_website_page_signals(target: WebsiteTarget, page: Any) -> list[Signal]:
    """Evaluate page-content signals in deterministic order."""
    signals: list[Signal] = []
    for function in WEBSITE_PAGE_SIGNAL_FUNCTIONS:
        signal = function(target, page)
        if signal is not None:
            signals.append(signal)
    return signals


def _intel_get(intelligence: Any, name: str, default: Any = None) -> Any:
    if isinstance(intelligence, dict):
        return intelligence.get(name, default)
    return getattr(intelligence, name, default)


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return None


def url_reputation_signal(target: WebsiteTarget, intelligence: Any = None) -> Signal | None:
    entries = _intel_get(intelligence, "urls") or {}
    if not isinstance(entries, dict):
        return None
    entry = entries.get(target.url)
    if not isinstance(entry, dict):
        return None
    count = _int_or_none(entry.get("pulse_count"))
    if count is None or count <= 0:
        return None
    return Signal(
        id="url_reputation_hit",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["url_reputation_hit"],
        reason=(
            f"The URL appears in {count} threat-intelligence pulse(s). "
            "This is provider evidence about the URL, not a verdict."
        ),
        evaluated=True,
    )


def vt_url_reputation_signal(target: WebsiteTarget, intelligence: Any = None) -> Signal | None:
    entries = _intel_get(intelligence, "vt_urls") or {}
    if not isinstance(entries, dict):
        return None
    entry = entries.get(target.url)
    if not isinstance(entry, dict) or entry.get("found") is not True:
        return None
    malicious = _int_or_none(entry.get("malicious"))
    engines = _int_or_none(entry.get("engines_total"))
    if malicious is None or engines is None or engines <= 0:
        return None
    if malicious < VT_URL_DETECTION_THRESHOLD:
        return None
    return Signal(
        id="vt_url_reputation_hit",
        severity=SEVERITY_HIGH,
        contribution=WEBSITE_SIGNAL_WEIGHTS["vt_url_reputation_hit"],
        reason=(
            f"{malicious} of {engines} VirusTotal engines flagged this URL. "
            "A no-record answer stays unscored; this is provider evidence, not a verdict."
        ),
        evaluated=True,
    )


def domain_registration_signal(target: WebsiteTarget, intelligence: Any = None) -> Signal | None:
    if target.is_ip_literal:
        return None
    registrations = _intel_get(intelligence, "registrations") or {}
    if not isinstance(registrations, dict):
        return None
    domain = _registrable(target)
    entry = registrations.get(domain)
    if not isinstance(entry, dict):
        return None
    age_days = _int_or_none(entry.get("age_days"))
    if age_days is None:
        return None
    if age_days <= 30:
        return Signal(
            id="newly_registered_domain",
            severity=SEVERITY_HIGH,
            contribution=WEBSITE_SIGNAL_WEIGHTS["newly_registered_domain"],
            reason=(
                f"The domain {domain} was registered {age_days} day(s) ago. "
                "Registration age comes from public registry data."
            ),
            evaluated=True,
        )
    if age_days <= 90:
        return Signal(
            id="recently_registered_domain",
            severity=SEVERITY_MEDIUM,
            contribution=WEBSITE_SIGNAL_WEIGHTS["recently_registered_domain"],
            reason=(
                f"The domain {domain} was registered {age_days} days ago. "
                "Registration age comes from public registry data."
            ),
            evaluated=True,
        )
    return None


def domain_nxdomain_signal(target: WebsiteTarget, intelligence: Any = None) -> Signal | None:
    dns = _intel_get(intelligence, "dns") or {}
    if not isinstance(dns, dict):
        return None
    entry = dns.get(target.host)
    if not isinstance(entry, dict) or entry.get("exists") is not False:
        return None
    return Signal(
        id="domain_nxdomain",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["domain_nxdomain"],
        reason=(
            f"The DNS resolver answered that the host {target.host} does not exist. "
            "A non-existent domain cannot host a working page."
        ),
        evaluated=True,
    )


def benign_domain_whitelisted_signal(
    target: WebsiteTarget, intelligence: Any = None
) -> Signal | None:
    if target.is_ip_literal:
        return None
    domains = _intel_get(intelligence, "domains") or {}
    if not isinstance(domains, dict):
        return None
    entry = domains.get(target.host) or domains.get(_registrable(target))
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
        contribution=WEBSITE_SIGNAL_WEIGHTS["benign_domain_whitelisted"],
        reason=(
            f"The host {target.host} is listed by the provider as "
            f"{', '.join(sorted(set(hits))[:2])}. External corroboration lowers risk; "
            "it is not proof of legitimacy."
        ),
        evaluated=True,
    )


def domain_no_mail_records_signal(target: WebsiteTarget, intelligence: Any = None) -> Signal | None:
    if target.is_ip_literal:
        return None
    dns = _intel_get(intelligence, "dns") or {}
    if not isinstance(dns, dict):
        return None
    entry = dns.get(target.host)
    if not isinstance(entry, dict) or entry.get("exists") is not True:
        return None
    exchangers = entry.get("mail_exchangers")
    if not isinstance(exchangers, list) or exchangers:
        return None
    return Signal(
        id="domain_no_mail_records",
        severity=SEVERITY_LOW,
        contribution=WEBSITE_SIGNAL_WEIGHTS["domain_no_mail_records"],
        reason=(
            f"The domain {target.host} has no mail exchanger record. A domain that "
            "cannot receive mail is less likely to be an established organisation."
        ),
        evaluated=True,
    )


def free_hosting_platform_signal(target: WebsiteTarget, intelligence: Any = None) -> Signal | None:
    if target.is_ip_literal:
        return None
    host = target.host.lower().rstrip(".")
    for suffix in _FREE_HOSTING_SUFFIXES:
        if host.endswith(f".{suffix}"):
            return Signal(
                id="free_hosting_platform",
                severity=SEVERITY_MEDIUM,
                contribution=WEBSITE_SIGNAL_WEIGHTS["free_hosting_platform"],
                reason=(
                    f"The host is hosted under {suffix}, a platform where anyone can "
                    "publish a page for free. The platform name is not a brand owner."
                ),
                evaluated=True,
            )
    return None


def random_domain_label_signal(target: WebsiteTarget, intelligence: Any = None) -> Signal | None:
    if target.is_ip_literal or _is_brand_domain(target):
        return None
    domain = _registrable(target)
    label = domain.split(".", 1)[0]
    digits = sum(char.isdigit() for char in label)
    letters = sum(char.isalpha() for char in label)
    vowels = sum(char in "aeiou" for char in label)
    if len(label) < 10 or digits < 2 or letters < 4 or vowels > 1:
        return None
    return Signal(
        id="random_domain_label",
        severity=SEVERITY_LOW,
        contribution=WEBSITE_SIGNAL_WEIGHTS["random_domain_label"],
        reason=(
            f"The domain label {label} mixes many digits with few vowels and has no "
            "clear word. Random-looking names are common in short-lived phishing sites."
        ),
        evaluated=True,
    )


WEBSITE_INTELLIGENCE_SIGNAL_FUNCTIONS = (
    url_reputation_signal,
    vt_url_reputation_signal,
    domain_registration_signal,
    domain_nxdomain_signal,
    domain_no_mail_records_signal,
    benign_domain_whitelisted_signal,
    free_hosting_platform_signal,
    random_domain_label_signal,
)


def evaluate_website_intelligence_signals(target: WebsiteTarget, intelligence: Any) -> list[Signal]:
    """Evaluate provider-evidence signals in deterministic order."""
    signals: list[Signal] = []
    for function in WEBSITE_INTELLIGENCE_SIGNAL_FUNCTIONS:
        signal = function(target, intelligence)
        if signal is not None:
            signals.append(signal)
    return signals


# Deterministic evaluation order.
WEBSITE_SIGNAL_FUNCTIONS = (
    url_ip_literal_signal,
    punycode_host_signal,
    userinfo_in_url_signal,
    http_scheme_signal,
    unusual_port_signal,
    suspicious_tld_signal,
    url_shortener_signal,
    deceptive_domain_keyword_signal,
    url_credential_path_signal,
    lookalike_domain_signal,
    lookalike_mixed_script_signal,
    many_subdomains_signal,
    long_url_signal,
    url_encoded_trick_signal,
    url_open_redirect_parameter_signal,
    url_suspicious_download_signal,
)


def corroborated_website_risk_signal(signals: Any) -> Signal | None:
    """Add points when independent rule groups agree on the same site."""
    items = [item for item in signals if getattr(item, "evaluated", False)]
    if any(getattr(item, "id", "") == "benign_domain_whitelisted" for item in items):
        return None
    positives = [item for item in items if int(getattr(item, "contribution", 0) or 0) > 0]
    if len(positives) < 3:
        return None
    groups = {getattr(item, "category", "other") for item in positives}
    if len(groups & {"url", "page", "domain"}) < 2:
        return None
    if not groups & {"page", "domain"}:
        return None
    names = sorted(groups & {"url", "page", "domain"})
    return Signal(
        id="corroborated_website_risk",
        severity=SEVERITY_MEDIUM,
        contribution=WEBSITE_SIGNAL_WEIGHTS["corroborated_website_risk"],
        reason=(
            f"Several independent check groups agree ({', '.join(names)}) with at "
            "least three positive findings. The combined pattern is stronger than "
            "one rule alone."
        ),
        evaluated=True,
    )


def evaluate_website_corroboration(signals: Any) -> list[Signal]:
    """Return the corroboration bonus signal when independent rules agree."""
    signal = corroborated_website_risk_signal(signals)
    return [signal] if signal is not None else []


def evaluate_website_signals(target: WebsiteTarget) -> list[Signal]:
    """Evaluate every pure URL signal in deterministic order."""
    signals: list[Signal] = []
    for function in WEBSITE_SIGNAL_FUNCTIONS:
        signal = function(target)
        if signal is not None:
            signals.append(signal)
    return signals


__all__ = [
    "LONG_URL_LENGTH",
    "VT_URL_DETECTION_THRESHOLD",
    "WEBSITE_INTELLIGENCE_SIGNAL_FUNCTIONS",
    "WEBSITE_PAGE_SIGNAL_FUNCTIONS",
    "WEBSITE_SIGNAL_FUNCTIONS",
    "evaluate_website_corroboration",
    "evaluate_website_intelligence_signals",
    "evaluate_website_page_signals",
    "evaluate_website_signals",
]
