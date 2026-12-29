"""Bounded visual intelligence for website images (Phase 2).

This module reads image bytes as data. It never executes JavaScript, never uses
a browser, never renders a page and never interprets OCR text as instructions.
Every external image request resolves and pins one public address, revalidates
each redirect, verifies TLS, sends no cookie or auth header, and applies size,
pixel, time and count limits. Pillow decodes and inspects images. Local
Tesseract performs OCR on a re-encoded grayscale copy in a private temporary
folder that is removed at once.

Findings from this module are observations for the deterministic rules and the
AI evidence context. A brand match is never proof of ownership or authenticity.
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import http.client
import io
import os
import re
import shutil
import ssl
import subprocess
import tempfile
import time
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from PIL import Image, UnidentifiedImageError

from app.core.config import Settings
from app.services.analysis.signals import registrable_domain
from app.services.analysis.website_fetch import (
    REDIRECT_STATUSES,
    USER_AGENT,
    _address_for,
    _FetchError,
    _PinnedHTTPConnection,
    _PinnedHTTPSConnection,
    _redirect_target,
)
from app.services.analysis.website_url import (
    InvalidWebsiteUrlError,
    WebsiteTarget,
    normalize_website_url,
)

MAX_IMAGE_REDIRECTS = 3
MAX_IMAGE_PIXELS = 4_000_000
MAX_IMAGE_SIDE = 5000
MIN_IMAGE_SIDE = 16
MIN_IMAGE_PIXELS = 256
MAX_REFERENCE_FILES = 50
MAX_REFERENCE_BYTES = 2 * 1024 * 1024
MAX_OCR_SIDE = 1400
MAX_OCR_TEXT_CHARS = 2000
MAX_OCR_LINES = 40
MAX_OCR_STDOUT_CHARS = 2_000_000
MAX_ANALYSIS_SIDE = 256
EDGE_THRESHOLD = 36
CONTENT_ROW_THRESHOLD = 0.01
DIVIDER_COVERAGE = 0.55
MAX_LAYOUT_BANDS = 12
MAX_LAYOUT_DIVIDERS = 8
MAX_INTERFACE_INDICATORS = 8
OCR_GOOD_CONFIDENCE = 0.70
OCR_GOOD_TEXT_CHARS = 4
MAX_ENTRY_BRANDS = 6
VISUAL_SIMILARITY_THRESHOLD = 0.82
REFERENCE_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".webp"})
SUPPORTED_FORMATS = {
    "PNG": "image/png",
    "JPEG": "image/jpeg",
    "WEBP": "image/webp",
    "GIF": "image/gif",
}
_READ_CHUNK_BYTES = 8192
_TEXT_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_BRAND_SEPARATORS_RE = re.compile(r"[^a-z0-9]+")

# Controlled fixed brand vocabulary. Each entry maps the canonical token used by
# the scanner to a display name, official domains and OCR spellings. The list is
# static: no brand data or logo is downloaded. Official-domain matches make a
# brand finding benign; a mismatch is only an indicator and needs page context.
BRAND_OFFICIAL_DOMAINS: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "microsoft": ("microsoft.com", "live.com", "office.com"),
    "google": ("google.com", "gmail.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com",),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com",),
    "instagram": ("instagram.com",),
    "whatsapp": ("whatsapp.com",),
    "linkedin": ("linkedin.com",),
    "outlook": ("outlook.com", "microsoft.com"),
    "office365": ("office.com", "microsoft.com"),
    "binance": ("binance.com",),
    "coinbase": ("coinbase.com",),
    "dropbox": ("dropbox.com",),
    "adobe": ("adobe.com",),
    "steam": ("steampowered.com", "steamcommunity.com"),
    "discord": ("discord.com",),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "zoom": ("zoom.us",),
    "icloud": ("icloud.com", "apple.com"),
    "chase": ("chase.com",),
    "wellsfargo": ("wellsfargo.com",),
    "bankofamerica": ("bankofamerica.com",),
    "citibank": ("citibank.com",),
    "hsbc": ("hsbc.com",),
    "barclays": ("barclays.com",),
    "santander": ("santander.com",),
    "irs": ("irs.gov",),
    "usps": ("usps.com",),
}

_BRAND_DISPLAY: dict[str, str] = {
    "paypal": "PayPal",
    "microsoft": "Microsoft",
    "google": "Google",
    "apple": "Apple",
    "amazon": "Amazon",
    "netflix": "Netflix",
    "facebook": "Facebook",
    "instagram": "Instagram",
    "whatsapp": "WhatsApp",
    "linkedin": "LinkedIn",
    "outlook": "Outlook",
    "office365": "Microsoft 365",
    "binance": "Binance",
    "coinbase": "Coinbase",
    "dropbox": "Dropbox",
    "adobe": "Adobe",
    "steam": "Steam",
    "discord": "Discord",
    "dhl": "DHL",
    "fedex": "FedEx",
    "zoom": "Zoom",
    "icloud": "iCloud",
    "chase": "Chase",
    "wellsfargo": "Wells Fargo",
    "bankofamerica": "Bank of America",
    "citibank": "Citibank",
    "hsbc": "HSBC",
    "barclays": "Barclays",
    "santander": "Santander",
    "irs": "IRS",
    "usps": "USPS",
}

_BRAND_ALIASES: dict[str, tuple[str, ...]] = {
    "paypal": ("paypal",),
    "microsoft": ("microsoft",),
    "google": ("google",),
    "apple": ("apple",),
    "amazon": ("amazon",),
    "netflix": ("netflix",),
    "facebook": ("facebook",),
    "instagram": ("instagram",),
    "whatsapp": ("whatsapp",),
    "linkedin": ("linkedin",),
    "outlook": ("outlook",),
    "office365": ("office 365", "office365", "microsoft 365"),
    "binance": ("binance",),
    "coinbase": ("coinbase",),
    "dropbox": ("dropbox",),
    "adobe": ("adobe",),
    "steam": ("steam",),
    "discord": ("discord",),
    "dhl": ("dhl",),
    "fedex": ("fedex",),
    "zoom": ("zoom",),
    "icloud": ("icloud",),
    "chase": ("chase", "chase bank"),
    "wellsfargo": ("wells fargo",),
    "bankofamerica": ("bank of america",),
    "citibank": ("citibank", "citi bank"),
    "hsbc": ("hsbc",),
    "barclays": ("barclays",),
    "santander": ("santander",),
    "irs": ("irs",),
    "usps": ("usps",),
}

# Supporting colour palettes only. A colour match never creates a brand claim.
_BRAND_COLOR_PALETTES: dict[str, tuple[str, ...]] = {
    "paypal": ("#003087", "#009cde"),
    "microsoft": ("#f25022", "#7fba00", "#00a4ef", "#ffb900"),
    "google": ("#4285f4", "#ea4335", "#fbbc05", "#34a853"),
    "apple": ("#000000",),
    "amazon": ("#ff9900", "#232f3e"),
    "netflix": ("#e50914",),
    "facebook": ("#1877f2",),
    "instagram": ("#e1306c", "#833ab4", "#fd1d1d"),
    "whatsapp": ("#25d366",),
    "linkedin": ("#0a66c2",),
    "outlook": ("#0078d4",),
    "binance": ("#f3ba2f",),
    "dropbox": ("#0061ff",),
    "adobe": ("#ff0000",),
    "steam": ("#1b2838", "#66c0f4"),
    "discord": ("#5865f2",),
    "dhl": ("#ffcc00", "#d40511"),
    "fedex": ("#4d148c", "#ff6600"),
    "zoom": ("#2d8cff",),
    "chase": ("#117aca",),
    "wellsfargo": ("#d71e28", "#ffcd41"),
    "bankofamerica": ("#012169", "#e31837"),
    "citibank": ("#003b70", "#e31b23"),
    "hsbc": ("#db0011",),
    "barclays": ("#00aeef",),
    "santander": ("#ec0000",),
}

_CREDENTIAL_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bpassword\b",
        r"\bsign[\s-]?in\b",
        r"\blog[\s-]?in\b",
        r"\bverify your account\b",
        r"\baccount verification\b",
        r"\bconfirm your identity\b",
        r"\benter your (?:email|username|user name)\b",
        r"\busername\b",
        r"\baccount (?:is )?(?:locked|suspended|limited)\b",
    )
)
_MFA_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bone[\s-]?time (?:code|password)\b",
        r"\bverification code\b",
        r"\bsecurity code\b",
        r"\bauthenticator\b",
        r"\b\d{4,8}[\s-]?digit\b",
        r"\b(?:2fa|mfa|otp)\b",
        r"\benter the code\b",
    )
)
_PAYMENT_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bcredit card\b",
        r"\bdebit card\b",
        r"\bcard number\b",
        r"\bcvv\b",
        r"\bcvc\b",
        r"\bbilling address\b",
        r"\bpayment\b",
        r"\bpay now\b",
        r"\bbank account\b",
        r"\brouting number\b",
        r"\bgift card\b",
        r"\bwire transfer\b",
    )
)
_SECURITY_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bsecurity alert\b",
        r"\baccount (?:is )?(?:locked|suspended|disabled|compromised)\b",
        r"\bunusual activity\b",
        r"\bvirus\b",
        r"\bmalware\b",
        r"\binfected\b",
        r"\bwindows defender\b",
        r"\bimmediate action\b",
        r"\baccount will be closed\b",
        r"\bunauthorized (?:login|access)\b",
    )
)
_INSTRUCTION_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bcall (?:this|now|us)\b",
        r"\bcall this number\b",
        r"\bdownload (?:now|and run)\b",
        r"\binstall (?:this|the) (?:app|software)\b",
        r"\bgift card\b",
        r"\bwire transfer\b",
        r"\bremote access\b",
        r"\bteamviewer\b",
        r"\banydesk\b",
        r"\bdo not close\b",
        r"\bact now\b",
        r"\burgent\b",
        r"\bscan this\b",
    )
)
_CATEGORY_PATTERNS: tuple[tuple[str, tuple[re.Pattern[str], ...]], ...] = (
    ("credential_request", _CREDENTIAL_PATTERNS),
    ("mfa_request", _MFA_PATTERNS),
    ("payment_request", _PAYMENT_PATTERNS),
    ("security_alert", _SECURITY_PATTERNS),
    ("suspicious_instruction", _INSTRUCTION_PATTERNS),
)
_IMAGE_URL_KEYWORDS = (
    "logo",
    "brand",
    "login",
    "signin",
    "sign-in",
    "account",
    "verify",
    "secure",
    "payment",
    "bank",
    "checkout",
    "banner",
    "alert",
    "warning",
    "password",
)
_TRACKING_URL_KEYWORDS = (
    "pixel",
    "beacon",
    "spacer",
    "tracker",
    "analytics",
    "1x1",
)


@dataclass(frozen=True, slots=True)
class FetchedImage:
    """Result of one controlled image GET. Error codes are safe to expose."""

    data: bytes | None = None
    status_code: int | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class DecodedImage:
    """A fully decoded, format-checked, still image."""

    image: Image.Image
    format: str
    mime_type: str
    width: int
    height: int


@dataclass(frozen=True, slots=True)
class OcrResult:
    """Bounded OCR output. Text is untrusted website content."""

    status: str
    text: str = ""
    confidence: float | None = None
    lines: tuple[dict[str, Any], ...] = ()
    error: str | None = None


@dataclass(frozen=True, slots=True)
class ReferenceImage:
    """One operator-supplied reference logo hash."""

    brand: str
    official_domains: tuple[str, ...]
    perceptual_hash: str


def fetch_image_bytes(
    url: str,
    settings: Settings,
    *,
    timeout_seconds: float | None = None,
) -> FetchedImage:
    """GET one public image with pinned DNS, TLS checks and a hard byte cap.

    Never raises. The declared MIME type and URL extension are not trusted here;
    the caller verifies the actual bytes. No cookie or auth header is sent.
    """
    if not getattr(settings, "website_image_enabled", True):
        return FetchedImage(error="disabled")
    try:
        current_target = normalize_website_url(url)
    except (ValueError, InvalidWebsiteUrlError):
        return FetchedImage(error="invalid_url")
    maximum = settings.website_image_max_bytes
    configured = (
        timeout_seconds
        if timeout_seconds is not None
        else float(settings.website_image_timeout_seconds)
    )
    deadline = time.monotonic() + max(0.1, configured)
    try:
        for hop in range(MAX_IMAGE_REDIRECTS + 1):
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
                        "Accept": "image/png,image/jpeg,image/webp,image/gif,image/*;q=0.5",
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
                        return FetchedImage(status_code=status, error="invalid_redirect")
                    if hop >= MAX_IMAGE_REDIRECTS:
                        raise _FetchError("redirect_limit")
                    next_url = _redirect_target(current_target.url, location)
                    current_target = normalize_website_url(next_url)
                    continue
                if status != 200:
                    return FetchedImage(status_code=status, error="http_status")

                declared_length = response.getheader("Content-Length")
                if (
                    declared_length
                    and declared_length.strip().isdigit()
                    and int(declared_length.strip()) > maximum
                ):
                    return FetchedImage(status_code=status, error="too_large")

                chunks: list[bytes] = []
                total = 0
                while total < maximum:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise _FetchError("timeout")
                    if connection.sock is not None:
                        connection.sock.settimeout(max(0.05, remaining))
                    chunk = response.read1(min(_READ_CHUNK_BYTES, maximum - total))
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
                        return FetchedImage(status_code=status, error="too_large")
                return FetchedImage(data=b"".join(chunks), status_code=status)
            finally:
                with contextlib.suppress(Exception):
                    connection.close()
        raise _FetchError("redirect_limit")
    except _FetchError as exc:
        return FetchedImage(error=exc.code)
    except TimeoutError:
        return FetchedImage(error="timeout")
    except ssl.SSLError:
        return FetchedImage(error="tls_failed")
    except (OSError, http.client.HTTPException):
        return FetchedImage(error="connection_failed")
    except Exception:
        return FetchedImage(error="fetch_failed")


def decode_image_bytes(data: bytes, *, max_bytes: int) -> tuple[DecodedImage | None, str | None]:
    """Verify one image by its bytes only and decode it within strict limits.

    Rejects SVG, unsupported formats, multi-frame images, malformed data,
    oversized files, oversized dimensions and decompression bombs. Never renders
    active content and never writes a file.
    """
    if not isinstance(data, (bytes, bytearray)) or not data:
        return None, "malformed_image"
    if len(data) > max_bytes:
        return None, "too_large"
    head = bytes(data[:512]).lstrip().lower()
    if head.startswith(b"<svg") or (head.startswith(b"<?xml") and b"<svg" in head):
        return None, "unsupported_format"
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data)) as probe:
                fmt = (probe.format or "").upper()
                if fmt not in SUPPORTED_FORMATS:
                    return None, "unsupported_format"
                if getattr(probe, "is_animated", False) or getattr(probe, "n_frames", 1) > 1:
                    return None, "unsupported_format"
                width, height = probe.size
                if width <= 0 or height <= 0:
                    return None, "malformed_image"
                if (
                    width > MAX_IMAGE_SIDE
                    or height > MAX_IMAGE_SIDE
                    or width * height > MAX_IMAGE_PIXELS
                ):
                    return None, "decompression_bomb"
                probe.verify()
            image = Image.open(io.BytesIO(data))
            image.load()
    except (Image.DecompressionBombError, Image.DecompressionBombWarning):
        return None, "decompression_bomb"
    except UnidentifiedImageError:
        return None, "malformed_image"
    except Exception:
        return None, "malformed_image"
    if image.width * image.height > MAX_IMAGE_PIXELS:
        with contextlib.suppress(Exception):
            image.close()
        return None, "decompression_bomb"
    mime_type = SUPPORTED_FORMATS[fmt]
    return (
        DecodedImage(
            image=image,
            format=fmt,
            mime_type=mime_type,
            width=image.width,
            height=image.height,
        ),
        None,
    )


def flatten_on_white(image: Image.Image) -> Image.Image:
    """Convert any decoded mode to RGB, compositing transparency on white."""
    if image.mode in {"RGBA", "LA"} or (image.mode == "P" and "transparency" in image.info):
        rgba = image.convert("RGBA")
        background = Image.new("RGB", rgba.size, "white")
        background.paste(rgba, mask=rgba.split()[-1])
        with contextlib.suppress(Exception):
            rgba.close()
        return background
    return image.convert("RGB")


def perceptual_hash(image: Image.Image) -> str:
    """Return a 64-bit difference hash as 16 lowercase hex characters."""
    gray = image.convert("L").resize((9, 8), Image.Resampling.LANCZOS)
    values = list(gray.get_flattened_data())
    bits = 0
    for row in range(8):
        offset = row * 9
        for column in range(8):
            bits = (bits << 1) | (1 if values[offset + column] > values[offset + column + 1] else 0)
    return f"{bits:016x}"


def hash_similarity(left: str, right: str) -> float:
    """Compare two hex perceptual hashes as 1.0 (equal) down to 0.0."""
    try:
        left_value = int(left, 16)
        right_value = int(right, 16)
    except (TypeError, ValueError):
        return 0.0
    return round(1.0 - ((left_value ^ right_value).bit_count() / 64.0), 3)


def dominant_colors(image: Image.Image) -> list[str]:
    """Return up to four dominant non-neutral colours from a small thumbnail."""
    small = image.copy()
    small.thumbnail((64, 64))
    colors: list[str] = []
    try:
        quantized = small.quantize(colors=5, method=Image.Quantize.MEDIANCUT)
        palette = quantized.getpalette() or []
        entries = quantized.getcolors() or []
    except Exception:
        return []
    fallback: list[str] = []
    for _count, index in sorted(entries, key=lambda item: item[0], reverse=True):
        offset = index * 3
        if offset + 2 >= len(palette):
            continue
        red, green, blue = palette[offset : offset + 3]
        value = f"#{red:02x}{green:02x}{blue:02x}"
        if value in fallback:
            continue
        fallback.append(value)
        high = max(red, green, blue)
        low = min(red, green, blue)
        neutral = high - low <= 38 or high <= 35 or low >= 225
        if neutral:
            continue
        colors.append(value)
        if len(colors) >= 4:
            break
    if not fallback:
        fallback.append("#000000")
    return colors or fallback[:4]


def _hex_rgb(value: str) -> tuple[int, int, int] | None:
    text = value.strip().lstrip("#")
    if len(text) != 6:
        return None
    try:
        return (int(text[0:2], 16), int(text[2:4], 16), int(text[4:6], 16))
    except ValueError:
        return None


def color_similarity(colors: list[str], brand: str) -> float | None:
    """Supporting colour similarity against one fixed brand palette."""
    palette = _BRAND_COLOR_PALETTES.get(brand)
    if not palette or not colors:
        return None
    palette_rgb = [_hex_rgb(item) for item in palette]
    scores: list[float] = []
    for color in colors:
        rgb = _hex_rgb(color)
        if rgb is None:
            continue
        best = min(
            (
                ((rgb[0] - other[0]) ** 2 + (rgb[1] - other[1]) ** 2 + (rgb[2] - other[2]) ** 2)
                ** 0.5
            )
            / (3**0.5 * 255)
            for other in palette_rgb
            if other is not None
        )
        scores.append(max(0.0, 1.0 - best * 2.0))
    if not scores:
        return None
    text = f"{sum(scores) / len(scores):.3f}"
    return min(1.0, float(text))


def _rgb_hex(red: int, green: int, blue: int) -> str:
    return f"#{red:02x}{green:02x}{blue:02x}"


def _luminance(red: int, green: int, blue: int) -> float:
    return (0.2126 * red + 0.7152 * green + 0.0722 * blue) / 255.0


def _count_runs(flags: list[bool], limit: int) -> int:
    runs = 0
    previous = False
    for flag in flags:
        if flag and not previous:
            runs += 1
            if runs >= limit:
                return runs
        previous = flag
    return runs


def _analysis_thumbnail(rgb: Image.Image) -> Image.Image:
    thumbnail = rgb.copy()
    thumbnail.thumbnail((MAX_ANALYSIS_SIDE, MAX_ANALYSIS_SIDE), Image.Resampling.LANCZOS)
    return thumbnail


def analyze_layout(rgb: Image.Image) -> dict[str, Any]:
    """Measure bounded pixel layout facts from a decoded image.

    The image is first reduced to at most 256 px per side (65,536 pixels).
    The result describes background, whitespace, content bands, dividers and
    colour variety. It is an observation for rules and AI evidence, never a
    verdict or a brand claim. It never renders or executes image content.
    """
    thumbnail = _analysis_thumbnail(rgb)
    try:
        width, height = thumbnail.size
        if width < 1 or height < 1:
            return {}
        pixels = list(thumbnail.get_flattened_data())
    except Exception:
        return {}
    finally:
        with contextlib.suppress(Exception):
            thumbnail.close()
    total = len(pixels)
    if total == 0:
        return {}

    bins: dict[tuple[int, int, int], list[int]] = {}
    for red, green, blue in pixels:
        key = (red >> 4, green >> 4, blue >> 4)
        bucket = bins.get(key)
        if bucket is None:
            bins[key] = [1, red, green, blue]
        else:
            bucket[0] += 1
            bucket[1] += red
            bucket[2] += green
            bucket[3] += blue
    _, red_sum, green_sum, blue_sum = max(bins.values(), key=lambda item: item[0])
    background_count = max(item[0] for item in bins.values())
    background = (
        round(red_sum / background_count),
        round(green_sum / background_count),
        round(blue_sum / background_count),
    )
    background_hex = _rgb_hex(*background)
    background_luminance = _luminance(*background)
    if background_luminance >= 0.62:
        theme = "light"
    elif background_luminance <= 0.35:
        theme = "dark"
    else:
        theme = "mixed"

    background_lookup = {
        key for key, _value in bins.items() if _color_distance(key, background) <= 28
    }
    row_counts = [0] * height
    column_counts = [0] * width
    non_background_count = 0
    colorfulness = 0.0
    luminance = [0.0] * total
    for index, (red, green, blue) in enumerate(pixels):
        luminance[index] = 0.2126 * red + 0.7152 * green + 0.0722 * blue
        key = (red >> 4, green >> 4, blue >> 4)
        if key in background_lookup:
            continue
        y = index // width
        x = index - y * width
        row_counts[y] += 1
        column_counts[x] += 1
        non_background_count += 1
        high = max(red, green, blue)
        low = min(red, green, blue)
        colorfulness += (high - low) / 255.0
    whitespace_ratio = round(1.0 - non_background_count / total, 3)
    if non_background_count:
        colorfulness = round(colorfulness / non_background_count, 3)

    row_flags = [count / width >= CONTENT_ROW_THRESHOLD for count in row_counts]
    column_flags = [count / height >= CONTENT_ROW_THRESHOLD for count in column_counts]
    content_bands = _count_runs(row_flags, MAX_LAYOUT_BANDS)
    content_columns = _count_runs(column_flags, MAX_LAYOUT_BANDS)

    edge_pixels = 0
    horizontal_edge_rows: list[bool] = []
    vertical_edge_columns = [0] * width
    for y in range(height):
        row_edges = 0
        offset = y * width
        for x in range(width):
            value = luminance[offset + x]
            horizontal = x > 0 and abs(value - luminance[offset + x - 1]) >= EDGE_THRESHOLD
            vertical = y > 0 and abs(value - luminance[offset - width + x]) >= EDGE_THRESHOLD
            if vertical:
                row_edges += 1
            if horizontal:
                vertical_edge_columns[x] += 1
            if horizontal or vertical:
                edge_pixels += 1
        horizontal_edge_rows.append(row_edges / width >= DIVIDER_COVERAGE)
    vertical_flags = [count / height >= DIVIDER_COVERAGE for count in vertical_edge_columns]
    return {
        "background_color": background_hex,
        "theme": theme,
        "whitespace_ratio": whitespace_ratio,
        "edge_density": round(edge_pixels / total, 3),
        "colorfulness": colorfulness,
        "content_bands": content_bands,
        "content_columns": content_columns,
        "horizontal_dividers": _count_runs(horizontal_edge_rows, MAX_LAYOUT_DIVIDERS),
        "vertical_dividers": _count_runs(vertical_flags, MAX_LAYOUT_DIVIDERS),
    }


def _color_distance(key: tuple[int, int, int], background: tuple[int, int, int]) -> int:
    red = (key[0] << 4) + 8 - background[0]
    green = (key[1] << 4) + 8 - background[1]
    blue = (key[2] << 4) + 8 - background[2]
    return int((red * red + green * green + blue * blue) ** 0.5)


def _map_ocr_lines(
    lines: list[dict[str, Any]],
    angle: int,
    source_size: tuple[int, int],
    target_size: tuple[int, int],
) -> list[dict[str, Any]]:
    """Map OCR line boxes from a rotated, scaled pass back to the original image."""
    source_width, source_height = source_size
    target_width, target_height = target_size
    if angle in {90, 270}:
        prepared_width, prepared_height = source_height, source_width
    else:
        prepared_width, prepared_height = source_width, source_height
    if min(prepared_width, prepared_height, target_width, target_height) <= 0:
        return lines
    scale_x = target_width / prepared_width
    scale_y = target_height / prepared_height
    mapped: list[dict[str, Any]] = []
    for line in lines:
        bbox = line.get("bbox")
        if not isinstance(bbox, (list, tuple)) or len(bbox) != 4:
            mapped.append(line)
            continue
        x, y, width, height = (float(value) for value in bbox)
        x0, y0, x1, y1 = x, y, x + width, y + height
        if angle == 90:
            px0, py0 = prepared_width - y1, x0
            px1, py1 = prepared_width - y0, x1
        elif angle == 270:
            px0, py0 = y0, prepared_height - x1
            px1, py1 = y1, prepared_height - x0
        elif angle == 180:
            px0, py0 = prepared_width - x1, prepared_height - y1
            px1, py1 = prepared_width - x0, prepared_height - y0
        else:
            px0, py0, px1, py1 = x0, y0, x1, y1
        left = max(0, min(target_width, round(min(px0, px1) * scale_x)))
        top = max(0, min(target_height, round(min(py0, py1) * scale_y)))
        right = max(left, min(target_width, round(max(px0, px1) * scale_x)))
        bottom = max(top, min(target_height, round(max(py0, py1) * scale_y)))
        copied = dict(line)
        copied["bbox"] = [left, top, max(1, right - left), max(1, bottom - top)]
        mapped.append(copied)
    return mapped


def analyze_typography(
    width: int, height: int, lines: list[dict[str, Any]] | tuple[dict[str, Any], ...]
) -> dict[str, Any]:
    """Measure bounded text typography from OCR line boxes on the original image."""
    if width < 1 or height < 1:
        return {}
    entries: list[tuple[dict[str, Any], int, int, int, int]] = []
    for line in lines:
        if not isinstance(line, dict):
            continue
        bbox = line.get("bbox")
        if not isinstance(bbox, (list, tuple)) or len(bbox) != 4:
            continue
        try:
            x, y, box_width, box_height = (int(value) for value in bbox)
        except (TypeError, ValueError):
            continue
        box_width = max(0, box_width)
        box_height = max(0, box_height)
        if box_width <= 0 or box_height <= 0:
            continue
        entries.append((line, x, y, box_width, box_height))
        if len(entries) >= MAX_OCR_LINES:
            break
    if not entries:
        return {
            "line_count": 0,
            "tallest_line_height_ratio": 0.0,
            "median_line_height_ratio": 0.0,
            "line_height_spread": 0.0,
            "text_coverage_ratio": 0.0,
            "alignment": "none",
            "centered_line_ratio": 0.0,
            "uppercase_line_ratio": 0.0,
            "heading_line_count": 0,
        }

    ratios = sorted(box_height / height for _line, _x, _y, _w, box_height in entries)
    ratio_count = len(ratios)
    median_ratio = ratios[ratio_count // 2]
    tallest_ratio = ratios[-1]
    spread = round((ratios[-1] - ratios[0]) / ratios[-1], 3) if ratios[-1] > 0 else 0.0
    heading_threshold = max(0.055, median_ratio * 1.3)
    heading_count = sum(1 for ratio in ratios if ratio >= heading_threshold and ratio >= 0.045)
    coverage = 0.0
    center_count = 0
    uppercase_count = 0
    alignments: list[str] = []
    for line, x, _y, box_width, box_height in entries:
        coverage += min(width * height, box_width * box_height)
        center_offset = abs((x + box_width / 2) - width / 2)
        left_margin = x
        right_margin = width - x - box_width
        if center_offset <= 0.08 * width and min(left_margin, right_margin) >= 0.06 * width:
            center_count += 1
            alignments.append("center")
        elif left_margin <= right_margin:
            alignments.append("left")
        else:
            alignments.append("right")
        text = str(line.get("text") or "")
        letters = [character for character in text if character.isalpha()]
        if len(letters) >= 3 and all(character.isupper() for character in letters):
            uppercase_count += 1
    dominant = max(set(alignments), key=alignments.count)
    alignment = dominant if alignments.count(dominant) / len(alignments) >= 0.6 else "mixed"
    return {
        "line_count": len(entries),
        "tallest_line_height_ratio": round(tallest_ratio, 3),
        "median_line_height_ratio": round(median_ratio, 3),
        "line_height_spread": spread,
        "text_coverage_ratio": round(min(1.0, coverage / (width * height)), 3),
        "alignment": alignment,
        "centered_line_ratio": round(center_count / len(entries), 3),
        "uppercase_line_ratio": round(uppercase_count / len(entries), 3),
        "heading_line_count": heading_count,
    }


def analyze_interface_appearance(
    layout: dict[str, Any], typography: dict[str, Any]
) -> dict[str, Any]:
    """Combine bounded layout and typography facts into interface observations."""
    if not layout:
        return {}
    indicators: list[str] = []
    horizontal = int(layout.get("horizontal_dividers") or 0)
    vertical = int(layout.get("vertical_dividers") or 0)
    bands = int(layout.get("content_bands") or 0)
    columns = int(layout.get("content_columns") or 0)
    if horizontal >= 1:
        indicators.append("horizontal_dividers")
    if horizontal >= 1 and vertical >= 1:
        indicators.append("panel_borders")
    if bands >= 3:
        indicators.append("stacked_bands")
    if columns >= 3:
        indicators.append("multi_column")
    if typography.get("alignment") == "center":
        indicators.append("centered_text")
    if int(typography.get("heading_line_count") or 0) >= 1:
        indicators.append("heading_text")
    if float(typography.get("uppercase_line_ratio") or 0.0) >= 0.5:
        indicators.append("uppercase_text")
    if float(layout.get("whitespace_ratio") or 0.0) >= 0.75:
        indicators.append("generous_whitespace")
    return {
        "theme": str(layout.get("theme") or "mixed"),
        "background_color": str(layout.get("background_color") or ""),
        "colorfulness": float(layout.get("colorfulness") or 0.0),
        "indicators": indicators[:MAX_INTERFACE_INDICATORS],
    }


def _reference_brand(stem: str) -> str | None:
    normalized = _BRAND_SEPARATORS_RE.sub("", stem.lower())
    if not normalized:
        return None
    for brand in sorted(BRAND_OFFICIAL_DOMAINS, key=len, reverse=True):
        if normalized == brand or normalized.startswith(brand):
            return brand
    return None


def load_reference_images(directory: Path | None) -> tuple[ReferenceImage, ...]:
    """Load operator-supplied local reference logos as perceptual hashes.

    Missing or invalid directories are treated as no references. Symlinks and
    oversized or malformed files are skipped. No path is returned to a caller.
    """
    if directory is None:
        return ()
    try:
        root = Path(directory)
        if not root.is_dir():
            return ()
        candidates = sorted(root.iterdir())[:MAX_REFERENCE_FILES]
    except OSError:
        return ()
    references: list[ReferenceImage] = []
    for path in candidates:
        try:
            if path.is_symlink() or not path.is_file():
                continue
            if path.suffix.lower() not in REFERENCE_SUFFIXES:
                continue
            if path.stat().st_size > MAX_REFERENCE_BYTES:
                continue
            brand = _reference_brand(path.stem)
            if brand is None:
                continue
            data = path.read_bytes()
        except OSError:
            continue
        decoded, error = decode_image_bytes(data, max_bytes=MAX_REFERENCE_BYTES)
        if error or decoded is None:
            continue
        try:
            rgb = flatten_on_white(decoded.image)
            references.append(
                ReferenceImage(
                    brand=brand,
                    official_domains=BRAND_OFFICIAL_DOMAINS[brand],
                    perceptual_hash=perceptual_hash(rgb),
                )
            )
        except Exception:  # noqa: S112 - one bad reference file is skipped
            continue
        finally:
            with contextlib.suppress(Exception):
                decoded.image.close()
        if len(references) >= MAX_REFERENCE_FILES:
            break
    return tuple(references)


@functools.lru_cache(maxsize=1)
def _tesseract_binary() -> str | None:
    return shutil.which("tesseract")


def ocr_available() -> bool:
    """True when a local Tesseract executable is reachable."""
    _tesseract_binary.cache_clear()
    return bool(_tesseract_binary())


def _clean_ocr_text(text: str) -> str:
    return _TEXT_CONTROL_RE.sub(" ", text).strip()


def _prepare_for_ocr(rgb: Image.Image) -> Image.Image:
    gray = rgb.convert("L")
    width, height = gray.size
    longest = max(width, height)
    if longest <= 0:
        return gray
    if longest > MAX_OCR_SIDE:
        scale = MAX_OCR_SIDE / longest
        gray = gray.resize(
            (max(1, int(width * scale)), max(1, int(height * scale))),
            Image.Resampling.LANCZOS,
        )
    elif longest < 800:
        scale = min(2.0, 1500 / longest)
        gray = gray.resize(
            (max(1, int(width * scale)), max(1, int(height * scale))),
            Image.Resampling.LANCZOS,
        )
    return gray


def _parse_tsv(stdout: str) -> tuple[str, float | None, list[dict[str, Any]]]:
    groups: dict[tuple[str, str, str], dict[str, Any]] = {}
    order: list[tuple[str, str, str]] = []
    for row in stdout[:MAX_OCR_STDOUT_CHARS].splitlines():
        if row.startswith("level\t"):
            continue
        columns = row.split("\t", 11)
        if len(columns) != 12 or columns[0] != "5":
            continue
        word = _clean_ocr_text(columns[11])
        if not word:
            continue
        try:
            left = int(columns[6])
            top = int(columns[7])
            width = int(columns[8])
            height = int(columns[9])
            confidence = max(0.0, min(100.0, float(columns[10])))
        except ValueError:
            continue
        key = (columns[2], columns[3], columns[4])
        if key not in groups:
            groups[key] = {
                "words": [],
                "left": left,
                "top": top,
                "right": left + width,
                "bottom": top + height,
                "confidence": [],
            }
            order.append(key)
        group = groups[key]
        group["words"].append(word)
        group["left"] = min(group["left"], left)
        group["top"] = min(group["top"], top)
        group["right"] = max(group["right"], left + width)
        group["bottom"] = max(group["bottom"], top + height)
        group["confidence"].append(confidence)
    lines: list[dict[str, Any]] = []
    all_confidences: list[float] = []
    for key in order[:MAX_OCR_LINES]:
        group = groups[key]
        text = _clean_ocr_text(" ".join(group["words"]))
        if not text:
            continue
        values = group["confidence"]
        all_confidences.extend(values)
        lines.append(
            {
                "text": text,
                "bbox": [
                    int(group["left"]),
                    int(group["top"]),
                    int(group["right"] - group["left"]),
                    int(group["bottom"] - group["top"]),
                ],
                "confidence": round(sum(values) / len(values) / 100.0, 3) if values else None,
            }
        )
    if not all_confidences:
        return "", None, lines
    return (
        "\n".join(line["text"] for line in lines)[:MAX_OCR_TEXT_CHARS],
        round(sum(all_confidences) / len(all_confidences) / 100.0, 3),
        lines,
    )


def _tesseract_once(
    prepared: Image.Image, timeout_seconds: float
) -> tuple[str, float | None, list[dict[str, Any]]] | str:
    binary = _tesseract_binary()
    if not binary:
        return "ocr_unavailable"
    with tempfile.TemporaryDirectory(prefix="phishguard-ocr-") as folder:
        source = os.path.join(folder, "image.png")
        try:
            prepared.save(source, format="PNG")
        except Exception:
            return "ocr_failed"
        try:
            # No shell; binary comes from shutil.which and arguments are fixed.
            completed = subprocess.run(  # noqa: S603
                [binary, source, "stdout", "-l", "eng", "--psm", "6", "tsv"],
                capture_output=True,
                text=True,
                timeout=max(0.2, timeout_seconds),
                check=False,
                env={
                    "PATH": os.environ.get("PATH", ""),
                    "LC_ALL": "C.UTF-8",
                    "OMP_THREAD_LIMIT": "1",
                },
            )
        except subprocess.TimeoutExpired:
            return "ocr_timeout"
        except OSError:
            return "ocr_failed"
    if completed.returncode != 0:
        return "ocr_failed"
    text, confidence, lines = _parse_tsv(completed.stdout or "")
    return text, confidence, lines


def run_ocr(image: Image.Image, *, timeout_seconds: float | None = None) -> OcrResult:
    """OCR a decoded RGB image with local Tesseract and bounded attempts.

    A quick first pass uses PSM 6. If the pass finds little or low-confidence
    text, three rotations are tried within the same time budget and the best
    scored result wins. Output is plain data and is never executed.
    """
    if not _tesseract_binary():
        return OcrResult(status="unavailable", error="ocr_unavailable")
    budget = float(timeout_seconds or 8)
    deadline = time.monotonic() + max(0.2, budget)
    original_size = image.size
    prepared = _prepare_for_ocr(image)
    # Rank by OCR confidence first, then by text length. Noisy rotated text can
    # be long with low confidence; a correct rotated pass is short and confident.
    best: tuple[float, int, str, float | None, list[dict[str, Any]]] | None = None
    timed_out = False
    failed = False
    saw_success = False
    for angle in (0, 90, 270, 180):
        remaining = deadline - time.monotonic()
        if remaining <= 0.05:
            timed_out = True
            break
        candidate = (
            prepared
            if angle == 0
            else prepared.rotate(
                angle, expand=True, fillcolor=255, resample=Image.Resampling.BICUBIC
            )
        )
        candidate_size = candidate.size
        try:
            outcome = _tesseract_once(candidate, min(remaining, budget))
        finally:
            if candidate is not prepared:
                with contextlib.suppress(Exception):
                    candidate.close()
        if isinstance(outcome, str):
            if outcome == "ocr_unavailable":
                return OcrResult(status="unavailable", error="ocr_unavailable")
            if outcome == "ocr_timeout":
                timed_out = True
            else:
                failed = True
        else:
            saw_success = True
            text, confidence, lines = outcome
            mapped_lines = _map_ocr_lines(lines, angle, candidate_size, original_size)
            rank = (confidence if confidence is not None else 0.0, len(text))
            if best is None or rank > (best[0], best[1]):
                best = (rank[0], rank[1], text, confidence, mapped_lines)
        first_pass_good = (
            saw_success
            and best is not None
            and len(best[2]) >= OCR_GOOD_TEXT_CHARS
            and (best[3] is not None and best[3] >= OCR_GOOD_CONFIDENCE)
        )
        if angle == 0 and first_pass_good:
            break
        if (
            saw_success
            and best is not None
            and angle != 0
            and best[3] is not None
            and best[3] >= 0.85
            and len(best[2]) >= 16
        ):
            # A clear rotated result is enough; stop extra passes when time is short.
            break
    with contextlib.suppress(Exception):
        prepared.close()
    if best is not None:
        return OcrResult(
            status="evaluated",
            text=best[2],
            confidence=best[3],
            lines=tuple(best[4]),
        )
    if timed_out:
        return OcrResult(status="timeout", error="ocr_timeout")
    if failed:
        return OcrResult(status="failed", error="ocr_failed")
    return OcrResult(status="evaluated", text="", confidence=None, lines=())


def classify_ocr_text(text: str) -> list[str]:
    """Return ordered prompt categories found in untrusted OCR text."""
    lowered = (text or "").lower()[:4000]
    if not lowered.strip():
        return []
    categories: list[str] = []
    for category, patterns in _CATEGORY_PATTERNS:
        if any(pattern.search(lowered) for pattern in patterns):
            categories.append(category)
    return categories


def _domain_matches(page_domain: str, official_domains: tuple[str, ...]) -> bool:
    if not page_domain:
        return False
    for domain in official_domains:
        if page_domain == domain or page_domain.endswith(f".{domain}"):
            return True
    return False


def _brand_entries_from_text(
    text: str, page_domain: str, limit: int = MAX_ENTRY_BRANDS
) -> list[dict[str, Any]]:
    lowered = (text or "").lower()[:4000]
    if not lowered.strip():
        return []
    entries: list[dict[str, Any]] = []
    for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
        aliases = _BRAND_ALIASES.get(brand, (brand,))
        if not any(
            re.search(rf"(?<![a-z0-9]){re.escape(alias)}(?![a-z0-9])", lowered) for alias in aliases
        ):
            continue
        entries.append(
            {
                "name": brand,
                "display_name": _BRAND_DISPLAY.get(brand, brand.title()),
                "official_domain": official_domains[0],
                "official_domains": list(official_domains),
                "source": "ocr_text",
                "domain_match": _domain_matches(page_domain, official_domains),
                "similarity": None,
            }
        )
        if len(entries) >= limit:
            break
    return entries


def _match_references(image_hash: str, references: tuple[ReferenceImage, ...]) -> dict[str, Any]:
    if not references:
        return {}
    best_brand = ""
    best_score = -1.0
    for reference in references:
        score = hash_similarity(image_hash, reference.perceptual_hash)
        if score > best_score:
            best_score = score
            best_brand = reference.brand
    if not best_brand:
        return {}
    return {
        "brand": best_brand,
        "score": round(best_score, 3),
        "threshold": VISUAL_SIMILARITY_THRESHOLD,
        "matched": best_score >= VISUAL_SIMILARITY_THRESHOLD,
        "source": "reference_image",
    }


def _candidate_records(page: Any) -> list[dict[str, Any]]:
    raw = page.get("images") if isinstance(page, dict) else getattr(page, "images", ())
    if not isinstance(raw, (list, tuple)):
        return []
    return [dict(item) for item in raw if isinstance(item, dict)][:200]


def _candidate_score(
    record: dict[str, Any], page_domain: str, static_dimensions: tuple[int, int]
) -> int:
    url = str(record.get("url") or "")
    lowered = url.lower()
    source = str(record.get("source") or "")
    score = 0
    if source == "og":
        score += 30
    if source in {"img", "css", "svg"}:
        score += 10
    if any(keyword in lowered for keyword in _IMAGE_URL_KEYWORDS):
        score += 40
    if record.get("embedded"):
        score += 20
    domain = str(record.get("domain") or "")
    if domain and page_domain and domain == page_domain:
        score += 5
    width, height = static_dimensions
    if width > 0 and height > 0:
        if width * height >= 10_000:
            score += 20
        elif width * height <= 4:
            score -= 100
    if any(keyword in lowered for keyword in _TRACKING_URL_KEYWORDS):
        score -= 80
    return score


def _static_dimensions(record: dict[str, Any]) -> tuple[int, int]:
    try:
        width = int(record.get("width") or 0)
        height = int(record.get("height") or 0)
    except (TypeError, ValueError):
        return 0, 0
    return max(0, width), max(0, height)


def _status_for_fetch_error(error: str | None) -> str:
    mapping = {
        "blocked_private_address": "blocked_address",
        "dns_resolution_failed": "blocked_address",
        "timeout": "timeout",
        "too_large": "too_large",
        "invalid_url": "invalid_url",
        "invalid_redirect": "invalid_url",
        "redirect_limit": "redirect_limit",
        "http_status": "http_status",
        "tls_failed": "tls_failed",
        "connection_failed": "fetch_failed",
        "unsupported_encoding": "fetch_failed",
        "disabled": "disabled",
    }
    return mapping.get(error or "", "fetch_failed")


def _base_entry(
    *,
    reference: str,
    record: dict[str, Any],
    source: str,
) -> dict[str, Any]:
    url = str(record.get("url") or "")
    return {
        "image_reference": reference,
        "source": source,
        "url": url,
        "domain": str(record.get("domain") or ""),
        "embedded": bool(record.get("embedded")),
        "declared_format": str(record.get("mime_type") or ""),
        "status": "not_evaluated",
        "status_reason": None,
        "actual_format": None,
        "mime_type": None,
        "width": None,
        "height": None,
        "perceptual_hash": None,
        "dominant_colors": [],
        "ocr_status": "not_run",
        "ocr_text": "",
        "ocr_confidence": None,
        "ocr_lines": [],
        "ocr_categories": [],
        "brands": [],
        "brand_color_similarity": {},
        "visual_similarity": {},
        "layout": {},
        "typography": {},
        "interface_appearance": {},
    }


def _failed_entry(entry: dict[str, Any], status: str, reason: str | None = None) -> dict[str, Any]:
    entry["status"] = status
    entry["status_reason"] = reason or status
    return entry


def analyze_page_images(target: WebsiteTarget, page: Any, settings: Settings) -> dict[str, Any]:
    """Analyse bounded relevant images for one fetched page.

    Returns a JSON-safe dictionary for ``page_evidence.visual_analysis``. No
    internal path, raw image bytes or temp location is included. On any failure
    the result degrades to a status with zero points; this function never raises
    to its caller.
    """
    enabled = bool(getattr(settings, "website_image_enabled", True))
    max_images = int(getattr(settings, "website_image_max_images", 4))
    max_bytes = int(getattr(settings, "website_image_max_bytes", 2 * 1024 * 1024))
    limits = {
        "max_images": max_images,
        "max_image_bytes": max_bytes,
        "max_image_pixels": MAX_IMAGE_PIXELS,
        "max_image_side": MAX_IMAGE_SIDE,
        "image_timeout_seconds": int(getattr(settings, "website_image_timeout_seconds", 6)),
        "ocr_timeout_seconds": int(getattr(settings, "website_image_ocr_timeout_seconds", 8)),
        "total_timeout_seconds": int(getattr(settings, "website_image_total_timeout_seconds", 30)),
    }
    payload: dict[str, Any] = {
        "engine": "pillow+tesseract",
        "status": "not_evaluated",
        "enabled": enabled,
        "ocr_available": False,
        "limits": limits,
        "counts": {
            "candidate": 0,
            "selected": 0,
            "evaluated": 0,
            "duplicates": 0,
            "skipped_limit": 0,
            "failed": 0,
            "unsupported": 0,
            "ocr_unavailable": 0,
        },
        "images": [],
    }
    if not enabled:
        payload["status"] = "disabled"
        return payload
    if not bool(page.get("fetched") if isinstance(page, dict) else getattr(page, "fetched", False)):
        return payload
    records = _candidate_records(page)
    payload["counts"]["candidate"] = len(records)
    if not records:
        payload["status"] = "no_images"
        return payload
    payload["ocr_available"] = bool(_tesseract_binary())
    payloads = (
        page.get("embedded_payloads", ())
        if isinstance(page, dict)
        else getattr(page, "embedded_payloads", ())
    )
    if not isinstance(payloads, (list, tuple)):
        payloads = ()
    page_domain = target.host if target.is_ip_literal else registrable_domain(target.host)

    unique_candidates: list[tuple[int, int, dict[str, Any]]] = []
    seen_urls: set[str] = set()
    url_duplicates = 0
    for index, record in enumerate(records):
        embedded = bool(record.get("embedded"))
        url = str(record.get("url") or "").strip()
        if not embedded:
            if not url:
                continue
            if url in seen_urls:
                url_duplicates += 1
                continue
            seen_urls.add(url)
        dimensions = _static_dimensions(record)
        score = _candidate_score(record, page_domain, dimensions)
        if score <= -80:
            # Tracking pixel or spacer: not relevant for visual analysis.
            continue
        unique_candidates.append((score, index, record))
    unique_candidates.sort(key=lambda item: (-item[0], item[1]))
    selected = unique_candidates[:max_images]
    payload["counts"]["skipped_limit"] = max(0, len(unique_candidates) - len(selected))
    payload["counts"]["selected"] = len(selected)
    payload["counts"]["duplicates"] = url_duplicates

    references: tuple[ReferenceImage, ...] = ()
    reference_dir = getattr(settings, "website_visual_reference_dir", None)
    if reference_dir is not None and payload["ocr_available"]:
        with contextlib.suppress(Exception):
            references = load_reference_images(Path(reference_dir))

    seen_data_hashes: set[str] = set()
    total_deadline = time.monotonic() + limits["total_timeout_seconds"]
    entries: list[dict[str, Any]] = []
    try:
        for _score, index, record in selected:
            entry = _base_entry(
                reference=f"image_{index + 1:03d}",
                record=record,
                source=str(record.get("source") or "img"),
            )
            entries.append(entry)
            remaining = total_deadline - time.monotonic()
            if remaining <= 0.05:
                _failed_entry(entry, "timeout", "scan_time_budget_exceeded")
                continue
            embedded = bool(record.get("embedded"))
            declared = str(record.get("mime_type") or "").lower()
            url = str(record.get("url") or "").strip()
            if declared == "image/svg+xml" or url.lower().split("?", 1)[0].endswith(".svg"):
                _failed_entry(entry, "unsupported_format", "svg_not_rendered")
                continue
            if embedded:
                raw_payload = payloads[index] if index < len(payloads) else None
                if not isinstance(raw_payload, (bytes, bytearray)) or not raw_payload:
                    _failed_entry(entry, "malformed_image", "embedded_data_invalid")
                    continue
                data = bytes(raw_payload)
            else:
                fetch = fetch_image_bytes(
                    url,
                    settings,
                    timeout_seconds=min(float(limits["image_timeout_seconds"]), remaining),
                )
                if fetch.error or fetch.data is None:
                    status = _status_for_fetch_error(fetch.error)
                    _failed_entry(entry, status, fetch.error or "fetch_failed")
                    continue
                data = fetch.data

            digest = hashlib.sha256(data).hexdigest()
            if digest in seen_data_hashes:
                payload["counts"]["duplicates"] += 1
                # A duplicate data-URI/URL is not a failure; keep it out of
                # evaluated entries so it cannot double-score.
                entries.pop()
                continue
            seen_data_hashes.add(digest)

            decoded, error = decode_image_bytes(data, max_bytes=max_bytes)
            if error or decoded is None:
                status = error or "malformed_image"
                _failed_entry(entry, status, status)
                continue
            image_hash: str | None = None
            try:
                rgb = flatten_on_white(decoded.image)
                entry["actual_format"] = decoded.format
                entry["mime_type"] = decoded.mime_type
                entry["width"] = decoded.width
                entry["height"] = decoded.height
                if (
                    decoded.width < MIN_IMAGE_SIDE
                    or decoded.height < MIN_IMAGE_SIDE
                    or decoded.width * decoded.height < MIN_IMAGE_PIXELS
                ):
                    _failed_entry(entry, "skipped_small", "image_too_small")
                    continue
                image_hash = perceptual_hash(rgb)
                entry["perceptual_hash"] = image_hash
                colors = dominant_colors(rgb)
                entry["dominant_colors"] = colors
                remaining = total_deadline - time.monotonic()
                if remaining <= 0.05:
                    _failed_entry(entry, "timeout", "scan_time_budget_exceeded")
                    continue
                ocr = run_ocr(
                    rgb,
                    timeout_seconds=min(float(limits["ocr_timeout_seconds"]), remaining),
                )
                entry["ocr_status"] = ocr.status
                if ocr.status == "unavailable":
                    _failed_entry(entry, "ocr_unavailable", ocr.error or "ocr_unavailable")
                    continue
                if ocr.status == "timeout":
                    entry["ocr_text"] = ocr.text
                    entry["ocr_confidence"] = ocr.confidence
                    entry["ocr_lines"] = list(ocr.lines)
                    _failed_entry(entry, "timeout", ocr.error or "ocr_timeout")
                    continue
                if ocr.status != "evaluated":
                    _failed_entry(entry, "ocr_failed", ocr.error or "ocr_failed")
                    continue
                text = ocr.text[:MAX_OCR_TEXT_CHARS]
                entry["ocr_text"] = text
                entry["ocr_confidence"] = ocr.confidence
                entry["ocr_lines"] = list(ocr.lines)
                entry["ocr_categories"] = classify_ocr_text(text)
                brands = _brand_entries_from_text(text, page_domain)
                similarity = _match_references(image_hash, references)
                if similarity:
                    entry["visual_similarity"] = similarity
                    if similarity.get("matched"):
                        brand_name = str(similarity["brand"])
                        existing = next(
                            (item for item in brands if item.get("name") == brand_name), None
                        )
                        if existing is not None:
                            existing["similarity"] = similarity["score"]
                        else:
                            official = BRAND_OFFICIAL_DOMAINS.get(brand_name, ())
                            brands.append(
                                {
                                    "name": brand_name,
                                    "display_name": _BRAND_DISPLAY.get(brand_name, brand_name),
                                    "official_domain": official[0] if official else "",
                                    "official_domains": list(official),
                                    "source": "reference_image",
                                    "domain_match": _domain_matches(page_domain, official),
                                    "similarity": similarity["score"],
                                }
                            )
                entry["brands"] = brands[:MAX_ENTRY_BRANDS]
                color_scores: dict[str, float] = {}
                for brand in entry["brands"]:
                    name = str(brand.get("name") or "")
                    if not name or name in color_scores:
                        continue
                    value = color_similarity(colors, name)
                    if value is not None:
                        color_scores[name] = value
                entry["brand_color_similarity"] = color_scores
                layout = analyze_layout(rgb)
                typography = analyze_typography(decoded.width, decoded.height, ocr.lines)
                entry["layout"] = layout
                entry["typography"] = typography
                entry["interface_appearance"] = analyze_interface_appearance(layout, typography)
                entry["status"] = "evaluated"
                entry["status_reason"] = None
            except Exception:
                _failed_entry(entry, "analysis_failed", "analysis_failed")
            finally:
                with contextlib.suppress(Exception):
                    decoded.image.close()
    except Exception:
        payload["status"] = "unavailable"
        payload["images"] = entries
        return payload

    payload["images"] = entries
    evaluated = sum(1 for item in entries if item["status"] == "evaluated")
    ocr_unavailable = sum(1 for item in entries if item["status"] == "ocr_unavailable")
    unsupported = sum(1 for item in entries if item["status"] == "unsupported_format")
    failed = sum(
        1
        for item in entries
        if item["status"] not in {"evaluated", "ocr_unavailable", "unsupported_format", "duplicate"}
    )
    payload["counts"].update(
        {
            "evaluated": evaluated,
            "failed": failed,
            "unsupported": unsupported,
            "ocr_unavailable": ocr_unavailable,
            "selected": len(entries),
        }
    )
    if evaluated > 0 and failed == 0 and ocr_unavailable == 0:
        payload["status"] = "evaluated"
    elif evaluated > 0:
        payload["status"] = "partial"
    elif unsupported and len(entries) == unsupported:
        payload["status"] = "unavailable"
    elif ocr_unavailable and failed == 0:
        payload["status"] = "ocr_unavailable"
    elif failed or entries:
        payload["status"] = "unavailable"
    else:
        payload["status"] = "unavailable"
    return payload


__all__ = [
    "BRAND_OFFICIAL_DOMAINS",
    "DecodedImage",
    "FetchedImage",
    "MAX_IMAGE_PIXELS",
    "OcrResult",
    "ReferenceImage",
    "VISUAL_SIMILARITY_THRESHOLD",
    "analyze_interface_appearance",
    "analyze_layout",
    "analyze_page_images",
    "analyze_typography",
    "classify_ocr_text",
    "color_similarity",
    "decode_image_bytes",
    "dominant_colors",
    "fetch_image_bytes",
    "flatten_on_white",
    "hash_similarity",
    "load_reference_images",
    "ocr_available",
    "perceptual_hash",
    "run_ocr",
]
