"""Engine-quality regression fixtures.

The first version of this module (the 'engine quality probe') measured two
realistic messages the v1 rule set got wrong: a legitimate newsletter scored
medium and a display-name-spoofing credential harvester scored zero. These
tests pin the corrected behaviour. Fixtures are built inline from scratch and
evaluated with no database, network or agent access.
"""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

from app.services.analysis.score import build_score_result
from app.services.analysis.signals import evaluate_signals

LEGIT_NEWSLETTER_HTML = (
    "<html><body>"
    "<form action='https://acme.com/search' method='get'>"
    "<input name='q' placeholder='Search products'></form>"
    "<h1>December catalogue</h1>"
    "<a href='https://acme.com/catalogue'>Catalogue</a>"
    "<a href='https://acme.com/stores'>Find a store</a>"
    "<a href='https://twitter.com/acme'>Twitter</a>"
    "<a href='https://facebook.com/acme'>Facebook</a>"
    "<a href='https://linkedin.com/company/acme'>LinkedIn</a>"
    "<a href='https://youtube.com/acme'>YouTube</a>"
    "<p>Unsubscribe at https://acme.io/preferences</p>"
    "</body></html>"
)

EVASIVE_PHISH_TEXT = (
    "Your Microsoft 365 session expires today.\r\n\r\n"
    "Confirm your identity to avoid losing access:\r\n"
    "https://ms-account-verify.com/signin?tenant=contoso\r\n\r\n"
    "Microsoft Corporation. All rights reserved."
)


def parsed(**overrides: Any) -> SimpleNamespace:
    values: dict[str, Any] = {
        "from_address": "Alice <alice@example.test>",
        "from_display_name": "Alice",
        "reply_to_addresses": [],
        "links": [],
        "html_body": None,
        "date_header": "Tue, 01 Dec 2026 08:00:00 +0000",
        "date_parsed": datetime(2026, 12, 1, 8, 0, tzinfo=UTC),
        "headers": {},
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def legitimate_newsletter() -> SimpleNamespace:
    """A normal bulk newsletter: one form, six link hosts, list headers."""
    return parsed(
        from_address="Acme Store <news@acme.com>",
        from_display_name="Acme Store",
        html_body=LEGIT_NEWSLETTER_HTML,
        links=[
            {"url": "https://acme.com/catalogue", "host": "acme.com"},
            {"url": "https://acme.com/stores", "host": "acme.com"},
            {"url": "https://twitter.com/acme", "host": "twitter.com"},
            {"url": "https://facebook.com/acme", "host": "facebook.com"},
            {"url": "https://linkedin.com/company/acme", "host": "linkedin.com"},
            {"url": "https://youtube.com/acme", "host": "youtube.com"},
            {"url": "https://acme.io/preferences", "host": "acme.io"},
        ],
        headers={"List-Unsubscribe": "<https://acme.io/preferences>"},
    )


def evasive_phish() -> SimpleNamespace:
    """Display-name spoofing over a credible domain, single credential link.

    Deliberately avoids every v1 rule: no typosquat of a brand domain, one link,
    no form, no attachment, no suspicious TLD, valid Date.
    """
    return parsed(
        from_address="security@ms-account-verify.com",
        from_display_name="Microsoft Account Team",
        links=[{"url": "https://ms-account-verify.com/signin?tenant=contoso",
                "host": "ms-account-verify.com"}],
    )


def test_legitimate_newsletter_stays_low() -> None:
    result = build_score_result(evaluate_signals(legitimate_newsletter(), []))
    fired = [s["id"] for s in result.signals if s["evaluated"]]
    assert result.score == 0
    assert result.risk_band == "low"
    # The form and link-count signals still fire, but the bulk-mail marker
    # cancels them. This is the regression: 30/medium before the fix.
    assert "html_form_count" in fired
    assert "link_host_count" in fired
    assert "benign_list_unsubscribe" in fired


def test_evasive_phish_scores_high() -> None:
    result = build_score_result(evaluate_signals(evasive_phish(), []))
    fired = {s["id"]: s["contribution"] for s in result.signals if s["evaluated"]}
    assert result.risk_band == "high"
    assert result.score >= 50
    # The signals the v1 rule set could not see.
    assert fired.get("display_name_brand_mismatch") == 25
    assert fired.get("deceptive_domain_keyword") == 12
    assert fired.get("url_credential_path") == 15


def test_display_name_brand_mismatch_requires_brand_claim() -> None:
    matched = parsed(
        from_address="security@microsoft.com",
        from_display_name="Microsoft Account Team",
    )
    assert build_score_result(
        evaluate_signals(matched, [])
    ).risk_band == "low"
    mismatched = parsed(
        from_address="security@ms-account-verify.com",
        from_display_name="Microsoft Account Team",
    )
    ids = [s.id for s in evaluate_signals(mismatched, [])]
    assert "display_name_brand_mismatch" in ids


def test_anchor_text_brand_mismatch_catches_relabelled_links() -> None:
    # Anchor text claims Microsoft; the target is a different domain entirely.
    spoofed = parsed(
        html_body="<a href='https://xn--brnd-9qa.com/login'>Microsoft portal</a>",
    )
    ids = [s.id for s in evaluate_signals(spoofed, [])]
    assert "anchor_text_brand_mismatch" in ids
    # A same-brand anchor must not fire.
    genuine = parsed(html_body="<a href='https://microsoft.com'>Microsoft portal</a>")
    ids = [s.id for s in evaluate_signals(genuine, [])]
    assert "anchor_text_brand_mismatch" not in ids


def test_ip_literal_and_shortener_links() -> None:
    bare_ip = parsed(
        from_address="Alice <alice@example.test>",
        links=[{"url": "http://192.0.2.44/panel", "host": "192.0.2.44"}],
    )
    ids = [s.id for s in evaluate_signals(bare_ip, [])]
    assert "url_ip_literal" in ids

    shortened = parsed(
        from_address="Alice <alice@example.test>",
        links=[{"url": "https://bit.ly/abc123", "host": "bit.ly"}],
    )
    ids = [s.id for s in evaluate_signals(shortened, [])]
    assert "url_shortener" in ids


def test_risky_attachment_extensions() -> None:
    macro = attachment_named("report.docm")
    assert any(
        s.id == "attachment_risky_extension"
        for s in evaluate_signals(parsed(), macro)
    )
    disguised = attachment_named("invoice.pdf.exe")
    assert any(
        s.id == "attachment_risky_extension"
        for s in evaluate_signals(parsed(), disguised)
    )
    plain = attachment_named("invoice.pdf")
    assert not any(
        s.id == "attachment_risky_extension"
        for s in evaluate_signals(parsed(), plain)
    )


def attachment_named(filename: str) -> list[SimpleNamespace]:
    return [
        SimpleNamespace(
            filename=filename,
            declared_content_type="application/octet-stream",
            detected_content_type="application/octet-stream",
            sha256="deadbeef",
        )
    ]


def test_benign_signal_cancels_false_positives() -> None:
    result = build_score_result(evaluate_signals(legitimate_newsletter(), []))
    contributions = [
        s["contribution"] for s in result.signals if s["evaluated"]
    ]
    positive = sum(c for c in contributions if isinstance(c, int) and c > 0)
    negative = sum(c for c in contributions if isinstance(c, int) and c < 0)
    assert negative < 0, "the benign marker must subtract, not add"
    assert positive + negative == result.score == 0
