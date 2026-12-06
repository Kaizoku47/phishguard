"""Trust decision for Authentication-Results headers (RFC 8601).

These are unit tests over :mod:`app.services.mailbox.trusted` and the scoring
bridge in ``signals.verified_auth_signals``. They pin the security rules: only a
mailbox-sourced, topmost header from a configured *and* validated provider may
ever produce authentication evidence.
"""

from __future__ import annotations

from typing import Any

import pytest
from app.core.config import Settings
from app.services.analysis import signals
from app.services.mailbox import trusted

GOOGLE = "mx.google.com"
VALIDATED = frozenset({GOOGLE})


def auth_headers(*values: str) -> dict[str, list[str]]:
    return {"authentication-results": list(values)}


def evaluate(headers: Any, ids: tuple[str, ...] = (GOOGLE,), source: str = "mailbox"):
    return trusted.evaluate(headers, ids, source=source, validated_providers=VALIDATED)


# -- the happy path ---------------------------------------------------------


def test_topmost_header_from_a_validated_provider_is_verified() -> None:
    headers = auth_headers(f"{GOOGLE}; spf=pass; dkim=pass; dmarc=pass")

    result = evaluate(headers)

    assert result.verified is True
    assert result.authserv_id == GOOGLE
    assert result.results == {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
    assert result.failures == ()


def test_explicit_failures_are_extracted_in_fixed_order() -> None:
    headers = auth_headers(f"{GOOGLE}; spf=fail; dkim=fail; dmarc=fail")

    assert evaluate(headers).failures == ("spf", "dkim", "dmarc")


def test_authserv_id_matching_is_case_insensitive_and_ignores_one_trailing_dot() -> None:
    headers = auth_headers("MX.Google.COM.; spf=pass")

    result = evaluate(headers)

    assert result.verified is True
    assert result.authserv_id == GOOGLE


# -- refusal paths ----------------------------------------------------------


def test_an_uploaded_message_is_never_trusted() -> None:
    headers = auth_headers(f"{GOOGLE}; spf=pass; dmarc=pass")

    result = evaluate(headers, source="upload")

    assert result.verified is False
    assert result.reason == trusted.REASON_NOT_MAILBOX


def test_no_configured_trusted_id_refuses_every_header() -> None:
    result = evaluate(auth_headers(f"{GOOGLE}; dmarc=fail"), ids=())

    assert result.verified is False
    assert result.reason == trusted.REASON_NO_TRUSTED_ID


def test_a_wrong_authserv_id_is_rejected() -> None:
    result = evaluate(auth_headers("evil.example; dmarc=pass"))

    assert result.verified is False
    assert result.reason == trusted.REASON_ID_MISMATCH


def test_a_forged_lower_header_is_never_used_as_a_fallback() -> None:
    """The topmost header wins or nothing does: no "try the next one" logic."""
    headers = auth_headers(
        "evil.example; dmarc=pass",  # forged, added by the sender
        f"{GOOGLE}; dmarc=fail",  # the real one, one line lower
    )

    result = evaluate(headers)

    assert result.verified is False
    assert result.reason == trusted.REASON_ID_MISMATCH
    assert result.failures == ()


def test_a_forged_header_claiming_the_configured_id_is_still_refused_unvalidated() -> None:
    """authserv-id match alone is not proof; the provider must be validated too."""
    result = evaluate(
        auth_headers("mx.example.com; dmarc=pass"),
        ids=("mx.example.com",),
    )

    assert result.verified is False
    assert result.reason == trusted.REASON_PROVIDER_UNVALIDATED


def test_a_malformed_header_is_rejected() -> None:
    result = evaluate(auth_headers("not a dns name at all !!!; dmarc=pass"))

    assert result.verified is False
    assert result.reason == trusted.REASON_MALFORMED


def test_absent_header_keeps_authentication_unverified() -> None:
    result = evaluate({})

    assert result.verified is False
    assert result.reason == trusted.REASON_NO_HEADER


def test_a_header_with_no_supported_method_is_unverified() -> None:
    result = evaluate(auth_headers(f"{GOOGLE}; iprev=pass; auth=pass"))

    assert result.verified is False
    assert result.reason == trusted.REASON_NO_METHODS


def test_unknown_result_tokens_are_not_scored_as_failures() -> None:
    result = evaluate(auth_headers(f"{GOOGLE}; dmarc=quarantined"))

    assert result.verified is False
    assert result.reason == trusted.REASON_AMBIGUOUS


# -- conservative handling of weak or contradictory results -----------------


@pytest.mark.parametrize("token", ["softfail", "neutral", "none", "temperror", "permerror"])
def test_only_an_explicit_fail_is_a_failure(token: str) -> None:
    result = evaluate(auth_headers(f"{GOOGLE}; spf={token}; dkim={token}; dmarc={token}"))

    assert result.verified is True
    assert result.failures == ()


def test_an_absent_method_is_not_a_failure() -> None:
    result = evaluate(auth_headers(f"{GOOGLE}; dmarc=fail"))

    assert result.failures == ("dmarc",)
    assert result.result("spf") is None
    assert result.result("dkim") is None


def test_conflicting_results_for_one_method_are_not_charged() -> None:
    """A pass and a fail for DKIM together is ambiguous, not a proven failure."""
    result = evaluate(
        auth_headers(f"{GOOGLE}; dkim=pass header.d=good.example; dkim=fail header.d=bad.example")
    )

    assert result.verified is True
    assert result.result("dkim") is None
    assert "dkim" not in result.failures


# -- configuration parsing --------------------------------------------------


def test_configured_authserv_ids_are_normalised_and_deduplicated() -> None:
    settings = Settings(
        _env_file=None,
        PHISHGUARD_ENVIRONMENT="test",
        PHISHGUARD_MAILBOX_AUTHSERV_IDS=" MX.Google.COM. , mx.google.com ",
    )

    assert settings.trusted_authserv_ids == (GOOGLE,)


@pytest.mark.parametrize("value", ["*.google.com", "google", "mx..google.com", "mx google com"])
def test_unsafe_authserv_id_configuration_is_refused(value: str) -> None:
    settings = Settings(
        _env_file=None,
        PHISHGUARD_ENVIRONMENT="test",
        PHISHGUARD_MAILBOX_AUTHSERV_IDS=value,
    )

    with pytest.raises(ValueError, match="not a plain DNS name"):
        _ = settings.trusted_authserv_ids


# -- scoring bridge ---------------------------------------------------------


def test_verified_results_replace_the_unverifiable_signal_and_cap_at_30() -> None:
    auth = trusted.TrustedAuth(
        verified=True,
        reason=None,
        authserv_id=GOOGLE,
        results={"spf": "fail", "dkim": "fail", "dmarc": "fail"},
    )

    emitted = signals.verified_auth_signals(auth)

    by_id = {signal.id: signal for signal in emitted}
    assert set(by_id) == {"dmarc_fail", "spf_fail", "dkim_fail", "auth_results_verified"}
    # 25 + 5 + 5 would be 35; the combined contribution is capped at 30.
    assert sum(s.contribution for s in emitted) == 30
    assert by_id["dmarc_fail"].contribution == 25
    assert by_id["spf_fail"].contribution == 5
    assert by_id["dkim_fail"].contribution == 0
    assert by_id["auth_results_verified"].contribution == 0


def test_passing_results_add_zero_points() -> None:
    auth = trusted.TrustedAuth(
        verified=True,
        reason=None,
        authserv_id=GOOGLE,
        results={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
    )

    emitted = signals.verified_auth_signals(auth)

    assert [signal.id for signal in emitted] == ["auth_results_verified"]
    assert sum(signal.contribution for signal in emitted) == 0


def test_unverified_input_emits_nothing_so_the_honest_signal_stays() -> None:
    auth = trusted.evaluate({}, (GOOGLE,), source="upload")

    assert signals.verified_auth_signals(auth) == []
