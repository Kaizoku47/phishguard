"""Plain-language explanations for machine reason codes.

Reason codes are kept as stable identifiers in storage and in the API, because a
reviewer must be able to see exactly what happened. This module is the only place
that turns them into sentences a non-specialist can read, so the web report, the
PDF and any future client agree.

Rules for every entry:
  * the label is a short category a user can scan;
  * the detail says what happened *and* whether it affects the verdict;
  * never claim a provider is "down" for a single indicator result.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ReasonExplanation:
    """A user-facing label plus one plain sentence of detail."""

    label: str
    detail: str
    retryable: bool = False


UNKNOWN = ReasonExplanation(
    label="Could not be checked",
    detail=(
        "This lookup did not complete. It does not change the risk score: "
        "missing evidence is recorded as missing, never treated as clean."
    ),
)

REASON_EXPLANATIONS: dict[str, ReasonExplanation] = {
    # -- configuration ------------------------------------------------------
    "api_key_not_configured": ReasonExplanation(
        label="Intelligence key not set",
        detail=(
            "No threat-intelligence API key is configured, so this lookup was skipped. "
            "The score is unaffected because the result is recorded as missing."
        ),
    ),
    "provider_disabled": ReasonExplanation(
        label="Check turned off",
        detail=(
            "This check is turned off in Settings, so it was not run. "
            "The score is unaffected because the result is recorded as missing."
        ),
    ),
    "invalid_api_key": ReasonExplanation(
        label="Intelligence key rejected",
        detail=("The configured API key was rejected as malformed before any request was sent."),
    ),
    "unauthorized": ReasonExplanation(
        label="Intelligence key rejected",
        detail=("The provider refused the configured API key. Replace the key to restore lookups."),
    ),
    # -- indicator handling -------------------------------------------------
    "invalid_indicator": ReasonExplanation(
        label="Value not checkable",
        detail=(
            "The value is not a valid domain, file hash or web address, so it was not sent "
            "to the provider."
        ),
    ),
    "lookup_limit_reached": ReasonExplanation(
        label="Skipped — per-message limit",
        detail=(
            "Each message checks only the first few indicators to stay within provider rate "
            "limits. This one was not checked; upload the message again to check it."
        ),
        retryable=True,
    ),
    # -- provider answers ---------------------------------------------------
    "not_found": ReasonExplanation(
        label="No record held",
        detail=(
            "The provider has no record for this indicator. That is a normal answer for a "
            "new or unused domain, not a failure."
        ),
    ),
    "provider_http_error": ReasonExplanation(
        label="Provider has no answer for it",
        detail=(
            "The provider returned an error for this specific indicator, commonly because "
            "the domain does not exist (for example a reserved .test or .example name)."
        ),
    ),
    "rdap_not_supported": ReasonExplanation(
        label="No registry for this TLD",
        detail=(
            "The domain's top-level domain publishes no public registration service, so its "
            "registration date cannot be checked."
        ),
    ),
    "no_registration_event": ReasonExplanation(
        label="Registry has no creation date",
        detail=(
            "The registry record exists but does not state when the domain was created, so "
            "its age is unknown."
        ),
    ),
    # -- provider health ----------------------------------------------------
    "provider_rate_limited": ReasonExplanation(
        label="Provider busy — try later",
        detail=(
            "The provider is temporarily rate-limiting this application. Retry the "
            "investigation later to fill this gap."
        ),
        retryable=True,
    ),
    "provider_timeout": ReasonExplanation(
        label="Provider too slow",
        detail=(
            "The provider did not answer within the time limit, so nothing is recorded for "
            "this indicator. Retrying may fill the gap."
        ),
        retryable=True,
    ),
    "provider_connection_failed": ReasonExplanation(
        label="Provider unreachable",
        detail=(
            "A connection to the provider could not be established. Check network access and retry."
        ),
        retryable=True,
    ),
    "provider_server_error": ReasonExplanation(
        label="Provider internal error",
        detail=(
            "The provider reported an internal failure. This is their side, and retrying "
            "later usually resolves it."
        ),
        retryable=True,
    ),
    "provider_error": ReasonExplanation(
        label="Provider error",
        detail=("The provider call failed without a more specific reason. Retrying may help."),
        retryable=True,
    ),
    # The AI agent reports its reasons in prose, not snake_case.
    "provider error": ReasonExplanation(
        label="AI provider error",
        detail=(
            "The AI provider could not complete the request, so no summary was written. "
            "The risk score does not depend on the summary."
        ),
        retryable=True,
    ),
    "provider timeout": ReasonExplanation(
        label="AI provider too slow",
        detail=(
            "The AI provider did not answer in time, so no summary was written. The risk "
            "score does not depend on the summary."
        ),
        retryable=True,
    ),
    "malformed_response": ReasonExplanation(
        label="Provider reply unreadable",
        detail=(
            "The provider's reply did not match the expected format, so it was discarded "
            "rather than guessed at."
        ),
        retryable=True,
    ),
    "response_too_large": ReasonExplanation(
        label="Provider reply too large",
        detail="The provider's reply exceeded the size limit and was discarded.",
    ),
    # -- safety refusals ----------------------------------------------------
    "dns_resolution_failed": ReasonExplanation(
        label="Provider hostname not found",
        detail="The provider's hostname could not be resolved to an address.",
        retryable=True,
    ),
    "dns_query_failed": ReasonExplanation(
        label="Resolver had no answer",
        detail=(
            "The DNS resolver could not answer the mail-exchanger question for this "
            "domain. The gap is recorded as missing evidence; it is not a finding."
        ),
        retryable=True,
    ),
    "unsafe_dns_answer": ReasonExplanation(
        label="Blocked by a safety rule",
        detail=(
            "The provider hostname resolved to a private or reserved address. The request "
            "was refused to prevent internal network access."
        ),
    ),
    "redirect_refused": ReasonExplanation(
        label="Blocked by a safety rule",
        detail=(
            "The provider replied with a redirect. PHISHGUARD refuses redirects so a lookup "
            "can never be steered to another host."
        ),
    ),
    "tls_failure": ReasonExplanation(
        label="Secure connection failed",
        detail=("The encrypted connection to the provider could not be established or verified."),
        retryable=True,
    ),
    # -- AI narrative -------------------------------------------------------
    "no AI agent configured": ReasonExplanation(
        label="AI summary turned off",
        detail=(
            "No AI gateway is configured, so no written summary was produced. The verdict "
            "comes from the deterministic engine and does not depend on the summary."
        ),
    ),
    "step budget exhausted": ReasonExplanation(
        label="AI stopped early",
        detail=(
            "The AI investigation used its whole step allowance before writing a summary. "
            "The recorded findings and the score are unaffected."
        ),
        retryable=True,
    ),
    "provider returned an unusable response": ReasonExplanation(
        label="AI reply unusable",
        detail=(
            "The AI provider replied in a form that could not be used, so no summary was "
            "written. The score is unaffected."
        ),
        retryable=True,
    ),
    # -- trusted authentication evidence (mailbox ingestion) ----------------
    "auth_not_mailbox": ReasonExplanation(
        label="Uploaded message — not verifiable",
        detail=(
            "This message was uploaded as a file, so any authentication result inside it "
            "was written by whoever produced the file. It is not trusted and does not "
            "affect the score."
        ),
    ),
    "auth_no_trusted_id": ReasonExplanation(
        label="No trusted mail server configured",
        detail=(
            "Mailbox ingestion is on, but no trusted receiving server is configured, so no "
            "authentication result can be verified. The score is unaffected."
        ),
    ),
    "auth_no_header": ReasonExplanation(
        label="No authentication result present",
        detail=(
            "The receiving server recorded no authentication result for this delivery. "
            "That is not a failure and does not change the score."
        ),
    ),
    "auth_malformed": ReasonExplanation(
        label="Authentication result unreadable",
        detail=(
            "The authentication result header could not be parsed as a valid result, so it "
            "was ignored rather than guessed at. The score is unaffected."
        ),
    ),
    "auth_authserv_mismatch": ReasonExplanation(
        label="Authentication result from an unexpected server",
        detail=(
            "The topmost authentication result was written by a server that is not on the "
            "configured trusted list. It may be forged, so it is ignored."
        ),
    ),
    "auth_provider_unvalidated": ReasonExplanation(
        label="Receiving server not validated",
        detail=(
            "The server matches your configured identifier, but this build has not verified "
            "that the provider protects authentication results from sender injection. "
            "Evidence stays unverified."
        ),
    ),
    "auth_no_methods": ReasonExplanation(
        label="Authentication result has no outcome",
        detail=(
            "The authentication result header contained no SPF, DKIM or DMARC outcome, so "
            "nothing could be concluded. The score is unaffected."
        ),
    ),
    "auth_ambiguous": ReasonExplanation(
        label="Authentication results conflict",
        detail=(
            "The result contained conflicting or unrecognised outcomes for the same method. "
            "No failure was charged, because an ambiguous result is not evidence of failure."
        ),
    ),
    "quota exceeded": ReasonExplanation(
        label="AI quota exceeded",
        detail=(
            "The AI provider's quota is exhausted. Summaries resume when the quota resets "
            "or the gateway changes."
        ),
        retryable=True,
    ),
}


# Missing-evidence targets that never carry a machine code: their reason is
# already a sentence written by the signal layer.
TARGET_LABELS: dict[str, str] = {
    "auth:": "Authentication could not be checked",
}


def label_for(target: str, code: str | None) -> str | None:
    """Label for a missing-evidence target, falling back to the code's label."""
    for prefix, label in TARGET_LABELS.items():
        if target.startswith(prefix):
            return label
    if code and code in REASON_EXPLANATIONS:
        return REASON_EXPLANATIONS[code].label
    return None


def explain(code: str | None) -> ReasonExplanation:
    """Return the explanation for a reason code, or a safe generic fallback."""
    if not code:
        return UNKNOWN
    return REASON_EXPLANATIONS.get(code.strip(), UNKNOWN)


def reason_text(code: str | None) -> str:
    """The plain-language sentence for a reason code, without the short label."""
    return explain(code).detail


def reason_label(code: str | None) -> str:
    """The short, scannable category for a reason code."""
    return explain(code).label
