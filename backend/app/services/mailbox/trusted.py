"""Trusted authentication-results extraction (RFC 8601).

Why this module exists
----------------------
An ``Authentication-Results`` header in an uploaded ``.eml`` was written by
whoever produced the file, so it proves nothing. The only header this module
will consider is the **topmost** one on a message that PHISHGUARD itself pulled
from an authenticated IMAPS mailbox, and only when its ``authserv-id`` exactly
matches a configured, validated receiving provider.

What that does *not* prove
--------------------------
Header position plus a matching authserv-id is a necessary check, not proof. It
holds only while the provider actually protects that trust boundary, i.e. it
prepends its own result and does not let a sender-supplied header survive above
it. That property cannot be established from the message, so it is asserted per
provider in :data:`VALIDATED_TRUST_BOUNDARY_PROVIDERS` and nowhere else. A
provider that is not on that list keeps its authentication evidence unverified,
even if the operator configures its authserv-id.

Rule summary, all enforced below:
  * mailbox-sourced messages only, never an upload;
  * outer headers only (the parser never nests headers from attached messages);
  * topmost ``Authentication-Results`` only - a lower one is never a fallback;
  * exact, case-insensitive authserv-id match with one optional trailing dot;
  * no wildcard or suffix matching;
  * malformed or contradictory headers are rejected, not guessed at;
  * ``softfail``, ``neutral``, ``none``, ``temperror`` and ``permerror`` are not
    failures, and an absent method is never a failure.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

#: Providers whose receiving infrastructure is known to protect the RFC 8601
#: trust boundary: it adds its own result at the top of the header list and does
#: not forward a sender-supplied result above it. Extending this set is a
#: security decision that needs evidence, not a configuration change.
VALIDATED_TRUST_BOUNDARY_PROVIDERS: frozenset[str] = frozenset({"mx.google.com"})

AUTH_METHODS: tuple[str, ...] = ("spf", "dkim", "dmarc")

# RFC 8601 result tokens that may appear in a method result.
RESULT_TOKENS: frozenset[str] = frozenset(
    {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"}
)

#: Only these results are a failure for scoring purposes.
FAILURE_RESULTS: frozenset[str] = frozenset({"fail"})

# Reason codes, stored verbatim and explained in app/services/analysis/reasons.py.
REASON_NOT_MAILBOX = "auth_not_mailbox"
REASON_NO_TRUSTED_ID = "auth_no_trusted_id"
REASON_PROVIDER_UNVALIDATED = "auth_provider_unvalidated"
REASON_NO_HEADER = "auth_no_header"
REASON_MALFORMED = "auth_malformed"
REASON_ID_MISMATCH = "auth_authserv_mismatch"
REASON_NO_METHODS = "auth_no_methods"
REASON_AMBIGUOUS = "auth_ambiguous"

_METHOD_RE = re.compile(r"^\s*(spf|dkim|dmarc)\s*=\s*([A-Za-z]+)\b", re.IGNORECASE)
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
#: A plain DNS name: at least one dot, no wildcard, no suffix match.
_AUTHSERV_RE = re.compile(rf"^{_LABEL}(?:\.{_LABEL})+$")

HEADER_NAME = "authentication-results"


@dataclass(frozen=True, slots=True)
class TrustedAuth:
    """The outcome of one trust evaluation.

    ``verified`` False means: no authentication conclusion may be scored, and
    the report keeps showing that authentication could not be checked.
    ``results`` only holds a value for a method whose outcome is unambiguous.
    """

    verified: bool
    reason: str | None
    authserv_id: str | None = None
    results: Mapping[str, str] | None = None

    def result(self, method: str) -> str | None:
        return (self.results or {}).get(method)

    @property
    def failures(self) -> tuple[str, ...]:
        """Methods that explicitly failed, in fixed order."""
        if not self.verified:
            return ()
        return tuple(
            method for method in AUTH_METHODS if (self.results or {}).get(method) in FAILURE_RESULTS
        )

    def as_dict(self) -> dict[str, object]:
        return {
            "verified": self.verified,
            "reason": self.reason,
            "authserv_id": self.authserv_id,
            "results": dict(self.results or {}),
        }


def _unverified(reason: str, authserv_id: str | None = None) -> TrustedAuth:
    return TrustedAuth(verified=False, reason=reason, authserv_id=authserv_id, results={})


def normalize_authserv_id(value: str) -> str:
    """Lowercase and drop exactly one trailing dot. No other rewriting."""
    return value.strip().lower().removesuffix(".")


def topmost_header(headers: Mapping[str, Sequence[str]] | None) -> str | None:
    """Return the topmost Authentication-Results value, or None.

    The parser stores repeated headers in appearance order, so element 0 is the
    header nearest the top of the message - the one the receiving MTA added.
    """
    if not headers:
        return None
    values = headers.get(HEADER_NAME)
    if not values:
        return None
    first = values[0]
    return first if isinstance(first, str) else None


def _parse_results(header: str) -> tuple[str, dict[str, list[str]]] | None:
    """Split ``authserv-id; method=result ...`` into its parts.

    Returns ``None`` when the header has no usable authserv-id. Method results
    are collected per method so contradictions can be detected instead of being
    resolved by position.
    """
    segments = header.split(";")
    if not segments:
        return None

    # The authserv-id may carry a version and comments: "mx.example.com 1".
    first = segments[0].strip().split()
    if not first:
        return None
    # "mx.google.com 1" carries a version token; a trailing dot is a valid FQDN
    # spelling. Both are normalised before the DNS-name check.
    authserv_id = first[0].removesuffix(".")
    if not _AUTHSERV_RE.match(authserv_id):
        return None

    results: dict[str, list[str]] = {}
    for segment in segments[1:]:
        stripped = segment.strip()
        if not stripped:
            continue
        match = _METHOD_RE.match(stripped)
        if match is None:
            # A property list or comment for the previous method. Ignore it;
            # never treat an unrecognised token as a result.
            continue
        method, token = match.group(1).lower(), match.group(2).lower()
        if token not in RESULT_TOKENS:
            # Known method with an unknown result token: the header is not
            # trustworthy for that method.
            results.setdefault(method, []).append("__unknown__")
            continue
        results.setdefault(method, []).append(token)
    return authserv_id, results


def evaluate(
    headers: Mapping[str, Sequence[str]] | None,
    trusted_authserv_ids: Sequence[str],
    *,
    source: str,
    validated_providers: frozenset[str] | None = None,
) -> TrustedAuth:
    """Decide whether this message carries scorable authentication evidence.

    ``source`` is the evidence row's origin ('upload' or 'mailbox'). Anything
    other than 'mailbox' is refused before the header is even read.
    """
    providers = (
        VALIDATED_TRUST_BOUNDARY_PROVIDERS if validated_providers is None else validated_providers
    )
    if source != "mailbox":
        return _unverified(REASON_NOT_MAILBOX)

    trusted = {normalize_authserv_id(item) for item in trusted_authserv_ids if item}
    if not trusted:
        return _unverified(REASON_NO_TRUSTED_ID)

    header = topmost_header(headers)
    if header is None:
        return _unverified(REASON_NO_HEADER)

    parsed = _parse_results(header)
    if parsed is None:
        return _unverified(REASON_MALFORMED)
    authserv_id, collected = parsed

    normalized = normalize_authserv_id(authserv_id)
    if normalized not in trusted:
        # Deliberately no fallback to a lower header: a header that claims an
        # unexpected authserv-id is treated as hostile, not as "try the next".
        return _unverified(REASON_ID_MISMATCH, normalized)

    if normalized not in providers:
        return _unverified(REASON_PROVIDER_UNVALIDATED, normalized)

    results: dict[str, str] = {}
    ambiguous = False
    unrecognised = False
    for method, tokens in collected.items():
        unique = set(tokens)
        if "__unknown__" in unique:
            # A result token outside RFC 8601: the header cannot be read for
            # this method at all, so nothing may be concluded from it.
            unrecognised = True
            continue
        if len(unique) > 1:
            # Contradictory results for one method: ambiguous, never a failure.
            ambiguous = True
            continue
        results[method] = next(iter(unique))

    if unrecognised:
        return _unverified(REASON_AMBIGUOUS, normalized)
    if not results and not ambiguous:
        # The provider sent a result we understand, but reported no SPF, DKIM or
        # DMARC outcome at all. Nothing can be concluded.
        return _unverified(REASON_NO_METHODS, normalized)

    # Contradictory results leave ``results`` without the disputed method. The
    # header itself is still trusted - it came from the configured, validated
    # provider - so ``verified`` stays True and simply carries no penalty for
    # that method. An empty mapping makes ``failures`` empty as well.
    return TrustedAuth(
        verified=True,
        reason=REASON_AMBIGUOUS if ambiguous else None,
        authserv_id=normalized,
        results=results,
    )


__all__ = [
    "AUTH_METHODS",
    "FAILURE_RESULTS",
    "HEADER_NAME",
    "TrustedAuth",
    "VALIDATED_TRUST_BOUNDARY_PROVIDERS",
    "evaluate",
    "normalize_authserv_id",
    "topmost_header",
]
