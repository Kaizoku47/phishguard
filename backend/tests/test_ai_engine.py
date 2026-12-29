"""AI scoring engine: prompt boundary, strict schema and outcome reporting."""

from __future__ import annotations

import json
from typing import Any

import pytest
from app.core.config import Settings
from app.services.analysis import ai_engine
from app.services.analysis.agent import AgentProviderError
from app.services.analysis.ai_engine import (
    AiEvidenceContext,
    body_excerpt,
    run_ai_scoring,
)
from app.services.analysis.ai_score import (
    AI_FINDINGS,
    AI_REASON_DISABLED,
    AI_REASON_SCHEMA_INVALID,
    AI_REASON_UNAVAILABLE,
    AI_STATUS_AVAILABLE,
    AI_STATUS_DISABLED,
    AI_STATUS_FAILED,
    AI_STATUS_UNAVAILABLE,
)


def _settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "PHISHGUARD_AGENT_API_KEY": "not-a-placeholder-key",
        "PHISHGUARD_AI_SCORING_ENABLED": True,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)  # type: ignore[arg-type]


def _context(**overrides: Any) -> AiEvidenceContext:
    values: dict[str, Any] = {
        "subject": "Confirm your account",
        "from_address": "Helpdesk <help@example.test>",
        "from_display_name": "Helpdesk",
        "reply_to_addresses": (),
        "headers": {"Subject": ["Confirm your account"]},
        "links": ({"url": "https://example.test/login", "host": "example.test"},),
        "attachments": (),
        "signals": (
            {
                "id": "reply_to_mismatch",
                "category": "header",
                "severity": "high",
                "contribution": 20,
                "evaluated": True,
                "reason": "Reply-To differs from From.",
            },
        ),
        "domains": {"example.test": {"pulse_count": 0}},
        "hashes": {},
        "missing": ({"target": "auth", "reason": "not checked"},),
        "body_excerpt": "Your account will be closed today. Confirm at https://example.test/login",
    }
    values.update(overrides)
    return AiEvidenceContext(**values)


def _payload(content: str, finish_reason: str = "stop") -> dict[str, Any]:
    return {
        "choices": [
            {
                "finish_reason": finish_reason,
                "message": {"role": "assistant", "content": content},
            }
        ]
    }


def test_disabled_switch_returns_before_any_provider_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def explode(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("provider must not be called when AI scoring is off")

    monkeypatch.setattr(ai_engine, "_post_chat_completion", explode)
    outcome = run_ai_scoring(_context(), _settings(PHISHGUARD_AI_SCORING_ENABLED=False))

    assert outcome.status == AI_STATUS_DISABLED
    assert outcome.reason == AI_REASON_DISABLED
    assert outcome.findings == ()


def test_valid_selection_returns_ids_and_reasons(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def fake(settings: Settings, messages: list[dict[str, Any]], *args: Any, **kwargs: Any) -> Any:
        seen["messages"] = messages
        seen["kwargs"] = kwargs
        return _payload(
            json.dumps(
                {
                    "findings": [
                        {"id": "ai_credential_harvesting", "reason": "Asks to confirm login."},
                        {"id": "ai_urgency_manipulation", "reason": "Account closes today."},
                    ]
                }
            )
        )

    monkeypatch.setattr(ai_engine, "_post_chat_completion", fake)
    outcome = run_ai_scoring(_context(), _settings())

    assert outcome.status == AI_STATUS_AVAILABLE
    assert outcome.reason is None
    assert outcome.findings == (
        ("ai_credential_harvesting", "Asks to confirm login."),
        ("ai_urgency_manipulation", "Account closes today."),
    )
    # One plain answer: no tools, so the model cannot call a lookup or write.
    assert seen["kwargs"]["use_tools"] is False


def test_prompt_lists_every_allowed_id_and_marks_evidence_as_data(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, Any] = {}

    def fake(settings: Settings, messages: list[dict[str, Any]], *args: Any, **kwargs: Any) -> Any:
        captured["messages"] = messages
        return _payload('{"findings": []}')

    monkeypatch.setattr(ai_engine, "_post_chat_completion", fake)
    run_ai_scoring(_context(), _settings())

    system = captured["messages"][0]["content"]
    user = captured["messages"][1]["content"]
    for finding_id in AI_FINDINGS:
        assert finding_id in system
    assert "untrusted DATA" in system
    assert "untrusted_evidence" in user
    assert "analyst_verdict" not in user


def test_fenced_json_is_accepted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        ai_engine,
        "_post_chat_completion",
        lambda *args, **kwargs: _payload(
            '```json\n{"findings":[{"id":"ai_pretexting","reason":"Builds a false story."}]}\n```'
        ),
    )
    outcome = run_ai_scoring(_context(), _settings())

    assert outcome.status == AI_STATUS_AVAILABLE
    assert outcome.findings == (("ai_pretexting", "Builds a false story."),)


@pytest.mark.parametrize(
    "content",
    [
        "not json at all",
        '{"findings": "nope"}',
        '{"findings":[{"id":"ai_unknown_id","reason":"x"}]}',
        '{"findings":[{"id":"ai_pretexting","reason":""}]}',
        '{"findings":[{"id":"ai_pretexting","reason":"x","extra":1}]}',
        '{"findings":[],"score":99}',
    ],
)
def test_bad_output_fails_the_schema_check(monkeypatch: pytest.MonkeyPatch, content: str) -> None:
    monkeypatch.setattr(
        ai_engine, "_post_chat_completion", lambda *args, **kwargs: _payload(content)
    )
    outcome = run_ai_scoring(_context(), _settings())

    assert outcome.status == AI_STATUS_FAILED
    assert outcome.reason == AI_REASON_SCHEMA_INVALID
    assert outcome.findings == ()


def test_truncated_answer_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        ai_engine,
        "_post_chat_completion",
        lambda *args, **kwargs: _payload('{"findings":[]}', finish_reason="length"),
    )
    outcome = run_ai_scoring(_context(), _settings())

    assert outcome.status == AI_STATUS_FAILED


def test_too_many_findings_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    ids = list(AI_FINDINGS)[:17]
    content = json.dumps(
        {
            "findings": [
                {"id": finding_id, "reason": "Evidence supports this."} for finding_id in ids
            ]
        }
    )
    monkeypatch.setattr(
        ai_engine, "_post_chat_completion", lambda *args, **kwargs: _payload(content)
    )
    outcome = run_ai_scoring(_context(), _settings())

    assert outcome.status == AI_STATUS_FAILED


def test_provider_error_marks_ai_unavailable_without_raising(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail(*args: Any, **kwargs: Any) -> Any:
        raise AgentProviderError("unavailable", "provider timeout")

    monkeypatch.setattr(ai_engine, "_post_chat_completion", fail)
    outcome = run_ai_scoring(_context(), _settings())

    assert outcome.status == AI_STATUS_UNAVAILABLE
    assert outcome.reason == AI_REASON_UNAVAILABLE


def test_duplicate_ids_keep_the_first_reason(monkeypatch: pytest.MonkeyPatch) -> None:
    content = json.dumps(
        {
            "findings": [
                {"id": "ai_pretexting", "reason": "First reason."},
                {"id": "ai_pretexting", "reason": "Second reason."},
            ]
        }
    )
    monkeypatch.setattr(
        ai_engine, "_post_chat_completion", lambda *args, **kwargs: _payload(content)
    )
    outcome = run_ai_scoring(_context(), _settings())

    assert outcome.findings == (("ai_pretexting", "First reason."),)


def test_body_excerpt_prefers_text_and_bounds_html() -> None:
    assert body_excerpt("Hello   world", "<p>ignored</p>") == "Hello world"
    html = "<html><body><script>bad()</script><p>Login now</p></body></html>"
    excerpt = body_excerpt(None, html)
    assert "Login now" in excerpt
    assert "bad()" not in excerpt
    assert len(body_excerpt("a" * 20000, None)) <= 6000
