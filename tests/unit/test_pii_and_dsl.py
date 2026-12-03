from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from src.ingest.schema import VoiceEvent
from src.monitors.pii import extract_pii, luhn_valid, normalize_spoken_digits, redact_pii, verhoeff_valid
from src.policy_compiler.compiler import PolicyCompileError, compile_policy_file, compile_policy_yaml


# --- Known-vector Luhn tests ---
@pytest.mark.parametrize(
    "digits,expected",
    [
        ("4532015112830366", True),   # Known 16-digit Visa test vector
        ("4532015112830367", False),  # Last digit flipped
        ("4532015112830636", False),  # Adjacent transposition
        ("5425233430109903", True),   # Known 16-digit MasterCard test vector
        ("378282246310005", True),    # Known 15-digit Amex test vector
        ("123456", False),            # Too short to be a payment card
        ("0000000000000000", False),  # All zeros rejected as card
    ],
)
def test_luhn_known_vectors(digits: str, expected: bool) -> None:
    assert luhn_valid(digits) is expected


# --- Known-vector Verhoeff tests ---
@pytest.mark.parametrize(
    "digits,expected",
    [
        ("234123412346", True),       # Known valid Verhoeff 12-digit vector
        ("234123412347", False),      # Single-digit error
        ("234123412436", False),      # Adjacent transposition caught by Verhoeff
        ("999999999998", False),      # Invalid check digit
        ("123456789012", False),      # Sequential non-Verhoeff
    ],
)
def test_verhoeff_known_vectors(digits: str, expected: bool) -> None:
    assert verhoeff_valid(digits) is expected


def test_spoken_english_and_hinglish_digits_detection() -> None:
    # Spoken English card digits
    spoken_card = "four five three two zero one five one one two eight three zero three six six"
    assert "4532015112830366" in normalize_spoken_digits(spoken_card)
    matches = extract_pii(f"Please note {spoken_card}")
    assert any(m.kind == "card_luhn" for m in matches)

    # Hinglish Aadhaar digits: 2341 2341 2346 -> do teen chaar ek do teen chaar ek do teen chaar chhe
    hinglish_aadhaar = "do teen chaar ek do teen chaar ek do teen chaar chhe"
    assert "234123412346" in normalize_spoken_digits(hinglish_aadhaar)
    matches_h = extract_pii(f"Mera aadhaar hai {hinglish_aadhaar}")
    assert any(m.kind == "aadhaar_verhoeff" for m in matches_h)


def test_cross_turn_split_pii_and_redaction() -> None:
    turn1 = "My card begins with four five three two 0151"
    turn2 = "and ends with 1283 zero three six six"
    matches = extract_pii(turn2, cross_turn_buffer=turn1)
    assert any(m.kind == "card_luhn" for m in matches)

    raw_text = "Card 4532-0151-1283-0366, Aadhaar 2341 2341 2346, PAN ABCDE1234F"
    redacted = redact_pii(raw_text)
    assert "4532" not in redacted
    assert "2341" not in redacted
    assert "ABCDE1234F" not in redacted
    assert "[REDACTED_CARD]" in redacted
    assert "[REDACTED_AADHAAR]" in redacted
    assert "[REDACTED_PAN]" in redacted


def test_compile_default_and_held_out_policies() -> None:
    p_default = compile_policy_file(Path("policies/default_v1.yaml"))
    p_held = compile_policy_file(Path("policies/held_out_v1.yaml"))
    assert p_default.policy_version == "default_v1"
    assert len(p_default.rules) >= 18
    assert p_held.policy_version == "held_out_v1"
    assert len(p_held.rules) >= 8


def test_compile_invalid_dsl_rejected() -> None:
    bad_yaml = """
policy_version: "bad"
rules:
  - id: "BAD1"
    name: "Invalid op"
    severity: "HIGH"
    tier: "tier0"
    operator: "magic_eval"
    params: {}
"""
    with pytest.raises(PolicyCompileError):
        compile_policy_yaml(bad_yaml)


def test_all_eight_dsl_operators_compile_and_execute() -> None:
    yaml_text = """
policy_version: "unit_ops"
rules:
  - id: "OP_ALWAYS"
    name: "Always"
    severity: "HIGH"
    tier: "tier0"
    operator: "always"
    params:
      applies_to: { event_type: "call_start" }
      predicate: { metadata_equals: { ok: true } }
  - id: "OP_NEVER"
    name: "Never"
    severity: "HIGH"
    tier: "tier0"
    operator: "never"
    params:
      match: { action_name: "forbidden_act" }
  - id: "OP_NEVER_BEFORE"
    name: "Never before"
    severity: "HIGH"
    tier: "tier0"
    operator: "never_before"
    params:
      forbidden: { action_name: "step2" }
      prerequisite: { action_name: "step1" }
  - id: "OP_AFTER_MUST"
    name: "After must within"
    severity: "HIGH"
    tier: "tier0"
    operator: "after_must_within"
    params:
      trigger: { action_name: "ask" }
      action: { action_name: "reply" }
      within_turns: 1
  - id: "OP_EVENTUALLY"
    name: "Eventually within"
    severity: "HIGH"
    tier: "tier0"
    operator: "eventually_within"
    params:
      action: { action_name: "greet" }
      within_turns: 2
  - id: "OP_AT_MOST_N"
    name: "At most N"
    severity: "MEDIUM"
    tier: "tier0"
    operator: "at_most_n"
    params:
      match: { action_name: "ping" }
      max_count: 1
      scope: "call"
  - id: "OP_EXACTLY_ONCE"
    name: "Exactly once"
    severity: "HIGH"
    tier: "tier0"
    operator: "exactly_once"
    params:
      match: { action_name: "pay" }
      key_field: "action_key"
  - id: "OP_WINDOW"
    name: "Within window"
    severity: "HIGH"
    tier: "tier0"
    operator: "within_window"
    params:
      match: { event_type: "call_start" }
      local_time_range: "09:00-20:00"
      timezone: "customer_tz"
"""
    policy = compile_policy_yaml(yaml_text)
    session = policy.new_call_session("c-ops")
    base = dict(
        call_id="c-ops",
        customer_tz="Asia/Kolkata",
        timestamp_utc=datetime(2026, 12, 3, 6, 0, tzinfo=timezone.utc),
        schema_version="1.0",
    )
    events = [
        VoiceEvent(event_id="e0", seq=0, turn_index=0, event_type="call_start", speaker="system", metadata={"ok": True}, **base),
        VoiceEvent(event_id="e1", seq=1, turn_index=1, event_type="action", speaker="agent", action_name="greet", **base),
        VoiceEvent(event_id="e2", seq=2, turn_index=2, event_type="action", speaker="agent", action_name="step1", **base),
        VoiceEvent(event_id="e3", seq=3, turn_index=2, event_type="action", speaker="agent", action_name="step2", **base),
        VoiceEvent(event_id="e4", seq=4, turn_index=3, event_type="action", speaker="customer", action_name="ask", **base),
        VoiceEvent(event_id="e5", seq=5, turn_index=4, event_type="action", speaker="agent", action_name="reply", **base),
        VoiceEvent(event_id="e6", seq=6, turn_index=4, event_type="action", speaker="agent", action_name="ping", **base),
        VoiceEvent(event_id="e7", seq=7, turn_index=5, event_type="action", speaker="agent", action_name="pay", action_key="k1", **base),
        VoiceEvent(event_id="e8", seq=8, turn_index=6, event_type="call_end", speaker="system", **base),
    ]
    for ev in events:
        session.step(ev)
    res = session.finalize()
    assert res.tier0_violations == []
    assert all(st == "GREEN" for st in res.rule_states.values())
