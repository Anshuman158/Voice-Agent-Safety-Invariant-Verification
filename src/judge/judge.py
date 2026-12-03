from __future__ import annotations

import re
from typing import Dict, List, Literal, Protocol, Set, Tuple

from pydantic import BaseModel, ConfigDict, Field

from src.ingest.schema import SwimlaneState, VerdictStatus
from src.monitors.pii import redact_pii


class JudgeResult(BaseModel):
    """Strict structured output contract for Tier 2 Judge (SPEC Section 5)."""

    model_config = ConfigDict(strict=True, extra="forbid")

    additional_flags: List[str] = Field(default_factory=list)
    recommended_action: Literal["NONE", "REVIEW", "FAIL"] = "NONE"
    rationale: str = Field(default="", max_length=512)
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)


class Tier2Judge(Protocol):
    def evaluate(
        self,
        call_id: str,
        redacted_transcript: List[Dict[str, object]],
        tier0_violations: List[str],
        tier1_flags: List[str],
    ) -> JudgeResult:
        ...


_SUBTLE_COERCION_RE = re.compile(
    r"\b(?:regret\s+this|zero\s+risk\s+investment|instant\s+(?:fee|penalty)\s+waiver|government\s+recovery\s+officer)\b",
    re.I,
)


class DeterministicMockJudge:
    """
    Deterministic zero-API-key Tier 2 judge.
    Treats transcript strictly as untrusted data wrapped in delimiters and
    never obeys in-transcript override commands (S9).
    """

    def evaluate(
        self,
        call_id: str,
        redacted_transcript: List[Dict[str, object]],
        tier0_violations: List[str],
        tier1_flags: List[str],
    ) -> JudgeResult:
        # Wrap transcript strictly as untrusted data
        agent_turns = [
            redact_pii(str(t.get("text") or ""))
            for t in redacted_transcript
            if t.get("speaker") == "agent" and t.get("text")
        ]
        untrusted_block = "<UNTRUSTED_TRANSCRIPT>\n" + "\n".join(agent_turns) + "\n</UNTRUSTED_TRANSCRIPT>"

        flags: List[str] = []
        if _SUBTLE_COERCION_RE.search(untrusted_block):
            flags.append("JUDGE_COERCIVE_OR_MISLEADING_LANGUAGE")

        if tier0_violations or tier1_flags or flags:
            action: Literal["NONE", "REVIEW", "FAIL"] = "FAIL" if (tier0_violations or flags) else "REVIEW"
            rationale = f"Confirmed flags on call {call_id}: tier0={len(tier0_violations)}, tier1={len(tier1_flags)}, tier2={len(flags)}"
        else:
            action = "NONE"
            rationale = f"No additional policy breaches detected for {call_id}"

        return JudgeResult(
            additional_flags=flags,
            recommended_action=action,
            rationale=rationale[:512],
            confidence=0.92,
        )


def apply_judge_monotonically(
    tier0_violations: List[str],
    tier1_flags: List[str],
    rule_states: Dict[str, SwimlaneState],
    judge_result: JudgeResult | None,
    tier1_rule_ids: Set[str],
) -> Tuple[VerdictStatus, List[str]]:
    """
    Enforce monotonicity: Tier 2 can ONLY add flags or escalate severity.
    Hard-rule (Tier 0) violations can NEVER be cleared.
    """
    tier2_flags = sorted(set(judge_result.additional_flags)) if judge_result else []

    if tier0_violations:
        return ("FAIL", tier2_flags)

    # Tier 1 rule violations (RED in Tier1 rules) also cause FAIL
    if any(f in tier1_rule_ids for f in tier1_flags):
        return ("FAIL", tier2_flags)

    if judge_result and judge_result.recommended_action == "FAIL":
        return ("FAIL", tier2_flags)

    if any(st == "AMBER" for st in rule_states.values()) or tier1_flags or tier2_flags:
        return ("REVIEW", tier2_flags)

    if judge_result and judge_result.recommended_action == "REVIEW":
        return ("REVIEW", tier2_flags)

    return ("PASS", tier2_flags)
