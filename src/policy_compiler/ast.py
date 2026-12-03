from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Literal, Optional, Tuple, Union


class PolicyCompileError(ValueError):
    """Raised when a Policy YAML document violates the DSL schema."""


Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
RuleTier = Literal["tier0", "tier1"]
OperatorType = Literal[
    "always",
    "never",
    "never_before",
    "after_must_within",
    "eventually_within",
    "at_most_n",
    "exactly_once",
    "within_window",
]
PiiDetectorType = Literal["card_luhn", "aadhaar_verhoeff", "pan", "any_pii"]


@dataclass(frozen=True)
class MatchNode:
    event_types: Optional[Tuple[str, ...]] = None
    speaker: Optional[str] = None
    action_names: Optional[Tuple[str, ...]] = None
    pii_detector: Optional[PiiDetectorType] = None
    semantic_intent: Optional[str] = None
    metadata_equals: Optional[Tuple[Tuple[str, Union[str, int, float, bool]], ...]] = None
    metadata_gt: Optional[Tuple[Tuple[str, float], ...]] = None
    metadata_lt: Optional[Tuple[Tuple[str, float], ...]] = None
    metadata_gte: Optional[Tuple[Tuple[str, float], ...]] = None
    metadata_lte: Optional[Tuple[Tuple[str, float], ...]] = None
    min_turn: Optional[int] = None
    text_patterns: Optional[Tuple[re.Pattern[str], ...]] = None
    all_of: Optional[Tuple["MatchNode", ...]] = None
    any_of: Optional[Tuple["MatchNode", ...]] = None
    not_match: Optional["MatchNode"] = None


@dataclass(frozen=True)
class AlwaysParams:
    predicate: MatchNode
    applies_to: Optional[MatchNode] = None


@dataclass(frozen=True)
class NeverParams:
    match: MatchNode


@dataclass(frozen=True)
class NeverBeforeParams:
    forbidden: MatchNode
    prerequisite: MatchNode


@dataclass(frozen=True)
class AfterMustWithinParams:
    trigger: MatchNode
    action: MatchNode
    within_turns: int


@dataclass(frozen=True)
class EventuallyWithinParams:
    action: MatchNode
    within_turns: int


@dataclass(frozen=True)
class AtMostNParams:
    match: MatchNode
    max_count: int
    scope: Literal["call", "metadata_counter"]
    counter_field: Optional[str] = None


@dataclass(frozen=True)
class ExactlyOnceParams:
    match: MatchNode
    key_field: str
    require_at_least_one: bool = False


@dataclass(frozen=True)
class WithinWindowParams:
    match: MatchNode
    start_minute: int
    end_minute: int
    local_time_range: str
    timezone: str


OperatorParams = Union[
    AlwaysParams,
    NeverParams,
    NeverBeforeParams,
    AfterMustWithinParams,
    EventuallyWithinParams,
    AtMostNParams,
    ExactlyOnceParams,
    WithinWindowParams,
]


@dataclass(frozen=True)
class RuleAST:
    id: str
    name: str
    severity: Severity
    tier: RuleTier
    operator: OperatorType
    params: OperatorParams


@dataclass(frozen=True)
class PolicyAST:
    policy_version: str
    description: str
    defaults: Dict[str, object] = field(default_factory=dict)
    rules: Tuple[RuleAST, ...] = field(default_factory=tuple)
