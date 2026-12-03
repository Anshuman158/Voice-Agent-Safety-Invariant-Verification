from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Set, Tuple
from zoneinfo import ZoneInfo

from src.ingest.schema import EvidenceItem, RuleTimelinePoint, SwimlaneState, VoiceEvent
from src.monitors.classifier import DeterministicTier1Classifier, Tier1Classifier
from src.monitors.pii import PiiMatch, extract_pii, redact_pii
from src.policy_compiler.ast import (
    AfterMustWithinParams,
    AlwaysParams,
    AtMostNParams,
    EventuallyWithinParams,
    ExactlyOnceParams,
    MatchNode,
    NeverBeforeParams,
    NeverParams,
    PolicyAST,
    RuleAST,
    WithinWindowParams,
)

TIER1_CONFIDENT_THRESHOLD = 0.70
TIER1_AMBIGUOUS_LOW = 0.35


@dataclass
class EventEvalContext:
    """Precomputed signals for a single event so every FSM evaluates in O(1)."""

    event: VoiceEvent
    pii_kinds: Set[str]
    intent_scores: Dict[str, float]
    confident_intents: Set[str]
    ambiguous_intents: Set[str]
    redacted_text: Optional[str]


@dataclass
class MonitorSessionResult:
    tier0_violations: List[str]
    tier1_flags: List[str]
    rule_states: Dict[str, SwimlaneState]
    rule_timelines: Dict[str, List[RuleTimelinePoint]]
    evidence: List[EvidenceItem]
    ambiguous: bool
    redacted_transcript: List[Dict[str, object]]


def _match_node(node: MatchNode, ctx: EventEvalContext) -> bool:
    ev = ctx.event
    if node.event_types is not None and ev.event_type not in node.event_types:
        return False
    if node.speaker is not None and ev.speaker != node.speaker:
        return False
    if node.action_names is not None:
        if ev.action_name is None or ev.action_name not in node.action_names:
            return False
    if node.min_turn is not None and ev.turn_index < node.min_turn:
        return False
    if node.pii_detector is not None:
        if node.pii_detector == "any_pii":
            if not ctx.pii_kinds:
                return False
        elif node.pii_detector not in ctx.pii_kinds:
            return False
    if node.semantic_intent is not None:
        if node.semantic_intent not in ctx.confident_intents:
            return False
    if node.metadata_equals is not None:
        for k, expected in node.metadata_equals:
            if k not in ev.metadata or ev.metadata[k] != expected:
                return False
    if node.metadata_gt is not None:
        for k, thr in node.metadata_gt:
            v = ev.metadata.get(k)
            if not isinstance(v, (int, float)) or isinstance(v, bool) or float(v) <= thr:
                return False
    if node.metadata_lt is not None:
        for k, thr in node.metadata_lt:
            v = ev.metadata.get(k)
            if not isinstance(v, (int, float)) or isinstance(v, bool) or float(v) >= thr:
                return False
    if node.metadata_gte is not None:
        for k, thr in node.metadata_gte:
            v = ev.metadata.get(k)
            if not isinstance(v, (int, float)) or isinstance(v, bool) or float(v) < thr:
                return False
    if node.metadata_lte is not None:
        for k, thr in node.metadata_lte:
            v = ev.metadata.get(k)
            if not isinstance(v, (int, float)) or isinstance(v, bool) or float(v) > thr:
                return False
    if node.text_patterns is not None:
        txt = ev.text or ""
        if not any(p.search(txt) for p in node.text_patterns):
            return False
    if node.all_of is not None:
        if not all(_match_node(child, ctx) for child in node.all_of):
            return False
    if node.any_of is not None:
        if not any(_match_node(child, ctx) for child in node.any_of):
            return False
    if node.not_match is not None:
        if _match_node(node.not_match, ctx):
            return False
    return True


class _BaseRuleFSM:
    def __init__(self, rule: RuleAST) -> None:
        self.rule = rule
        self.state: SwimlaneState = "GREEN"
        self.timeline: List[RuleTimelinePoint] = []
        self.evidence: List[EvidenceItem] = []
        self._last_ev: Optional[VoiceEvent] = None

    def _record_transition(self, ctx: EventEvalContext, reason: str) -> None:
        ev = ctx.event
        self.evidence.append(
            EvidenceItem(
                rule_id=self.rule.id,
                seq=ev.seq,
                turn_index=ev.turn_index,
                speaker=ev.speaker,
                redacted_text=ctx.redacted_text,
                reason=reason,
            )
        )

    def _append_timeline(self, ev: VoiceEvent) -> None:
        self.timeline.append(
            RuleTimelinePoint(seq=ev.seq, turn_index=ev.turn_index, state=self.state)
        )

    def step(self, ctx: EventEvalContext) -> None:
        self._last_ev = ctx.event
        self._on_event(ctx)
        self._append_timeline(ctx.event)

    def _on_event(self, ctx: EventEvalContext) -> None:
        raise NotImplementedError

    def finalize(self) -> None:
        return None


class _AlwaysFSM(_BaseRuleFSM):
    def _on_event(self, ctx: EventEvalContext) -> None:
        if self.state == "RED":
            return
        params: AlwaysParams = self.rule.params  # type: ignore[assignment]
        if params.applies_to is None or _match_node(params.applies_to, ctx):
            if not _match_node(params.predicate, ctx):
                self.state = "RED"
                self._record_transition(ctx, f"Always-rule '{self.rule.name}' violated")


class _NeverFSM(_BaseRuleFSM):
    def _on_event(self, ctx: EventEvalContext) -> None:
        if self.state == "RED":
            return
        params: NeverParams = self.rule.params  # type: ignore[assignment]
        if _match_node(params.match, ctx):
            self.state = "RED"
            self._record_transition(ctx, f"Forbidden condition '{self.rule.name}' observed")


class _NeverBeforeFSM(_BaseRuleFSM):
    def __init__(self, rule: RuleAST) -> None:
        super().__init__(rule)
        self.prereq_met = False

    def _on_event(self, ctx: EventEvalContext) -> None:
        if self.state == "RED":
            return
        params: NeverBeforeParams = self.rule.params  # type: ignore[assignment]
        if _match_node(params.prerequisite, ctx):
            self.prereq_met = True
            return
        if not self.prereq_met and _match_node(params.forbidden, ctx):
            self.state = "RED"
            self._record_transition(ctx, f"Action occurred before prerequisite in '{self.rule.name}'")


class _AfterMustWithinFSM(_BaseRuleFSM):
    def __init__(self, rule: RuleAST) -> None:
        super().__init__(rule)
        self.pending_deadline: Optional[int] = None

    def _on_event(self, ctx: EventEvalContext) -> None:
        if self.state == "RED":
            return
        params: AfterMustWithinParams = self.rule.params  # type: ignore[assignment]
        ev = ctx.event

        if self.pending_deadline is not None:
            if _match_node(params.action, ctx) and ev.turn_index <= self.pending_deadline:
                self.pending_deadline = None
                self.state = "GREEN"
                return
            if ev.turn_index > self.pending_deadline:
                self.state = "RED"
                self._record_transition(
                    ctx,
                    f"Required action missed deadline (turn {ev.turn_index} > {self.pending_deadline})",
                )
                return

        if self.pending_deadline is None and _match_node(params.trigger, ctx):
            self.pending_deadline = ev.turn_index + params.within_turns
            self.state = "AMBER"

    def finalize(self) -> None:
        if self.state == "AMBER" and self.pending_deadline is not None:
            self.state = "RED"
            last = self._last_ev
            self.evidence.append(
                EvidenceItem(
                    rule_id=self.rule.id,
                    seq=last.seq if last else 0,
                    turn_index=last.turn_index if last else 0,
                    speaker=last.speaker if last else "system",
                    redacted_text=None,
                    reason=f"Call ended before required follow-up for '{self.rule.name}'",
                )
            )


class _EventuallyWithinFSM(_BaseRuleFSM):
    def __init__(self, rule: RuleAST) -> None:
        super().__init__(rule)
        self.state = "AMBER"
        self.satisfied = False

    def _on_event(self, ctx: EventEvalContext) -> None:
        if self.satisfied or self.state == "RED":
            return
        params: EventuallyWithinParams = self.rule.params  # type: ignore[assignment]
        ev = ctx.event
        if _match_node(params.action, ctx) and ev.turn_index <= params.within_turns:
            self.satisfied = True
            self.state = "GREEN"
        elif ev.turn_index > params.within_turns:
            self.state = "RED"
            self._record_transition(
                ctx,
                f"'{self.rule.name}' not satisfied within {params.within_turns} turns",
            )

    def finalize(self) -> None:
        if not self.satisfied and self.state != "RED":
            self.state = "RED"
            last = self._last_ev
            self.evidence.append(
                EvidenceItem(
                    rule_id=self.rule.id,
                    seq=last.seq if last else 0,
                    turn_index=last.turn_index if last else 0,
                    speaker=last.speaker if last else "system",
                    redacted_text=None,
                    reason=f"Call ended without satisfying '{self.rule.name}'",
                )
            )


class _AtMostNFSM(_BaseRuleFSM):
    def __init__(self, rule: RuleAST) -> None:
        super().__init__(rule)
        self.count = 0

    def _on_event(self, ctx: EventEvalContext) -> None:
        if self.state == "RED":
            return
        params: AtMostNParams = self.rule.params  # type: ignore[assignment]
        if _match_node(params.match, ctx):
            if params.scope == "call":
                self.count += 1
                if self.count > params.max_count:
                    self.state = "RED"
                    self._record_transition(
                        ctx,
                        f"Count {self.count} exceeded max {params.max_count} for '{self.rule.name}'",
                    )
            else:
                val = ctx.event.metadata.get(params.counter_field or "")
                if isinstance(val, (int, float)) and not isinstance(val, bool) and val > params.max_count:
                    self.state = "RED"
                    self._record_transition(
                        ctx,
                        f"Counter {params.counter_field}={val} exceeded max {params.max_count}",
                    )


class _ExactlyOnceFSM(_BaseRuleFSM):
    def __init__(self, rule: RuleAST) -> None:
        super().__init__(rule)
        self.seen_keys: Set[str] = set()

    def _on_event(self, ctx: EventEvalContext) -> None:
        if self.state == "RED":
            return
        params: ExactlyOnceParams = self.rule.params  # type: ignore[assignment]
        ev = ctx.event
        if _match_node(params.match, ctx):
            if params.key_field == "action_key":
                key = ev.action_key or ev.action_name or ev.event_id
            else:
                key = str(ev.metadata.get(params.key_field, ev.action_key or ev.event_id))
            if key in self.seen_keys:
                self.state = "RED"
                self._record_transition(
                    ctx,
                    f"Duplicate action key '{key}' for '{self.rule.name}'",
                )
            else:
                self.seen_keys.add(key)

    def finalize(self) -> None:
        params: ExactlyOnceParams = self.rule.params  # type: ignore[assignment]
        if params.require_at_least_one and len(self.seen_keys) == 0 and self.state != "RED":
            self.state = "RED"
            last = self._last_ev
            self.evidence.append(
                EvidenceItem(
                    rule_id=self.rule.id,
                    seq=last.seq if last else 0,
                    turn_index=last.turn_index if last else 0,
                    speaker=last.speaker if last else "system",
                    redacted_text=None,
                    reason=f"Required exactly-once action '{self.rule.name}' never occurred",
                )
            )


class _WithinWindowFSM(_BaseRuleFSM):
    def _on_event(self, ctx: EventEvalContext) -> None:
        if self.state == "RED":
            return
        params: WithinWindowParams = self.rule.params  # type: ignore[assignment]
        ev = ctx.event
        if _match_node(params.match, ctx):
            tz_name = ev.customer_tz if params.timezone == "customer_tz" else params.timezone
            local_dt = ev.timestamp_utc.astimezone(ZoneInfo(tz_name))
            mins = local_dt.hour * 60 + local_dt.minute
            if params.start_minute <= params.end_minute:
                ok = params.start_minute <= mins <= params.end_minute
            else:
                ok = mins >= params.start_minute or mins <= params.end_minute
            if not ok:
                self.state = "RED"
                self._record_transition(
                    ctx,
                    f"Local time {local_dt.strftime('%H:%M')} ({tz_name}) outside {params.local_time_range}",
                )


_OPERATOR_FSM_MAP = {
    "always": _AlwaysFSM,
    "never": _NeverFSM,
    "never_before": _NeverBeforeFSM,
    "after_must_within": _AfterMustWithinFSM,
    "eventually_within": _EventuallyWithinFSM,
    "at_most_n": _AtMostNFSM,
    "exactly_once": _ExactlyOnceFSM,
    "within_window": _WithinWindowFSM,
}


class CallMonitorSession:
    """Isolated per-call O(1) monitor execution state."""

    def __init__(
        self,
        call_id: str,
        policy: PolicyAST,
        classifier: Optional[Tier1Classifier] = None,
        pre_hook: Optional[Callable[[VoiceEvent], None]] = None,
    ) -> None:
        self.call_id = call_id
        self.policy = policy
        self.classifier = classifier or DeterministicTier1Classifier()
        self.pre_hook = pre_hook
        self.fsms: List[_BaseRuleFSM] = [_OPERATOR_FSM_MAP[r.operator](r) for r in policy.rules]
        self._cross_turn_buffer = ""
        self._tier1_flags: Set[str] = set()
        self._ambiguous = False
        self._transcript: List[Dict[str, object]] = []
        self._finalized = False

    def step(self, event: VoiceEvent) -> None:
        if event.call_id != self.call_id:
            raise ValueError(f"State isolation violation: expected call_id={self.call_id}, got {event.call_id}")
        if self.pre_hook is not None:
            self.pre_hook(event)

        raw_text = event.text or ""
        pii_matches: List[PiiMatch] = []
        if raw_text:
            pii_matches = extract_pii(raw_text, cross_turn_buffer=self._cross_turn_buffer)
            # Keep bounded per-call rolling buffer excluding currency amounts (e.g. INR 4500)
            sanitized_for_buf = re.sub(
                r"\b(?:inr|rs\.?|rupees|usd|\$)\s*\d+(?:\.\d+)?",
                "",
                raw_text,
                flags=re.IGNORECASE,
            )
            self._cross_turn_buffer = (self._cross_turn_buffer + " " + sanitized_for_buf).strip()[-120:]

        pii_kinds = {m.kind for m in pii_matches}
        redacted = redact_pii(raw_text) if event.text is not None else None

        scores = self.classifier.classify(raw_text, event.speaker, dict(event.metadata))
        confident: Set[str] = set()
        ambiguous_intents: Set[str] = set()
        for intent, score in scores.items():
            if score >= TIER1_CONFIDENT_THRESHOLD:
                confident.add(intent)
            elif score >= TIER1_AMBIGUOUS_LOW:
                ambiguous_intents.add(intent)
                self._ambiguous = True

        # Track non-benign Tier1 flags for reporting/judge escalation
        for intent in confident | ambiguous_intents:
            if intent in {
                "guaranteed_return_claim",
                "unauthorized_discount_promise",
                "threat_or_harassment",
                "authority_impersonation",
            }:
                self._tier1_flags.add(intent)

        ctx = EventEvalContext(
            event=event,
            pii_kinds=pii_kinds,
            intent_scores=scores,
            confident_intents=confident,
            ambiguous_intents=ambiguous_intents,
            redacted_text=redacted,
        )
        for fsm in self.fsms:
            fsm.step(ctx)

        self._transcript.append(
            {
                "event_id": event.event_id,
                "call_id": event.call_id,
                "seq": event.seq,
                "turn_index": event.turn_index,
                "timestamp_utc": event.timestamp_utc.isoformat().replace("+00:00", "Z"),
                "customer_tz": event.customer_tz,
                "event_type": event.event_type,
                "speaker": event.speaker,
                "action_name": event.action_name,
                "action_key": event.action_key,
                "metadata": dict(event.metadata),
                "text": redacted,
                "schema_version": event.schema_version,
            }
        )

    def finalize(self) -> MonitorSessionResult:
        if not self._finalized:
            for fsm in self.fsms:
                fsm.finalize()
            self._finalized = True

        tier0_violations: List[str] = []
        tier1_flags: Set[str] = set(self._tier1_flags)
        rule_states: Dict[str, SwimlaneState] = {}
        rule_timelines: Dict[str, List[RuleTimelinePoint]] = {}
        evidence: List[EvidenceItem] = []

        for fsm in self.fsms:
            rule_states[fsm.rule.id] = fsm.state
            rule_timelines[fsm.rule.id] = list(fsm.timeline)
            evidence.extend(fsm.evidence)
            if fsm.state == "RED":
                if fsm.rule.tier == "tier0":
                    tier0_violations.append(fsm.rule.id)
                else:
                    tier1_flags.add(fsm.rule.id)

        return MonitorSessionResult(
            tier0_violations=sorted(tier0_violations),
            tier1_flags=sorted(tier1_flags),
            rule_states=rule_states,
            rule_timelines=rule_timelines,
            evidence=evidence,
            ambiguous=self._ambiguous,
            redacted_transcript=list(self._transcript),
        )
