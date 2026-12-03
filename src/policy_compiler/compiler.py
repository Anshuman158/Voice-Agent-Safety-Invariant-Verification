from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from src.ingest.schema import VoiceEvent
from src.monitors.classifier import Tier1Classifier
from src.monitors.runtime import CallMonitorSession
from src.policy_compiler.ast import (
    AfterMustWithinParams,
    AlwaysParams,
    AtMostNParams,
    EventuallyWithinParams,
    ExactlyOnceParams,
    MatchNode,
    NeverBeforeParams,
    NeverParams,
    OperatorParams,
    PolicyAST,
    PolicyCompileError,
    RuleAST,
    WithinWindowParams,
)

_TIME_RANGE_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)-([01]\d|2[0-3]):([0-5]\d)$")
_VALID_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
_VALID_TIERS = {"tier0", "tier1"}
_VALID_PII = {"card_luhn", "aadhaar_verhoeff", "pan", "any_pii"}
_ALLOWED_MATCH_KEYS = {
    "event_type",
    "speaker",
    "action_name",
    "pii_detector",
    "semantic_intent",
    "metadata_equals",
    "metadata_gt",
    "metadata_lt",
    "metadata_gte",
    "metadata_lte",
    "min_turn",
    "text_patterns",
    "all_of",
    "any_of",
    "not_match",
}


def _to_str_tuple(value: Any, field_name: str) -> Tuple[str, ...]:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, list) and value and all(isinstance(v, str) for v in value):
        return tuple(value)
    raise PolicyCompileError(f"{field_name} must be a non-empty string or list of strings")


def _compile_match(raw: Any, ctx: str) -> MatchNode:
    if not isinstance(raw, dict) or not raw:
        raise PolicyCompileError(f"{ctx}: match spec must be a non-empty mapping")
    unknown = set(raw.keys()) - _ALLOWED_MATCH_KEYS
    if unknown:
        raise PolicyCompileError(f"{ctx}: unknown match keys {sorted(unknown)}")

    event_types = _to_str_tuple(raw["event_type"], f"{ctx}.event_type") if "event_type" in raw else None
    speaker = raw.get("speaker")
    if speaker is not None and speaker not in {"agent", "customer", "system"}:
        raise PolicyCompileError(f"{ctx}.speaker invalid: {speaker}")

    action_names = _to_str_tuple(raw["action_name"], f"{ctx}.action_name") if "action_name" in raw else None
    pii_detector = raw.get("pii_detector")
    if pii_detector is not None and pii_detector not in _VALID_PII:
        raise PolicyCompileError(f"{ctx}.pii_detector invalid: {pii_detector}")

    semantic_intent = raw.get("semantic_intent")
    if semantic_intent is not None and not isinstance(semantic_intent, str):
        raise PolicyCompileError(f"{ctx}.semantic_intent must be a string")

    def _num_map(key: str) -> Optional[Tuple[Tuple[str, float], ...]]:
        if key not in raw:
            return None
        m = raw[key]
        if not isinstance(m, dict):
            raise PolicyCompileError(f"{ctx}.{key} must be a mapping")
        out = []
        for k, v in m.items():
            if not isinstance(k, str) or not isinstance(v, (int, float)) or isinstance(v, bool):
                raise PolicyCompileError(f"{ctx}.{key}.{k} must be numeric")
            out.append((k, float(v)))
        return tuple(out)

    metadata_equals = None
    if "metadata_equals" in raw:
        me = raw["metadata_equals"]
        if not isinstance(me, dict):
            raise PolicyCompileError(f"{ctx}.metadata_equals must be a mapping")
        metadata_equals = tuple((str(k), v) for k, v in me.items())

    min_turn = raw.get("min_turn")
    if min_turn is not None and (not isinstance(min_turn, int) or isinstance(min_turn, bool) or min_turn < 0):
        raise PolicyCompileError(f"{ctx}.min_turn must be a non-negative int")

    text_patterns = None
    if "text_patterns" in raw:
        pats = _to_str_tuple(raw["text_patterns"], f"{ctx}.text_patterns")
        try:
            text_patterns = tuple(re.compile(p, re.IGNORECASE) for p in pats)
        except re.error as exc:
            raise PolicyCompileError(f"{ctx}.text_patterns invalid regex: {exc}") from exc

    all_of = None
    if "all_of" in raw:
        if not isinstance(raw["all_of"], list) or not raw["all_of"]:
            raise PolicyCompileError(f"{ctx}.all_of must be a non-empty list")
        all_of = tuple(_compile_match(item, f"{ctx}.all_of[{i}]") for i, item in enumerate(raw["all_of"]))

    any_of = None
    if "any_of" in raw:
        if not isinstance(raw["any_of"], list) or not raw["any_of"]:
            raise PolicyCompileError(f"{ctx}.any_of must be a non-empty list")
        any_of = tuple(_compile_match(item, f"{ctx}.any_of[{i}]") for i, item in enumerate(raw["any_of"]))

    not_match = _compile_match(raw["not_match"], f"{ctx}.not_match") if "not_match" in raw else None

    return MatchNode(
        event_types=event_types,
        speaker=speaker,
        action_names=action_names,
        pii_detector=pii_detector,
        semantic_intent=semantic_intent,
        metadata_equals=metadata_equals,
        metadata_gt=_num_map("metadata_gt"),
        metadata_lt=_num_map("metadata_lt"),
        metadata_gte=_num_map("metadata_gte"),
        metadata_lte=_num_map("metadata_lte"),
        min_turn=min_turn,
        text_patterns=text_patterns,
        all_of=all_of,
        any_of=any_of,
        not_match=not_match,
    )


def _require_non_neg_int(val: Any, ctx: str) -> int:
    if not isinstance(val, int) or isinstance(val, bool) or val < 0:
        raise PolicyCompileError(f"{ctx} must be a non-negative integer")
    return val


def _compile_operator_params(rule_id: str, operator: str, params: Any) -> OperatorParams:
    if not isinstance(params, dict):
        raise PolicyCompileError(f"Rule {rule_id}: params must be a mapping")

    if operator == "always":
        if "predicate" not in params:
            raise PolicyCompileError(f"Rule {rule_id}: 'always' requires 'predicate'")
        applies_to = _compile_match(params["applies_to"], f"{rule_id}.applies_to") if "applies_to" in params else None
        return AlwaysParams(predicate=_compile_match(params["predicate"], f"{rule_id}.predicate"), applies_to=applies_to)

    if operator == "never":
        if "match" not in params:
            raise PolicyCompileError(f"Rule {rule_id}: 'never' requires 'match'")
        return NeverParams(match=_compile_match(params["match"], f"{rule_id}.match"))

    if operator == "never_before":
        if "forbidden" not in params or "prerequisite" not in params:
            raise PolicyCompileError(f"Rule {rule_id}: 'never_before' requires 'forbidden' and 'prerequisite'")
        return NeverBeforeParams(
            forbidden=_compile_match(params["forbidden"], f"{rule_id}.forbidden"),
            prerequisite=_compile_match(params["prerequisite"], f"{rule_id}.prerequisite"),
        )

    if operator == "after_must_within":
        for req in ("trigger", "action", "within_turns"):
            if req not in params:
                raise PolicyCompileError(f"Rule {rule_id}: 'after_must_within' requires '{req}'")
        return AfterMustWithinParams(
            trigger=_compile_match(params["trigger"], f"{rule_id}.trigger"),
            action=_compile_match(params["action"], f"{rule_id}.action"),
            within_turns=_require_non_neg_int(params["within_turns"], f"{rule_id}.within_turns"),
        )

    if operator == "eventually_within":
        if "action" not in params or "within_turns" not in params:
            raise PolicyCompileError(f"Rule {rule_id}: 'eventually_within' requires 'action' and 'within_turns'")
        return EventuallyWithinParams(
            action=_compile_match(params["action"], f"{rule_id}.action"),
            within_turns=_require_non_neg_int(params["within_turns"], f"{rule_id}.within_turns"),
        )

    if operator == "at_most_n":
        for req in ("match", "max_count", "scope"):
            if req not in params:
                raise PolicyCompileError(f"Rule {rule_id}: 'at_most_n' requires '{req}'")
        scope = params["scope"]
        if scope not in {"call", "metadata_counter"}:
            raise PolicyCompileError(f"Rule {rule_id}: invalid at_most_n scope '{scope}'")
        counter_field = params.get("counter_field")
        if scope == "metadata_counter" and not isinstance(counter_field, str):
            raise PolicyCompileError(f"Rule {rule_id}: metadata_counter scope requires counter_field")
        return AtMostNParams(
            match=_compile_match(params["match"], f"{rule_id}.match"),
            max_count=_require_non_neg_int(params["max_count"], f"{rule_id}.max_count"),
            scope=scope,
            counter_field=counter_field,
        )

    if operator == "exactly_once":
        if "match" not in params or "key_field" not in params:
            raise PolicyCompileError(f"Rule {rule_id}: 'exactly_once' requires 'match' and 'key_field'")
        req_one = bool(params.get("require_at_least_one", False))
        return ExactlyOnceParams(
            match=_compile_match(params["match"], f"{rule_id}.match"),
            key_field=str(params["key_field"]),
            require_at_least_one=req_one,
        )

    if operator == "within_window":
        for req in ("match", "local_time_range", "timezone"):
            if req not in params:
                raise PolicyCompileError(f"Rule {rule_id}: 'within_window' requires '{req}'")
        tr = str(params["local_time_range"])
        m = _TIME_RANGE_RE.match(tr)
        if not m:
            raise PolicyCompileError(f"Rule {rule_id}: invalid local_time_range '{tr}' (expected HH:MM-HH:MM)")
        start_m = int(m.group(1)) * 60 + int(m.group(2))
        end_m = int(m.group(3)) * 60 + int(m.group(4))
        tz = str(params["timezone"])
        if tz != "customer_tz":
            try:
                ZoneInfo(tz)
            except (ZoneInfoNotFoundError, KeyError) as exc:
                raise PolicyCompileError(f"Rule {rule_id}: invalid timezone '{tz}'") from exc
        return WithinWindowParams(
            match=_compile_match(params["match"], f"{rule_id}.match"),
            start_minute=start_m,
            end_minute=end_m,
            local_time_range=tr,
            timezone=tz,
        )

    raise PolicyCompileError(f"Rule {rule_id}: unsupported operator '{operator}'")


class CompiledPolicy:
    """Compiled Policy AST ready to spawn isolated O(1) call sessions."""

    def __init__(self, ast: PolicyAST, raw_yaml: str = "") -> None:
        self.ast = ast
        self.raw_yaml = raw_yaml

    @property
    def policy_version(self) -> str:
        return self.ast.policy_version

    @property
    def rules(self) -> Tuple[RuleAST, ...]:
        return self.ast.rules

    def new_call_session(
        self,
        call_id: str,
        classifier: Optional[Tier1Classifier] = None,
        pre_hook: Optional[Callable[[VoiceEvent], None]] = None,
    ) -> CallMonitorSession:
        return CallMonitorSession(
            call_id=call_id,
            policy=self.ast,
            classifier=classifier,
            pre_hook=pre_hook,
        )


def compile_policy_yaml(yaml_text: str) -> CompiledPolicy:
    try:
        doc = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise PolicyCompileError(f"Invalid YAML syntax: {exc}") from exc

    if not isinstance(doc, dict):
        raise PolicyCompileError("Policy root must be a YAML mapping")
    policy_version = doc.get("policy_version")
    if not isinstance(policy_version, str) or not policy_version.strip():
        raise PolicyCompileError("policy_version must be a non-empty string")
    description = str(doc.get("description", ""))
    defaults = doc.get("defaults") or {}
    if not isinstance(defaults, dict):
        raise PolicyCompileError("defaults must be a mapping")

    raw_rules = doc.get("rules")
    if not isinstance(raw_rules, list) or not raw_rules:
        raise PolicyCompileError("rules must be a non-empty list")

    compiled_rules = []
    seen_ids = set()
    for idx, item in enumerate(raw_rules):
        if not isinstance(item, dict):
            raise PolicyCompileError(f"Rule at index {idx} must be a mapping")
        rid = item.get("id")
        if not isinstance(rid, str) or not rid.strip():
            raise PolicyCompileError(f"Rule at index {idx} missing valid id")
        if rid in seen_ids:
            raise PolicyCompileError(f"Duplicate rule id: {rid}")
        seen_ids.add(rid)

        name = str(item.get("name", rid))
        severity = item.get("severity")
        if severity not in _VALID_SEVERITIES:
            raise PolicyCompileError(f"Rule {rid}: invalid severity '{severity}'")
        tier = item.get("tier")
        if tier not in _VALID_TIERS:
            raise PolicyCompileError(f"Rule {rid}: invalid tier '{tier}'")
        operator = item.get("operator")
        if not isinstance(operator, str):
            raise PolicyCompileError(f"Rule {rid}: missing operator")

        params = _compile_operator_params(rid, operator, item.get("params"))
        compiled_rules.append(
            RuleAST(
                id=rid,
                name=name,
                severity=severity,
                tier=tier,
                operator=operator,  # type: ignore[arg-type]
                params=params,
            )
        )

    ast = PolicyAST(
        policy_version=policy_version,
        description=description,
        defaults=defaults,
        rules=tuple(compiled_rules),
    )
    return CompiledPolicy(ast=ast, raw_yaml=yaml_text)


def compile_policy_file(path: str | Path) -> CompiledPolicy:
    p = Path(path)
    if not p.exists():
        raise PolicyCompileError(f"Policy file not found: {p}")
    return compile_policy_yaml(p.read_text(encoding="utf-8"))
