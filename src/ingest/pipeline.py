from __future__ import annotations

import hashlib
import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Set, Union

from pydantic import ValidationError

from src.audit_log.chain import HashChainedAuditLog
from src.ingest.schema import BatchResult, DeadLetterRecord, IngestResult, Verdict, VoiceEvent
from src.judge.judge import DeterministicMockJudge, Tier2Judge, apply_judge_monotonically
from src.monitors.pii import redact_pii
from src.monitors.runtime import CallMonitorSession
from src.policy_compiler.compiler import CompiledPolicy, compile_policy_file
from src.store.sqlite_store import VerdictStore


def _canonical_verdict_hash(
    *,
    policy_version: str,
    call_id: str,
    status: str,
    tier0_violations: List[str],
    tier1_flags: List[str],
    tier2_flags: List[str],
    rule_states: Dict[str, str],
    event_count: int,
    watermark_seq: int,
    error_reason: Optional[str],
) -> str:
    payload = {
        "policy_version": policy_version,
        "call_id": call_id,
        "status": status,
        "tier0_violations": sorted(tier0_violations),
        "tier1_flags": sorted(tier1_flags),
        "tier2_flags": sorted(tier2_flags),
        "rule_states": {k: rule_states[k] for k in sorted(rule_states.keys())},
        "event_count": event_count,
        "watermark_seq": watermark_seq,
        "error_reason": error_reason,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


class _CallPartitionBuffer:
    """Per-call ordered seq buffer + incremental session state (S4, S8)."""

    def __init__(self, call_id: str) -> None:
        self.call_id = call_id
        self.events_by_seq: Dict[int, VoiceEvent] = {}
        self.watermark_seq: int = -1
        self.session: Optional[CallMonitorSession] = None
        self.needs_replay: bool = False


class IngestionPipeline:
    """
    Validates, deduplicates, partitions by call_id, orders via seq/watermark,
    runs Tier0 -> Tier1 -> Tier2 monitors with fail-closed safety,
    persists redacted verdicts, and writes hash-chained audit entries.
    """

    def __init__(
        self,
        policy_path: str | Path,
        store: VerdictStore,
        audit_log: HashChainedAuditLog,
        judge: Optional[Tier2Judge] = None,
        monitor_timeout_ms: float = 5000.0,
    ) -> None:
        self.policy: CompiledPolicy = compile_policy_file(policy_path)
        self.store = store
        self.audit_log = audit_log
        self.judge: Tier2Judge = judge or DeterministicMockJudge()
        self.monitor_timeout_ms = monitor_timeout_ms
        self._pre_hook: Optional[Callable[[VoiceEvent], None]] = None

        self._tier1_rule_ids: Set[str] = {
            r.id for r in self.policy.rules if r.tier == "tier1"
        }
        self._partitions: Dict[str, _CallPartitionBuffer] = {}

        # Conservation counters (S1)
        self._ingested_total = 0
        self._accepted_events = 0
        self._duplicate_events = 0
        self._dead_letter_events = 0

    def set_monitor_pre_hook(self, hook: Optional[Callable[[VoiceEvent], None]]) -> None:
        self._pre_hook = hook

    def get_stats(self) -> Dict[str, int]:
        return {
            "ingested_total": self._ingested_total,
            "accepted_events": self._accepted_events,
            "duplicate_events": self._duplicate_events,
            "dead_letter_events": self._dead_letter_events,
        }

    def _send_to_dlq(self, raw: Union[Dict[str, object], str], err_code: str, err_msg: str) -> IngestResult:
        raw_str = raw if isinstance(raw, str) else json.dumps(raw, sort_keys=True, default=str)
        raw_hash = hashlib.sha256(raw_str.encode("utf-8", errors="replace")).hexdigest()
        preview = redact_pii(raw_str[:512])
        safe_err = redact_pii(err_msg[:512])

        event_id: Optional[str] = None
        call_id: Optional[str] = None
        if isinstance(raw, dict):
            ev_id = raw.get("event_id")
            c_id = raw.get("call_id")
            event_id = str(ev_id) if isinstance(ev_id, str) else None
            call_id = str(c_id) if isinstance(c_id, str) else None

        dlq = DeadLetterRecord(
            dlq_id=f"dlq-{uuid.uuid4().hex[:16]}",
            raw_payload_hash=raw_hash,
            redacted_preview=preview,
            error_code=err_code,
            error_message=safe_err,
            event_id=event_id,
            call_id=call_id,
            received_at_utc=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        )
        self.store.record_dead_letter(dlq)
        self.audit_log.append(
            "DEAD_LETTER",
            {
                "dlq_id": dlq.dlq_id,
                "raw_payload_hash": raw_hash,
                "error_code": err_code,
                "call_id": call_id,
            },
        )
        self._dead_letter_events += 1
        return IngestResult(
            outcome="dead_letter",
            event_id=event_id,
            call_id=call_id,
            error_message=safe_err,
        )

    def ingest_event(self, raw: Union[Dict[str, object], str]) -> IngestResult:
        self._ingested_total += 1
        if isinstance(raw, str):
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                return self._send_to_dlq(raw, "JSON_DECODE_ERROR", str(exc))
        elif isinstance(raw, dict):
            parsed = raw
        else:
            return self._send_to_dlq(str(raw), "INVALID_PAYLOAD_TYPE", "Event must be dict or JSON string")

        try:
            event = VoiceEvent.model_validate(parsed)
        except ValidationError as exc:
            return self._send_to_dlq(parsed if isinstance(parsed, dict) else str(raw), "VALIDATION_ERROR", str(exc))

        # S2: Persistent idempotency deduplication
        if not self.store.mark_seen_event(event.event_id, event.call_id, event.seq):
            self._duplicate_events += 1
            return IngestResult(outcome="duplicate", event_id=event.event_id, call_id=event.call_id)

        self._accepted_events += 1
        part = self._partitions.get(event.call_id)
        if part is None:
            part = _CallPartitionBuffer(event.call_id)
            self._partitions[event.call_id] = part

        part.events_by_seq[event.seq] = event

        # S4: In-order fast path vs out-of-order replay marking
        expected_next = part.watermark_seq + 1
        if not part.needs_replay and event.seq == expected_next:
            if part.session is None:
                part.session = self.policy.new_call_session(event.call_id, pre_hook=self._pre_hook)
            try:
                part.session.step(event)
                part.watermark_seq = event.seq
            except Exception:
                part.needs_replay = True
        else:
            part.needs_replay = True

        return IngestResult(outcome="accepted", event_id=event.event_id, call_id=event.call_id)

    def ingest_batch(self, events: Iterable[Union[Dict[str, object], str]]) -> BatchResult:
        res = BatchResult()
        seen_calls: Set[str] = set()
        for raw in events:
            out = self.ingest_event(raw)
            if out.outcome == "accepted":
                res.accepted += 1
                if out.call_id:
                    seen_calls.add(out.call_id)
            elif out.outcome == "duplicate":
                res.duplicates += 1
                if out.call_id:
                    seen_calls.add(out.call_id)
            else:
                res.dead_letters += 1
        res.call_ids = sorted(seen_calls)
        return res

    def finalize_call(self, call_id: str) -> Verdict:
        part = self._partitions.get(call_id)
        if part is None:
            existing = self.store.get_verdict(call_id)
            if existing is not None:
                return existing
            # Fail-closed if no events exist for call_id
            verdict_hash = _canonical_verdict_hash(
                policy_version=self.policy.policy_version,
                call_id=call_id,
                status="UNVERIFIED",
                tier0_violations=[],
                tier1_flags=[],
                tier2_flags=[],
                rule_states={},
                event_count=0,
                watermark_seq=-1,
                error_reason="No events found for call_id",
            )
            v = Verdict(
                call_id=call_id,
                policy_version=self.policy.policy_version,
                status="UNVERIFIED",
                verdict_hash=verdict_hash,
                error_reason="No events found for call_id",
            )
            self.store.upsert_verdict(v)
            return v

        ordered_seqs = sorted(part.events_by_seq.keys())
        event_count = len(ordered_seqs)
        watermark_seq = ordered_seqs[-1] if ordered_seqs else -1

        # S5: Fail-closed execution with exception + timeout guard
        t0 = time.perf_counter()
        try:
            if part.needs_replay or part.session is None:
                session = self.policy.new_call_session(call_id, pre_hook=self._pre_hook)
                for s in ordered_seqs:
                    session.step(part.events_by_seq[s])
                    if (time.perf_counter() - t0) * 1000.0 > self.monitor_timeout_ms:
                        raise TimeoutError(f"Monitor execution exceeded {self.monitor_timeout_ms} ms")
                part.session = session
                part.watermark_seq = watermark_seq
                part.needs_replay = False
            else:
                if (time.perf_counter() - t0) * 1000.0 > self.monitor_timeout_ms:
                    raise TimeoutError(f"Monitor execution exceeded {self.monitor_timeout_ms} ms")

            session_res = part.session.finalize()

            # Tier 2 Judge runs ONLY on flagged or ambiguous calls
            should_invoke_judge = bool(
                session_res.ambiguous
                or session_res.tier0_violations
                or session_res.tier1_flags
            )
            judge_res = None
            if should_invoke_judge:
                judge_res = self.judge.evaluate(
                    call_id=call_id,
                    redacted_transcript=session_res.redacted_transcript,
                    tier0_violations=session_res.tier0_violations,
                    tier1_flags=session_res.tier1_flags,
                )

            status, tier2_flags = apply_judge_monotonically(
                tier0_violations=session_res.tier0_violations,
                tier1_flags=session_res.tier1_flags,
                rule_states=session_res.rule_states,
                judge_result=judge_res,
                tier1_rule_ids=self._tier1_rule_ids,
            )

            verdict_hash = _canonical_verdict_hash(
                policy_version=self.policy.policy_version,
                call_id=call_id,
                status=status,
                tier0_violations=session_res.tier0_violations,
                tier1_flags=session_res.tier1_flags,
                tier2_flags=tier2_flags,
                rule_states=session_res.rule_states,
                event_count=event_count,
                watermark_seq=watermark_seq,
                error_reason=None,
            )

            verdict = Verdict(
                call_id=call_id,
                policy_version=self.policy.policy_version,
                status=status,
                tier0_violations=session_res.tier0_violations,
                tier1_flags=session_res.tier1_flags,
                tier2_flags=tier2_flags,
                rule_states=session_res.rule_states,
                rule_timelines=session_res.rule_timelines,
                evidence=session_res.evidence,
                judge_invoked=should_invoke_judge,
                event_count=event_count,
                watermark_seq=watermark_seq,
                verdict_hash=verdict_hash,
                error_reason=None,
            )
            redacted_tx = session_res.redacted_transcript
        except Exception as exc:
            # S5 Fail-closed: never PASS on monitor failure or timeout
            err_msg = redact_pii(f"{type(exc).__name__}: {exc}")
            rule_states = {r.id: "UNVERIFIED" for r in self.policy.rules}
            verdict_hash = _canonical_verdict_hash(
                policy_version=self.policy.policy_version,
                call_id=call_id,
                status="UNVERIFIED",
                tier0_violations=[],
                tier1_flags=[],
                tier2_flags=[],
                rule_states=rule_states,
                event_count=event_count,
                watermark_seq=watermark_seq,
                error_reason=err_msg,
            )
            verdict = Verdict(
                call_id=call_id,
                policy_version=self.policy.policy_version,
                status="UNVERIFIED",
                rule_states=rule_states,
                event_count=event_count,
                watermark_seq=watermark_seq,
                verdict_hash=verdict_hash,
                error_reason=err_msg,
            )
            redacted_tx = [
                {
                    "seq": part.events_by_seq[s].seq,
                    "turn_index": part.events_by_seq[s].turn_index,
                    "event_type": part.events_by_seq[s].event_type,
                    "speaker": part.events_by_seq[s].speaker,
                    "action_name": part.events_by_seq[s].action_name,
                    "text": redact_pii(part.events_by_seq[s].text or "") if part.events_by_seq[s].text is not None else None,
                }
                for s in ordered_seqs
            ]

        self.store.upsert_verdict(verdict, redacted_transcript=redacted_tx)
        self.audit_log.append(
            "VERDICT_FINALIZED",
            {
                "call_id": verdict.call_id,
                "policy_version": verdict.policy_version,
                "status": verdict.status,
                "verdict_hash": verdict.verdict_hash,
                "tier0_violations": verdict.tier0_violations,
                "tier1_flags": verdict.tier1_flags,
                "tier2_flags": verdict.tier2_flags,
            },
        )
        return verdict
