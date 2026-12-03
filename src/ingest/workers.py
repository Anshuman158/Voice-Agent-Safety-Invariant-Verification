from __future__ import annotations

import hashlib
import json
import multiprocessing as mp
import time
import uuid
import zlib
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

from pydantic import ValidationError

from src.audit_log.chain import HashChainedAuditLog
from src.ingest.pipeline import _canonical_verdict_hash
from src.ingest.schema import DeadLetterRecord, Verdict, VoiceEvent
from src.judge.judge import DeterministicMockJudge, apply_judge_monotonically
from src.monitors.pii import redact_pii
from src.policy_compiler.compiler import compile_policy_file
from src.store.sqlite_store import VerdictStore


@dataclass
class WorkerShardResult:
    verdicts: List[Tuple[Verdict, List[Dict[str, object]]]] = field(default_factory=list)
    dead_letters: List[DeadLetterRecord] = field(default_factory=list)
    seen_event_rows: List[Tuple[str, str, int]] = field(default_factory=list)
    event_latencies_us: List[float] = field(default_factory=list)
    call_latencies_us: List[float] = field(default_factory=list)
    ingested_total: int = 0
    accepted_events: int = 0
    duplicate_events: int = 0
    dead_letter_events: int = 0
    judge_invoked_calls: int = 0


def _partition_index(call_id: str, n_workers: int) -> int:
    return zlib.crc32(call_id.encode("utf-8")) % n_workers


def evaluate_shard(args: Tuple[str, List[Union[Dict[str, object], str]], bool]) -> WorkerShardResult:
    """
    Evaluate a call_id-partitioned shard of raw events in an isolated worker.
    Preserves S1-S5, S7-S9 without cross-worker state sharing.
    """
    policy_path_str, raw_events, collect_transcripts = args
    policy = compile_policy_file(Path(policy_path_str))
    tier1_rule_ids = {r.id for r in policy.rules if r.tier == "tier1"}
    judge = DeterministicMockJudge()

    result = WorkerShardResult()
    seen_ids: set[str] = set()
    by_call: Dict[str, Dict[int, VoiceEvent]] = defaultdict(dict)
    call_t0: Dict[str, float] = {}

    for raw in raw_events:
        result.ingested_total += 1
        ev_t0 = time.perf_counter()

        if isinstance(raw, str):
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError as exc:
                result.dead_letters.append(_make_dlq(raw, "JSON_DECODE_ERROR", str(exc)))
                result.dead_letter_events += 1
                result.event_latencies_us.append((time.perf_counter() - ev_t0) * 1e6)
                continue
        elif isinstance(raw, dict):
            parsed = raw
        else:
            result.dead_letters.append(_make_dlq(str(raw), "INVALID_PAYLOAD_TYPE", "Expected dict or JSON"))
            result.dead_letter_events += 1
            result.event_latencies_us.append((time.perf_counter() - ev_t0) * 1e6)
            continue

        try:
            ev = VoiceEvent.model_validate(parsed)
        except ValidationError as exc:
            result.dead_letters.append(_make_dlq(parsed, "VALIDATION_ERROR", str(exc)))
            result.dead_letter_events += 1
            result.event_latencies_us.append((time.perf_counter() - ev_t0) * 1e6)
            continue

        if ev.event_id in seen_ids:
            result.duplicate_events += 1
            result.event_latencies_us.append((time.perf_counter() - ev_t0) * 1e6)
            continue

        seen_ids.add(ev.event_id)
        result.accepted_events += 1
        result.seen_event_rows.append((ev.event_id, ev.call_id, ev.seq))
        if ev.call_id not in call_t0:
            call_t0[ev.call_id] = ev_t0
        by_call[ev.call_id][ev.seq] = ev
        result.event_latencies_us.append((time.perf_counter() - ev_t0) * 1e6)

    for call_id, seq_map in by_call.items():
        c_start = time.perf_counter()
        ordered_seqs = sorted(seq_map.keys())
        event_count = len(ordered_seqs)
        watermark_seq = ordered_seqs[-1] if ordered_seqs else -1

        try:
            session = policy.new_call_session(call_id)
            for s in ordered_seqs:
                session.step(seq_map[s])
            s_res = session.finalize()

            should_judge = bool(s_res.ambiguous or s_res.tier0_violations or s_res.tier1_flags)
            j_res = None
            if should_judge:
                result.judge_invoked_calls += 1
                j_res = judge.evaluate(
                    call_id=call_id,
                    redacted_transcript=s_res.redacted_transcript,
                    tier0_violations=s_res.tier0_violations,
                    tier1_flags=s_res.tier1_flags,
                )

            status, tier2_flags = apply_judge_monotonically(
                tier0_violations=s_res.tier0_violations,
                tier1_flags=s_res.tier1_flags,
                rule_states=s_res.rule_states,
                judge_result=j_res,
                tier1_rule_ids=tier1_rule_ids,
            )

            v_hash = _canonical_verdict_hash(
                policy_version=policy.policy_version,
                call_id=call_id,
                status=status,
                tier0_violations=s_res.tier0_violations,
                tier1_flags=s_res.tier1_flags,
                tier2_flags=tier2_flags,
                rule_states=s_res.rule_states,
                event_count=event_count,
                watermark_seq=watermark_seq,
                error_reason=None,
            )
            verdict = Verdict(
                call_id=call_id,
                policy_version=policy.policy_version,
                status=status,
                tier0_violations=s_res.tier0_violations,
                tier1_flags=s_res.tier1_flags,
                tier2_flags=tier2_flags,
                rule_states=s_res.rule_states,
                rule_timelines=s_res.rule_timelines if collect_transcripts else {},
                evidence=s_res.evidence if collect_transcripts else [],
                judge_invoked=should_judge,
                event_count=event_count,
                watermark_seq=watermark_seq,
                verdict_hash=v_hash,
                error_reason=None,
            )
            tx = s_res.redacted_transcript if collect_transcripts else []
        except Exception as exc:
            err_msg = redact_pii(f"{type(exc).__name__}: {exc}")
            rule_states = {r.id: "UNVERIFIED" for r in policy.rules}
            v_hash = _canonical_verdict_hash(
                policy_version=policy.policy_version,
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
                policy_version=policy.policy_version,
                status="UNVERIFIED",
                rule_states=rule_states,
                event_count=event_count,
                watermark_seq=watermark_seq,
                verdict_hash=v_hash,
                error_reason=err_msg,
            )
            tx = []

        result.verdicts.append((verdict, tx))
        result.call_latencies_us.append((time.perf_counter() - c_start) * 1e6)

    return result


def _make_dlq(raw: Union[Dict[str, object], str], err_code: str, err_msg: str) -> DeadLetterRecord:
    raw_str = raw if isinstance(raw, str) else json.dumps(raw, sort_keys=True, default=str)
    raw_hash = hashlib.sha256(raw_str.encode("utf-8", errors="replace")).hexdigest()
    event_id = str(raw.get("event_id")) if isinstance(raw, dict) and isinstance(raw.get("event_id"), str) else None
    call_id = str(raw.get("call_id")) if isinstance(raw, dict) and isinstance(raw.get("call_id"), str) else None
    return DeadLetterRecord(
        dlq_id=f"dlq-{uuid.uuid4().hex[:16]}",
        raw_payload_hash=raw_hash,
        redacted_preview=redact_pii(raw_str[:512]),
        error_code=err_code,
        error_message=redact_pii(err_msg[:512]),
        event_id=event_id,
        call_id=call_id,
        received_at_utc=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    )


def run_partitioned_workers(
    policy_path: str | Path,
    raw_events: Iterable[Union[Dict[str, object], str]],
    n_workers: int = 1,
    store: Optional[VerdictStore] = None,
    audit_log: Optional[HashChainedAuditLog] = None,
    collect_transcripts: bool = True,
) -> WorkerShardResult:
    """Partition events strictly by call_id across n_workers and optionally persist in batch."""
    if n_workers < 1:
        raise ValueError("n_workers must be >= 1")

    shards: List[List[Union[Dict[str, object], str]]] = [[] for _ in range(n_workers)]
    for raw in raw_events:
        if n_workers == 1:
            shards[0].append(raw)
            continue
        cid = None
        if isinstance(raw, dict) and isinstance(raw.get("call_id"), str):
            cid = raw["call_id"]
        idx = _partition_index(cid, n_workers) if cid else 0
        shards[idx].append(raw)

    policy_str = str(policy_path)
    if n_workers == 1:
        shard_results = [evaluate_shard((policy_str, shards[0], collect_transcripts))]
    else:
        ctx = mp.get_context("spawn")
        tasks = [(policy_str, s, collect_transcripts) for s in shards if s]
        with ctx.Pool(processes=min(n_workers, max(1, len(tasks)))) as pool:
            shard_results = pool.map(evaluate_shard, tasks)

    merged = WorkerShardResult()
    for sr in shard_results:
        merged.verdicts.extend(sr.verdicts)
        merged.dead_letters.extend(sr.dead_letters)
        merged.seen_event_rows.extend(sr.seen_event_rows)
        merged.event_latencies_us.extend(sr.event_latencies_us)
        merged.call_latencies_us.extend(sr.call_latencies_us)
        merged.ingested_total += sr.ingested_total
        merged.accepted_events += sr.accepted_events
        merged.duplicate_events += sr.duplicate_events
        merged.dead_letter_events += sr.dead_letter_events
        merged.judge_invoked_calls += sr.judge_invoked_calls

    if store is not None:
        if merged.seen_event_rows:
            with store._connect() as conn:
                conn.executemany(
                    "INSERT OR IGNORE INTO seen_events (event_id, call_id, seq) VALUES (?, ?, ?)",
                    merged.seen_event_rows,
                )
                conn.commit()
        store.upsert_verdicts_batch(merged.verdicts)
        for dlq in merged.dead_letters:
            store.record_dead_letter(dlq)

    if audit_log is not None:
        audit_items = [
            (
                "VERDICT_FINALIZED",
                {
                    "call_id": v.call_id,
                    "policy_version": v.policy_version,
                    "status": v.status,
                    "verdict_hash": v.verdict_hash,
                    "tier0_violations": v.tier0_violations,
                    "tier1_flags": v.tier1_flags,
                    "tier2_flags": v.tier2_flags,
                },
            )
            for v, _ in merged.verdicts
        ]
        audit_log.append_batch(audit_items)

    return merged
