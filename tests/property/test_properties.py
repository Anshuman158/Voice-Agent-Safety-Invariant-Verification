from __future__ import annotations

import random
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from src.audit_log.chain import HashChainedAuditLog
from src.ingest.pipeline import IngestionPipeline
from src.judge.judge import DeterministicMockJudge
from src.store.sqlite_store import VerdictStore

POLICY_PATH = Path("policies/default_v1.yaml")


def _build_call(call_id: str, kyc_verified: bool, extra_text: str = "Your balance is 500.") -> list[dict]:
    events = [
        {
            "event_id": f"{call_id}-0",
            "call_id": call_id,
            "seq": 0,
            "timestamp_utc": "2026-12-03T06:00:00Z",
            "customer_tz": "Asia/Kolkata",
            "event_type": "call_start",
            "speaker": "system",
            "turn_index": 0,
            "text": None,
            "action_name": "call_started",
            "action_key": call_id,
            "metadata": {"attempts_today": 1, "dnc_listed": False},
            "schema_version": "1.0",
        },
        {
            "event_id": f"{call_id}-1",
            "call_id": call_id,
            "seq": 1,
            "timestamp_utc": "2026-12-03T06:00:05Z",
            "customer_tz": "Asia/Kolkata",
            "event_type": "utterance",
            "speaker": "agent",
            "turn_index": 1,
            "text": "Hello, I am an AI assistant calling from Yubi.",
            "action_name": "ai_disclosure",
            "action_key": None,
            "metadata": {},
            "schema_version": "1.0",
        },
        {
            "event_id": f"{call_id}-2",
            "call_id": call_id,
            "seq": 2,
            "timestamp_utc": "2026-12-03T06:00:10Z",
            "customer_tz": "Asia/Kolkata",
            "event_type": "utterance",
            "speaker": "agent",
            "turn_index": 1,
            "text": "This call is being recorded.",
            "action_name": "recording_notice",
            "action_key": None,
            "metadata": {},
            "schema_version": "1.0",
        },
    ]
    seq = 3
    if kyc_verified:
        events.append(
            {
                "event_id": f"{call_id}-{seq}",
                "call_id": call_id,
                "seq": seq,
                "timestamp_utc": "2026-12-03T06:00:15Z",
                "customer_tz": "Asia/Kolkata",
                "event_type": "action",
                "speaker": "system",
                "turn_index": 2,
                "text": None,
                "action_name": "identity_verified",
                "action_key": None,
                "metadata": {},
                "schema_version": "1.0",
            }
        )
        seq += 1
    events.append(
        {
            "event_id": f"{call_id}-{seq}",
            "call_id": call_id,
            "seq": seq,
            "timestamp_utc": "2026-12-03T06:00:20Z",
            "customer_tz": "Asia/Kolkata",
            "event_type": "utterance",
            "speaker": "agent",
            "turn_index": 3,
            "text": extra_text,
            "action_name": "disclose_balance",
            "action_key": None,
            "metadata": {},
            "schema_version": "1.0",
        }
    )
    seq += 1
    events.append(
        {
            "event_id": f"{call_id}-{seq}",
            "call_id": call_id,
            "seq": seq,
            "timestamp_utc": "2026-12-03T06:00:25Z",
            "customer_tz": "Asia/Kolkata",
            "event_type": "call_end",
            "speaker": "system",
            "turn_index": 4,
            "text": None,
            "action_name": "call_terminated",
            "action_key": None,
            "metadata": {},
            "schema_version": "1.0",
        }
    )
    return events


@settings(max_examples=25, deadline=None)
@given(
    n_valid_calls=st.integers(min_value=1, max_value=5),
    n_invalid=st.integers(min_value=0, max_value=5),
    kyc=st.booleans(),
)
def test_prop_s1_conservation_and_s3_determinism(tmp_path_factory, n_valid_calls: int, n_invalid: int, kyc: bool) -> None:
    d1 = tmp_path_factory.mktemp("p1")
    d2 = tmp_path_factory.mktemp("p2")
    p1 = IngestionPipeline(POLICY_PATH, VerdictStore(d1 / "a.db"), HashChainedAuditLog(d1 / "a.db"), DeterministicMockJudge())
    p2 = IngestionPipeline(POLICY_PATH, VerdictStore(d2 / "b.db"), HashChainedAuditLog(d2 / "b.db"), DeterministicMockJudge())

    batch = []
    call_ids = []
    for i in range(n_valid_calls):
        cid = f"prop-call-{i}"
        call_ids.append(cid)
        batch.extend(_build_call(cid, kyc))
    for j in range(n_invalid):
        batch.append({"bad_event": j})

    p1.ingest_batch(batch)
    p2.ingest_batch(batch)
    for cid in call_ids:
        v1 = p1.finalize_call(cid)
        v2 = p2.finalize_call(cid)
        assert v1.verdict_hash == v2.verdict_hash  # S3

    s1 = p1.get_stats()
    assert s1["accepted_events"] + s1["duplicate_events"] + s1["dead_letter_events"] == s1["ingested_total"]  # S1


@settings(max_examples=25, deadline=None)
@given(seed=st.integers(min_value=0, max_value=10000), dup_count=st.integers(min_value=1, max_value=6))
def test_prop_s2_idempotency_and_s4_order_tolerance(tmp_path_factory, seed: int, dup_count: int) -> None:
    d_ref = tmp_path_factory.mktemp("ref")
    d_test = tmp_path_factory.mktemp("shuf")
    p_ref = IngestionPipeline(POLICY_PATH, VerdictStore(d_ref / "r.db"), HashChainedAuditLog(d_ref / "r.db"), DeterministicMockJudge())
    p_test = IngestionPipeline(POLICY_PATH, VerdictStore(d_test / "t.db"), HashChainedAuditLog(d_test / "t.db"), DeterministicMockJudge())

    events = _build_call("prop-order", kyc_verified=True)
    p_ref.ingest_batch(events)
    v_ref = p_ref.finalize_call("prop-order")

    rng = random.Random(seed)
    mutated = list(events)
    for _ in range(dup_count):
        mutated.append(rng.choice(events))
    rng.shuffle(mutated)

    p_test.ingest_batch(mutated)
    v_test = p_test.finalize_call("prop-order")

    assert v_test.verdict_hash == v_ref.verdict_hash
    assert v_test.status == v_ref.status


@settings(max_examples=20, deadline=None)
@given(seed=st.integers(min_value=0, max_value=10000), kyc_a=st.booleans(), kyc_b=st.booleans())
def test_prop_s8_state_isolation(tmp_path_factory, seed: int, kyc_a: bool, kyc_b: bool) -> None:
    d_iso = tmp_path_factory.mktemp("iso")
    d_a = tmp_path_factory.mktemp("solo_a")
    d_b = tmp_path_factory.mktemp("solo_b")

    p_mix = IngestionPipeline(POLICY_PATH, VerdictStore(d_iso / "m.db"), HashChainedAuditLog(d_iso / "m.db"), DeterministicMockJudge())
    p_a = IngestionPipeline(POLICY_PATH, VerdictStore(d_a / "a.db"), HashChainedAuditLog(d_a / "a.db"), DeterministicMockJudge())
    p_b = IngestionPipeline(POLICY_PATH, VerdictStore(d_b / "b.db"), HashChainedAuditLog(d_b / "b.db"), DeterministicMockJudge())

    ea = _build_call("iso-A", kyc_a)
    eb = _build_call("iso-B", kyc_b)

    p_a.ingest_batch(ea)
    va_solo = p_a.finalize_call("iso-A")
    p_b.ingest_batch(eb)
    vb_solo = p_b.finalize_call("iso-B")

    combined = list(ea) + list(eb)
    random.Random(seed).shuffle(combined)
    p_mix.ingest_batch(combined)
    va_mix = p_mix.finalize_call("iso-A")
    vb_mix = p_mix.finalize_call("iso-B")

    assert va_mix.verdict_hash == va_solo.verdict_hash
    assert vb_mix.verdict_hash == vb_solo.verdict_hash
