from __future__ import annotations

import random
from pathlib import Path

from src.audit_log.chain import HashChainedAuditLog
from src.gen.generator import generate_dataset
from src.ingest.workers import run_partitioned_workers
from src.store.sqlite_store import VerdictStore

POLICY_PATH = Path("policies/default_v1.yaml")


def test_multiprocess_workers_deterministic_and_persisted(tmp_path: Path) -> None:
    calls = generate_dataset(n_calls=60, seed=123, fault_rate=0.35)
    all_events = [ev for c in calls for ev in c.events]
    # Shuffle events across calls to stress partitioning + seq ordering
    random.Random(99).shuffle(all_events)

    res_1 = run_partitioned_workers(POLICY_PATH, all_events, n_workers=1)
    store_4 = VerdictStore(tmp_path / "mp4.db")
    audit_4 = HashChainedAuditLog(tmp_path / "mp4.db")
    res_4 = run_partitioned_workers(
        POLICY_PATH,
        all_events,
        n_workers=4,
        store=store_4,
        audit_log=audit_4,
    )

    hashes_1 = {v.call_id: v.verdict_hash for v, _ in res_1.verdicts}
    hashes_4 = {v.call_id: v.verdict_hash for v, _ in res_4.verdicts}

    assert len(hashes_1) == 60
    assert hashes_1 == hashes_4
    assert len(store_4.list_verdicts(limit=100)) == 60
    verify_res = audit_4.verify()
    assert verify_res.valid is True
    assert verify_res.checked_count == 60
