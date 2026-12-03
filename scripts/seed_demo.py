from __future__ import annotations

import argparse
from pathlib import Path

from src.audit_log.chain import HashChainedAuditLog
from src.gen.generator import generate_dataset
from src.ingest.workers import run_partitioned_workers
from src.store.sqlite_store import VerdictStore


def seed_database(
    db_path: Path = Path("data/safety.db"),
    policy_path: Path = Path("policies/default_v1.yaml"),
    n_calls: int = 250,
    seed: int = 42,
    workers: int = 4,
) -> dict[str, int]:
    if db_path.exists():
        db_path.unlink()
    for suffix in ("-wal", "-shm"):
        p = Path(str(db_path) + suffix)
        if p.exists():
            p.unlink()

    store = VerdictStore(db_path)
    audit = HashChainedAuditLog(db_path)
    calls = generate_dataset(n_calls=n_calls, seed=seed, fault_rate=0.28)
    raw_events = [ev for c in calls for ev in c.events]

    res = run_partitioned_workers(
        policy_path=policy_path,
        raw_events=raw_events,
        n_workers=workers,
        store=store,
        audit_log=audit,
        collect_transcripts=True,
    )
    # Seed 2 initial human reviews so Quality calibration matrix has initial samples
    flagged = [v for v, _ in res.verdicts if v.status == "FAIL"]
    for idx, v in enumerate(flagged[:2]):
        store.submit_review(
            call_id=v.call_id,
            decision="confirm",
            reviewer="seed-calibration",
            notes=f"Baseline confirmed ({idx + 1})",
        )
        audit.append(
            "REVIEW_DECISION",
            {"call_id": v.call_id, "decision": "confirm", "reviewer": "seed-calibration"},
        )

    return {
        "calls": len(res.verdicts),
        "events": res.accepted_events,
        "fail_calls": len(flagged),
        "judge_invoked": res.judge_invoked_calls,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate and process sample calls into data/safety.db")
    parser.add_argument("--calls", type=int, default=250)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--db", type=str, default="data/safety.db")
    args = parser.parse_args()

    stats = seed_database(
        db_path=Path(args.db),
        n_calls=args.calls,
        seed=args.seed,
        workers=args.workers,
    )
    print(f"Seeded {stats['calls']} calls ({stats['events']} events, {stats['fail_calls']} FAIL, {stats['judge_invoked']} Tier2 judged) -> {args.db}")


if __name__ == "__main__":
    main()
