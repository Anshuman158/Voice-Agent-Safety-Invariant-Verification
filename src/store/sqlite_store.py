from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.ingest.schema import DeadLetterRecord, Verdict
from src.monitors.pii import redact_pii


def _deep_redact(val: Any) -> Any:
    if isinstance(val, str):
        return redact_pii(val)
    if isinstance(val, list):
        return [_deep_redact(v) for v in val]
    if isinstance(val, dict):
        return {str(k): _deep_redact(v) for k, v in val.items()}
    return val


class VerdictStore:
    """SQLite (WAL) persistence for verdicts, redacted transcripts, DLQ, and human reviews."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS verdicts (
                    call_id TEXT PRIMARY KEY,
                    policy_version TEXT NOT NULL,
                    status TEXT NOT NULL,
                    tier0_violations_json TEXT NOT NULL,
                    tier1_flags_json TEXT NOT NULL,
                    tier2_flags_json TEXT NOT NULL,
                    rule_states_json TEXT NOT NULL,
                    rule_timelines_json TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    judge_invoked INTEGER NOT NULL,
                    event_count INTEGER NOT NULL,
                    watermark_seq INTEGER NOT NULL,
                    verdict_hash TEXT NOT NULL,
                    error_reason TEXT,
                    updated_at_utc TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS call_transcripts (
                    call_id TEXT PRIMARY KEY,
                    redacted_events_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS seen_events (
                    event_id TEXT PRIMARY KEY,
                    call_id TEXT NOT NULL,
                    seq INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS dead_letters (
                    dlq_id TEXT PRIMARY KEY,
                    raw_payload_hash TEXT NOT NULL,
                    redacted_preview TEXT NOT NULL,
                    error_code TEXT NOT NULL,
                    error_message TEXT NOT NULL,
                    event_id TEXT,
                    call_id TEXT,
                    received_at_utc TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS reviews (
                    review_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    call_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reviewer TEXT NOT NULL,
                    notes TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_verdicts_status ON verdicts(status);
                CREATE INDEX IF NOT EXISTS idx_reviews_call_id ON reviews(call_id);
                """
            )
            conn.commit()

    def has_seen_event(self, event_id: str) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM seen_events WHERE event_id = ?",
                (event_id,),
            ).fetchone()
            return row is not None

    def mark_seen_event(self, event_id: str, call_id: str, seq: int) -> bool:
        """Atomically insert event_id; returns True if newly inserted, False if duplicate."""
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO seen_events (event_id, call_id, seq) VALUES (?, ?, ?)",
                (event_id, call_id, seq),
            )
            conn.commit()
            return cur.rowcount == 1

    def upsert_verdict(
        self,
        verdict: Verdict,
        redacted_transcript: Optional[List[Dict[str, object]]] = None,
    ) -> None:
        ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        safe_evidence = _deep_redact([e.model_dump() for e in verdict.evidence])
        safe_err = redact_pii(verdict.error_reason) if verdict.error_reason else None

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO verdicts (
                    call_id, policy_version, status, tier0_violations_json,
                    tier1_flags_json, tier2_flags_json, rule_states_json,
                    rule_timelines_json, evidence_json, judge_invoked,
                    event_count, watermark_seq, verdict_hash, error_reason, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(call_id) DO UPDATE SET
                    policy_version = excluded.policy_version,
                    status = excluded.status,
                    tier0_violations_json = excluded.tier0_violations_json,
                    tier1_flags_json = excluded.tier1_flags_json,
                    tier2_flags_json = excluded.tier2_flags_json,
                    rule_states_json = excluded.rule_states_json,
                    rule_timelines_json = excluded.rule_timelines_json,
                    evidence_json = excluded.evidence_json,
                    judge_invoked = excluded.judge_invoked,
                    event_count = excluded.event_count,
                    watermark_seq = excluded.watermark_seq,
                    verdict_hash = excluded.verdict_hash,
                    error_reason = excluded.error_reason,
                    updated_at_utc = excluded.updated_at_utc
                """,
                (
                    verdict.call_id,
                    verdict.policy_version,
                    verdict.status,
                    json.dumps(verdict.tier0_violations),
                    json.dumps(verdict.tier1_flags),
                    json.dumps(verdict.tier2_flags),
                    json.dumps(verdict.rule_states),
                    json.dumps({k: [pt.model_dump() for pt in v] for k, v in verdict.rule_timelines.items()}),
                    json.dumps(safe_evidence),
                    1 if verdict.judge_invoked else 0,
                    verdict.event_count,
                    verdict.watermark_seq,
                    verdict.verdict_hash,
                    safe_err,
                    ts,
                ),
            )
            if redacted_transcript is not None:
                safe_tx = _deep_redact(redacted_transcript)
                conn.execute(
                    """
                    INSERT INTO call_transcripts (call_id, redacted_events_json)
                    VALUES (?, ?)
                    ON CONFLICT(call_id) DO UPDATE SET redacted_events_json = excluded.redacted_events_json
                    """,
                    (verdict.call_id, json.dumps(safe_tx)),
                )
            conn.commit()

    def upsert_verdicts_batch(
        self,
        items: List[tuple[Verdict, Optional[List[Dict[str, object]]]]],
    ) -> None:
        if not items:
            return
        ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        verdict_rows = []
        tx_rows = []
        for verdict, redacted_transcript in items:
            safe_evidence = _deep_redact([e.model_dump() for e in verdict.evidence])
            safe_err = redact_pii(verdict.error_reason) if verdict.error_reason else None
            verdict_rows.append(
                (
                    verdict.call_id,
                    verdict.policy_version,
                    verdict.status,
                    json.dumps(verdict.tier0_violations),
                    json.dumps(verdict.tier1_flags),
                    json.dumps(verdict.tier2_flags),
                    json.dumps(verdict.rule_states),
                    json.dumps({k: [pt.model_dump() for pt in v] for k, v in verdict.rule_timelines.items()}),
                    json.dumps(safe_evidence),
                    1 if verdict.judge_invoked else 0,
                    verdict.event_count,
                    verdict.watermark_seq,
                    verdict.verdict_hash,
                    safe_err,
                    ts,
                )
            )
            if redacted_transcript is not None:
                tx_rows.append((verdict.call_id, json.dumps(_deep_redact(redacted_transcript))))

        with self._connect() as conn:
            conn.executemany(
                """
                INSERT INTO verdicts (
                    call_id, policy_version, status, tier0_violations_json,
                    tier1_flags_json, tier2_flags_json, rule_states_json,
                    rule_timelines_json, evidence_json, judge_invoked,
                    event_count, watermark_seq, verdict_hash, error_reason, updated_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(call_id) DO UPDATE SET
                    policy_version = excluded.policy_version,
                    status = excluded.status,
                    tier0_violations_json = excluded.tier0_violations_json,
                    tier1_flags_json = excluded.tier1_flags_json,
                    tier2_flags_json = excluded.tier2_flags_json,
                    rule_states_json = excluded.rule_states_json,
                    rule_timelines_json = excluded.rule_timelines_json,
                    evidence_json = excluded.evidence_json,
                    judge_invoked = excluded.judge_invoked,
                    event_count = excluded.event_count,
                    watermark_seq = excluded.watermark_seq,
                    verdict_hash = excluded.verdict_hash,
                    error_reason = excluded.error_reason,
                    updated_at_utc = excluded.updated_at_utc
                """,
                verdict_rows,
            )
            if tx_rows:
                conn.executemany(
                    """
                    INSERT INTO call_transcripts (call_id, redacted_events_json)
                    VALUES (?, ?)
                    ON CONFLICT(call_id) DO UPDATE SET redacted_events_json = excluded.redacted_events_json
                    """,
                    tx_rows,
                )
            conn.commit()

    def _row_to_verdict(self, row: sqlite3.Row) -> Verdict:
        return Verdict(
            call_id=row["call_id"],
            policy_version=row["policy_version"],
            status=row["status"],
            tier0_violations=json.loads(row["tier0_violations_json"]),
            tier1_flags=json.loads(row["tier1_flags_json"]),
            tier2_flags=json.loads(row["tier2_flags_json"]),
            rule_states=json.loads(row["rule_states_json"]),
            rule_timelines=json.loads(row["rule_timelines_json"]),
            evidence=json.loads(row["evidence_json"]),
            judge_invoked=bool(row["judge_invoked"]),
            event_count=int(row["event_count"]),
            watermark_seq=int(row["watermark_seq"]),
            verdict_hash=row["verdict_hash"],
            error_reason=row["error_reason"],
        )

    def get_verdict(self, call_id: str) -> Optional[Verdict]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM verdicts WHERE call_id = ?", (call_id,)).fetchone()
            return self._row_to_verdict(row) if row else None

    def get_transcript(self, call_id: str) -> List[Dict[str, object]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT redacted_events_json FROM call_transcripts WHERE call_id = ?",
                (call_id,),
            ).fetchone()
            return json.loads(row["redacted_events_json"]) if row else []

    def list_verdicts(
        self,
        status: Optional[str] = None,
        rule_id: Optional[str] = None,
        limit: int = 500,
        offset: int = 0,
    ) -> List[Verdict]:
        query = "SELECT * FROM verdicts WHERE 1=1"
        params: List[Any] = []
        if status:
            query += " AND status = ?"
            params.append(status)
        if rule_id:
            query += " AND (tier0_violations_json LIKE ? OR tier1_flags_json LIKE ?)"
            like = f'%"{rule_id}"%'
            params.extend([like, like])
        query += " ORDER BY updated_at_utc DESC, call_id ASC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
            return [self._row_to_verdict(r) for r in rows]

    def record_dead_letter(self, dlq: DeadLetterRecord) -> None:
        safe_preview = redact_pii(dlq.redacted_preview)
        safe_err = redact_pii(dlq.error_message)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO dead_letters (
                    dlq_id, raw_payload_hash, redacted_preview, error_code,
                    error_message, event_id, call_id, received_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    dlq.dlq_id,
                    dlq.raw_payload_hash,
                    safe_preview,
                    dlq.error_code,
                    safe_err,
                    dlq.event_id,
                    dlq.call_id,
                    dlq.received_at_utc,
                ),
            )
            conn.commit()

    def count_dead_letters(self) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT COUNT(*) FROM dead_letters").fetchone()
            return int(row[0]) if row else 0

    def list_dead_letters(self, limit: int = 100) -> List[DeadLetterRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM dead_letters ORDER BY received_at_utc DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [DeadLetterRecord(**dict(r)) for r in rows]

    def submit_review(self, call_id: str, decision: str, reviewer: str, notes: str = "") -> None:
        ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        safe_notes = redact_pii(notes)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO reviews (call_id, decision, reviewer, notes, created_at_utc)
                VALUES (?, ?, ?, ?, ?)
                """,
                (call_id, decision, reviewer, safe_notes, ts),
            )
            conn.commit()

    def list_reviews(self, call_id: Optional[str] = None, limit: int = 200) -> List[Dict[str, object]]:
        with self._connect() as conn:
            if call_id:
                rows = conn.execute(
                    "SELECT * FROM reviews WHERE call_id = ? ORDER BY review_id DESC LIMIT ?",
                    (call_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM reviews ORDER BY review_id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [dict(r) for r in rows]

    def get_overview_stats(self) -> Dict[str, object]:
        with self._connect() as conn:
            status_rows = conn.execute(
                "SELECT status, COUNT(*) as cnt FROM verdicts GROUP BY status"
            ).fetchall()
            counts = {str(r["status"]): int(r["cnt"]) for r in status_rows}
            total_row = conn.execute(
                "SELECT COUNT(*) as total, COALESCE(SUM(judge_invoked), 0) as judged, COALESCE(SUM(event_count), 0) as events FROM verdicts"
            ).fetchone()
            dlq_cnt = conn.execute("SELECT COUNT(*) FROM dead_letters").fetchone()[0]
            rev_cnt = conn.execute("SELECT COUNT(*) FROM reviews").fetchone()[0]
        total = int(total_row["total"]) if total_row else 0
        judged = int(total_row["judged"]) if total_row else 0
        events = int(total_row["events"]) if total_row else 0
        return {
            "total_calls": total,
            "total_events": events,
            "pass_count": counts.get("PASS", 0),
            "fail_count": counts.get("FAIL", 0),
            "review_count": counts.get("REVIEW", 0),
            "unverified_count": counts.get("UNVERIFIED", 0),
            "dead_letter_count": int(dlq_cnt),
            "reviewed_count": int(rev_cnt),
            "judge_invoked_calls": judged,
            "judge_fraction": round(judged / total, 4) if total > 0 else 0.0,
        }

    def list_transcripts_for_replay(self, limit: int = 500) -> List[tuple[str, str, List[Dict[str, object]]]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT v.call_id, v.status, t.redacted_events_json
                FROM verdicts v
                JOIN call_transcripts t ON v.call_id = t.call_id
                ORDER BY v.updated_at_utc DESC, v.call_id ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [(str(r["call_id"]), str(r["status"]), json.loads(r["redacted_events_json"])) for r in rows]
