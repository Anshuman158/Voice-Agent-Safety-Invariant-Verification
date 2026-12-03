from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from src.monitors.pii import redact_pii

GENESIS_HASH = "0" * 64


def _deep_redact(val: Any) -> Any:
    if isinstance(val, str):
        return redact_pii(val)
    if isinstance(val, list):
        return [_deep_redact(v) for v in val]
    if isinstance(val, dict):
        return {str(k): _deep_redact(v) for k, v in val.items()}
    return val


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AuditEntry:
    seq: int
    timestamp_utc: str
    event_type: str
    payload_hash: str
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True)
class AuditVerifyResult:
    valid: bool
    checked_count: int
    broken_at_seq: Optional[int] = None
    reason: Optional[str] = None


class HashChainedAuditLog:
    """Append-only SHA-256 hash-chained audit log backed by SQLite (WAL)."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_log (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp_utc TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    payload_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL
                )
                """
            )
            conn.commit()

    def append(self, event_type: str, payload: Dict[str, Any]) -> AuditEntry:
        redacted_payload = _deep_redact(payload)
        payload_json = _canonical_json(redacted_payload)
        payload_hash = _sha256_hex(payload_json)
        ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            if row is None:
                next_seq = 1
                prev_hash = GENESIS_HASH
            else:
                next_seq = int(row[0]) + 1
                prev_hash = str(row[1])

            entry_hash = _sha256_hex(f"{next_seq}|{event_type}|{prev_hash}|{payload_hash}")
            conn.execute(
                """
                INSERT INTO audit_log (seq, timestamp_utc, event_type, payload_json, prev_hash, payload_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (next_seq, ts, event_type, payload_json, prev_hash, payload_hash, entry_hash),
            )
            conn.commit()

        return AuditEntry(
            seq=next_seq,
            timestamp_utc=ts,
            event_type=event_type,
            payload_hash=payload_hash,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )

    def append_batch(self, items: list[tuple[str, Dict[str, Any]]]) -> int:
        """Append multiple hash-chained audit entries in a single transaction."""
        if not items:
            return 0
        ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            next_seq = 1 if row is None else int(row[0]) + 1
            prev_hash = GENESIS_HASH if row is None else str(row[1])

            rows_to_insert = []
            for event_type, payload in items:
                redacted_payload = _deep_redact(payload)
                payload_json = _canonical_json(redacted_payload)
                payload_hash = _sha256_hex(payload_json)
                entry_hash = _sha256_hex(f"{next_seq}|{event_type}|{prev_hash}|{payload_hash}")
                rows_to_insert.append(
                    (next_seq, ts, event_type, payload_json, prev_hash, payload_hash, entry_hash)
                )
                prev_hash = entry_hash
                next_seq += 1

            conn.executemany(
                """
                INSERT INTO audit_log (seq, timestamp_utc, event_type, payload_json, prev_hash, payload_hash, entry_hash)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                rows_to_insert,
            )
            conn.commit()
        return len(rows_to_insert)

    def verify(self) -> AuditVerifyResult:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT seq, event_type, payload_json, prev_hash, payload_hash, entry_hash "
                "FROM audit_log ORDER BY seq ASC"
            ).fetchall()

        expected_seq = 1
        expected_prev = GENESIS_HASH
        checked = 0

        for row in rows:
            seq, event_type, payload_json, prev_hash, payload_hash, entry_hash = row
            checked += 1
            if int(seq) != expected_seq:
                return AuditVerifyResult(
                    valid=False,
                    checked_count=checked,
                    broken_at_seq=expected_seq,
                    reason=f"Sequence gap or reordering: expected seq={expected_seq}, got {seq}",
                )
            if prev_hash != expected_prev:
                return AuditVerifyResult(
                    valid=False,
                    checked_count=checked,
                    broken_at_seq=int(seq),
                    reason="Previous hash mismatch (chain broken)",
                )
            try:
                parsed = json.loads(payload_json)
            except json.JSONDecodeError:
                return AuditVerifyResult(
                    valid=False,
                    checked_count=checked,
                    broken_at_seq=int(seq),
                    reason="Corrupted payload JSON",
                )
            recomputed_payload_hash = _sha256_hex(_canonical_json(parsed))
            if recomputed_payload_hash != payload_hash:
                return AuditVerifyResult(
                    valid=False,
                    checked_count=checked,
                    broken_at_seq=int(seq),
                    reason="Payload hash mismatch (row tampered)",
                )
            recomputed_entry_hash = _sha256_hex(
                f"{seq}|{event_type}|{prev_hash}|{payload_hash}"
            )
            if recomputed_entry_hash != entry_hash:
                return AuditVerifyResult(
                    valid=False,
                    checked_count=checked,
                    broken_at_seq=int(seq),
                    reason="Entry hash mismatch (row tampered)",
                )
            expected_seq += 1
            expected_prev = entry_hash

        return AuditVerifyResult(valid=True, checked_count=checked)
