from __future__ import annotations

import argparse
import json
import re
import sqlite3
import sys
from pathlib import Path

from src.audit_log.chain import HashChainedAuditLog
from src.monitors.pii import extract_pii


def check_pinned_dependencies(root: Path) -> list[str]:
    failures: list[str] = []

    # 1. Dockerfile digest pinning
    df = (root / "Dockerfile").read_text(encoding="utf-8")
    from_lines = [ln.strip() for ln in df.splitlines() if ln.strip().upper().startswith("FROM ")]
    if not from_lines:
        failures.append("Dockerfile has no FROM statements")
    for ln in from_lines:
        if "@sha256:" not in ln:
            failures.append(f"Dockerfile base image not pinned by sha256 digest: {ln}")
    if "USER appuser" not in df:
        failures.append("Dockerfile does not switch to non-root USER appuser")

    # 2. Python requirements with hashes & uv.lock
    for req_name in ("requirements.txt", "requirements-dev.txt"):
        req_path = root / req_name
        if not req_path.exists():
            failures.append(f"Missing {req_name}")
            continue
        txt = req_path.read_text(encoding="utf-8")
        if "--hash=sha256:" not in txt:
            failures.append(f"{req_name} missing --hash=sha256 entries")
    if not (root / "uv.lock").exists():
        failures.append("Missing uv.lock")

    # 3. UI package.json exact versions + package-lock.json
    pkg = json.loads((root / "ui" / "package.json").read_text(encoding="utf-8"))
    for section in ("dependencies", "devDependencies"):
        for dep, ver in pkg.get(section, {}).items():
            if ver.startswith(("^", "~", ">", "<", "*")) or ver == "latest":
                failures.append(f"Floating UI dependency version: {dep}={ver}")
    if not (root / "ui" / "package-lock.json").exists():
        failures.append("Missing ui/package-lock.json")

    return failures


_ISO_TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _iter_leaf_strings(val: object) -> list[str]:
    if isinstance(val, str):
        if _SHA256_RE.match(val) or _ISO_TS_RE.match(val):
            return []
        stripped = val.strip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(stripped)
                return _iter_leaf_strings(parsed)
            except json.JSONDecodeError:
                pass
        return [val]
    if isinstance(val, list):
        out: list[str] = []
        for item in val:
            out.extend(_iter_leaf_strings(item))
        return out
    if isinstance(val, dict):
        out = []
        for v in val.values():
            out.extend(_iter_leaf_strings(v))
        return out
    return []


def scan_database_for_raw_pii(db_path: Path) -> list[str]:
    failures: list[str] = []
    if not db_path.exists():
        return [f"Database not found: {db_path}"]
    conn = sqlite3.connect(db_path)
    tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
    for tbl in tables:
        rows = conn.execute(f"SELECT * FROM {tbl}").fetchall()
        for idx, row in enumerate(rows):
            for col_val in row:
                for leaf in _iter_leaf_strings(col_val):
                    cleaned = re.sub(r"\[REDACTED_(?:CARD|AADHAAR|PAN)\]", "", leaf)
                    hits = extract_pii(cleaned)
                    if hits:
                        failures.append(f"Raw PII detected in table '{tbl}' row {idx}: {[h.kind for h in hits]}")
                        break
                else:
                    continue
                break
    conn.close()
    return failures


def main() -> None:
    parser = argparse.ArgumentParser(description="Release Gate Verification")
    parser.add_argument("--db", type=str, default="data/safety.db")
    args = parser.parse_args()

    root = Path(".")
    failures: list[str] = []
    failures.extend(check_pinned_dependencies(root))
    failures.extend(scan_database_for_raw_pii(Path(args.db)))

    audit_res = HashChainedAuditLog(Path(args.db)).verify()
    if not audit_res.valid:
        failures.append(f"Audit log verify failed at seq={audit_res.broken_at_seq}: {audit_res.reason}")

    if failures:
        print("RELEASE GATE FAILED:")
        for f in failures:
            print(f" - {f}")
        sys.exit(1)

    print(
        f"RELEASE GATE PASSED: pinned deps OK, DB raw-PII scan clean, "
        f"audit chain verified ({audit_res.checked_count} entries)."
    )


if __name__ == "__main__":
    main()
