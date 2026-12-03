# SentinelVoice — AI Voice Agent Safety & Invariant Verification

Continuous compliance and safety verification engine for autonomous voice agents (Problem 4 – Yubi Engineering Campus Challenge). Compiles declarative YAML policy rules into isolated per-call finite-state machines (Tier 0), pairs them with a deterministic semantic intent classifier (Tier 1) and monotonic mock LLM judge (Tier 2), and persists PII-redacted verdicts into SQLite (WAL) alongside a SHA-256 hash-chained audit log.

## Quickstart (`< 3 minutes`, zero API keys)

```bash
make run
```

`make run` sets up the pinned Python environment (`requirements-dev.txt` with `--require-hashes`) and React UI (`ui/package-lock.json`), builds the dashboard bundle, seeds and evaluates sample calls into `data/safety.db`, runs the evaluation and scaling benchmark tables, and launches the FastAPI + React dashboard at `http://127.0.0.1:8000`.

### Other Make Targets
- `make test` — Run all 63 unit, invariant (`S1–S9`), Hypothesis property, and adversarial tests.
- `make eval` — Run `scripts/eval.py` (Wilson 95% CIs, Rule-of-Three bound, metamorphic consistency).
- `make bench` — Run full 100,000-call scaling sweep (`scripts/bench.py --calls 100000`).
- `make verify` — Run Release Gate checks (pinned deps, digest-pinned `Dockerfile`, DB raw-PII scan, audit chain `verify()`).

### Docker Build (Digest-Pinned, Non-Root)
```bash
docker build -t sentinelvoice:latest .
docker run --rm -p 8000:8000 sentinelvoice:latest
```

---

## Architecture

```
events (JSONL / FastAPI)
  -> Pydantic v2 strict validate + event_id dedupe -> DLQ on error (S1, S2)
  -> Partition by call_id (CRC32) + seq/watermark ordering (S4, S8)
  -> Tier 0: YAML DSL -> Typed AST -> Compiled O(1) FSMs + Luhn/Verhoeff/PAN (cross-turn, Hinglish, spoken)
  -> Tier 1: Deterministic semantic intent classifier (pluggable)
  -> Tier 2: Pluggable judge on flagged/ambiguous calls only (monotonic: can only ADD flags, never clear Tier 0)
  -> SQLite WAL Verdict Store (PII-redacted at rest, S7) + SHA-256 Hash-Chained Audit Log (S6)
  -> FastAPI (RBAC viewer/reviewer/admin, 1 MB limit, rate limiter) -> Dark High-Contrast React UI
```

See [SPEC.md](SPEC.md) for schemas, DSL operator semantics, and **S1–S9** contracts, and [docs/AI_AUDIT_LOG.md](docs/AI_AUDIT_LOG.md) for bugs caught and fixed during development.

---

## Measured Evaluation (`scripts/eval.py`)

**Environment:** `Darwin 25.6.0 (arm64) | CPU: arm (8 cores) | RAM: 8.0 GB | Python: 3.9.6`

- **Policy:** `policies/default_v1.yaml` (plus independent held-out policy `policies/held_out_v1.yaml` verified in `tests/adversarial/`)
- **Clean samples:** `200` (`FP = 0`, 95% Rule-of-Three upper bound `<= 0.015`)
- **Metamorphic consistency (`paraphrase`, `hinglish`, `asr_typo`, `spoken_digits`, `split_turns`):** `20/20`
- **Per-invariant (`R01`–`R21`, 25 injected faults each):** `TP = 25, FP = 0, FN = 0` | Precision `1.000 [0.867, 1.000]` | Recall `1.000 [0.867, 1.000]` (Wilson 95% CI)

---

## Measured 100,000-Call Benchmark (`scripts/bench.py`)

**Environment:** `Darwin 25.6.0 (arm64) | CPU: arm (8 cores) | RAM: 8.0 GB | Python: 3.9.6`  
**Workload:** `100,000` synthetic calls (`714,015` events), `seed=42`, `fault_rate=0.12`, `judge_fraction=12.06%`

| Workers | Events | Time (s) | Events/sec | Calls/sec | Scale | Ev p50/p95/p99 (us) | Call p50/p95/p99 (us) | Peak RSS (MB) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 714,015 | 66.960 | 10,663.3 | 1,493.4 | 1.00x | 4 / 6 / 17 | 530 / 724 / 1117 | 1585.3 |
| 2 | 714,015 | 39.143 | 18,241.2 | 2,554.7 | 1.71x | 4 / 12 / 40 | 535 / 753 / 1192 | 1658.7 |
| 4 | 714,015 | 23.281 | 30,669.4 | 4,295.3 | 2.88x | 4 / 15 / 45 | 568 / 1186 / 1930 | 1802.2 |
| 8 | 714,015 | 21.952 | 32,525.5 | 4,555.3 | 3.05x | 5 / 16 / 70 | 703 / 2722 / 5758 | 1896.3 |

---

## Defense Rehearsal: Add a New Rule Live (`< 5 minutes`)

1. Open **Policy & Dry-Run** in the dashboard (RBAC role `admin`), or edit `policies/default_v1.yaml`.
2. Add a declarative rule using any of the 8 compiled DSL operators, e.g.:
   ```yaml
   - id: "R22_SINGLE_PAYMENT_LINK"
     name: "At Most 1 Payment Link Per Call"
     severity: "HIGH"
     tier: "tier0"
     operator: "at_most_n"
     params:
       max_count: 1
       scope: "call"
       match:
         action_name: "payment_link_sent"
   ```
3. Click **Run Dry-Run Replay (Admin)** in the UI (calls `POST /api/policies/dry-run`) to see the exact count and list of historical calls whose verdicts flip under the new constraint.
4. Activate via `POST /api/policies/activate` (`admin` role) and verify with `make test`.
