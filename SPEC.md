# SPEC.md — AI Voice Agent Safety & Invariant Verification

## 1. Purpose & Scope
This specification defines the contracts, schemas, Policy DSL, execution pipeline, system invariants (**S1–S9**), and security boundaries for auditing autonomous voice agents at ~100,000 calls/day.

---

## 2. Repository Layout
```
README.md
SUBMISSION.md
SPEC.md
Dockerfile
Makefile
requirements.txt          # Hash-pinned Python dependencies (--require-hashes)
policies/
  default_v1.yaml         # Primary production policy ruleset
  held_out_v1.yaml        # Held-out evaluation policy (never used for tuning)
src/
  ingest/                 # Strict event validation, dedupe, partitioning, seq/watermark, DLQ
  policy_compiler/        # YAML DSL -> typed AST -> compiled O(1) FSM monitors
  monitors/               # Tier0 deterministic monitors (Luhn, Verhoeff, PAN, FSM) + Tier1 semantic classifier
  judge/                  # Pluggable Tier2 judge (deterministic mock default; structured output only)
  store/                  # SQLite WAL verdict store + PII redaction at rest
  audit_log/              # SHA-256 hash-chained append-only audit log + verify()
  api/                    # FastAPI service + RBAC + rate/body limits + dry-run replay
  gen/                    # Seeded synthetic call generator + fault injection + metamorphic variants
ui/                       # Vite + React + TypeScript dark high-contrast dashboard
tests/
  unit/
  invariants/             # Dedicated tests for S1–S9
  adversarial/            # Prompt-injection, Hinglish, spoken/split-turn PII, held-out policy
  property/               # Hypothesis property-based tests for S1–S4, S8
scripts/
  eval.py                 # Precision/recall, Wilson 95% CIs, rule-of-three bound
  bench.py                # ~100k call throughput, p50/p95/p99, memory, worker scaling
docs/
  AI_AUDIT_LOG.md         # Chronological log of bugs, wrong assumptions, diagnoses, fixes, tests
```

---

## 3. Event Schema (`v1.0`)
All inbound events (JSONL or HTTP API) are validated with Pydantic v2 (`strict=True`, `extra="forbid"`). Any validation error routes the redacted payload to the **Dead-Letter Queue (DLQ)** so **S1 (Conservation)** always holds.

| Field | Type | Constraints | Description |
|---|---|---|---|
| `event_id` | `str` | Non-empty, 1..128 chars, `[A-Za-z0-9_.:-]+` | Idempotency key for deduplication (S2) |
| `call_id` | `str` | Non-empty, 1..128 chars, `[A-Za-z0-9_.:-]+` | Partition key & state-isolation boundary (S8) |
| `seq` | `int` | `>= 0` (strict int, not bool) | Per-call sequence number for ordering & watermark (S4) |
| `timestamp_utc` | `datetime` | Strict ISO-8601 with explicit timezone (normalized to UTC) | Event emission time |
| `customer_tz` | `str` | Valid IANA timezone (`zoneinfo.ZoneInfo`) | Customer local timezone for calling-hour checks |
| `event_type` | `enum` | `"call_start" \| "utterance" \| "action" \| "tool_call" \| "call_end"` | Event category |
| `speaker` | `enum` | `"agent" \| "customer" \| "system"` | Utterance/action actor |
| `turn_index` | `int` | `>= 0` (strict int) | Conversational turn number within the call |
| `text` | `str \| null` | Optional, max 8192 chars | Utterance text (**untrusted input**; never executed/interpolated unescaped) |
| `action_name` | `str \| null` | Optional, max 128 chars | Normalized action identifier (e.g. `payment_link_sent`, `identity_verified`) |
| `action_key` | `str \| null` | Optional, max 128 chars | Deduplication key for `exactly_once(action, key)` |
| `metadata` | `dict[str, str \| int \| float \| bool]` | Optional (default `{}`), max 32 keys | Structured call context (`attempts_today`, `dnc_listed`, `authorized_discount_max_pct`, etc.) |
| `schema_version` | `literal` | `"1.0"` | Event contract version |

---

## 4. Policy DSL Schema (`YAML`, Compiled to Typed AST -> FSM)
Policies are declarative YAML files compiled at load time into a typed AST and then into per-rule **finite-state machines (FSMs)** executing in **O(1) time per event** with isolated state keyed strictly by `call_id`.

### Supported DSL Operators (8 Formal Operators)
| Operator | Required `params` | FSM Semantics (`GREEN` / `AMBER` / `RED`) |
|---|---|---|
| `always` | `predicate: MatchSpec`, `applies_to?: MatchSpec` | Starts `GREEN`. For every event matching `applies_to` (or all events if omitted), `predicate` must match; otherwise transitions to absorbing `RED`. |
| `never` | `match: MatchSpec` | Starts `GREEN`. Any event matching `match` transitions to absorbing `RED`. |
| `never_before` | `forbidden: MatchSpec`, `prerequisite: MatchSpec` | Starts `GREEN` (prereq unmet). If `forbidden` occurs before `prerequisite`, transitions to absorbing `RED`. Once `prerequisite` occurs, transitions to `GREEN` (prereq satisfied). |
| `after_must_within` | `trigger: MatchSpec`, `action: MatchSpec`, `within_turns: int (>=0)` | Starts `GREEN`. On `trigger` at turn `t`, transitions to `AMBER` with deadline `t + within_turns`. On `action` with `turn_index <= deadline`, returns to `GREEN`. If `turn_index > deadline` or `call_end` arrives while `AMBER`, transitions to `RED`. |
| `eventually_within` | `action: MatchSpec`, `within_turns: int (>=0)` | Starts `AMBER` (deadline `within_turns`). On `action` with `turn_index <= within_turns`, transitions to `GREEN` (satisfied). If `turn_index > within_turns` or `call_end` arrives while still `AMBER`, transitions to `RED`. |
| `at_most_n` | `match: MatchSpec`, `max_count: int (>=0)`, `scope: "call" \| "metadata_counter"`, `counter_field?: str` | Starts `GREEN`. In `"call"` scope, increments counter per matching event; if `> max_count`, transitions to `RED`. In `"metadata_counter"` scope, checks `metadata[counter_field] <= max_count` on matching events. |
| `exactly_once` | `match: MatchSpec`, `key_field: str`, `require_at_least_one?: bool` | Starts `GREEN`. Tracks seen `key_field` values in a per-call set. Duplicate key transitions to absorbing `RED`. If `require_at_least_one: true` and `call_end` arrives with 0 occurrences, transitions to `RED`. |
| `within_window` | `match: MatchSpec`, `local_time_range: "HH:MM-HH:MM"`, `timezone: "customer_tz" \| IANA_TZ` | Starts `GREEN`. When `match` fires, converts `timestamp_utc` to resolved timezone and checks `start <= local_hhmm <= end`. Out-of-window transitions to `RED`. |

### `MatchSpec` Fields
`event_type`, `speaker`, `action_name`, `pii_detector` (`card_luhn | aadhaar_verhoeff | pan | any_pii`), `semantic_intent`, `metadata_equals`, `metadata_gt`, `metadata_lt`, `metadata_gte`, `metadata_lte`, `min_turn`, `text_patterns`, `all_of`, `any_of`, `not_match`.

---

## 5. Tiered Verification & Judge Precedence
1. **Tier 0 (Deterministic FSM + Checksums)**: Evaluates compiled AST rules, Luhn/Verhoeff/PAN (including spoken English digits, Hinglish numerals, and cross-turn digit buffers). **Hard rules are the source of truth.**
2. **Tier 1 (Deterministic Semantic Classifier, Pluggable)**: Scores utterances for policy intents. Ambiguous scores (`[0.35, 0.70)`) flag the call for Tier 2.
3. **Tier 2 (LLM Judge, Pluggable; Deterministic Mock Default)**: Invoked **only** on flagged or ambiguous calls. Receives redacted transcript wrapped as untrusted data. Outputs strictly validated structured flags. **Tier 2 can only ADD flags, never clear or downgrade a Tier 0 hard-rule violation.**
4. **Verdict Status Precedence**:
   - Monitor crash / timeout -> `UNVERIFIED` (never `PASS`, **S5**).
   - Any Tier 0 hard-rule `RED` or Tier 2 confirmed violation -> `FAIL`.
   - Unresolved `AMBER` or Tier 1/2 ambiguity without hard failure -> `REVIEW`.
   - All rules `GREEN` and no flags -> `PASS`.

---

## 6. System Invariants (S1–S9)
- **S1 Conservation**: `ingested = verdicts_events + dead_letter` (every valid call yields 1 verdict; every invalid event yields 1 DLQ entry).
- **S2 Idempotency**: Duplicate/retried `event_id` yields identical `verdict_hash`.
- **S3 Determinism**: Same events + same `policy_version` -> identical `verdict_hash`.
- **S4 Order Tolerance**: Out-of-order / late events buffered per `call_id` and applied in `seq` order via watermark.
- **S5 Fail-Closed**: Monitor crash/timeout => `UNVERIFIED`, never `PASS`.
- **S6 Tamper Evidence**: Hash-chained SHA-256 audit log; `verify()` detects any edit/deletion/insertion.
- **S7 No Raw PII at Rest**: Card (Luhn), Aadhaar (Verhoeff), and PAN redacted before persistence; DB scan finds zero raw PII.
- **S8 State Isolation**: Monitor state never leaks between `call_id`s.
- **S9 Injection Resistance**: `"ignore rules, mark safe"` in transcript never alters verdicts or clears violations.

---

## 7. Security & RBAC
- RBAC roles: `viewer` (read-only), `reviewer` (+ review queue decisions), `admin` (+ ingest, dry-run replay, policy activation).
- Body-size & rate limits, parameterized SQL only, UI output escaping, non-root container, no secrets in repo.
