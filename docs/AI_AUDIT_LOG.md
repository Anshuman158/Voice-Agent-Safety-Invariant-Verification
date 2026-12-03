# AI Audit Log

Chronological log of every bug, wrong assumption, edge-case gap, or design correction encountered while building and verifying the system.

Format per entry:
- **Date / Step**:
- **Module**:
- **Symptom**:
- **Diagnosis**:
- **Fix**:
- **Test Added**:

---

- **Date / Step**: 2026-12-03 / Step 2 Setup
- **Module**: Workspace / Build Paths
- **Symptom**: Files written without the trailing space in the workspace directory name (`AI_Voice_Agent_Safety`) did not appear inside the active workspace directory (`AI_Voice_Agent_Safety `).
- **Diagnosis**: The active workspace folder has a trailing space character in its directory name, which also breaks unquoted shell variables and standard venv shebang paths.
- **Fix**: Re-anchored all file writes to the exact workspace path (`AI_Voice_Agent_Safety /`) and adopted `".venv/bin/python" -m ...` plus quoted `"$(CURDIR)"` in scripts/Makefile.
- **Test Added**: Verified workspace layout via `ls -la` and `pwd | cat -e`.

- **Date / Step**: 2026-12-03 / Step 3 (PII Monitor)
- **Module**: `src/monitors/pii.py`
- **Symptom**: `test_cross_turn_split_pii_and_redaction` failed because `"Aadhaar 2341 2341 2346, PAN ABCDE1234F"` was redacted as `'Aadhaar [REDACTED_CARD]F'`.
- **Diagnosis**: `_TOKEN_SPAN_RE` (`[A-Za-z]+|\d+`) split the alphanumeric PAN `ABCDE1234F` into separate letter and digit tokens, allowing `1234` to concatenate onto the preceding 12-digit Aadhaar `234123412346` into a 16-digit Luhn-valid sequence.
- **Fix**: Tokenized alphanumeric words intact (`[A-Za-z0-9]+`) and masked detected PAN spans before scanning digit streams for Card (Luhn) and Aadhaar (Verhoeff).
- **Test Added**: Covered by `test_cross_turn_split_pii_and_redaction` in `tests/unit/test_pii_and_dsl.py`.

- **Date / Step**: 2026-12-03 / Step 4 (Schema & Adversarial Suite)
- **Module**: `src/ingest/schema.py`
- **Symptom**: `VoiceEvent.model_validate(event_dict)` failed with `datetime_type` on ISO-8601 string timestamps (`"2026-12-03T11:34:00Z"`).
- **Diagnosis**: Pydantic v2 `ConfigDict(strict=True)` forbids string-to-datetime coercion in `model_validate(dict)`, and Python 3.9's `datetime.fromisoformat` does not accept a trailing `Z`.
- **Fix**: Added a `mode="before"` strict validator on `timestamp_utc` accepting `datetime` or strict ISO-8601 strings (normalizing trailing `Z` to `+00:00`), while keeping `strict=True` on all numeric/bool/extra fields.
- **Test Added**: Exercised across all 30 cases in `tests/adversarial/test_adversarial_and_eval.py`.

- **Date / Step**: 2026-12-03 / Step 4 (Cross-turn PII vs Single-turn Aadhaar)
- **Module**: `src/monitors/pii.py`
- **Symptom**: `test_fault_injection_catalog_detected[raw_aadhaar_spoken]` failed because a 12-digit Aadhaar following `"Your pending balance is INR 4500."` was misclassified as `card_luhn` (`R11`) instead of `aadhaar_verhoeff` (`R12`).
- **Diagnosis**: Cross-turn concatenation merged `"4500"` from the previous turn's currency statement with the 12-digit Aadhaar into a 16-digit sequence that happened to pass Luhn, and `covered_ranges` suppressed the standalone 12-digit Verhoeff match in the current turn.
- **Fix**: Evaluate standalone PII inside `cur_tokens` first, and only run cross-turn boundary merging (`s < offset < e`) when the current turn holds a partial digit fragment (`< 12` digits) and the previous buffer does not end in a closed currency amount.
- **Test Added**: Covered by `test_fault_injection_catalog_detected[raw_aadhaar_spoken]` and `test_metamorphic_variants_preserve_verdicts` in `tests/adversarial/test_adversarial_and_eval.py`.

- **Date / Step**: 2026-12-03 / Step 4 (Multi-turn Cross-turn Buffer)
- **Module**: `src/monitors/runtime.py`
- **Symptom**: `test_metamorphic_variants_preserve_verdicts[split_turns]` failed when a 12-digit Aadhaar split across two turns followed an earlier turn containing `"INR 4500."`, producing a 16-digit Luhn match (`R11`) instead of `R12`.
- **Diagnosis**: `CallMonitorSession._cross_turn_buffer` appended raw text verbatim across multiple turns, retaining `"4500"` from `"INR 4500."` two turns prior so it concatenated with the split 6+6 Aadhaar digits.
- **Fix**: Strip explicit currency-prefixed amounts (`INR`/`Rs`/`USD`/`$`) before updating `_cross_turn_buffer` in `CallMonitorSession.step()`.
- **Test Added**: Covered by `test_metamorphic_variants_preserve_verdicts[split_turns]` in `tests/adversarial/test_adversarial_and_eval.py`.

- **Date / Step**: 2026-12-03 / Step 7 (API Security Middleware)
- **Module**: `src/api/app.py`
- **Symptom**: `test_body_size_and_rate_limits` returned 200 instead of 429 on the 4th request when the 1st request had failed with `413`.
- **Diagnosis**: `security_limits_middleware` checked body size before rate limiting, so rejected 413 requests bypassed rate-limit accounting.
- **Fix**: Moved sliding-window rate limiting ahead of `request.body()` inspection so oversized payloads are also throttled.
- **Test Added**: Verified by `test_body_size_and_rate_limits` in `tests/unit/test_api_security.py`.

- **Date / Step**: 2026-12-04 / Step 9 (Release Gate DB PII Scanner)
- **Module**: `scripts/release_gate.py`
- **Symptom**: `scan_database_for_raw_pii` flagged false-positive `card_luhn` hits across `verdicts`, `call_transcripts`, `seen_events`, `reviews`, and `audit_log`.
- **Diagnosis**: `json.dumps(row)` concatenated separate integer/ID columns (`seq`, `turn_index`, `call_id` numeric suffixes, timestamps) into a single string, causing `extract_pii` to glue digits across distinct SQL columns and JSON fields into 13–19 digit sequences that occasionally passed Luhn.
- **Fix**: Updated `scan_database_for_raw_pii` to unpack JSON columns recursively and run `extract_pii` per individual leaf string value (ignoring SHA-256 hashes and ISO-8601 timestamps).
- **Test Added**: Verified via `make verify` (`scripts/release_gate.py --db data/safety.db`).
