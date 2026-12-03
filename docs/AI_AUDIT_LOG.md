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
