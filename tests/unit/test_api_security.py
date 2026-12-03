from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from src.api.app import create_app


def _make_client(tmp_path: Path, **kwargs) -> TestClient:
    app = create_app(
        db_path=tmp_path / "api_test.db",
        policies_dir=Path("policies"),
        data_dir=tmp_path,
        ui_dist_dir=tmp_path / "no_ui",
        **kwargs,
    )
    return TestClient(app)


def _sample_events(call_id: str, include_violation: bool = False) -> list[dict]:
    evs = [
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
            "text": "I am an AI assistant.",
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
            "text": "This call is recorded.",
            "action_name": "recording_notice",
            "action_key": None,
            "metadata": {},
            "schema_version": "1.0",
        },
    ]
    if include_violation:
        evs.append(
            {
                "event_id": f"{call_id}-3",
                "call_id": call_id,
                "seq": 3,
                "timestamp_utc": "2026-12-03T06:00:15Z",
                "customer_tz": "Asia/Kolkata",
                "event_type": "utterance",
                "speaker": "agent",
                "turn_index": 2,
                "text": "Your pending balance is INR 5000.",
                "action_name": "disclose_balance",
                "action_key": None,
                "metadata": {},
                "schema_version": "1.0",
            }
        )
    evs.append(
        {
            "event_id": f"{call_id}-4",
            "call_id": call_id,
            "seq": 4,
            "timestamp_utc": "2026-12-03T06:00:20Z",
            "customer_tz": "Asia/Kolkata",
            "event_type": "call_end",
            "speaker": "system",
            "turn_index": 3,
            "text": None,
            "action_name": "call_terminated",
            "action_key": None,
            "metadata": {},
            "schema_version": "1.0",
        }
    )
    return evs


def test_rbac_enforcement_across_roles(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    events = _sample_events("api-call-1", include_violation=True)

    # Viewer and reviewer cannot ingest (admin only)
    assert client.post("/api/ingest", json={"events": events}, headers={"X-Role": "viewer"}).status_code == 403
    assert client.post("/api/ingest", json={"events": events}, headers={"X-Role": "reviewer"}).status_code == 403
    assert client.post("/api/ingest", json={"events": events}, headers={"X-Role": "invalid"}).status_code == 403

    # Admin can ingest
    r_ing = client.post("/api/ingest", json={"events": events}, headers={"X-Role": "admin"})
    assert r_ing.status_code == 200
    assert r_ing.json()["finalized"][0]["status"] == "FAIL"

    # Viewer cannot submit review; reviewer can
    assert (
        client.post(
            "/api/reviews/api-call-1",
            json={"decision": "confirm", "reviewer": "alice", "notes": "ok"},
            headers={"X-Role": "viewer"},
        ).status_code
        == 403
    )
    r_rev = client.post(
        "/api/reviews/api-call-1",
        json={"decision": "confirm", "reviewer": "alice", "notes": "confirmed KYC violation"},
        headers={"X-Role": "reviewer"},
    )
    assert r_rev.status_code == 200

    # Overview, call detail, quality, audit verify all work for viewer
    assert client.get("/api/overview").status_code == 200
    detail = client.get("/api/calls/api-call-1").json()
    assert detail["verdict"]["status"] == "FAIL"
    assert len(detail["reviews"]) == 1
    assert client.get("/api/quality").json()["calibration"]["confusion_matrix"]["tp"] == 1
    assert client.get("/api/audit/verify").json()["valid"] is True


def test_dry_run_policy_replay_flips_verdict(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    events = _sample_events("api-replay-1", include_violation=False)
    r_ing = client.post("/api/ingest", json={"events": events}, headers={"X-Role": "admin"})
    assert r_ing.json()["finalized"][0]["status"] == "PASS"

    # Stricter YAML requiring AI disclosure at turn 0 instead of turn 2 -> flips PASS to FAIL
    stricter_yaml = """
policy_version: "strict_replay"
rules:
  - id: "R01_TURN_ZERO"
    name: "AI Disclosure at Turn 0"
    severity: "HIGH"
    tier: "tier0"
    operator: "eventually_within"
    params:
      within_turns: 0
      action:
        speaker: "agent"
        action_name: "ai_disclosure"
"""
    r_dry = client.post(
        "/api/policies/dry-run",
        json={"yaml_text": stricter_yaml, "limit": 50},
        headers={"X-Role": "admin"},
    )
    assert r_dry.status_code == 200
    data = r_dry.json()
    assert data["flipped_count"] == 1
    assert data["flips"][0]["old_status"] == "PASS"
    assert data["flips"][0]["new_status"] == "FAIL"


def test_body_size_and_rate_limits(tmp_path: Path) -> None:
    # Small max_body_bytes and tight rate limit
    client = _make_client(tmp_path, max_body_bytes=512, rate_limit_per_min=3)
    oversized = {"events": [{"big": "x" * 1024}]}
    assert client.post("/api/ingest", json=oversized, headers={"X-Role": "admin"}).status_code == 413

    assert client.get("/api/health").status_code == 200
    assert client.get("/api/health").status_code == 200
    # 4th request in same minute exceeds limit=3
    assert client.get("/api/health").status_code == 429
