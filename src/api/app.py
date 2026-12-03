from __future__ import annotations

import json
import os
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

from src.audit_log.chain import HashChainedAuditLog
from src.ingest.pipeline import IngestionPipeline
from src.ingest.schema import VoiceEvent
from src.judge.judge import DeterministicMockJudge, apply_judge_monotonically
from src.policy_compiler.compiler import PolicyCompileError, compile_policy_file, compile_policy_yaml
from src.store.sqlite_store import VerdictStore

RoleType = Literal["viewer", "reviewer", "admin"]
_ROLE_RANK = {"viewer": 1, "reviewer": 2, "admin": 3}


class IngestBatchRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    events: List[Dict[str, Any]] = Field(..., min_length=1, max_length=2000)


class DryRunRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    yaml_text: str = Field(..., min_length=10, max_length=200_000)
    limit: int = Field(default=200, ge=1, le=2000)


class ReviewRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    decision: Literal["confirm", "reject"]
    reviewer: str = Field(..., min_length=1, max_length=64)
    notes: str = Field(default="", max_length=512)


class PolicyActivateRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    policy_name: str = Field(..., min_length=1, max_length=64)


def _load_json_if_exists(path: Path) -> Optional[Dict[str, Any]]:
    if path.exists():
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return None
    return None


def create_app(
    *,
    db_path: str | Path = "data/safety.db",
    policies_dir: str | Path = "policies",
    active_policy_name: str = "default_v1.yaml",
    data_dir: str | Path = "data",
    ui_dist_dir: str | Path = "ui/dist",
    max_body_bytes: int = 1_048_576,
    rate_limit_per_min: int = 600,
) -> FastAPI:
    db_p = Path(db_path)
    pol_dir = Path(policies_dir)
    data_p = Path(data_dir)
    ui_dir = Path(ui_dist_dir)

    store = VerdictStore(db_p)
    audit = HashChainedAuditLog(db_p)
    active_policy_path = pol_dir / Path(active_policy_name).name

    state: Dict[str, Any] = {
        "policy_path": active_policy_path,
        "pipeline": IngestionPipeline(
            policy_path=active_policy_path,
            store=store,
            audit_log=audit,
            judge=DeterministicMockJudge(),
        ),
        "rate_buckets": defaultdict(deque),
    }

    app = FastAPI(title="AI Voice Agent Safety & Invariant Verification", version="0.1.0")

    @app.middleware("http")
    async def security_limits_middleware(request: Request, call_next) -> Response:
        # 1. Sliding-window per-client rate limiter (checked first to prevent body-flood DoS)
        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()
        bucket: Deque[float] = state["rate_buckets"][client_ip]
        while bucket and now - bucket[0] > 60.0:
            bucket.popleft()
        if len(bucket) >= rate_limit_per_min:
            return JSONResponse({"detail": "Rate limit exceeded"}, status_code=429)
        bucket.append(now)

        # 2. Body size limit
        cl = request.headers.get("content-length")
        if cl is not None:
            try:
                if int(cl) > max_body_bytes:
                    return JSONResponse({"detail": "Request body too large"}, status_code=413)
            except ValueError:
                return JSONResponse({"detail": "Invalid Content-Length"}, status_code=400)

        body = await request.body()
        if len(body) > max_body_bytes:
            return JSONResponse({"detail": "Request body too large"}, status_code=413)

        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        return response

    def _require_role(min_role: RoleType):
        def _dep(x_role: Optional[str] = Header(default="viewer")) -> str:
            role = (x_role or "viewer").strip().lower()
            if role not in _ROLE_RANK:
                raise HTTPException(status_code=403, detail=f"Unknown RBAC role: {role}")
            if _ROLE_RANK[role] < _ROLE_RANK[min_role]:
                raise HTTPException(status_code=403, detail=f"Role '{role}' lacks '{min_role}' permission")
            return role

        return _dep

    @app.get("/api/health")
    def health() -> Dict[str, Any]:
        verify = audit.verify()
        return {
            "status": "ok",
            "policy_version": state["pipeline"].policy.policy_version,
            "audit_valid": verify.valid,
            "audit_checked_count": verify.checked_count,
        }

    @app.get("/api/overview")
    def overview(_role: str = Depends(_require_role("viewer"))) -> Dict[str, Any]:
        stats = store.get_overview_stats()
        verify = audit.verify()
        verdicts = store.list_verdicts(limit=500)

        # Rule violation frequency
        rule_counts: Dict[str, int] = defaultdict(int)
        trend_buckets: Dict[str, Dict[str, int]] = defaultdict(lambda: {"pass": 0, "fail": 0, "review": 0})
        for idx, v in enumerate(verdicts):
            for r in set(v.tier0_violations) | set(v.tier1_flags):
                rule_counts[r] += 1
            b_idx = f"B{(idx // 25) + 1}"
            if v.status == "PASS":
                trend_buckets[b_idx]["pass"] += 1
            elif v.status == "FAIL":
                trend_buckets[b_idx]["fail"] += 1
            else:
                trend_buckets[b_idx]["review"] += 1

        bench_data = _load_json_if_exists(data_p / "bench_latest.json")
        top_rules = sorted(
            [{"rule_id": k, "count": c} for k, c in rule_counts.items()],
            key=lambda x: (-x["count"], x["rule_id"]),
        )[:8]

        return {
            "kpis": {
                **stats,
                "audit_valid": verify.valid,
                "audit_checked_count": verify.checked_count,
                "active_policy": state["pipeline"].policy.policy_version,
                "backlog": stats["review_count"],
            },
            "top_violated_rules": top_rules,
            "trend": [{"bucket": k, **vals} for k, vals in trend_buckets.items()],
            "benchmark": bench_data,
        }

    @app.get("/api/violations")
    def violations_feed(
        status: Optional[str] = Query(default=None),
        rule_id: Optional[str] = Query(default=None),
        search: Optional[str] = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        _role: str = Depends(_require_role("viewer")),
    ) -> Dict[str, Any]:
        items = store.list_verdicts(status=status or None, rule_id=rule_id or None, limit=limit, offset=offset)
        if search:
            q = search.strip().lower()
            items = [
                v for v in items
                if q in v.call_id.lower()
                or any(q in r.lower() for r in v.tier0_violations)
                or any(q in r.lower() for r in v.tier1_flags)
            ]
        return {
            "count": len(items),
            "items": [v.model_dump() for v in items],
        }

    @app.get("/api/calls/{call_id}")
    def call_detail(call_id: str, _role: str = Depends(_require_role("viewer"))) -> Dict[str, Any]:
        verdict = store.get_verdict(call_id)
        if verdict is None:
            raise HTTPException(status_code=404, detail="Call verdict not found")
        transcript = store.get_transcript(call_id)
        reviews = store.list_reviews(call_id=call_id)
        return {
            "verdict": verdict.model_dump(),
            "transcript": transcript,
            "reviews": reviews,
            "rules_meta": [
                {"id": r.id, "name": r.name, "severity": r.severity, "tier": r.tier, "operator": r.operator}
                for r in state["pipeline"].policy.rules
            ],
        }

    @app.post("/api/ingest")
    def ingest_events(
        req: IngestBatchRequest,
        _role: str = Depends(_require_role("admin")),
    ) -> Dict[str, Any]:
        pipeline: IngestionPipeline = state["pipeline"]
        batch_res = pipeline.ingest_batch(req.events)
        finalized = []
        for cid in batch_res.call_ids:
            v = pipeline.finalize_call(cid)
            finalized.append({"call_id": v.call_id, "status": v.status, "verdict_hash": v.verdict_hash})
        return {
            "batch": batch_res.model_dump(),
            "finalized": finalized,
            "stats": pipeline.get_stats(),
        }

    @app.get("/api/policies")
    def list_policies(_role: str = Depends(_require_role("viewer"))) -> Dict[str, Any]:
        files = sorted(p.name for p in pol_dir.glob("*.yaml"))
        policies = []
        for fname in files:
            p = pol_dir / fname
            text = p.read_text(encoding="utf-8")
            try:
                compiled = compile_policy_yaml(text)
                policies.append(
                    {
                        "file": fname,
                        "policy_version": compiled.policy_version,
                        "description": compiled.ast.description,
                        "rule_count": len(compiled.rules),
                        "yaml_text": text,
                        "rules": [
                            {
                                "id": r.id,
                                "name": r.name,
                                "severity": r.severity,
                                "tier": r.tier,
                                "operator": r.operator,
                            }
                            for r in compiled.rules
                        ],
                    }
                )
            except PolicyCompileError:
                continue
        return {
            "active_policy": state["pipeline"].policy.policy_version,
            "policies": policies,
        }

    @app.post("/api/policies/activate")
    def activate_policy(
        req: PolicyActivateRequest,
        _role: str = Depends(_require_role("admin")),
    ) -> Dict[str, Any]:
        safe_name = Path(req.policy_name).name
        if safe_name != req.policy_name or not safe_name.endswith(".yaml"):
            raise HTTPException(status_code=400, detail="Invalid policy filename")
        target = pol_dir / safe_name
        if not target.exists():
            raise HTTPException(status_code=404, detail="Policy file not found")
        state["policy_path"] = target
        state["pipeline"] = IngestionPipeline(
            policy_path=target,
            store=store,
            audit_log=audit,
            judge=DeterministicMockJudge(),
        )
        audit.append("POLICY_ACTIVATED", {"policy_file": safe_name, "policy_version": state["pipeline"].policy.policy_version})
        return {"active_policy": state["pipeline"].policy.policy_version, "file": safe_name}

    @app.post("/api/policies/dry-run")
    def dry_run_policy(
        req: DryRunRequest,
        _role: str = Depends(_require_role("admin")),
    ) -> Dict[str, Any]:
        try:
            candidate = compile_policy_yaml(req.yaml_text)
        except PolicyCompileError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

        tier1_rule_ids = {r.id for r in candidate.rules if r.tier == "tier1"}
        judge = DeterministicMockJudge()
        historical = store.list_transcripts_for_replay(limit=req.limit)
        flips: List[Dict[str, Any]] = []

        for call_id, old_status, tx_events in historical:
            if not tx_events or "timestamp_utc" not in tx_events[0]:
                continue
            session = candidate.new_call_session(call_id)
            for idx, raw_ev in enumerate(tx_events):
                ev_payload = {
                    "event_id": raw_ev.get("event_id", f"{call_id}-r-{idx}"),
                    "call_id": raw_ev.get("call_id", call_id),
                    "seq": int(raw_ev.get("seq", idx)),
                    "timestamp_utc": raw_ev["timestamp_utc"],
                    "customer_tz": raw_ev.get("customer_tz", "Asia/Kolkata"),
                    "event_type": raw_ev.get("event_type", "utterance"),
                    "speaker": raw_ev.get("speaker", "agent"),
                    "turn_index": int(raw_ev.get("turn_index", 0)),
                    "text": raw_ev.get("text"),
                    "action_name": raw_ev.get("action_name"),
                    "action_key": raw_ev.get("action_key"),
                    "metadata": raw_ev.get("metadata") or {},
                    "schema_version": "1.0",
                }
                session.step(VoiceEvent.model_validate(ev_payload))
            res = session.finalize()
            j_res = None
            if res.ambiguous or res.tier0_violations or res.tier1_flags:
                j_res = judge.evaluate(call_id, res.redacted_transcript, res.tier0_violations, res.tier1_flags)
            new_status, _ = apply_judge_monotonically(
                res.tier0_violations, res.tier1_flags, res.rule_states, j_res, tier1_rule_ids
            )
            if new_status != old_status:
                flips.append(
                    {
                        "call_id": call_id,
                        "old_status": old_status,
                        "new_status": new_status,
                        "new_violations": res.tier0_violations + res.tier1_flags,
                    }
                )

        return {
            "candidate_policy_version": candidate.policy_version,
            "replayed_calls": len(historical),
            "flipped_count": len(flips),
            "flips": flips[:100],
        }

    @app.get("/api/reviews")
    def get_review_queue(_role: str = Depends(_require_role("viewer"))) -> Dict[str, Any]:
        reviews = store.list_reviews(limit=200)
        reviewed_ids = {str(r["call_id"]) for r in reviews}
        flagged = store.list_verdicts(limit=300)
        queue = [
            v.model_dump()
            for v in flagged
            if v.status in {"FAIL", "REVIEW", "UNVERIFIED"} and v.call_id not in reviewed_ids
        ][:100]
        return {
            "queue": queue,
            "completed_reviews": reviews,
        }

    @app.post("/api/reviews/{call_id}")
    def submit_review(
        call_id: str,
        req: ReviewRequest,
        _role: str = Depends(_require_role("reviewer")),
    ) -> Dict[str, Any]:
        verdict = store.get_verdict(call_id)
        if verdict is None:
            raise HTTPException(status_code=404, detail="Call not found")
        store.submit_review(call_id=call_id, decision=req.decision, reviewer=req.reviewer, notes=req.notes)
        audit.append(
            "REVIEW_DECISION",
            {
                "call_id": call_id,
                "decision": req.decision,
                "reviewer": req.reviewer,
                "verdict_status": verdict.status,
            },
        )
        return {"status": "recorded", "call_id": call_id, "decision": req.decision}

    @app.get("/api/quality")
    def quality_metrics(_role: str = Depends(_require_role("viewer"))) -> Dict[str, Any]:
        eval_data = _load_json_if_exists(data_p / "eval_latest.json")
        reviews = store.list_reviews(limit=500)
        verdicts_map = {v.call_id: v for v in store.list_verdicts(limit=1000)}

        tp = fp = fn = tn = 0
        judge_agree = 0
        judge_total = 0

        for r in reviews:
            cid = str(r["call_id"])
            v = verdicts_map.get(cid)
            if not v:
                continue
            pred_flagged = v.status in {"FAIL", "REVIEW"}
            human_confirmed = r["decision"] == "confirm"
            if pred_flagged and human_confirmed:
                tp += 1
            elif pred_flagged and not human_confirmed:
                fp += 1
            elif not pred_flagged and human_confirmed:
                tn += 1
            else:
                fn += 1

            if v.judge_invoked:
                judge_total += 1
                if human_confirmed:
                    judge_agree += 1

        return {
            "evaluation": eval_data,
            "calibration": {
                "reviewed_total": len(reviews),
                "confusion_matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
                "judge_vs_human_agreement": round(judge_agree / judge_total, 4) if judge_total > 0 else None,
                "judge_reviewed_count": judge_total,
            },
        }

    @app.get("/api/audit/verify")
    def verify_audit(_role: str = Depends(_require_role("viewer"))) -> Dict[str, Any]:
        res = audit.verify()
        return {
            "valid": res.valid,
            "checked_count": res.checked_count,
            "broken_at_seq": res.broken_at_seq,
            "reason": res.reason,
        }

    if ui_dir.exists() and (ui_dir / "index.html").exists():
        assets_dir = ui_dir / "assets"
        if assets_dir.exists():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        @app.get("/{full_path:path}")
        def serve_spa(full_path: str) -> FileResponse:
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="API endpoint not found")
            candidate_file = ui_dir / full_path
            if full_path and candidate_file.is_file() and candidate_file.resolve().is_relative_to(ui_dir.resolve()):
                return FileResponse(str(candidate_file))
            return FileResponse(str(ui_dir / "index.html"))

    return app


app = create_app(
    db_path=os.environ.get("SAFETY_DB_PATH", "data/safety.db"),
    policies_dir=os.environ.get("SAFETY_POLICIES_DIR", "policies"),
    data_dir=os.environ.get("SAFETY_DATA_DIR", "data"),
    ui_dist_dir=os.environ.get("SAFETY_UI_DIST", "ui/dist"),
)
