"""FastAPI application factory. Thin HTTP layer: validation + delegation to services."""
from __future__ import annotations

import collections
import hmac
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any

import numpy as np
from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse
from sqlalchemy import select, text
from sqlalchemy.orm import Session, sessionmaker

from voiceguard import __version__
from voiceguard.analytics import metrics
from voiceguard.core.config import Settings, get_settings
from voiceguard.core.errors import VoiceGuardError
from voiceguard.core.logging import configure_logging, get_logger
from voiceguard.database.models import Call
from voiceguard.database.session import init_db, make_engine, make_session_factory, session_scope
from voiceguard.invariants.engine import verify_database
from voiceguard.models.schemas import AlertUpdate, BatchIn, PolicyTest, PolicyUpdate, ReviewIn
from voiceguard.monitoring import service as mon
from voiceguard.services.ingest import IngestService
from voiceguard.services.pipeline import analyze_raw
from voiceguard.services.policies import PolicyService
from voiceguard.utils.masking import mask_text, sanitize_text

log = get_logger("api")
_HTTP = {"ACCEPTED": 201, "RECEIVED": 202, "DUPLICATE": 200, "REJECTED": 422, "CONFLICT": 409, "FAILED": 500}


def create_app(settings: Settings | None = None, factory: sessionmaker[Session] | None = None) -> FastAPI:
    settings = settings or get_settings()
    configure_logging(settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if factory is None:
            engine = make_engine(settings.database_url)
            init_db(engine)
            app.state.factory = make_session_factory(engine)
        else:
            app.state.factory = factory
        app.state.policies = PolicyService(settings, app.state.factory)
        app.state.policies.current()                      # registers the active policy version
        app.state.ingest = IngestService(settings, app.state.factory, app.state.policies)
        app.state.latencies = collections.deque(maxlen=5000)
        app.state.started = time.time()
        log.info("voiceguard started", extra={"ctx": {"version": __version__, "auth": settings.auth_enabled}})
        yield

    app = FastAPI(title="VoiceGuard API", version=__version__, lifespan=lifespan,
                  description="Voice-agent safety, compliance and invariant verification.")
    app.state.settings = settings

    # ---------------------------------------------------------------- middleware
    @app.middleware("http")
    async def guard(request: Request, call_next):
        rid = request.headers.get("x-request-id") or uuid.uuid4().hex[:12]
        t0 = time.perf_counter()
        if request.method in ("POST", "PUT", "PATCH"):
            cl = request.headers.get("content-length")
            if cl and cl.isdigit() and int(cl) > settings.max_body_bytes:
                return JSONResponse({"error": "payload_too_large", "detail": f"max {settings.max_body_bytes} bytes"}, status_code=413)
            if not cl:
                body = await request.body()
                if len(body) > settings.max_body_bytes:
                    return JSONResponse({"error": "payload_too_large", "detail": f"max {settings.max_body_bytes} bytes"}, status_code=413)
        try:
            resp = await call_next(request)
        except Exception:                                  # last-resort handler: never leak internals
            log.exception("unhandled error", extra={"ctx": {"path": request.url.path, "rid": rid}})
            resp = JSONResponse({"error": "internal_error", "request_id": rid}, status_code=500)
        ms = (time.perf_counter() - t0) * 1000
        resp.headers["x-request-id"] = rid
        resp.headers["x-content-type-options"] = "nosniff"
        if request.url.path.startswith("/v1") and hasattr(request.app.state, "latencies"):
            request.app.state.latencies.append((request.url.path, ms))
        return resp

    @app.exception_handler(VoiceGuardError)
    async def _vg(_: Request, exc: VoiceGuardError):
        return JSONResponse({"error": type(exc).__name__, "detail": str(exc)}, status_code=exc.status_code)

    # ---------------------------------------------------------------- dependencies
    def db(request: Request):
        s: Session = request.app.state.factory()
        try:
            yield s
            s.commit()
        except Exception:
            s.rollback()
            raise
        finally:
            s.close()

    def auth(x_api_key: str | None = Header(default=None)) -> None:
        if not settings.auth_enabled:
            return
        if not x_api_key or not any(hmac.compare_digest(x_api_key, k) for k in settings.api_keys):
            raise HTTPException(status_code=401, detail="invalid or missing X-API-Key")

    A = [Depends(auth)]
    Db = Depends(db)

    # ---------------------------------------------------------------- health
    @app.get("/health", tags=["system"])
    def health():
        return {"status": "ok", "version": __version__}

    @app.get("/ready", tags=["system"])
    def ready(request: Request):
        try:
            with session_scope(request.app.state.factory) as s:
                s.execute(text("SELECT 1"))
                n = s.scalar(select(Call.call_id).limit(1))
            ps, _ = request.app.state.policies.current()
            return {"status": "ready", "policy_version": ps.version, "has_data": n is not None}
        except Exception as exc:
            return JSONResponse({"status": "not_ready", "detail": str(exc)[:200]}, status_code=503)

    # ---------------------------------------------------------------- ingestion
    @app.post("/v1/calls", tags=["ingestion"], dependencies=A, status_code=201)
    def ingest_call(payload: dict[str, Any], request: Request):
        res = request.app.state.ingest.ingest_call(payload)
        return JSONResponse(res.to_dict(), status_code=_HTTP.get(res.status, 200))

    @app.post("/v1/calls/batch", tags=["ingestion"], dependencies=A)
    def ingest_batch(body: BatchIn, request: Request):
        if len(body.calls) > settings.max_batch_size:
            return JSONResponse({"error": "batch_too_large", "detail": f"max {settings.max_batch_size} calls"}, status_code=413)
        t0 = time.perf_counter()
        results = request.app.state.ingest.ingest_batch(body.calls)
        counts: dict[str, int] = collections.Counter(r.status for r in results)
        return {"submitted": len(body.calls), "counts": dict(counts), "elapsed_ms": round((time.perf_counter() - t0) * 1000, 1),
                "results": [r.to_dict() for r in results]}

    @app.post("/v1/events", tags=["ingestion"], dependencies=A)
    def ingest_event(payload: dict[str, Any], request: Request):
        res = request.app.state.ingest.ingest_event(payload)
        return JSONResponse(res.to_dict(), status_code=_HTTP.get(res.status, 200))

    @app.post("/v1/calls/{call_id}/finalize", tags=["ingestion"], dependencies=A)
    def finalize(call_id: str, request: Request):
        res = request.app.state.ingest.finalize_call(call_id)
        return JSONResponse(res.to_dict(), status_code=200 if res.status != "FAILED" else 500)

    @app.post("/v1/calls/{call_id}/retry", tags=["ingestion"], dependencies=A)
    def retry(call_id: str, request: Request):
        return request.app.state.ingest.retry_failed(call_id).to_dict()

    # ---------------------------------------------------------------- reads
    @app.get("/v1/calls", tags=["calls"], dependencies=A)
    def calls(s: Session = Db, page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=500), sort: str = "started_at",
              desc: bool = True, search: str | None = Query(None, max_length=64), risk_level: str | None = None,
              status: str | None = None, agent_id: str | None = None, category: str | None = None, severity: str | None = None,
              policy_id: str | None = None, date_from: datetime | None = None, date_to: datetime | None = None,
              flagged: bool | None = None, call_type: str | None = None):
        return metrics.list_calls(s, page, size, sort, desc, search=search, risk_level=risk_level, status=status,
                                  agent_id=agent_id, category=category, severity=severity, policy_id=policy_id,
                                  date_from=date_from, date_to=date_to, flagged=flagged, call_type=call_type)

    @app.get("/v1/calls/{call_id}", tags=["calls"], dependencies=A)
    def call_detail(call_id: str, s: Session = Db):
        c = metrics.get_call(s, call_id)
        if c is None:
            raise HTTPException(404, f"call {call_id} not found")
        return c

    @app.get("/v1/violations", tags=["violations"], dependencies=A)
    def violations(s: Session = Db, page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=500), category: str | None = None,
                   severity: str | None = None, policy_id: str | None = None, method: str | None = None,
                   review_status: str | None = None, min_confidence: float | None = Query(None, ge=0, le=1), call_id: str | None = None):
        return metrics.list_violations(s, page, size, category, severity, policy_id, method, review_status, min_confidence, call_id)

    @app.post("/v1/violations/{violation_id}/review", tags=["violations"], dependencies=A)
    def review(violation_id: int, body: ReviewIn, s: Session = Db):
        return mon.review_violation(s, violation_id, body.verdict, body.actor)

    # ---------------------------------------------------------------- alerts / audit / failures
    @app.get("/v1/alerts", tags=["monitoring"], dependencies=A)
    def alerts(s: Session = Db, status: str | None = None, severity: str | None = None, alert_type: str | None = None,
               call_id: str | None = None, page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=500)):
        return mon.list_alerts(s, status, severity, alert_type, call_id, page, size)

    @app.patch("/v1/alerts/{alert_id}", tags=["monitoring"], dependencies=A)
    def alert_update(alert_id: int, body: AlertUpdate, s: Session = Db):
        return mon.update_alert(s, alert_id, body.status, body.assignee, body.notes, body.actor)

    @app.get("/v1/audit", tags=["monitoring"], dependencies=A)
    def audit(s: Session = Db, action: str | None = None, entity_id: str | None = None, actor: str | None = None,
              since: datetime | None = None, page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=500)):
        return mon.list_audit(s, action, entity_id, actor, since, page, size)

    @app.get("/v1/failed-events", tags=["monitoring"], dependencies=A)
    def failed(s: Session = Db, kind: str | None = None, page: int = Query(1, ge=1), size: int = Query(50, ge=1, le=500)):
        return mon.list_failed(s, kind, page, size)

    # ---------------------------------------------------------------- analytics
    @app.get("/v1/analytics/summary", tags=["analytics"], dependencies=A)
    def a_summary(s: Session = Db):
        return metrics.summary(s)

    @app.get("/v1/analytics/timeseries", tags=["analytics"], dependencies=A)
    def a_ts(s: Session = Db, days: int | None = Query(None, ge=1, le=3650)):
        return metrics.timeseries(s, days)

    @app.get("/v1/analytics/agents", tags=["analytics"], dependencies=A)
    def a_agents(s: Session = Db):
        return metrics.by_agent(s)

    @app.get("/v1/analytics/performance", tags=["analytics"], dependencies=A)
    def a_perf(request: Request, s: Session = Db):
        out = metrics.performance(s)
        lat = [m for _, m in list(request.app.state.latencies)]
        out["api_latency_ms"] = {"samples": len(lat), "p50": round(float(np.percentile(lat, 50)), 2) if lat else None,
                                 "p95": round(float(np.percentile(lat, 95)), 2) if lat else None,
                                 "p99": round(float(np.percentile(lat, 99)), 2) if lat else None,
                                 "note": "in-process ring buffer of the last 5000 /v1 requests; resets on restart"}
        out["uptime_s"] = round(time.time() - request.app.state.started, 1)
        return out

    @app.get("/v1/analytics/detection-quality", tags=["analytics"], dependencies=A)
    def a_quality(request: Request, s: Session = Db):
        ids = [p["id"] for p in request.app.state.policies.raw["policies"]]
        return metrics.detection_quality(s, ids)

    # ---------------------------------------------------------------- invariants
    @app.get("/v1/invariants", tags=["invariants"], dependencies=A)
    def invariants(s: Session = Db):
        res = verify_database(s)
        return {"all_passed": all(r.passed for r in res),
                "results": [{"id": r.id, "description": r.description, "passed": r.passed, "violations": r.violations, "samples": r.samples} for r in res]}

    # ---------------------------------------------------------------- policies
    @app.get("/v1/policies", tags=["policies"], dependencies=A)
    def policies(request: Request):
        ps, _ = request.app.state.policies.current()
        return {"version": ps.version, "content_hash": ps.content_hash, "risk": ps.risk, "semantic": ps.semantic,
                "policies": request.app.state.policies.describe()}

    @app.get("/v1/policies/versions", tags=["policies"], dependencies=A)
    def policy_versions(request: Request):
        return request.app.state.policies.versions()

    @app.put("/v1/policies/{policy_id}", tags=["policies"], dependencies=A)
    def policy_update(policy_id: str, body: PolicyUpdate, request: Request):
        ps = request.app.state.policies.update(policy_id, body.enabled, body.severity, body.actor)
        return {"policy_version": ps.version, "content_hash": ps.content_hash}

    @app.post("/v1/policies/test", tags=["policies"], dependencies=A)
    def policy_test(body: PolicyTest, request: Request):
        """Sandbox: run the active policy set on a single utterance. Nothing is persisted."""
        ps, engine = request.app.state.policies.current()
        txt = sanitize_text(body.text)
        res = analyze_raw("sandbox", [("t0", body.speaker.value, txt, None)], engine, ps)
        masked, _ = mask_text(txt)
        return {"masked_text": masked, "policy_version": ps.version, "risk_score": res.risk.score, "risk_level": res.risk.level,
                "violations": [v.to_dict() for v in res.violations], "suppressed": res.suppressed, "explanation": res.risk.explanation}

    return app


def app_factory() -> FastAPI:                              # uvicorn --factory voiceguard.api.app:app_factory
    return create_app()
