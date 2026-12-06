"""Ingestion + persistence orchestration: validation, idempotency, transactions, alerts, audit, retries."""
from __future__ import annotations

import json
import multiprocessing as mp
import time
from concurrent.futures import ProcessPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from pydantic import ValidationError
from sqlalchemy import insert, select, update
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session, sessionmaker

from voiceguard.core.config import Settings
from voiceguard.core.errors import NotFoundError
from voiceguard.core.logging import get_logger
from voiceguard.database.models import Alert, AuditLog, Call, Event, FailedEvent, Violation
from voiceguard.database.session import session_scope
from voiceguard.detection.engine import DetectionEngine
from voiceguard.detection.policy import PolicySet, build_policy_set
from voiceguard.models.schemas import CallIn, EventIn
from voiceguard.models.types import CallAnalysis, MaskedTurn
from voiceguard.services.pipeline import RawTurn, analyze, analyze_raw, mask_turns
from voiceguard.services.policies import PolicyService

log = get_logger("ingest")


@dataclass
class IngestResult:
    call_id: str | None
    status: str                      # ACCEPTED | RECEIVED | DUPLICATE | REJECTED | CONFLICT | FAILED
    call_status: str | None = None
    risk_score: float | None = None
    risk_level: str | None = None
    violation_count: int | None = None
    errors: list[Any] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _retry(fn, attempts: int = 4, base: float = 0.05):
    """Retry transient DB contention (SQLite 'database is locked') with exponential backoff."""
    for i in range(attempts):
        try:
            return fn()
        except OperationalError:
            if i == attempts - 1:
                raise
            time.sleep(base * 2 ** i)


def _errors(exc: ValidationError) -> list[dict[str, str]]:
    return [{"loc": ".".join(str(x) for x in e["loc"]), "msg": e["msg"]} for e in exc.errors()][:10]


# --------------------------------------------------------------------------- process-pool workers
_W: dict[str, Any] = {}


def _worker_init(raw: dict, overrides: dict, revision: int) -> None:
    ps = build_policy_set(raw, overrides, revision)
    _W["ps"], _W["engine"] = ps, DetectionEngine(ps)


def _worker_run(item: tuple[str, list[RawTurn]]):
    call_id, raw_turns = item
    try:
        return call_id, analyze_raw(call_id, raw_turns, _W["engine"], _W["ps"]), None
    except Exception as exc:                                     # failure isolation: never kill the pool
        return call_id, None, f"{type(exc).__name__}: {exc}"


@dataclass
class _Prepared:
    call: CallIn
    chash: str
    raw_turns: list[RawTurn]
    analysis: CallAnalysis | None = None
    error: str | None = None
    masked: list[MaskedTurn] | None = None


class IngestService:
    def __init__(self, settings: Settings, factory: sessionmaker[Session], policies: PolicyService):
        self.settings, self.factory, self.policies = settings, factory, policies

    # ============================================================ public API
    def ingest_call(self, raw: dict[str, Any]) -> IngestResult:
        return self.ingest_batch([raw], workers=1)[0]

    def ingest_batch(self, raws: list[Any], workers: int | None = None) -> list[IngestResult]:
        workers = self.settings.workers if workers is None else workers
        results: list[IngestResult | None] = [None] * len(raws)
        prepared: list[tuple[int, _Prepared]] = []
        seen_in_batch: dict[str, int] = {}
        # ---- phase 1: validate (isolated per item)
        for i, raw in enumerate(raws):
            try:
                if not isinstance(raw, dict):
                    raise TypeError("call must be a JSON object")
                call = CallIn.model_validate(raw)
            except ValidationError as exc:
                cid = raw.get("call_id") if isinstance(raw, dict) and isinstance(raw.get("call_id"), str) else None
                self._record_failure("VALIDATION", cid, json.dumps(_errors(exc)), raw)
                results[i] = IngestResult(cid, "REJECTED", errors=_errors(exc))
                continue
            except Exception as exc:
                self._record_failure("VALIDATION", None, str(exc)[:300], raw)
                results[i] = IngestResult(None, "REJECTED", errors=[{"loc": "body", "msg": str(exc)[:200]}])
                continue
            chash = call.content_hash()
            if call.call_id in seen_in_batch:
                j = seen_in_batch[call.call_id]
                same = prepared[[p[0] for p in prepared].index(j)][1].chash == chash
                results[i] = IngestResult(call.call_id, "DUPLICATE" if same else "CONFLICT",
                                          errors=[] if same else [{"loc": "call_id", "msg": "same call_id with different content in batch"}])
                if not same:
                    self._record_failure("CONFLICT", call.call_id, "same call_id with different content in batch", raw)
                continue
            seen_in_batch[call.call_id] = i
            rt: list[RawTurn] = [((t.event_id or f"e{k}"), t.speaker.value, t.text, t.timestamp) for k, t in enumerate(call.turns)]
            prepared.append((i, _Prepared(call, chash, rt)))
        # ---- phase 2: idempotency check against the database (one query)
        existing = self._existing_hashes([p.call.call_id for _, p in prepared])
        todo: list[tuple[int, _Prepared]] = []
        for i, p in prepared:
            ex = existing.get(p.call.call_id)
            if ex is None:
                todo.append((i, p)); continue
            if ex["hash"] == p.chash:
                self._bump_duplicate(p.call.call_id)
                results[i] = IngestResult(p.call.call_id, "DUPLICATE", ex["status"], ex["score"], ex["level"], ex["n"])
            else:
                self._record_failure("CONFLICT", p.call.call_id, "call_id already exists with different content", None)
                results[i] = IngestResult(p.call.call_id, "CONFLICT", ex["status"],
                                          errors=[{"loc": "call_id", "msg": "call_id already exists with different content"}])
        # ---- phase 3: analyse (parallel for large batches)
        if todo:
            ps, engine = self.policies.current()
            self._analyse([p for _, p in todo], ps, engine, workers)
            # ---- phase 4: persist in bounded transactions
            for start in range(0, len(todo), 250):
                chunk = todo[start:start + 250]
                for (i, p), res in zip(chunk, self._persist_chunk([p for _, p in chunk], ps)):
                    results[i] = res
        return [r for r in results if r is not None]  # type: ignore[misc]

    def ingest_event(self, raw: dict[str, Any]) -> IngestResult:
        try:
            ev = EventIn.model_validate(raw)
        except ValidationError as exc:
            cid = raw.get("call_id") if isinstance(raw, dict) and isinstance(raw.get("call_id"), str) else None
            self._record_failure("VALIDATION", cid, json.dumps(_errors(exc)), raw)
            return IngestResult(cid, "REJECTED", errors=_errors(exc))
        stored_id = f"{ev.call_id}/{ev.event_id}"
        chash = ev.content_hash()
        from voiceguard.utils.masking import mask_text
        masked, _ = mask_text(ev.text)

        def _tx() -> IngestResult:
            with session_scope(self.factory) as s:
                call = s.get(Call, ev.call_id)
                if call is None:
                    s.add(Call(call_id=ev.call_id, agent_id=ev.agent_id, call_type=ev.call_type.value, started_at=ev.timestamp,
                               status="RECEIVED", turn_count=0))
                    s.flush()
                    call = s.get(Call, ev.call_id)
                prior = s.get(Event, stored_id)
                if prior is not None:
                    if prior.content_hash == chash:
                        s.execute(update(Call).where(Call.call_id == ev.call_id).values(duplicate_count=Call.duplicate_count + 1))
                        return IngestResult(ev.call_id, "DUPLICATE", call.status)
                    return IngestResult(ev.call_id, "CONFLICT", call.status, errors=[{"loc": "event_id", "msg": "event_id reused with different content"}])
                if call.status != "RECEIVED":
                    return IngestResult(ev.call_id, "CONFLICT", call.status, errors=[{"loc": "call_id", "msg": f"call already {call.status}; new events rejected"}])
                if s.scalar(select(Event.event_id).where(Event.call_id == ev.call_id, Event.seq == ev.seq)):
                    return IngestResult(ev.call_id, "CONFLICT", call.status, errors=[{"loc": "seq", "msg": "seq already used by another event"}])
                s.add(Event(event_id=stored_id, call_id=ev.call_id, seq=ev.seq, speaker=ev.speaker.value, text=masked,
                            timestamp=ev.timestamp, content_hash=chash))
                s.execute(update(Call).where(Call.call_id == ev.call_id).values(turn_count=Call.turn_count + 1))
                return IngestResult(ev.call_id, "RECEIVED", "RECEIVED")

        try:
            res = _retry(_tx)
        except IntegrityError:                           # concurrent identical insert: re-evaluate idempotently
            res = _retry(_tx)
        if res.status == "CONFLICT":
            self._record_failure("CONFLICT", ev.call_id, res.errors[0]["msg"], None)
        if ev.final and res.status in ("RECEIVED", "DUPLICATE"):
            return self.finalize_call(ev.call_id)
        return res

    def finalize_call(self, call_id: str) -> IngestResult:
        def _claim() -> int:
            with session_scope(self.factory) as s:
                return s.execute(update(Call).where(Call.call_id == call_id, Call.status == "RECEIVED").values(status="PROCESSING")).rowcount

        claimed = _retry(_claim)
        if not claimed:                                  # not open: either unknown, or already finalised (idempotent)
            with session_scope(self.factory) as s:
                c = s.get(Call, call_id)
                if c is None:
                    raise NotFoundError(f"call {call_id} not found")
                return IngestResult(call_id, "DUPLICATE" if c.status in ("COMPLETED", "FAILED") else "RECEIVED", c.status,
                                    c.risk_score, c.risk_level, c.violation_count)
        with session_scope(self.factory) as s:
            rows = s.execute(select(Event).where(Event.call_id == call_id).order_by(Event.seq)).scalars().all()
            call = s.get(Call, call_id)
            raw_turns: list[RawTurn] = [(e.event_id.split('/', 1)[-1], e.speaker, e.text, e.timestamp) for e in rows]
        return self._process_stored(call_id, raw_turns, new_row=False)

    def retry_failed(self, call_id: str) -> IngestResult:
        with session_scope(self.factory) as s:
            call = s.get(Call, call_id)
            if call is None:
                raise NotFoundError(f"call {call_id} not found")
            if call.status != "FAILED":
                return IngestResult(call_id, "DUPLICATE", call.status, call.risk_score, call.risk_level, call.violation_count)
            rows = s.execute(select(Event).where(Event.call_id == call_id).order_by(Event.seq)).scalars().all()
            raw_turns: list[RawTurn] = [(e.event_id.split('/', 1)[-1], e.speaker, e.text, e.timestamp) for e in rows]
            s.execute(update(Call).where(Call.call_id == call_id).values(status="PROCESSING", error=None))
            s.execute(update(FailedEvent).where(FailedEvent.call_id == call_id, FailedEvent.kind == "PROCESSING")
                      .values(retries=FailedEvent.retries + 1, resolved=True))
            s.add(AuditLog(actor="system", action="CALL_RETRIED", entity_type="call", entity_id=call_id))
        return self._process_stored(call_id, raw_turns, new_row=False)

    def recover_stale(self, older_than_s: int = 300) -> int:
        """Mark calls stuck in PROCESSING as FAILED (observable) so they can be retried."""
        cutoff = _now().timestamp() - older_than_s
        n = 0
        with session_scope(self.factory) as s:
            for c in s.scalars(select(Call).where(Call.status == "PROCESSING")):
                created = c.created_at if c.created_at.tzinfo else c.created_at.replace(tzinfo=timezone.utc)
                if created.timestamp() < cutoff:
                    self._mark_failed(s, c.call_id, "stale PROCESSING state recovered", "PROCESSING")
                    n += 1
        return n

    # ============================================================ internals
    def _process_stored(self, call_id: str, raw_turns: list[RawTurn], new_row: bool) -> IngestResult:
        ps, engine = self.policies.current()
        masked, pii = mask_turns(raw_turns)
        try:
            analysis = analyze(call_id, raw_turns, masked, pii, engine, ps)
        except Exception as exc:
            log.error("analysis failed", extra={"ctx": {"call_id": call_id, "error": str(exc)[:200]}})
            with session_scope(self.factory) as s:
                self._mark_failed(s, call_id, f"{type(exc).__name__}: {exc}", "PROCESSING")
            return IngestResult(call_id, "FAILED", "FAILED", errors=[{"loc": "processing", "msg": str(exc)[:200]}])

        def _tx():
            with session_scope(self.factory) as s:
                self._write_results(s, [(call_id, analysis, None)], ps)
        _retry(_tx)
        return IngestResult(call_id, "ACCEPTED", "COMPLETED", analysis.risk.score, analysis.risk.level, len(analysis.violations))

    def _analyse(self, items: list[_Prepared], ps: PolicySet, engine: DetectionEngine, workers: int) -> None:
        if workers > 1 and len(items) >= 64:
            ctx = mp.get_context("fork") if "fork" in mp.get_all_start_methods() else mp.get_context()
            overrides = {p.id: {"enabled": p.enabled, "severity": p.severity} for p in ps.policies.values()}
            rev = int(ps.version.rsplit("+r", 1)[1])
            with ProcessPoolExecutor(max_workers=workers, mp_context=ctx, initializer=_worker_init,
                                     initargs=(self.policies.raw, overrides, rev)) as ex:
                outs = list(ex.map(_worker_run, [(p.call.call_id, p.raw_turns) for p in items], chunksize=16))
            for p, (_, analysis, err) in zip(items, outs):
                p.analysis, p.error = analysis, err
                if analysis is not None:
                    p.masked = analysis.turns
            return
        for p in items:
            try:
                p.analysis = analyze_raw(p.call.call_id, p.raw_turns, engine, ps)
                p.masked = p.analysis.turns
            except Exception as exc:                                  # failure isolation per call
                p.error = f"{type(exc).__name__}: {exc}"

    def _persist_chunk(self, items: list[_Prepared], ps: PolicySet) -> list[IngestResult]:
        ok = [p for p in items if p.analysis is not None]
        failed = [p for p in items if p.analysis is None]
        out: dict[str, IngestResult] = {}
        if ok:
            try:
                _retry(lambda: self._write_chunk(ok, ps))
                for p in ok:
                    a = p.analysis
                    out[p.call.call_id] = IngestResult(p.call.call_id, "ACCEPTED", "COMPLETED", a.risk.score, a.risk.level, len(a.violations))
            except IntegrityError:                                    # concurrent duplicate somewhere in chunk -> isolate
                for p in ok:
                    try:
                        _retry(lambda p=p: self._write_chunk([p], ps))
                        a = p.analysis
                        out[p.call.call_id] = IngestResult(p.call.call_id, "ACCEPTED", "COMPLETED", a.risk.score, a.risk.level, len(a.violations))
                    except IntegrityError:
                        self._bump_duplicate(p.call.call_id)
                        out[p.call.call_id] = IngestResult(p.call.call_id, "DUPLICATE", "COMPLETED")
        for p in failed:
            self._persist_failed(p)
            out[p.call.call_id] = IngestResult(p.call.call_id, "FAILED", "FAILED", errors=[{"loc": "processing", "msg": (p.error or "")[:200]}])
        return [out[p.call.call_id] for p in items]

    def _write_chunk(self, ok: list[_Prepared], ps: PolicySet) -> None:
        with session_scope(self.factory) as s:
            now = _now()
            s.execute(insert(Call), [{
                "call_id": p.call.call_id, "agent_id": p.call.agent_id, "call_type": p.call.call_type.value,
                "started_at": p.call.started_at, "status": "PROCESSING", "content_hash": p.chash, "turn_count": len(p.call.turns),
                "created_at": now, "duplicate_count": 0, "violation_count": 0, "flagged": False,
                "metadata_json": json.dumps(p.call.metadata, default=str) if p.call.metadata else None} for p in ok])
            s.execute(insert(Event), [{
                "event_id": f"{p.call.call_id}/{t.event_id}", "call_id": p.call.call_id, "seq": t.index, "speaker": t.speaker,
                "text": t.text, "timestamp": t.timestamp, "content_hash": "" } for p in ok for t in p.masked])
            self._write_results(s, [(p.call.call_id, p.analysis, None) for p in ok], ps)

    def _write_results(self, s: Session, items: list[tuple[str, CallAnalysis, None]], ps: PolicySet) -> None:
        now = _now()
        viol, audit, alerts = [], [], []
        for call_id, a, _ in items:
            s.execute(update(Call).where(Call.call_id == call_id).values(
                status="COMPLETED", risk_score=a.risk.score, risk_level=a.risk.level, risk_explanation=" | ".join(a.risk.explanation),
                violation_count=len(a.violations), flagged=bool(a.violations), policy_version=a.policy_version,
                latency_ms=a.latency_ms, processed_at=now, error=None,
                suppressed_json=json.dumps(a.suppressed) if a.suppressed else None,
                repairs_json=json.dumps(a.repairs) if a.repairs else None))
            for v in a.violations:
                viol.append({**v.to_dict(), "call_id": call_id, "dedupe_key": v.dedupe_key(call_id),
                             "event_id": f"{call_id}/{v.event_id}", "created_at": now})
            audit.append({"ts": now, "actor": "system", "action": "CALL_PROCESSED", "entity_type": "call", "entity_id": call_id,
                          "policy_version": a.policy_version,
                          "detail": json.dumps({"risk_score": a.risk.score, "risk_level": a.risk.level, "violations": len(a.violations),
                                                "suppressed": len(a.suppressed), "repairs": a.repairs, "latency_ms": round(a.latency_ms, 3)})})
            if a.risk.level == "CRITICAL":
                alerts.append(self._alert(call_id, "CRITICAL_VIOLATION", "CRITICAL", a, now))
            elif a.risk.level == "HIGH":
                alerts.append(self._alert(call_id, "HIGH_RISK_CALL", "HIGH", a, now))
            if a.repairs:
                alerts.append({"call_id": call_id, "alert_type": "INVARIANT_BREACH", "severity": "HIGH", "status": "OPEN",
                               "risk_score": a.risk.score, "title": "Primary detectors missed a critical violation (repaired by invariant sentinel)",
                               "detail": "; ".join(a.repairs), "created_at": now, "updated_at": now})
        if viol:
            s.execute(insert(Violation), viol)
        s.execute(insert(AuditLog), audit)
        if alerts:
            s.execute(insert(Alert), alerts)

    @staticmethod
    def _alert(call_id: str, typ: str, sev: str, a: CallAnalysis, now: datetime) -> dict[str, Any]:
        top = sorted(a.violations, key=lambda v: (-("LOW MEDIUM HIGH CRITICAL".split().index(v.severity)), -v.confidence))[:3]
        return {"call_id": call_id, "alert_type": typ, "severity": sev, "status": "OPEN", "risk_score": a.risk.score,
                "title": f"{sev} risk call: " + ", ".join(sorted({v.policy_id for v in top})),
                "detail": " | ".join(a.risk.explanation[:4]), "created_at": now, "updated_at": now}

    # ---- failure handling -------------------------------------------------------------------
    def _persist_failed(self, p: _Prepared) -> None:
        try:
            def _tx():
                with session_scope(self.factory) as s:
                    now = _now()
                    s.add(Call(call_id=p.call.call_id, agent_id=p.call.agent_id, call_type=p.call.call_type.value,
                               started_at=p.call.started_at, status="PROCESSING", content_hash=p.chash, turn_count=len(p.call.turns)))
                    masked, _ = mask_turns(p.raw_turns)
                    for t in masked:
                        s.add(Event(event_id=f"{p.call.call_id}/{t.event_id}", call_id=p.call.call_id, seq=t.index, speaker=t.speaker,
                                    text=t.text, timestamp=t.timestamp, content_hash=""))
                    s.flush()
                    self._mark_failed(s, p.call.call_id, p.error or "unknown", "PROCESSING")
            _retry(_tx)
        except IntegrityError:
            self._bump_duplicate(p.call.call_id)

    def _mark_failed(self, s: Session, call_id: str, error: str, kind: str) -> None:
        s.execute(update(Call).where(Call.call_id == call_id).values(status="FAILED", error=error[:500], processed_at=_now()))
        s.add(FailedEvent(kind=kind, call_id=call_id, error=error[:500], payload_meta=None))
        if not s.scalar(select(AuditLog.id).where(AuditLog.action == "CALL_FAILED", AuditLog.entity_id == call_id)):
            s.add(AuditLog(actor="system", action="CALL_FAILED", entity_type="call", entity_id=call_id, detail=error[:500]))
        if not s.scalar(select(Alert.id).where(Alert.call_id == call_id, Alert.alert_type == "PROCESSING_FAILURE")):
            s.add(Alert(call_id=call_id, alert_type="PROCESSING_FAILURE", severity="HIGH", status="OPEN",
                        title="Call processing failed - no safety verdict available", detail=error[:500]))

    def _record_failure(self, kind: str, call_id: str | None, error: str, payload: Any) -> None:
        meta = None
        if isinstance(payload, dict):                    # keys + sizes only: never persist transcript text from rejected input
            meta = json.dumps({"keys": sorted(str(k) for k in payload.keys())[:20], "approx_bytes": len(json.dumps(payload, default=str))})
        try:
            _retry(lambda: self._add_failed(kind, call_id, error, meta))
        except Exception:                                # failure to record a failure must not mask the original response
            log.exception("could not record failed event")

    def _add_failed(self, kind, call_id, error, meta) -> None:
        with session_scope(self.factory) as s:
            s.add(FailedEvent(kind=kind, call_id=call_id, error=error[:1000], payload_meta=meta))

    def _existing_hashes(self, ids: list[str]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        if not ids:
            return out
        with session_scope(self.factory) as s:
            for i in range(0, len(ids), 500):
                for r in s.execute(select(Call.call_id, Call.content_hash, Call.status, Call.risk_score, Call.risk_level, Call.violation_count)
                                   .where(Call.call_id.in_(ids[i:i + 500]))):
                    out[r.call_id] = {"hash": r.content_hash, "status": r.status, "score": r.risk_score, "level": r.risk_level, "n": r.violation_count}
        return out

    def _bump_duplicate(self, call_id: str) -> None:
        def _tx():
            with session_scope(self.factory) as s:
                s.execute(update(Call).where(Call.call_id == call_id).values(duplicate_count=Call.duplicate_count + 1))
        _retry(_tx)
