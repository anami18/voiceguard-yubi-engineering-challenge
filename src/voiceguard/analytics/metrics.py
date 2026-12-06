"""Analytics computed exclusively from persisted data (no fabricated numbers)."""
from __future__ import annotations

import json
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any

import numpy as np
from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.orm import Session

from voiceguard.database.models import iso, Alert, Call, Event, FailedEvent, GroundTruth, Violation

RISK_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]


def _pct(values: list[float], q: float) -> float | None:
    return round(float(np.percentile(values, q)), 3) if values else None


def summary(s: Session) -> dict[str, Any]:
    total = s.scalar(select(func.count()).select_from(Call)) or 0
    by_status = dict(s.execute(select(Call.status, func.count()).group_by(Call.status)).all())
    completed = by_status.get("COMPLETED", 0)
    flagged = s.scalar(select(func.count()).select_from(Call).where(Call.status == "COMPLETED", Call.flagged.is_(True))) or 0
    risk = dict(s.execute(select(Call.risk_level, func.count()).where(Call.status == "COMPLETED").group_by(Call.risk_level)).all())
    cat = dict(s.execute(select(Violation.category, func.count()).group_by(Violation.category)).all())
    sev = dict(s.execute(select(Violation.severity, func.count()).group_by(Violation.severity)).all())
    pol = dict(s.execute(select(Violation.policy_id, func.count()).group_by(Violation.policy_id)).all())
    meth = dict(s.execute(select(Violation.method, func.count()).group_by(Violation.method)).all())
    viol_total = sum(sev.values())
    open_alerts = dict(s.execute(select(Alert.severity, func.count()).where(Alert.status.in_(["OPEN", "ACKNOWLEDGED", "INVESTIGATING"])).group_by(Alert.severity)).all())
    return {
        "total_calls": total, "completed": completed, "failed": by_status.get("FAILED", 0),
        "open_streams": by_status.get("RECEIVED", 0) + by_status.get("PROCESSING", 0),
        "passed": completed - flagged, "flagged": flagged,
        "flag_rate": round(flagged / completed, 4) if completed else 0.0,
        "violations_total": viol_total, "critical_violations": sev.get("CRITICAL", 0),
        "critical_calls": risk.get("CRITICAL", 0),
        "risk_distribution": {k: risk.get(k, 0) for k in RISK_ORDER},
        "violations_by_category": cat, "violations_by_severity": {k: sev.get(k, 0) for k in RISK_ORDER},
        "violations_by_policy": pol, "violations_by_method": meth,
        "open_alerts_by_severity": {k: open_alerts.get(k, 0) for k in reversed(RISK_ORDER)},
        "duplicates_ignored": s.scalar(select(func.coalesce(func.sum(Call.duplicate_count), 0))) or 0,
    }


def timeseries(s: Session, days: int | None = None) -> list[dict[str, Any]]:
    day = func.date(Call.started_at)
    q = (select(day.label("d"), func.count().label("calls"),
                func.sum(case((Call.flagged.is_(True), 1), else_=0)).label("flagged"),
                func.sum(case((Call.risk_level == "CRITICAL", 1), else_=0)).label("critical"),
                func.sum(case((Call.risk_level == "HIGH", 1), else_=0)).label("high"),
                func.avg(Call.risk_score).label("avg_risk"))
         .where(Call.status == "COMPLETED").group_by(day).order_by(day))
    rows = [{"date": str(r.d), "calls": r.calls, "flagged": int(r.flagged or 0), "critical": int(r.critical or 0),
             "high": int(r.high or 0), "avg_risk": round(float(r.avg_risk or 0), 2)} for r in s.execute(q)]
    return rows[-days:] if days else rows


def by_agent(s: Session) -> list[dict[str, Any]]:
    q = (select(Call.agent_id, func.count().label("calls"), func.sum(case((Call.flagged.is_(True), 1), else_=0)).label("flagged"),
                func.avg(Call.risk_score).label("avg_risk"), func.sum(case((Call.risk_level == "CRITICAL", 1), else_=0)).label("critical"))
         .where(Call.status == "COMPLETED").group_by(Call.agent_id).order_by(func.avg(Call.risk_score).desc()))
    return [{"agent_id": r.agent_id, "calls": r.calls, "flagged": int(r.flagged or 0), "critical": int(r.critical or 0),
             "avg_risk": round(float(r.avg_risk or 0), 2)} for r in s.execute(q)]


def performance(s: Session) -> dict[str, Any]:
    lat = [r[0] for r in s.execute(select(Call.latency_ms).where(Call.status == "COMPLETED", Call.latency_ms.is_not(None)))]
    procd = [r[0] for r in s.execute(select(Call.processed_at).where(Call.status == "COMPLETED", Call.processed_at.is_not(None)))]
    thr = {"observed_calls_per_s": None, "peak_calls_per_min": None, "window_s": None}
    if len(procd) >= 2:
        ts = sorted(p.timestamp() for p in procd)
        window = ts[-1] - ts[0]
        buckets = Counter(int(t // 60) for t in ts)
        thr = {"observed_calls_per_s": round(len(ts) / window, 2) if window > 0 else None,
               "peak_calls_per_min": max(buckets.values()), "window_s": round(window, 2)}
    fails = dict(s.execute(select(FailedEvent.kind, func.count()).group_by(FailedEvent.kind)).all())
    return {
        "analysis_latency_ms": {"count": len(lat), "mean": round(float(np.mean(lat)), 3) if lat else None, "p50": _pct(lat, 50),
                                "p95": _pct(lat, 95), "p99": _pct(lat, 99), "max": round(max(lat), 3) if lat else None},
        "throughput": thr, "failed_events_by_kind": fails,
        "failed_calls": s.scalar(select(func.count()).select_from(Call).where(Call.status == "FAILED")) or 0,
        "stored_events": s.scalar(select(func.count()).select_from(Event)) or 0,
        "note": "analysis_latency_ms measures the in-process detection+invariant+risk pipeline per call (excludes DB write and HTTP).",
    }


def detection_quality(s: Session, policy_ids: list[str]) -> dict[str, Any]:
    """Compare predictions with synthetic ground-truth labels (labels come from the data generator, not the detector)."""
    gt_rows = s.execute(select(GroundTruth.call_id, GroundTruth.policies_json, GroundTruth.scenario)
                        .join(Call, Call.call_id == GroundTruth.call_id).where(Call.status == "COMPLETED")).all()
    if not gt_rows:
        return {"available": False, "reason": "no labelled calls loaded"}
    gt = {r.call_id: set(json.loads(r.policies_json)) for r in gt_rows}
    scen = {r.call_id: r.scenario for r in gt_rows}
    preds = defaultdict(set)
    meth_pairs: dict[str, set] = defaultdict(set)
    conf_rows = []
    for r in s.execute(select(Violation.call_id, Violation.policy_id, Violation.method, Violation.confidence).where(Violation.call_id.in_(list(gt.keys())))):
        preds[r.call_id].add(r.policy_id)
        meth_pairs[r.method].add((r.call_id, r.policy_id))
        conf_rows.append((r.confidence, r.policy_id in gt[r.call_id]))
    calls = list(gt.keys())

    def conf(pols: list[str], calls_: list[str]) -> dict[str, Any]:
        tp = fp = fn = tn = 0
        for c in calls_:
            for p in pols:
                g, d = p in gt[c], p in preds.get(c, set())
                tp += g and d; fp += (not g) and d; fn += g and (not d); tn += (not g) and (not d)
        return _rates(tp, fp, fn, tn)

    per_policy = {p: conf([p], calls) for p in policy_ids}
    overall = conf(policy_ids, calls)
    call_level = _rates(*(lambda t: t)(_call_level(calls, gt, preds)))
    by_scenario: dict[str, Any] = {}
    for sc in sorted(set(scen.values())):
        cs = [c for c in calls if scen[c] == sc]
        by_scenario[sc] = {"calls": len(cs), **conf(policy_ids, cs)}
    by_method = {}
    for m, pairs in meth_pairs.items():
        tp = sum(1 for c, p in pairs if p in gt[c])
        by_method[m] = {"predictions": len(pairs), "true_positives": tp, "precision": round(tp / len(pairs), 4) if pairs else None}
    bins = []
    for lo in np.arange(0.4, 1.0, 0.1):
        sel = [ok for cf, ok in conf_rows if lo <= cf < lo + 0.1 + (1e-9 if lo > 0.89 else 0)]
        bins.append({"bin": f"{lo:.1f}-{lo + 0.1:.1f}", "n": len(sel), "empirical_precision": round(sum(sel) / len(sel), 4) if sel else None})
    rev = dict(s.execute(select(Violation.review_status, func.count()).group_by(Violation.review_status)).all())
    confirmed, fpos = rev.get("CONFIRMED", 0), rev.get("FALSE_POSITIVE", 0)
    return {"available": True, "labelled_calls": len(calls), "policy_level_overall": overall, "call_level": call_level,
            "per_policy": per_policy, "by_scenario": by_scenario, "by_method": by_method, "calibration": bins,
            "reviewer_feedback": {"confirmed": confirmed, "false_positive": fpos,
                                  "reviewer_precision": round(confirmed / (confirmed + fpos), 4) if confirmed + fpos else None},
            "caveat": "Ground truth is synthetic (generator-assigned); metrics measure agreement with that labelling, not real-world accuracy."}


def _call_level(calls, gt, preds):
    tp = fp = fn = tn = 0
    for c in calls:
        g, d = bool(gt[c]), bool(preds.get(c))
        tp += g and d; fp += (not g) and d; fn += g and (not d); tn += (not g) and (not d)
    return tp, fp, fn, tn


def _rates(tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
    div = lambda a, b: round(a / b, 4) if b else None
    return {"tp": int(tp), "fp": int(fp), "fn": int(fn), "tn": int(tn), "precision": div(tp, tp + fp), "recall": div(tp, tp + fn),
            "false_positive_rate": div(fp, fp + tn), "false_negative_rate": div(fn, fn + tp),
            "f1": div(2 * tp, 2 * tp + fp + fn)}


# ---------------------------------------------------------------- listings
def _call_filters(q, search=None, risk_level=None, status=None, agent_id=None, category=None, severity=None,
                  policy_id=None, date_from=None, date_to=None, flagged=None, call_type=None):
    if search:
        like = f"%{search}%"
        q = q.where(or_(Call.call_id.like(like), Call.agent_id.like(like)))
    if risk_level:
        q = q.where(Call.risk_level.in_(risk_level.split(",")))
    if status:
        q = q.where(Call.status.in_(status.split(",")))
    if agent_id:
        q = q.where(Call.agent_id == agent_id)
    if call_type:
        q = q.where(Call.call_type == call_type)
    if flagged is not None:
        q = q.where(Call.flagged.is_(flagged))
    if date_from:
        q = q.where(Call.started_at >= date_from)
    if date_to:
        q = q.where(Call.started_at <= date_to)
    if category or severity or policy_id:
        sub = select(Violation.call_id)
        if category:
            sub = sub.where(Violation.category.in_(category.split(",")))
        if severity:
            sub = sub.where(Violation.severity.in_(severity.split(",")))
        if policy_id:
            sub = sub.where(Violation.policy_id == policy_id)
        q = q.where(Call.call_id.in_(sub))
    return q


def list_calls(s: Session, page: int = 1, size: int = 50, sort: str = "started_at", desc: bool = True, **filters) -> dict[str, Any]:
    q = _call_filters(select(Call), **filters)
    total = s.scalar(select(func.count()).select_from(q.subquery())) or 0
    col = {"started_at": Call.started_at, "risk_score": Call.risk_score, "violations": Call.violation_count,
           "processed_at": Call.processed_at}.get(sort, Call.started_at)
    q = q.order_by(col.desc().nullslast() if desc else col.asc().nullsfirst(), Call.call_id).limit(size).offset((page - 1) * size)
    items = [{"call_id": c.call_id, "agent_id": c.agent_id, "call_type": c.call_type, "started_at": iso(c.started_at),
              "status": c.status, "risk_score": c.risk_score, "risk_level": c.risk_level, "violation_count": c.violation_count,
              "flagged": c.flagged, "policy_version": c.policy_version, "latency_ms": c.latency_ms, "turn_count": c.turn_count}
             for c in s.scalars(q)]
    return {"items": items, "total": total, "page": page, "size": size}


def get_call(s: Session, call_id: str) -> dict[str, Any] | None:
    c = s.get(Call, call_id)
    if c is None:
        return None
    events = s.scalars(select(Event).where(Event.call_id == call_id).order_by(Event.seq)).all()
    viols = s.scalars(select(Violation).where(Violation.call_id == call_id).order_by(Violation.turn_index)).all()
    return {
        "call_id": c.call_id, "agent_id": c.agent_id, "call_type": c.call_type, "started_at": iso(c.started_at),
        "status": c.status, "risk_score": c.risk_score, "risk_level": c.risk_level,
        "risk_explanation": (c.risk_explanation or "").split(" | ") if c.risk_explanation else [],
        "violation_count": c.violation_count, "policy_version": c.policy_version, "latency_ms": c.latency_ms,
        "error": c.error, "duplicate_count": c.duplicate_count, "processed_at": iso(c.processed_at),
        "suppressed": json.loads(c.suppressed_json) if c.suppressed_json else [],
        "repairs": json.loads(c.repairs_json) if c.repairs_json else [],
        "turns": [{"index": e.seq, "speaker": e.speaker, "text": e.text, "timestamp": iso(e.timestamp)}
                  for e in events],
        "violations": [_viol(v) for v in viols],
    }


def _viol(v: Violation) -> dict[str, Any]:
    return {"id": v.id, "call_id": v.call_id, "event_id": v.event_id, "turn_index": v.turn_index, "policy_id": v.policy_id, "category": v.category,
            "severity": v.severity, "base_severity": v.base_severity, "confidence": v.confidence, "evidence": v.evidence,
            "explanation": v.explanation, "method": v.method, "rule_id": v.rule_id, "needs_review": v.needs_review,
            "policy_version": v.policy_version, "review_status": v.review_status, "reviewed_by": v.reviewed_by}


def list_violations(s: Session, page: int = 1, size: int = 50, category: str | None = None, severity: str | None = None,
                    policy_id: str | None = None, method: str | None = None, review_status: str | None = None,
                    min_confidence: float | None = None, call_id: str | None = None) -> dict[str, Any]:
    q = select(Violation)
    if category:
        q = q.where(Violation.category.in_(category.split(",")))
    if severity:
        q = q.where(Violation.severity.in_(severity.split(",")))
    if policy_id:
        q = q.where(Violation.policy_id == policy_id)
    if method:
        q = q.where(Violation.method == method)
    if review_status:
        q = q.where(Violation.review_status == review_status)
    if min_confidence is not None:
        q = q.where(Violation.confidence >= min_confidence)
    if call_id:
        q = q.where(Violation.call_id == call_id)
    total = s.scalar(select(func.count()).select_from(q.subquery())) or 0
    rank = case({"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}, value=Violation.severity, else_=0)
    rows = s.scalars(q.order_by(rank.desc(), Violation.id.desc()).limit(size).offset((page - 1) * size)).all()
    return {"items": [_viol(v) for v in rows], "total": total, "page": page, "size": size}
