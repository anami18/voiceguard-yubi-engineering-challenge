"""Alert workflow, violation review and audit-trail queries."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from voiceguard.core.enums import ALERT_TRANSITIONS
from voiceguard.core.errors import ConflictError, NotFoundError, VoiceGuardError
from voiceguard.database.models import iso, Alert, AuditLog, Call, FailedEvent, Violation, utcnow

_SEV_RANK = case({"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}, value=Alert.severity, else_=0)


def _alert_dict(a: Alert) -> dict[str, Any]:
    return {"id": a.id, "call_id": a.call_id, "alert_type": a.alert_type, "severity": a.severity, "status": a.status,
            "risk_score": a.risk_score, "title": a.title, "detail": a.detail, "assignee": a.assignee, "notes": a.notes,
            "created_at": iso(a.created_at), "updated_at": iso(a.updated_at)}


def list_alerts(s: Session, status: str | None = None, severity: str | None = None, alert_type: str | None = None,
                call_id: str | None = None, page: int = 1, size: int = 50) -> dict[str, Any]:
    q = select(Alert)
    if status:
        q = q.where(Alert.status.in_(status.split(",")))
    if severity:
        q = q.where(Alert.severity.in_(severity.split(",")))
    if alert_type:
        q = q.where(Alert.alert_type == alert_type)
    if call_id:
        q = q.where(Alert.call_id == call_id)
    total = s.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = s.scalars(q.order_by(_SEV_RANK.desc(), Alert.risk_score.desc().nullslast(), Alert.created_at.desc())
                     .limit(size).offset((page - 1) * size)).all()
    return {"items": [_alert_dict(a) for a in rows], "total": total, "page": page, "size": size}


def update_alert(s: Session, alert_id: int, status: str | None, assignee: str | None, notes: str | None, actor: str) -> dict[str, Any]:
    a = s.get(Alert, alert_id)
    if a is None:
        raise NotFoundError(f"alert {alert_id} not found")
    before = {"status": a.status, "assignee": a.assignee}
    if status and status != a.status:
        if status not in ALERT_TRANSITIONS.get(a.status, set()):
            raise ConflictError(f"illegal transition {a.status} -> {status}")
        a.status = status
    elif status and status not in ALERT_TRANSITIONS and status not in ("OPEN",):
        raise VoiceGuardError(f"unknown status {status}")
    if assignee is not None:
        a.assignee = assignee or None
    if notes is not None:
        a.notes = notes
    a.updated_at = utcnow()
    s.add(AuditLog(actor=actor, action="ALERT_UPDATED", entity_type="alert", entity_id=str(alert_id),
                   detail=json.dumps({"before": before, "after": {"status": a.status, "assignee": a.assignee}, "call_id": a.call_id})))
    s.flush()
    return _alert_dict(a)


def review_violation(s: Session, violation_id: int, verdict: str, actor: str) -> dict[str, Any]:
    v = s.get(Violation, violation_id)
    if v is None:
        raise NotFoundError(f"violation {violation_id} not found")
    v.review_status, v.reviewed_by, v.reviewed_at = verdict, actor, utcnow()
    s.add(AuditLog(actor=actor, action="VIOLATION_REVIEWED", entity_type="violation", entity_id=str(violation_id),
                   detail=json.dumps({"verdict": verdict, "call_id": v.call_id, "policy_id": v.policy_id})))
    return {"id": v.id, "review_status": v.review_status, "reviewed_by": actor}


def list_audit(s: Session, action: str | None = None, entity_id: str | None = None, actor: str | None = None,
               since: datetime | None = None, page: int = 1, size: int = 50) -> dict[str, Any]:
    q = select(AuditLog)
    if action:
        q = q.where(AuditLog.action.in_(action.split(",")))
    if entity_id:
        q = q.where(AuditLog.entity_id == entity_id)
    if actor:
        q = q.where(AuditLog.actor == actor)
    if since:
        q = q.where(AuditLog.ts >= since)
    total = s.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = s.scalars(q.order_by(AuditLog.id.desc()).limit(size).offset((page - 1) * size)).all()
    return {"items": [{"id": r.id, "ts": iso(r.ts), "actor": r.actor, "action": r.action, "entity_type": r.entity_type,
                       "entity_id": r.entity_id, "detail": r.detail, "policy_version": r.policy_version} for r in rows],
            "total": total, "page": page, "size": size}


def list_failed(s: Session, kind: str | None = None, page: int = 1, size: int = 50) -> dict[str, Any]:
    q = select(FailedEvent)
    if kind:
        q = q.where(FailedEvent.kind == kind)
    total = s.scalar(select(func.count()).select_from(q.subquery())) or 0
    rows = s.scalars(q.order_by(FailedEvent.id.desc()).limit(size).offset((page - 1) * size)).all()
    return {"items": [{"id": r.id, "ts": iso(r.ts), "kind": r.kind, "call_id": r.call_id, "error": r.error,
                       "retries": r.retries, "resolved": r.resolved} for r in rows], "total": total, "page": page, "size": size}
