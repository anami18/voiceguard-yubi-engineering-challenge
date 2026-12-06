"""Independent safety-invariant layer.

Two enforcement points:
  1. `enforce_pre_commit`  - runs inside the pipeline BEFORE anything is persisted; repairs or fails closed.
  2. `verify_database`     - audits persisted state at any time (API /v1/invariants, tests, CI).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from voiceguard.core.enums import Method, Severity
from voiceguard.core.errors import InvariantViolationError
from voiceguard.database.models import Alert, AuditLog, Call, Event, FailedEvent, PolicyVersion, Violation
from voiceguard.detection.policy import PolicySet
from voiceguard.invariants import sentinel
from voiceguard.models.types import MaskedTurn, RiskAssessment, ViolationRecord
from voiceguard.risk.scoring import level_for

INVARIANTS = {
    "INV-01": "Critical violations are never silently ignored",
    "INV-02": "Duplicate events never create duplicate audit/violation records",
    "INV-03": "Every call reaches a final status (no stuck PROCESSING/RECEIVED)",
    "INV-04": "Every violation carries supporting evidence",
    "INV-05": "Critical rules cannot be weakened by low-confidence/semantic predictions",
    "INV-06": "Policy versions are traceable (violation -> version -> snapshot)",
    "INV-07": "Processing failures are observable (failed call => audit + failure record + alert)",
    "INV-08": "Risk scores stay within [0,100] and levels match thresholds",
    "INV-09": "Every completed call has exactly one audit record",
}


@dataclass
class InvariantResult:
    id: str
    description: str
    passed: bool
    violations: int = 0
    samples: list[str] = field(default_factory=list)


# ---------------------------------------------------------------- pre-commit enforcement
def enforce_pre_commit(call_id: str, scan_turns: list[tuple[int, str, str]], turns: list[MaskedTurn],
                       violations: list[ViolationRecord], ps: PolicySet) -> tuple[list[ViolationRecord], list[str]]:
    """Returns (violations_after_repair, repairs). Raises InvariantViolationError for unrepairable breaches.

    scan_turns: (turn_index, speaker, text) - raw text when available, else masked.
    """
    repairs: list[str] = []
    by_idx = {t.index: t for t in turns}
    have = {(v.policy_id, v.turn_index) for v in violations}
    enabled = {p.id for p in ps.enabled()}
    # INV-01: re-derive must-detect critical hits independently and repair omissions (fail closed, never silent)
    for idx, speaker, text_ in scan_turns:
        for hit in sentinel.scan(speaker, idx, text_):
            if hit.policy_id not in enabled or (hit.policy_id, idx) in have:
                continue
            t = by_idx[idx]
            pol = ps.policies[hit.policy_id]
            violations.append(ViolationRecord(
                policy_id=pol.id, category=pol.category, severity=Severity.CRITICAL.value, base_severity=pol.severity,
                confidence=0.90, evidence=hit.evidence if "[" in hit.evidence or hit.policy_id != "PRIV-001" else t.text[:200],
                method=Method.SENTINEL.value, turn_index=idx, event_id=t.event_id, rule_id="sentinel",
                policy_version=ps.version,
                explanation=f"{pol.id} ({pol.name}): invariant sentinel recovered a CRITICAL violation missed by the primary detectors."))
            have.add((hit.policy_id, idx))
            repairs.append(f"INV-01 repaired: {pol.id} turn {idx}")
    for v in violations:
        # INV-04
        if not v.evidence or not v.evidence.strip():
            raise InvariantViolationError("INV-04", f"violation {v.policy_id} has no evidence")
        if v.method in (Method.DETERMINISTIC.value, Method.SEMANTIC.value, Method.CONTEXTUAL.value):
            turn_text = by_idx[v.turn_index].text
            if v.evidence.strip() not in turn_text:
                raise InvariantViolationError("INV-04", f"evidence of {v.policy_id} not found in turn {v.turn_index}")
        # INV-05
        if v.method == Method.DETERMINISTIC.value and v.severity != v.base_severity and Severity(v.severity).rank < Severity(v.base_severity).rank:
            raise InvariantViolationError("INV-05", f"deterministic {v.policy_id} severity was downgraded")
        if v.method in (Method.SEMANTIC.value, Method.CONTEXTUAL.value) and v.severity == Severity.CRITICAL.value:
            raise InvariantViolationError("INV-05", f"semantic-only {v.policy_id} promoted to CRITICAL")
        # INV-06
        if v.policy_version != ps.version:
            raise InvariantViolationError("INV-06", f"{v.policy_id} stamped with {v.policy_version}, expected {ps.version}")
    return violations, repairs


def check_risk(risk: RiskAssessment, violations: list[ViolationRecord], ps: PolicySet) -> None:
    """INV-08 (+ INV-01 floor) - raised before commit so impossible scores are never stored."""
    if not (0.0 <= risk.score <= 100.0) or risk.score != risk.score:
        raise InvariantViolationError("INV-08", f"risk score out of bounds: {risk.score}")
    thr = ps.risk.get("thresholds", {"MEDIUM": 25, "HIGH": 50, "CRITICAL": 75})
    if level_for(risk.score, thr).value != risk.level:
        raise InvariantViolationError("INV-08", f"level {risk.level} inconsistent with score {risk.score}")
    if ps.risk.get("critical_floor", True) and any(
            v.severity == "CRITICAL" and v.method in (Method.DETERMINISTIC.value, Method.SENTINEL.value) for v in violations):
        if risk.level != "CRITICAL":
            raise InvariantViolationError("INV-01", "call with a deterministic CRITICAL violation was not rated CRITICAL")


# ---------------------------------------------------------------- persisted-state verification
def verify_database(session: Session, stale_after_s: int = 300, sample: int = 5) -> list[InvariantResult]:
    res: list[InvariantResult] = []

    def add(id_: str, bad: list[str]) -> None:
        res.append(InvariantResult(id_, INVARIANTS[id_], not bad, len(bad), bad[:sample]))

    # INV-01: masked sentinel tokens in agent turns must have a matching violation
    ev_rows = session.execute(select(Event.event_id, Event.call_id, Event.seq, Event.speaker, Event.text)
                              .where(Event.speaker == "agent")).all()
    viol_pairs = {(c, p) for c, p in session.execute(select(Violation.call_id, Violation.policy_id)).all()}
    suppressed_ok: set[str] = set()
    bad = []
    for ev in ev_rows:
        for hit in sentinel.scan("agent", ev.seq, ev.text):
            if (ev.call_id, hit.policy_id) not in viol_pairs:
                bad.append(f"{ev.call_id}:{hit.policy_id}@{ev.seq}")
    add("INV-01", bad)
    # INV-02
    dup_viol = session.execute(select(Violation.dedupe_key).group_by(Violation.dedupe_key).having(func.count() > 1)).all()
    dup_audit = session.execute(select(AuditLog.entity_id).where(AuditLog.action == "CALL_PROCESSED")
                                .group_by(AuditLog.entity_id).having(func.count() > 1)).all()
    dup_ev = session.execute(select(Event.call_id, Event.seq).group_by(Event.call_id, Event.seq).having(func.count() > 1)).all()
    add("INV-02", [f"violation:{r[0]}" for r in dup_viol] + [f"audit:{r[0]}" for r in dup_audit] + [f"event:{r[0]}/{r[1]}" for r in dup_ev])
    # INV-03
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=stale_after_s)
    stuck = session.execute(select(Call.call_id, Call.status, Call.created_at).where(Call.status.in_(["PROCESSING"]))).all()
    stuck_bad = [f"{r.call_id}:{r.status}" for r in stuck if _aware(r.created_at) < cutoff]
    bad_status = session.execute(select(Call.call_id).where(Call.status.notin_(["RECEIVED", "PROCESSING", "COMPLETED", "FAILED"]))).all()
    add("INV-03", stuck_bad + [f"{r[0]}:bad_status" for r in bad_status])
    # INV-04
    no_ev = session.execute(select(Violation.id).where((Violation.evidence == "") | (Violation.evidence.is_(None)))).all()
    add("INV-04", [f"violation:{r[0]}" for r in no_ev])
    # INV-05
    weak = session.execute(select(Violation.id).where(
        (Violation.method.in_(["SEMANTIC_SIMILARITY", "CONTEXTUAL_SEMANTIC"])) & (Violation.severity == "CRITICAL"))).all()
    wk2 = session.execute(select(Violation.id).where((Violation.method == "DETERMINISTIC_RULE") & (Violation.severity != Violation.base_severity)
                                                     & (Violation.severity.in_(["LOW", "MEDIUM"])) & (Violation.base_severity == "CRITICAL"))).all()
    crit_not_crit = session.execute(
        select(Call.call_id).join(Violation, Violation.call_id == Call.call_id)
        .where((Violation.severity == "CRITICAL") & (Violation.method.in_(["DETERMINISTIC_RULE", "INVARIANT_SENTINEL"])) & (Call.risk_level != "CRITICAL"))
        .distinct()).all()
    add("INV-05", [f"violation:{r[0]}" for r in weak + wk2] + [f"call:{r[0]}:not_critical" for r in crit_not_crit])
    # INV-06
    versions = {r[0] for r in session.execute(select(PolicyVersion.version)).all()}
    used = {r[0] for r in session.execute(select(Violation.policy_version).distinct()).all()}
    used |= {r[0] for r in session.execute(select(Call.policy_version).where(Call.status == "COMPLETED").distinct()).all() if r[0]}
    add("INV-06", [f"unknown_version:{v}" for v in used - versions])
    # INV-07
    failed = [r[0] for r in session.execute(select(Call.call_id).where(Call.status == "FAILED")).all()]
    audited = {r[0] for r in session.execute(select(AuditLog.entity_id).where(AuditLog.action == "CALL_FAILED")).all()}
    failrec = {r[0] for r in session.execute(select(FailedEvent.call_id).where(FailedEvent.kind == "PROCESSING")).all()}
    alerted = {r[0] for r in session.execute(select(Alert.call_id).where(Alert.alert_type == "PROCESSING_FAILURE")).all()}
    add("INV-07", [f"{c}:missing_{n}" for c in failed for n, s in (("audit", audited), ("failure_record", failrec), ("alert", alerted)) if c not in s])
    # INV-08
    oob = session.execute(select(Call.call_id).where((Call.risk_score < 0) | (Call.risk_score > 100))).all()
    nulls = session.execute(select(Call.call_id).where((Call.status == "COMPLETED") & (Call.risk_score.is_(None)))).all()
    add("INV-08", [f"{r[0]}:oob" for r in oob] + [f"{r[0]}:null_score" for r in nulls])
    # INV-09
    completed = {r[0] for r in session.execute(select(Call.call_id).where(Call.status == "COMPLETED")).all()}
    proc = {r[0] for r in session.execute(select(AuditLog.entity_id).where(AuditLog.action == "CALL_PROCESSED")).all()}
    add("INV-09", [f"{c}:no_audit" for c in completed - proc] + [f"{c}:orphan_audit" for c in proc - completed])
    return res


def _aware(d: datetime) -> datetime:
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
