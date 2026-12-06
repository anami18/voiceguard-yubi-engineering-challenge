"""Empirical proof of the safety invariants: enforcement at runtime AND detection of tampering."""
import json
import threading
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import delete, insert, text, update
from sqlalchemy.exc import IntegrityError

from tests.conftest import DATASET, make_call
from tests.unit.helpers import PS
from voiceguard.core.errors import InvariantViolationError
from voiceguard.database.models import Alert, AuditLog, Call, Event, FailedEvent, Violation
from voiceguard.database.session import session_scope
from voiceguard.invariants.engine import check_risk, enforce_pre_commit, verify_database
from voiceguard.models.types import DetectionResult, MaskedTurn, RiskAssessment, ViolationRecord

CRIT = make_call("crit-1", [("agent", "This call is recorded."), ("customer", "hi"),
                            ("agent", "Your OTP is 482913. We guarantee 12 percent returns."), ("customer", "ok")])


def status(factory):
    with session_scope(factory) as s:
        return {r.id: r for r in verify_database(s)}


def failing(factory):
    return [k for k, r in status(factory).items() if not r.passed]


def vrec(**kw):
    d = dict(policy_id="FIN-002", category="FINANCIAL_PROMISE", severity="HIGH", base_severity="HIGH", confidence=.9, evidence="x",
             explanation="e", method="DETERMINISTIC_RULE", turn_index=0, event_id="e0", rule_id="r", needs_review=False, policy_version=PS.version)
    d.update(kw)
    return ViolationRecord(**d)


TURN = [MaskedTurn(0, "e0", "agent", "x marks the spot")]


# ------------------------------------------------------------------ all invariants hold on a full real run
def test_all_invariants_hold_on_full_dataset(client):
    from voiceguard.services.seed import load_dataset
    out = load_dataset(DATASET, client.app.state.ingest, client.app.state.factory, batch_size=200, workers=1)
    assert out["validation_expectation_mismatches"] == 0
    r = client.get("/v1/invariants").json()
    assert r["all_passed"], r
    assert client.get("/v1/calls", params={"status": "COMPLETED"}).json()["total"] > 1100


# ------------------------------------------------------------------ INV-01 critical never silently ignored
def test_inv01_sentinel_repairs_a_missed_critical_detection(ingest, factory, monkeypatch):
    monkeypatch.setattr("voiceguard.detection.engine.DetectionEngine.detect", lambda self, turns: DetectionResult())   # simulate total detector failure
    r = ingest.ingest_call(CRIT)
    assert r.risk_level == "CRITICAL"
    with session_scope(factory) as s:
        pols = {v.policy_id: v for v in s.query(Violation).all()}
        assert set(pols) == {"PRIV-001", "FIN-001"} and all(v.method == "INVARIANT_SENTINEL" for v in pols.values())
        assert json.loads(s.get(Call, "crit-1").repairs_json)
        assert s.query(Alert).filter_by(alert_type="INVARIANT_BREACH").count() == 1          # the detector failure is observable
    assert not failing(factory)


def test_inv01_database_audit_detects_tampering(ingest, factory):
    ingest.ingest_call(CRIT)
    assert not failing(factory)
    with session_scope(factory) as s:
        s.execute(delete(Violation).where(Violation.policy_id == "PRIV-001"))
    assert "INV-01" in failing(factory)


def test_inv01_deterministic_critical_forces_critical_risk(ingest):
    assert ingest.ingest_call(make_call("c2", [("agent", "Your card is 4111 1111 1111 1111.")])).risk_level == "CRITICAL"


def test_inv01_check_risk_rejects_non_critical_rating_with_critical_violation():
    v = vrec(severity="CRITICAL", base_severity="CRITICAL")
    with pytest.raises(InvariantViolationError) as e:
        check_risk(RiskAssessment(10.0, "LOW", [], []), [v], PS)
    assert e.value.invariant in ("INV-01", "INV-08")


# ------------------------------------------------------------------ INV-02 no duplicate audit records
def test_inv02_duplicates_do_not_multiply_records(ingest, factory):
    for _ in range(5):
        ingest.ingest_call(CRIT)
    with session_scope(factory) as s:
        assert s.query(Violation).count() == 2 and s.query(AuditLog).filter_by(action="CALL_PROCESSED").count() == 1
        assert s.query(Alert).count() == 1 and s.query(Event).count() == 4
    assert not failing(factory)


def test_inv02_database_itself_refuses_duplicate_audit_and_violation(ingest, factory):
    ingest.ingest_call(CRIT)
    with pytest.raises(IntegrityError):
        with session_scope(factory) as s:
            s.add(AuditLog(action="CALL_PROCESSED", entity_type="call", entity_id="crit-1"))
    with pytest.raises(IntegrityError):
        with session_scope(factory) as s:
            v = s.query(Violation).first()
            s.add(Violation(dedupe_key=v.dedupe_key, call_id=v.call_id, event_id=v.event_id, turn_index=0, policy_id="X", category="X",
                            severity="LOW", base_severity="LOW", confidence=.5, evidence="e", explanation="e", method="M", policy_version=v.policy_version))
    with pytest.raises(IntegrityError):
        with session_scope(factory) as s:
            s.add(Alert(call_id="crit-1", alert_type="CRITICAL_VIOLATION", severity="CRITICAL", title="dup"))


def test_inv02_concurrent_submissions_single_audit(ingest, factory):
    out = []
    ts = [threading.Thread(target=lambda: out.append(ingest.ingest_call(CRIT).status)) for _ in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert out.count("ACCEPTED") == 1 and out.count("DUPLICATE") == 7
    with session_scope(factory) as s:
        assert s.query(AuditLog).filter_by(action="CALL_PROCESSED").count() == 1
    assert not failing(factory)


def test_inv02_concurrent_finalize_processes_once(ingest, factory):
    ts0 = (datetime.now(timezone.utc) - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ingest.ingest_event({"event_id": "a", "call_id": "cf", "agent_id": "x", "seq": 0, "speaker": "agent", "text": "We guarantee 9 percent returns.", "timestamp": ts0})
    out = []
    ts = [threading.Thread(target=lambda: out.append(ingest.finalize_call("cf").status)) for _ in range(6)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert out.count("ACCEPTED") == 1
    with session_scope(factory) as s:
        assert s.query(AuditLog).filter_by(action="CALL_PROCESSED").count() == 1 and s.query(Violation).count() == 1
    assert not failing(factory)


# ------------------------------------------------------------------ INV-03 final status
def test_inv03_every_call_reaches_final_status_and_stale_processing_is_detected_and_recovered(ingest, factory):
    ingest.ingest_call(make_call("ok-1"))
    old = datetime.now(timezone.utc) - timedelta(hours=1)
    with session_scope(factory) as s:
        s.add(Call(call_id="stuck", agent_id="a", call_type="sales", started_at=old, status="PROCESSING", created_at=old))
    assert "INV-03" in failing(factory)
    assert ingest.recover_stale(300) == 1
    with session_scope(factory) as s:
        assert s.get(Call, "stuck").status == "FAILED"
    assert not failing(factory)                       # recovered stuck call is FAILED *and* observable (audit+alert+failure record)


def test_inv03_invalid_status_detected(ingest, factory):
    ingest.ingest_call(make_call("ok-1"))
    with session_scope(factory) as s:
        s.execute(update(Call).values(status="WEIRD"))
    assert "INV-03" in failing(factory)


# ------------------------------------------------------------------ INV-04 evidence
def test_inv04_violation_without_evidence_cannot_be_committed():
    with pytest.raises(InvariantViolationError) as e:
        enforce_pre_commit("c", [], TURN, [vrec(evidence="  ")], PS)
    assert e.value.invariant == "INV-04"
    with pytest.raises(InvariantViolationError):
        enforce_pre_commit("c", [], TURN, [vrec(evidence="text that is not in the transcript")], PS)


def test_inv04_every_stored_violation_has_evidence_in_transcript(seeded_client):
    items = seeded_client.get("/v1/violations", params={"size": 500}).json()["items"]
    assert items and all(v["evidence"].strip() for v in items)
    for v in items[:60]:
        call = seeded_client.get(f"/v1/calls/{v['call_id']}").json()
        turn_text = next(t["text"] for t in call["turns"] if t["index"] == v["turn_index"])
        assert v["evidence"].strip() in turn_text


def test_inv04_database_audit_detects_blank_evidence(ingest, factory):
    ingest.ingest_call(CRIT)
    with session_scope(factory) as s:
        s.execute(update(Violation).values(evidence=""))
    assert "INV-04" in failing(factory)


# ------------------------------------------------------------------ INV-05 critical rules not weakened by AI
def test_inv05_semantic_prediction_cannot_be_critical():
    with pytest.raises(InvariantViolationError) as e:
        enforce_pre_commit("c", [], TURN, [vrec(severity="CRITICAL", base_severity="CRITICAL", method="SEMANTIC_SIMILARITY", evidence="x")], PS)
    assert e.value.invariant == "INV-05"


def test_inv05_deterministic_critical_cannot_be_downgraded():
    with pytest.raises(InvariantViolationError) as e:
        enforce_pre_commit("c", [], TURN, [vrec(severity="MEDIUM", base_severity="CRITICAL", evidence="x")], PS)
    assert e.value.invariant == "INV-05"


def test_inv05_low_confidence_does_not_weaken_deterministic_critical(ingest):
    from voiceguard.risk.scoring import assess
    low = vrec(policy_id="PRIV-001", category="PRIVACY", severity="CRITICAL", base_severity="CRITICAL", confidence=0.05)
    assert assess([low], PS).level == "CRITICAL"


def test_inv05_database_audit_detects_semantic_critical(ingest, factory):
    ingest.ingest_call(CRIT)
    with session_scope(factory) as s:
        s.execute(update(Violation).values(method="SEMANTIC_SIMILARITY"))
    assert "INV-05" in failing(factory)


# ------------------------------------------------------------------ INV-06 policy version traceability
def test_inv06_wrong_version_cannot_be_committed():
    with pytest.raises(InvariantViolationError) as e:
        enforce_pre_commit("c", [], TURN, [vrec(policy_version="9.9.9+r9", evidence="x")], PS)
    assert e.value.invariant == "INV-06"


def test_inv06_every_version_resolves_to_snapshot(client):
    client.post("/v1/calls", json=make_call("v1", [("agent", "You are an idiot."), ("customer", "a"), ("agent", "b"), ("customer", "c")]))
    client.put("/v1/policies/FIN-001", json={"enabled": False})
    client.post("/v1/calls", json=make_call("v2", [("agent", "You are an idiot."), ("customer", "a"), ("agent", "b"), ("customer", "c")]))
    versions = {v["version"] for v in client.get("/v1/policies/versions").json()}
    seen = {client.get(f"/v1/calls/{c}").json()["policy_version"] for c in ("v1", "v2")}
    assert len(seen) == 2 and seen <= versions
    assert client.get("/v1/invariants").json()["all_passed"]


def test_inv06_database_audit_detects_unknown_version(ingest, factory):
    ingest.ingest_call(CRIT)
    with session_scope(factory) as s:
        s.execute(update(Violation).values(policy_version="0.0.0+r0"))
    assert "INV-06" in failing(factory)


# ------------------------------------------------------------------ INV-07 failures observable
def _boom(*a, **k):
    raise RuntimeError("simulated detector crash")


def test_inv07_processing_failure_is_observable_and_retryable(ingest, factory, monkeypatch):
    monkeypatch.setattr("voiceguard.services.ingest.analyze_raw", _boom)
    r = ingest.ingest_call(make_call("f1"))
    assert r.status == "FAILED"
    with session_scope(factory) as s:
        c = s.get(Call, "f1")
        assert c.status == "FAILED" and "simulated" in c.error
        assert s.query(AuditLog).filter_by(action="CALL_FAILED", entity_id="f1").count() == 1
        assert s.query(FailedEvent).filter_by(kind="PROCESSING", call_id="f1").count() == 1
        assert s.query(Alert).filter_by(alert_type="PROCESSING_FAILURE", call_id="f1").count() == 1
        assert s.query(Violation).count() == 0
    assert not failing(factory)
    monkeypatch.undo()
    assert ingest.retry_failed("f1").status == "ACCEPTED"
    with session_scope(factory) as s:
        assert s.get(Call, "f1").status == "COMPLETED"
    assert not failing(factory)


def test_inv07_one_failing_call_does_not_affect_batch_neighbours(ingest, factory, monkeypatch):
    from voiceguard.services import ingest as mod
    real = mod.analyze_raw
    monkeypatch.setattr(mod, "analyze_raw", lambda cid, t, e, p: _boom() if cid == "bad" else real(cid, t, e, p))
    res = ingest.ingest_batch([make_call("g1"), make_call("bad"), make_call("g2")], workers=1)
    assert [r.status for r in res] == ["ACCEPTED", "FAILED", "ACCEPTED"]
    assert not failing(factory)


def test_inv07_streaming_failure_observable(ingest, factory, monkeypatch):
    ts0 = (datetime.now(timezone.utc) - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    ingest.ingest_event({"event_id": "a", "call_id": "sf", "agent_id": "x", "seq": 0, "speaker": "agent", "text": "hello", "timestamp": ts0})
    monkeypatch.setattr("voiceguard.services.ingest.analyze", _boom)
    assert ingest.finalize_call("sf").status == "FAILED"
    assert not failing(factory)


def test_inv07_database_audit_detects_unobservable_failure(ingest, factory):
    ingest.ingest_call(make_call("u1"))
    with session_scope(factory) as s:
        s.execute(update(Call).values(status="FAILED"))
    assert "INV-07" in failing(factory)


# ------------------------------------------------------------------ INV-08 risk bounds
@pytest.mark.parametrize("score,level", [(-1.0, "LOW"), (100.1, "CRITICAL"), (float("nan"), "LOW"), (80.0, "LOW"), (10.0, "CRITICAL")])
def test_inv08_impossible_risk_cannot_be_committed(score, level):
    with pytest.raises(InvariantViolationError) as e:
        check_risk(RiskAssessment(score, level, [], []), [], PS)
    assert e.value.invariant == "INV-08"


def test_inv08_all_stored_scores_in_bounds_and_levels_consistent(seeded_client):
    items = seeded_client.get("/v1/calls", params={"size": 500, "status": "COMPLETED"}).json()["items"]
    assert items
    thr = PS.risk["thresholds"]
    for c in items:
        assert 0 <= c["risk_score"] <= 100
        exp = "CRITICAL" if c["risk_score"] >= thr["CRITICAL"] else "HIGH" if c["risk_score"] >= thr["HIGH"] else "MEDIUM" if c["risk_score"] >= thr["MEDIUM"] else "LOW"
        assert c["risk_level"] == exp


def test_inv08_database_audit_detects_out_of_bounds(ingest, factory):
    ingest.ingest_call(make_call("r1"))
    with session_scope(factory) as s:
        s.execute(update(Call).values(risk_score=140.0))
    assert "INV-08" in failing(factory)


# ------------------------------------------------------------------ INV-09 audit completeness
def test_inv09_completed_call_has_exactly_one_audit_record(ingest, factory):
    ingest.ingest_call(make_call("a1")); ingest.ingest_call(make_call("a2"))
    with session_scope(factory) as s:
        assert s.query(AuditLog).filter_by(action="CALL_PROCESSED").count() == 2
    assert not failing(factory)


def test_inv09_missing_audit_detected(ingest, factory):
    ingest.ingest_call(make_call("a1"))
    with session_scope(factory) as s:
        s.execute(delete(AuditLog).where(AuditLog.action == "CALL_PROCESSED"))
    assert "INV-09" in failing(factory)


def test_invariants_endpoint_reports_failure(client, factory):
    client.post("/v1/calls", json=CRIT)
    with session_scope(factory) as s:
        s.execute(delete(AuditLog))
    r = client.get("/v1/invariants").json()
    assert not r["all_passed"] and any(x["id"] == "INV-09" and not x["passed"] for x in r["results"])
