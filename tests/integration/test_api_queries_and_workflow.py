import pytest

from tests.conftest import make_call


def test_call_listing_filters_pagination_and_search(seeded_client):
    c = seeded_client
    all_ = c.get("/v1/calls", params={"size": 10}).json()
    assert all_["total"] > 100 and len(all_["items"]) == 10
    p2 = c.get("/v1/calls", params={"size": 10, "page": 2}).json()["items"]
    assert not {x["call_id"] for x in all_["items"]} & {x["call_id"] for x in p2}
    crit = c.get("/v1/calls", params={"risk_level": "CRITICAL", "size": 500}).json()
    assert crit["total"] > 0 and all(x["risk_level"] == "CRITICAL" for x in crit["items"])
    cat = c.get("/v1/calls", params={"category": "PRIVACY", "size": 500}).json()
    assert 0 < cat["total"] <= all_["total"]
    one = crit["items"][0]
    assert c.get("/v1/calls", params={"search": one["call_id"]}).json()["total"] == 1
    assert c.get("/v1/calls", params={"agent_id": one["agent_id"]}).json()["total"] >= 1
    assert c.get("/v1/calls", params={"size": 0}).status_code == 422
    assert c.get("/v1/calls", params={"flagged": False, "size": 500}).json()["items"][0]["violation_count"] == 0


def test_violation_listing_filters(seeded_client):
    c = seeded_client
    v = c.get("/v1/violations", params={"severity": "CRITICAL", "size": 500}).json()
    assert v["total"] > 0 and all(x["severity"] == "CRITICAL" for x in v["items"])
    hi = c.get("/v1/violations", params={"min_confidence": 0.9, "size": 500}).json()["items"]
    assert all(x["confidence"] >= 0.9 for x in hi)
    assert c.get("/v1/violations", params={"policy_id": "NOPE"}).json()["total"] == 0


def test_alert_workflow_and_audit(seeded_client):
    c = seeded_client
    a = c.get("/v1/alerts", params={"status": "OPEN"}).json()["items"][0]
    sev_rank = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    items = c.get("/v1/alerts", params={"size": 200}).json()["items"]
    assert [sev_rank[i["severity"]] for i in items] == sorted((sev_rank[i["severity"]] for i in items), reverse=True)    # prioritised
    r = c.patch(f"/v1/alerts/{a['id']}", json={"status": "INVESTIGATING", "assignee": "alice", "notes": "looking"})
    assert r.status_code == 200 and r.json()["status"] == "INVESTIGATING" and r.json()["assignee"] == "alice"
    assert c.patch(f"/v1/alerts/{a['id']}", json={"status": "ACKNOWLEDGED"}).status_code == 409          # illegal transition
    assert c.patch(f"/v1/alerts/{a['id']}", json={"status": "RESOLVED"}).json()["status"] == "RESOLVED"
    assert c.patch("/v1/alerts/99999", json={"status": "RESOLVED"}).status_code == 404
    audit = c.get("/v1/audit", params={"action": "ALERT_UPDATED", "entity_id": str(a["id"])}).json()
    assert audit["total"] == 2


def test_violation_review_feeds_analytics(seeded_client):
    c = seeded_client
    v = c.get("/v1/violations", params={"size": 2}).json()["items"]
    assert c.post(f"/v1/violations/{v[0]['id']}/review", json={"verdict": "CONFIRMED"}).status_code == 200
    assert c.post(f"/v1/violations/{v[1]['id']}/review", json={"verdict": "FALSE_POSITIVE", "actor": "bob"}).status_code == 200
    assert c.post(f"/v1/violations/{v[1]['id']}/review", json={"verdict": "MAYBE"}).status_code == 422
    q = c.get("/v1/analytics/detection-quality").json()
    assert q["reviewer_feedback"]["confirmed"] == 1 and q["reviewer_feedback"]["false_positive"] == 1
    assert c.post("/v1/violations/999999/review", json={"verdict": "CONFIRMED"}).status_code == 404


def test_analytics_are_consistent_with_records(seeded_client):
    c = seeded_client
    s = c.get("/v1/analytics/summary").json()
    assert s["completed"] == c.get("/v1/calls", params={"status": "COMPLETED"}).json()["total"]
    assert s["passed"] + s["flagged"] == s["completed"]
    assert sum(s["risk_distribution"].values()) == s["completed"]
    assert sum(s["violations_by_category"].values()) == s["violations_total"] == c.get("/v1/violations").json()["total"]
    ts = c.get("/v1/analytics/timeseries").json()
    assert sum(d["calls"] for d in ts) == s["completed"] and sum(d["flagged"] for d in ts) == s["flagged"]
    p = c.get("/v1/analytics/performance").json()
    assert p["analysis_latency_ms"]["count"] == s["completed"] and p["analysis_latency_ms"]["p50"] <= p["analysis_latency_ms"]["p99"]
    q = c.get("/v1/analytics/detection-quality").json()
    o = q["policy_level_overall"]
    assert o["tp"] + o["fn"] > 0 and 0 <= o["precision"] <= 1 and 0 <= o["recall"] <= 1
    assert o["tp"] + o["fp"] + o["fn"] + o["tn"] == q["labelled_calls"] * 10


def test_analytics_never_fabricated_on_empty_db(client):
    assert client.get("/v1/analytics/summary").json()["total_calls"] == 0
    assert client.get("/v1/analytics/detection-quality").json()["available"] is False
    p = client.get("/v1/analytics/performance").json()
    assert p["analysis_latency_ms"]["p50"] is None and p["throughput"]["observed_calls_per_s"] is None


def test_policy_management_versioning_and_effect(client):
    v0 = client.get("/v1/policies").json()["version"]
    bad = make_call("pm-1", [("agent", "This call is recorded."), ("customer", "hi"), ("agent", "You are an idiot."), ("customer", "ok")])
    assert client.post("/v1/calls", json=bad).json()["violation_count"] == 1
    r = client.put("/v1/policies/SAFE-002", json={"enabled": False, "actor": "admin"})
    v1 = r.json()["policy_version"]
    assert v1 != v0
    bad2 = {**bad, "call_id": "pm-2"}
    assert client.post("/v1/calls", json=bad2).json()["violation_count"] == 0        # disabled policy no longer fires
    assert client.get("/v1/calls/pm-1").json()["policy_version"] == v0                  # old call keeps its original version
    assert client.get("/v1/calls/pm-2").json()["policy_version"] == v1
    assert len(client.get("/v1/policies/versions").json()) == 2
    client.put("/v1/policies/SAFE-002", json={"enabled": True})
    assert client.get("/v1/policies").json()["version"] != v1
    assert client.get("/v1/audit", params={"action": "POLICY_UPDATED"}).json()["total"] == 2
    assert client.put("/v1/policies/NOPE-1", json={"enabled": False}).status_code == 404
    assert client.put("/v1/policies/SAFE-002", json={"severity": "EXTREME"}).status_code == 422
    assert client.get("/v1/invariants").json()["all_passed"]


def test_policy_severity_override_changes_risk(client):
    c = make_call("sv-1", [("agent", "This call is recorded."), ("customer", "hi"), ("agent", "I will waive the late payment fee."), ("customer", "ok")])
    base = client.post("/v1/calls", json=c).json()["risk_score"]
    client.put("/v1/policies/FIN-002", json={"severity": "CRITICAL"})
    up = client.post("/v1/calls", json={**c, "call_id": "sv-2"}).json()
    assert up["risk_score"] > base and up["risk_level"] == "CRITICAL"


def test_policy_sandbox_does_not_persist(client):
    r = client.post("/v1/policies/test", json={"text": "Your OTP is 482913 and we guarantee returns."}).json()
    assert {v["policy_id"] for v in r["violations"]} == {"PRIV-001", "FIN-001"} and "482913" not in r["masked_text"]
    assert client.get("/v1/calls").json()["total"] == 0


def test_api_key_enforced_when_configured(settings, factory):
    from dataclasses import replace
    from fastapi.testclient import TestClient
    from voiceguard.api.app import create_app
    app = create_app(replace(settings, api_keys=frozenset({"s3cret"})), factory)
    with TestClient(app) as c:
        assert c.get("/health").status_code == 200
        assert c.get("/v1/calls").status_code == 401
        assert c.post("/v1/calls", json=make_call()).status_code == 401
        assert c.get("/v1/calls", headers={"X-API-Key": "wrong"}).status_code == 401
        assert c.post("/v1/calls", json=make_call(), headers={"X-API-Key": "s3cret"}).status_code == 201
