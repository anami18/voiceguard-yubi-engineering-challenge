import threading

from tests.conftest import make_call, start_iso

BAD = make_call("viol-1", [("agent", "This call is recorded."), ("customer", "hi"), ("agent", "We guarantee 12 percent returns."), ("customer", "ok")])


def test_health_and_ready(client):
    assert client.get("/health").json()["status"] == "ok"
    r = client.get("/ready").json()
    assert r["status"] == "ready" and r["policy_version"].startswith("1.0.0+r")


def test_ingest_clean_call_201(client):
    r = client.post("/v1/calls", json=make_call())
    assert r.status_code == 201 and r.json()["risk_level"] == "LOW" and r.json()["call_status"] == "COMPLETED"


def test_ingest_violating_call_flagged_and_alerted(client):
    r = client.post("/v1/calls", json=BAD)
    assert r.json()["risk_level"] == "CRITICAL" and r.json()["violation_count"] == 1
    alerts = client.get("/v1/alerts", params={"call_id": "viol-1"}).json()["items"]
    assert alerts and alerts[0]["alert_type"] == "CRITICAL_VIOLATION" and alerts[0]["status"] == "OPEN"
    d = client.get("/v1/calls/viol-1").json()
    assert d["violations"][0]["policy_id"] == "FIN-001" and d["risk_explanation"] and d["policy_version"]


def test_idempotent_resubmission_returns_200_and_creates_nothing(client):
    client.post("/v1/calls", json=BAD)
    n_v = client.get("/v1/violations").json()["total"]
    n_a = client.get("/v1/audit", params={"action": "CALL_PROCESSED"}).json()["total"]
    for _ in range(3):
        r = client.post("/v1/calls", json=BAD)
        assert r.status_code == 200 and r.json()["status"] == "DUPLICATE"
    assert client.get("/v1/violations").json()["total"] == n_v
    assert client.get("/v1/audit", params={"action": "CALL_PROCESSED"}).json()["total"] == n_a
    assert client.get("/v1/calls/viol-1").json()["duplicate_count"] == 3


def test_same_call_id_different_content_conflicts(client):
    client.post("/v1/calls", json=BAD)
    other = make_call("viol-1", [("agent", "Different text entirely.")])
    r = client.post("/v1/calls", json=other)
    assert r.status_code == 409 and r.json()["status"] == "CONFLICT"
    assert client.get("/v1/calls/viol-1").json()["violation_count"] == 1          # original untouched
    assert client.get("/v1/failed-events", params={"kind": "CONFLICT"}).json()["total"] == 1


def test_malformed_rejected_422_and_observable(client):
    r = client.post("/v1/calls", json={"call_id": "x"})
    assert r.status_code == 422 and r.json()["errors"]
    assert client.get("/v1/failed-events", params={"kind": "VALIDATION"}).json()["total"] == 1
    assert client.get("/v1/calls/x").status_code == 404


def test_batch_isolates_failures(client):
    good, dup, bad = make_call("b-1"), make_call("b-1"), {"call_id": "b-2"}
    r = client.post("/v1/calls/batch", json={"calls": [good, dup, bad, make_call("b-3"), "not-an-object", 5]}).json()
    assert r["counts"] == {"ACCEPTED": 2, "DUPLICATE": 1, "REJECTED": 3}
    assert [x["status"] for x in r["results"]] == ["ACCEPTED", "DUPLICATE", "REJECTED", "ACCEPTED", "REJECTED", "REJECTED"]


def test_batch_conflict_within_batch(client):
    r = client.post("/v1/calls/batch", json={"calls": [make_call("z"), make_call("z", [("agent", "other")])]}).json()
    assert r["counts"] == {"ACCEPTED": 1, "CONFLICT": 1}


def test_batch_parallel_path_matches_serial(settings, factory, policies):
    from voiceguard.services.ingest import IngestService
    svc = IngestService(settings, factory, policies)
    calls = [make_call(f"p-{i}", [("agent", "This call is recorded."), ("customer", "x"), ("agent", "We guarantee 10 percent returns." if i % 2 else "Fine."), ("customer", "y")]) for i in range(120)]
    res = svc.ingest_batch(calls, workers=2)
    assert len(res) == 120 and sum(r.status == "ACCEPTED" for r in res) == 120
    assert sum(r.risk_level == "CRITICAL" for r in res) == 60


def test_streaming_events_flow(client):
    base = {"call_id": "s-1", "agent_id": "a1", "call_type": "sales"}
    ts = start_iso(10)
    evs = [("agent", "This call is recorded. Hello."), ("customer", "Hi"), ("agent", "Please verify your date of birth."), ("customer", "1 Jan"),
           ("agent", "We guarantee 12 percent returns.")]
    for i, (sp, tx) in enumerate(evs):
        r = client.post("/v1/events", json={**base, "event_id": f"ev{i}", "seq": i, "speaker": sp, "text": tx, "timestamp": ts, "final": i == len(evs) - 1})
        assert r.status_code in (202, 201), r.text
    assert r.json()["risk_level"] == "CRITICAL"
    d = client.get("/v1/calls/s-1").json()
    assert d["status"] == "COMPLETED" and len(d["turns"]) == 5 and d["violations"][0]["event_id"] == "s-1/ev4"


def test_streaming_duplicate_event_ignored_and_late_event_rejected(client):
    base = {"call_id": "s-2", "agent_id": "a1", "call_type": "sales", "timestamp": start_iso(5)}
    e0 = {**base, "event_id": "e0", "seq": 0, "speaker": "agent", "text": "Hello, recorded call."}
    assert client.post("/v1/events", json=e0).json()["status"] == "RECEIVED"
    assert client.post("/v1/events", json=e0).json()["status"] == "DUPLICATE"
    assert client.post("/v1/events", json={**e0, "text": "changed"}).status_code == 409       # same id, new content
    assert client.post("/v1/events", json={**e0, "event_id": "e9"}).status_code == 409        # seq collision
    assert client.post("/v1/calls/s-2/finalize").json()["call_status"] == "COMPLETED"
    again = client.post("/v1/calls/s-2/finalize").json()
    assert again["status"] == "DUPLICATE"                                                       # idempotent finalize
    assert client.post("/v1/events", json={**base, "event_id": "late", "seq": 5, "speaker": "agent", "text": "late"}).status_code == 409
    assert client.get("/v1/audit", params={"action": "CALL_PROCESSED", "entity_id": "s-2"}).json()["total"] == 1


def test_finalize_unknown_call_404(client):
    assert client.post("/v1/calls/nope/finalize").status_code == 404


def test_concurrent_identical_submissions_create_exactly_one_record(client):
    results = []
    def go():
        results.append(client.post("/v1/calls", json=BAD).status_code)
    ts = [threading.Thread(target=go) for _ in range(8)]
    [t.start() for t in ts]; [t.join() for t in ts]
    assert results.count(201) == 1 and results.count(200) == 7
    assert client.get("/v1/violations", params={"call_id": "viol-1"}).json()["total"] == 1
    assert client.get("/v1/invariants").json()["all_passed"]


def test_transcript_is_stored_masked_only(client):
    c = make_call("pii-1", [("agent", "This call is recorded."), ("customer", "my card 4111 1111 1111 1111"), ("agent", "Your OTP is 482913."), ("customer", "ok")])
    client.post("/v1/calls", json=c)
    d = client.get("/v1/calls/pii-1").json()
    blob = str(d)
    assert "4111 1111 1111 1111" not in blob and "482913" not in blob and "[CARD:****1111]" in blob
