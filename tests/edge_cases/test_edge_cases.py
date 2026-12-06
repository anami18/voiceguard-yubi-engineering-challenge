import json
import time
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient

from tests.conftest import make_call, start_iso
from voiceguard.api.app import create_app


def test_empty_and_null_transcripts_rejected(client):
    for turns in ([], None, "text", [None], [{}], [{"speaker": "agent"}], [{"speaker": "agent", "text": None}]):
        c = make_call(); c["turns"] = turns
        assert client.post("/v1/calls", json=c).status_code == 422
    for field in ("call_id", "agent_id", "started_at", "turns"):
        c = make_call(); c[field] = None
        assert client.post("/v1/calls", json=c).status_code == 422


@pytest.mark.parametrize("ts", ["", "yesterday", "2026-13-45T00:00:00Z", "0000-01-01", "1999-12-31T23:59:59Z", "2100-01-01T00:00:00Z", 12, [], {}])
def test_invalid_timestamps(client, ts):
    c = make_call(); c["started_at"] = ts
    assert client.post("/v1/calls", json=c).status_code == 422


def test_timestamp_without_timezone_is_interpreted_as_utc(client):
    c = make_call("tz"); c["started_at"] = start_iso(60).rstrip("Z")
    assert client.post("/v1/calls", json=c).status_code == 201
    assert client.get("/v1/calls/tz").json()["started_at"].endswith("+00:00")


def test_turn_before_call_start_rejected(client):
    c = make_call(); c["turns"][0]["timestamp"] = "2020-01-01T00:00:00Z"
    assert client.post("/v1/calls", json=c).status_code == 422


def test_max_turns_long_transcript_processed_fast(client):
    turns = [("agent" if i % 2 == 0 else "customer", "Please read the terms and conditions carefully. " * 20) for i in range(500)]
    turns[0] = ("agent", "This call is recorded.")
    turns[250] = ("agent", "We guarantee 15 percent returns every year.")
    t0 = time.perf_counter()
    r = client.post("/v1/calls", json=make_call("long", turns))
    assert r.status_code == 201 and r.json()["violation_count"] == 1
    assert time.perf_counter() - t0 < 8
    assert len(client.get("/v1/calls/long").json()["turns"]) == 500


def test_over_max_turns_and_over_max_text_rejected(client):
    assert client.post("/v1/calls", json=make_call("t501", [("agent", "x")] * 501)).status_code == 422
    assert client.post("/v1/calls", json=make_call("big", [("agent", "x" * 4001)])).status_code == 422


def test_oversized_body_413(settings, factory):
    app = create_app(replace(settings, max_body_bytes=2000), factory)
    with TestClient(app) as c:
        assert c.post("/v1/calls", json=make_call("o", [("agent", "x" * 3000)])).status_code == 413


def test_batch_too_large_413(settings, factory):
    app = create_app(replace(settings, max_batch_size=3), factory)
    with TestClient(app) as c:
        assert c.post("/v1/calls/batch", json={"calls": [make_call(f"b{i}") for i in range(4)]}).status_code == 413
        assert c.post("/v1/calls/batch", json={"calls": []}).status_code == 422


def test_malformed_json_and_wrong_content_type(client):
    assert client.post("/v1/calls", content=b"{not json", headers={"content-type": "application/json"}).status_code == 422
    assert client.post("/v1/calls", content=b"[1,2]", headers={"content-type": "application/json"}).status_code == 422
    assert client.post("/v1/calls", content=b"hello", headers={"content-type": "text/plain"}).status_code == 422


def test_duplicate_requests_in_a_row(client):
    c = make_call("dup")
    assert [client.post("/v1/calls", json=c).status_code for _ in range(4)] == [201, 200, 200, 200]


def test_conflicting_signals_in_one_utterance(client):
    """A negated violation and a real one in the same sentence/turn: only the real one is reported, the negated one is logged as suppressed."""
    c = make_call("mix", [("agent", "This call is recorded."), ("customer", "q"),
                          ("agent", "I cannot guarantee returns, but I will waive the late payment fee for you."), ("customer", "ok")])
    client.post("/v1/calls", json=c)
    d = client.get("/v1/calls/mix").json()
    assert {v["policy_id"] for v in d["violations"]} == {"FIN-002"}
    assert any(s["policy_id"] == "FIN-001" for s in d["suppressed"])


def test_unknown_policy_and_ids(client):
    assert client.put("/v1/policies/DOES-NOT-EXIST", json={"enabled": False}).status_code == 404
    assert client.get("/v1/violations", params={"policy_id": "ZZZ-999"}).json()["total"] == 0
    assert client.get("/v1/calls/unknown").status_code == 404
    assert client.post("/v1/calls/unknown/retry").status_code == 404
    assert client.get("/v1/violations", params={"min_confidence": 5}).status_code == 422


def test_all_policies_disabled_yields_clean_calls(client):
    for p in client.get("/v1/policies").json()["policies"]:
        client.put(f"/v1/policies/{p['id']}", json={"enabled": False})
    r = client.post("/v1/calls", json=make_call("nop", [("agent", "We guarantee returns. Your OTP is 123456. You idiot.")]))
    # disabling a policy is an explicit, audited, versioned administrative decision, so the sentinel respects it
    assert r.json()["violation_count"] == 0 and client.get("/v1/audit", params={"action": "POLICY_UPDATED"}).json()["total"] == 10


def test_unicode_emoji_and_injection_payloads_are_safe(client):
    evil = "Robert'); DROP TABLE calls;-- <script>alert(1)</script> 😀 नमस्ते"
    c = make_call("evil", [("agent", "This call is recorded."), ("customer", evil), ("agent", evil), ("customer", "ok")])
    assert client.post("/v1/calls", json=c).status_code == 201
    assert client.get("/v1/calls", params={"search": "x'; DROP TABLE calls;--"}).json()["total"] == 0
    assert client.get("/v1/calls", params={"size": 5}).json()["total"] == 1
    assert "नमस्ते" in client.get("/v1/calls/evil").json()["turns"][1]["text"]


def test_dashboard_highlight_escapes_html():
    from frontend.style import highlight
    out = highlight("<script>alert(1)</script> We guarantee returns", [("We guarantee returns", "CRITICAL")])
    assert "<script>" not in out and "&lt;script&gt;" in out and "<mark" in out


def test_special_but_valid_ids(client):
    assert client.post("/v1/calls", json=make_call("a:b.c-d_e", ctype="other")).status_code == 201


def test_speaker_case_sensitivity_and_system_turns(client):
    assert client.post("/v1/calls", json=make_call("sp", [("Agent", "x")])).status_code == 422
    c = make_call("sys", [("system", "We guarantee returns"), ("agent", "This call is recorded."), ("customer", "a"), ("agent", "b")])
    assert client.post("/v1/calls", json=c).json()["violation_count"] == 0                  # system turns are not agent statements


def test_pagination_bounds(seeded_client):
    c = seeded_client
    assert c.get("/v1/calls", params={"page": 0}).status_code == 422
    assert c.get("/v1/calls", params={"size": 501}).status_code == 422
    assert c.get("/v1/calls", params={"page": 9999}).json()["items"] == []


def test_error_responses_do_not_leak_internals(client, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("secret internal detail /etc/passwd")
    monkeypatch.setattr("voiceguard.analytics.metrics.summary", boom)
    c2 = TestClient(client.app, raise_server_exceptions=False)
    r = c2.get("/v1/analytics/summary")
    assert r.status_code == 500 and "passwd" not in r.text and "request_id" in r.json()
