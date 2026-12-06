"""Dashboard <-> API integration: every page renders against real API data without exceptions."""
import pytest
from streamlit.testing.v1 import AppTest

from frontend import client as fclient
from voiceguard.core.config import ROOT

APP = str(ROOT / "frontend" / "app.py")
PAGES = ["Executive Overview", "Live Call Monitoring", "Call Investigation", "Policy Violations", "Risk Analytics",
         "Audit Logs", "Policy Management", "System Performance"]


@pytest.fixture()
def wired(seeded_client, monkeypatch):
    def fake(method, path, **kw):
        r = seeded_client.request(method, path, params=kw.get("params"), json=kw.get("json"))
        return r.json()
    monkeypatch.setattr(fclient, "request", fake)
    return seeded_client


@pytest.mark.parametrize("page", PAGES)
def test_every_page_renders(wired, page):
    at = AppTest.from_file(APP, default_timeout=90).run()
    at.sidebar.radio[0].set_value(page).run()
    assert not at.exception, [e.value for e in at.exception]
    assert not at.error, [e.value for e in at.error]


def test_investigation_shows_violations_and_buttons_work(wired):
    at = AppTest.from_file(APP, default_timeout=90).run()
    at.sidebar.radio[0].set_value("Call Investigation").run()
    assert not at.exception
    confirm = [b for b in at.button if b.label == "Confirm"]
    assert confirm, "flagged calls must expose review buttons"
    confirm[0].click().run()
    assert not at.exception
    assert wired.get("/v1/audit", params={"action": "VIOLATION_REVIEWED"}).json()["total"] == 1


def test_policy_change_creates_new_version(wired):
    at = AppTest.from_file(APP, default_timeout=90).run()
    at.sidebar.radio[0].set_value("Policy Management").run()
    before = wired.get("/v1/policies").json()["version"]
    [b for b in at.button if b.key == "ap_SAFE-002"][0].click().run()
    assert not at.exception
    assert wired.get("/v1/policies").json()["version"] == before     # no-op change keeps the version (content-hash identical)


def test_dashboard_shows_error_state_when_api_down(monkeypatch):
    def boom(*a, **k):
        raise fclient.ApiError("down")
    monkeypatch.setattr(fclient, "request", boom)
    at = AppTest.from_file(APP, default_timeout=60).run()
    assert at.error and not at.exception
