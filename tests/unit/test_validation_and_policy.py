import copy

import pytest
from pydantic import ValidationError

from tests.conftest import make_call
from voiceguard.core.config import get_settings
from voiceguard.core.errors import PolicyConfigError
from voiceguard.detection.policy import build_policy_set, load_raw
from voiceguard.models.schemas import CallIn, EventIn


def test_valid_call_normalises_timestamps_and_sanitises():
    c = CallIn.model_validate(make_call())
    assert c.started_at.tzinfo is not None
    c2 = make_call(turns=[("agent", "gua\u200brantee\x00")])
    assert CallIn.model_validate(c2).turns[0].text == "guarantee"


@pytest.mark.parametrize("mut", [
    lambda c: c.update(call_id=""), lambda c: c.update(call_id="has space"), lambda c: c.pop("agent_id"),
    lambda c: c.update(turns=[]), lambda c: c.update(turns=None), lambda c: c.update(started_at="not-a-date"),
    lambda c: c.update(started_at="1999-01-01T00:00:00Z"), lambda c: c.update(started_at="2099-01-01T00:00:00Z"),
    lambda c: c["turns"][0].update(speaker="robot"), lambda c: c["turns"][0].update(text="   "),
    lambda c: c["turns"][0].update(text="x" * 4001), lambda c: c.update(extra="nope"),
    lambda c: c.update(call_type="weird"), lambda c: c.update(metadata={str(i): i for i in range(30)}),
    lambda c: c["turns"][0].update(timestamp="2001-01-01T00:00:00Z"),
    lambda c: c.update(turns=[{"speaker": "agent", "text": "a"}] * 501),
])
def test_invalid_calls_rejected(mut):
    c = make_call()
    mut(c)
    with pytest.raises(ValidationError):
        CallIn.model_validate(c)


def test_duplicate_event_ids_within_call_rejected():
    c = make_call()
    c["turns"][0]["event_id"] = c["turns"][1]["event_id"] = "same"
    with pytest.raises(ValidationError):
        CallIn.model_validate(c)


def test_content_hash_stable_and_content_sensitive():
    a, b = CallIn.model_validate(make_call()), CallIn.model_validate(make_call())
    assert a.content_hash() == b.content_hash()
    c = make_call(); c["turns"][0]["text"] = "different"
    assert CallIn.model_validate(c).content_hash() != a.content_hash()


def test_event_schema():
    ok = {"event_id": "e1", "call_id": "c1", "agent_id": "a1", "seq": 0, "speaker": "agent", "text": "hi", "timestamp": "2026-01-01T00:00:00Z"}
    EventIn.model_validate(ok)
    with pytest.raises(ValidationError):
        EventIn.model_validate({**ok, "seq": -1})


RAW = load_raw(get_settings().policy_file)


def test_policy_pack_loads_with_all_categories():
    ps = build_policy_set(RAW, {}, 1)
    assert len(ps.policies) >= 10 and {p.category for p in ps.policies.values()} >= {"PRIVACY", "FINANCIAL_PROMISE", "SAFETY", "COMPLIANCE"}


@pytest.mark.parametrize("mut", [
    lambda r: r["policies"][0].update(severity="EXTREME"),
    lambda r: r["policies"].append(copy.deepcopy(r["policies"][0])),
    lambda r: r["policies"][1]["rules"].append({"id": "x", "type": "regex", "pattern": "([unclosed", "confidence": 0.5}),
    lambda r: r["policies"][1]["rules"].append({"id": "x", "type": "magic", "confidence": 0.5}),
    lambda r: r["policies"][1]["rules"].append({"id": "x", "type": "regex", "pattern": "a", "confidence": 1.5}),
])
def test_invalid_policy_config_rejected(mut):
    raw = copy.deepcopy(RAW)
    mut(raw)
    with pytest.raises(PolicyConfigError):
        build_policy_set(raw, {}, 1)


def test_hash_identifies_content_not_revision_and_overrides_change_it():
    a, b = build_policy_set(RAW, {}, 1), build_policy_set(RAW, {}, 9)
    assert a.content_hash == b.content_hash and a.version != b.version
    c = build_policy_set(RAW, {"FIN-001": {"enabled": False}}, 1)
    assert c.content_hash != a.content_hash and "FIN-001" not in {p.id for p in c.enabled()}


def test_missing_policy_file_raises(tmp_path):
    with pytest.raises(PolicyConfigError):
        load_raw(tmp_path / "nope.yaml")
