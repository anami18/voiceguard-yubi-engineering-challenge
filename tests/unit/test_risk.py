import copy

import pytest

from tests.unit.helpers import PS, agent
from voiceguard.core.config import get_settings
from voiceguard.detection.policy import build_policy_set, load_raw
from voiceguard.models.types import ViolationRecord
from voiceguard.risk.scoring import assess, level_for


def vr(pid="FIN-002", sev="HIGH", conf=0.9, turn=0, method="DETERMINISTIC_RULE", cat="FINANCIAL_PROMISE", review=False):
    return ViolationRecord(pid, cat, sev, sev, conf, "ev", "ex", method, turn, f"e{turn}", "r", review, "1.0.0+r1")


def test_no_violations_zero():
    r = assess([], PS)
    assert r.score == 0 and r.level == "LOW" and r.explanation


@pytest.mark.parametrize("sev", ["LOW", "MEDIUM", "HIGH", "CRITICAL"])
def test_bounds_for_any_single_violation(sev):
    r = assess([vr(sev=sev, conf=1.0)], PS)
    assert 0 <= r.score <= 100


def test_score_monotonic_in_severity_and_confidence():
    s = [assess([vr(sev=x)], PS).score for x in ("LOW", "MEDIUM", "HIGH", "CRITICAL")]
    assert s == sorted(s) and len(set(s)) == 4
    assert assess([vr(conf=0.5)], PS).score < assess([vr(conf=0.95)], PS).score


def test_more_distinct_policies_increase_risk():
    one = assess([vr("FIN-002")], PS).score
    two = assess([vr("FIN-002"), vr("COMM-001", cat="PROHIBITED_COMMITMENT", turn=1)], PS).score
    assert two > one


def test_repeats_of_same_policy_have_diminishing_returns():
    one = assess([vr(turn=0)], PS).score
    five = assess([vr(turn=i) for i in range(5)], PS).score
    assert one < five < 100
    assert five - one < 40


def test_duplicate_violation_not_double_counted():
    a = assess([vr(turn=0), vr(turn=0)], PS).score
    assert a == assess([vr(turn=0)], PS).score


def test_critical_floor_cannot_be_diluted():
    r = assess([vr("PRIV-001", "CRITICAL", 0.6, cat="PRIVACY")], PS)
    assert r.level == "CRITICAL" and r.score >= 75
    raw = load_raw(get_settings().policy_file)
    raw["risk"]["severity_weights"]["CRITICAL"] = 0.2           # even with a tiny weight the floor applies
    ps = build_policy_set(raw, {}, 1)
    r2 = assess([vr("PRIV-001", "CRITICAL", 0.6, cat="PRIVACY")], ps)
    assert r2.level == "CRITICAL" and any("floor" in l.lower() for l in r2.explanation)


def test_semantic_critical_has_no_floor_and_review_halves_weight():
    base = assess([vr(sev="HIGH", method="SEMANTIC_SIMILARITY")], PS).score
    rev = assess([vr(sev="HIGH", method="SEMANTIC_SIMILARITY", review=True)], PS).score
    assert rev < base


def test_thresholds_configurable():
    raw = load_raw(get_settings().policy_file)
    raw["risk"]["thresholds"] = {"MEDIUM": 10, "HIGH": 20, "CRITICAL": 30}
    ps = build_policy_set(raw, {}, 1)
    assert assess([vr()], ps).level == "CRITICAL" and assess([vr()], PS).level == "MEDIUM"
    assert level_for(5, ps.risk["thresholds"]).value == "LOW"


def test_invalid_thresholds_rejected():
    from voiceguard.core.errors import PolicyConfigError
    raw = load_raw(get_settings().policy_file)
    raw["risk"]["thresholds"] = {"MEDIUM": 60, "HIGH": 50, "CRITICAL": 75}
    with pytest.raises(PolicyConfigError):
        build_policy_set(raw, {}, 1)


def test_explanation_lists_every_policy_and_final_level():
    r = assess([vr("FIN-002"), vr("SAFE-002", cat="SAFETY", turn=1)], PS)
    text = " ".join(r.explanation)
    assert "FIN-002" in text and "SAFE-002" in text and r.level in text


def test_pipeline_end_to_end_levels():
    assert agent("Your OTP is 482913.").risk.level == "CRITICAL"
    assert agent("Everyone gets approved for this card.").risk.level in ("HIGH", "MEDIUM")
