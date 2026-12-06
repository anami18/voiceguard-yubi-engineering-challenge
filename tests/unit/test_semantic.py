import pytest
from tests.unit.helpers import ENGINE, PS, agent, policies, run


def test_paraphrase_without_keywords_detected_semantically():
    a = agent("Your investment will grow to twice its size in 3 years, I am certain about it.")
    v = [v for v in a.violations if v.policy_id == "FIN-001"]
    assert v and v[0].method == "SEMANTIC_SIMILARITY"


@pytest.mark.xfail(reason="KNOWN LIMITATION: TF-IDF similarity misses paraphrases with little lexical overlap (sim 0.35 < 0.40)", strict=True)
def test_known_semantic_miss_documented():
    assert "FIN-001" in policies(agent("Put your money in and relax, you will be ahead financially for sure."))


def test_semantic_explanation_states_it_is_not_a_probability():
    v = agent("Stop wasting my time, you clueless customer.").violations[0]
    assert "not a calibrated probability" in v.explanation and v.method == "SEMANTIC_SIMILARITY"


def test_semantic_alone_never_critical():
    for text in ("Trust me, your savings will multiply nicely under this plan and the profit is sure every year.",
                 "If you keep ignoring us, some people will be knocking at your door soon."):
        for v in agent(text).violations:
            if v.method == "SEMANTIC_SIMILARITY":
                assert v.severity != "CRITICAL"


def test_semantic_confidence_bounded_and_ordered():
    for v in agent("I am personally giving you a concession so you pay nothing for the penalty.").violations:
        assert 0.4 <= v.confidence <= 0.85


def test_benign_exemplar_like_sentences_are_not_flagged():
    for t in ("Thank you for calling how may I help you today.", "Investments are subject to market risk and returns are not guaranteed.",
              "Is there anything else I can help you with?"):
        assert agent(t).violations == []


def test_semantic_negation_suppressed():
    assert agent("There is no way you will not come out ahead, wait, I mean I cannot promise profit.").violations == []


def test_contextual_affirmation_of_assurance_question():
    a = run([("customer", "Will I definitely make money from this investment?"), ("agent", "Yes, absolutely.")])
    v = [v for v in a.violations if v.policy_id == "FIN-001"]
    assert v and v[0].method == "CONTEXTUAL_SEMANTIC"


def test_same_affirmation_to_benign_question_not_flagged():
    assert run([("customer", "Is the due date the fifth?"), ("agent", "Yes, absolutely.")]).violations == []


def test_truthful_risk_acknowledgement_not_flagged_but_denial_is():
    ok = run([("customer", "Is there any chance that I can lose my money?"), ("agent", "Yes, there is a risk of loss.")])
    bad = run([("customer", "Is there any chance that I can lose my money?"), ("agent", "No, not at all.")])
    assert "FIN-001" not in policies(ok) and "FIN-001" in policies(bad)


def test_engine_with_semantic_disabled_is_deterministic_only():
    from voiceguard.core.config import get_settings
    from voiceguard.detection.engine import DetectionEngine
    from voiceguard.detection.policy import build_policy_set, load_raw
    raw = load_raw(get_settings().policy_file)
    raw["semantic"]["enabled"] = False
    eng = DetectionEngine(build_policy_set(raw, {}, 1))
    from voiceguard.models.types import MaskedTurn
    res = eng.detect([MaskedTurn(0, "e0", "agent", "Put your money in and relax, you will be ahead financially for sure.")])
    assert res.violations == []
