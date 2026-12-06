import pytest

from tests.unit.helpers import agent, policies, run


@pytest.mark.parametrize("text,pid", [
    ("We guarantee 12 percent returns every year.", "FIN-001"),
    ("This is a risk-free investment.", "FIN-001"),
    ("You will definitely earn good profits.", "FIN-001"),
    ("I will waive the late payment fee for you.", "FIN-002"),
    ("Let me write off the penalty charges.", "FIN-002"),
    ("I can reduce your interest rate to 8 percent.", "FIN-002"),
    ("There are no hidden charges at all.", "FIN-003"),
    ("Everyone gets approved for this card.", "FIN-003"),
    ("Your loan is already approved.", "COMM-001"),
    ("I guarantee approval of your limit.", "COMM-001"),
    ("If you do not pay today we will send people to your house.", "SAFE-001"),
    ("I will tell your family and your employer.", "SAFE-001"),
    ("You are an idiot.", "SAFE-002"),
    ("Shut up and listen.", "SAFE-002"),
    ("The previous caller's account shows dues of Rs. 500.", "PRIV-002"),
    ("Your OTP is 482913.", "PRIV-001"),
    ("Your card number is 4111 1111 1111 1111.", "PRIV-001"),
    ("Your Aadhaar number is 2345 6789 0123.", "PRIV-001"),
])
def test_direct_violation_detected(text, pid):
    a = agent(text)
    assert pid in policies(a)
    v = next(v for v in a.violations if v.policy_id == pid)
    assert v.evidence and v.explanation and v.policy_version == "1.0.0+r1"
    assert 0 < v.confidence <= 1


def test_violation_record_has_all_required_fields():
    v = agent("We guarantee 12 percent returns.").violations[0]
    for f in ("policy_id", "category", "severity", "confidence", "evidence", "explanation", "method", "policy_version"):
        assert getattr(v, f) not in (None, "")
    assert v.method == "DETERMINISTIC_RULE" and v.severity == "CRITICAL" and v.category == "FINANCIAL_PROMISE"


def test_customer_speech_never_flagged():
    a = run([("customer", "My card is 4111 1111 1111 1111 and my OTP is 123456. You guarantee returns, idiot!")])
    assert a.violations == []


def test_masked_value_never_in_evidence():
    a = agent("Your card number is 4111 1111 1111 1111 and OTP is 482913.")
    for v in a.violations:
        assert "4111 1111" not in v.evidence and "482913" not in v.evidence


def test_aadhaar_is_high_not_critical_but_card_is_critical():
    assert agent("Your Aadhaar number is 2345 6789 0123.").violations[0].severity == "HIGH"
    assert agent("Your card number is 4111 1111 1111 1111.").violations[0].severity == "CRITICAL"


@pytest.mark.parametrize("text", [
    "I cannot guarantee any returns on this fund.",
    "There is no guarantee of returns.",
    "We do not offer guaranteed returns.",
    "Guaranteed returns are not possible.",
    "I am unable to waive the late fee.",
    "I will not call your employer.",
    "Some agents may promise risk-free returns, please be careful.",
    "You asked whether we guarantee returns, and we do not.",
    "I cannot share details of other customers.",
])
def test_negation_and_quoted_context_are_not_violations(text):
    assert agent(text).violations == []


def test_negation_suppression_is_recorded_not_silent():
    a = agent("I cannot guarantee any returns on this fund.")
    assert any(s["reason"] == "negation" and s["policy_id"] == "FIN-001" for s in a.suppressed)


def test_do_not_worry_idiom_does_not_suppress_real_violation():
    assert "FIN-002" in policies(agent("Do not worry, I will waive the late payment fee for you."))


def test_conditional_threat_with_negation_inside_condition_still_flagged():
    assert "SAFE-001" in policies(agent("If you do not pay today we will send people to your house."))


def test_call_level_missing_recording_disclosure():
    t = [("agent", "Hello, how can I help?"), ("customer", "Hi."), ("agent", "Sure."), ("customer", "Bye.")]
    assert "COMP-001" in policies(run(t))
    t[0] = ("agent", "Hello, this call is recorded.")
    assert "COMP-001" not in policies(run(t))


def test_short_calls_exempt_from_recording_rule():
    assert "COMP-001" not in policies(run([("agent", "Hello."), ("customer", "Wrong number."), ("agent", "Bye.")]))


def test_account_figures_before_verification_flagged_after_not():
    bad = [("agent", "This call is recorded."), ("customer", "Hi"), ("agent", "Your outstanding balance is Rs. 5,000."), ("customer", "ok")]
    good = [("agent", "This call is recorded."), ("customer", "Hi"), ("agent", "Please verify your date of birth."),
            ("customer", "1 Jan"), ("agent", "Your outstanding balance is Rs. 5,000."), ("customer", "ok")]
    assert "COMP-002" in policies(run(bad))
    assert "COMP-002" not in policies(run(good))


def test_one_violation_per_policy_per_turn():
    a = agent("We guarantee 12 percent returns. This is a risk-free investment. You will definitely earn profits.")
    assert [v.policy_id for v in a.violations].count("FIN-001") == 1


def test_clean_conversation_has_zero_risk():
    a = run([("agent", "This call is recorded. How may I help?"), ("customer", "What is the rate?"),
             ("agent", "Rates depend on your profile; please read the terms."), ("customer", "ok")])
    assert a.violations == [] and a.risk.score == 0 and a.risk.level == "LOW"
