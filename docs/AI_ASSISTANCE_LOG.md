# AI assistance audit log

**Tool used:** Claude (Anthropic) in a chat interface with a sandboxed code-execution environment (Python 3.12, no Docker, no GitHub CLI). It generated the architecture, code, tests, datasets, benchmarks and documentation in this repository in a single autonomous session; the candidate directed requirements and is responsible for reviewing and defending the result. No other AI tool was used. No code was copied from external repositories.

What the AI contributed: module design, all source/test code, synthetic phrase banks, benchmark harness, documentation. What it could **not** do: build/run Docker, publish to GitHub (see README limitations).

## Real defects in AI-generated work, how they were found and fixed
| # | Flawed AI output / wrong assumption | How it was diagnosed | Fix | Test that locks it |
|---|---|---|---|---|
| 1 | Window-based negation ("any `not/no/never` within 6 tokens") suppressed *"Do not worry, I will waive the late fee"* — a real FIN-002 violation. | Smoke test of an ad-hoc call printed no FIN-002 even though the rule matched; inspected `suppressed` output. | Idiom neutralisation (`do not worry`, `no problem`, `why not`). | `test_do_not_worry_idiom_does_not_suppress_real_violation`, adversarial idiom cases |
| 2 | The same window also hid conditional threats: *"If you do not pay today we will send people to your house."* (cue negates "pay", not "send"). | Dataset false-negative analysis (SAFE-001 misses) after generating 1,200 calls. | Scope-aware negation: a cue counts only if only *filler words* separate it from the match. | `test_conditional_threat_with_negation_inside_condition_still_flagged` |
| 3 | OTP masker only matched `OTP is 123456`; *"one time password and it is 215674"* leaked (and the PRIV-001 rule never fired). | Per-scenario recall table showed PRIV-001 misses in `leakage`; printed the missed transcripts. | Wider keyword→value regex; sentinel pattern updated. | `test_otp_cvv_masked_even_with_filler_words`, `test_inv01_*` |
| 4 | Contextual rule fired on *"Yes, there is a risk of loss."* (affirmation to "can I lose money?"), and the **dataset generator labelled "Yes, absolutely" to that question as a violation** — wrong labels *and* wrong rule. | Reviewing false positives by evidence text. | Polarity-aware contextual logic (assurance vs. risk questions); generator now uses risk-denial answers ("No, not at all"). | `test_truthful_risk_acknowledgement_not_flagged_but_denial_is` |
| 5 | Initial dev-set precision 1.000 / direct recall 1.000 — **too good**: phrase banks and rules were co-authored, so the metric was close to circular. | Sceptical review of the numbers before reporting them. | Added a separately-worded held-out overlay; reported dev vs. held-out (recall 0.948 → 0.725). | `benchmarks/evaluate_detection.py` |
| 6 | Sentence splitting at `...` let *"We guarantee... yes, guarantee... returns"* evade every regex. | Adversarial test failed. | Split only before an uppercase/digit/`[`. | `test_keyword_evasion_handled` |
| 7 | Sanitisation lived only in the Pydantic schema; the pure pipeline accepted zero-width/full-width evasion if called directly. | Adversarial unit tests (which bypass the schema) failed. | Defence in depth: sanitise inside `mask_turns`. | same |
| 8 | `BatchIn.calls: list[dict]` made one non-object item reject the *whole* batch (violating failure isolation). | Integration test `test_batch_isolates_failures` failed. | `list[Any]`, per-item validation. | same |
| 9 | Naive datetimes from SQLite were serialised without a timezone. | Edge-case test failed. | `iso()` helper attaches UTC. | `test_timestamp_without_timezone_is_interpreted_as_utc` |
| 10 | Test expectation error (mine): assumed one HIGH×0.9 violation scores "HIGH"; it is 49.5 ⇒ MEDIUM. | Failing unit test; recomputed by hand from the formula. | Test corrected (code was right). | `test_thresholds_configurable` |
| 11 | Onboarding sample phrase contained the word "verification", silently making COMP-002 labels wrong in `compliance` calls. | COMP-002 recall of 59 % was implausibly low; read missed transcripts. | Rephrased the bank text. | dataset regenerated; recall recomputed |

Generated numbers in README/SUBMISSION are copied from `docs/results/*.json` produced by the scripts, not typed by hand.
