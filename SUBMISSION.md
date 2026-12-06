# SUBMISSION — Problem 4 – AI Voice Agent Safety & Invariant Verification

**Submission Header:** Problem 4 – AI Voice Agent Safety & Invariant Verification
**Candidate Name:** Anamika Rajawat
**Institution & Roll Identifier:** VIT Bhopal | 23ET10009
**GitHub Repository Link:** https://github.com/anami18/voiceguard-yubi-engineering-challenge
**Target Commit Hash:** 4357cd16ba989b607745b89422b8de1ba5062e49 (all code, tests, benchmarks and docs; this line was added in the next commit)

## 1. Problem Definition
Continuously audit autonomous voice agents (100,000 calls/day) for policy violations and safety breaches. The auditor must itself be trustworthy: find paraphrased violations, never silently drop a critical finding, never double-count, expose its own failures, keep pace with volume.

## 2. Solution Approach with Use Case
1. Agent platform posts a call (single, batch, or streaming events).
2. VoiceGuard validates, masks sensitive data, detects violations, enforces invariants, scores risk — in one transaction.
3. Analysts see ranked CRITICAL calls and alerts; the Investigation page highlights transcript evidence with explanation and risk breakdown.
4. Analyst confirms/dismisses violations and moves alerts through a workflow; admins version policies.

*Trade-offs:* hybrid detection (rules guarantee critical coverage and explainability; semantics add paraphrase recall but never raise CRITICAL alone); TF-IDF prototypes over a transformer (local, reproducible, ~1 ms/call, weaker generalisation); SQLite demo with PostgreSQL-ready schema.

## 3. User Interface Design
Streamlit dashboard, 8 pages: Executive Overview, Live Call Monitoring, Call Investigation (evidence highlighting, review buttons, alert workflow), Policy Violations (multi-filter), Risk Analytics (measured precision/recall/FPR/FNR, calibration), Audit Logs (one-click invariant verification), Policy Management (versioned toggles, sandbox), System Performance. Empty/error states handled; REST-only; every page covered by automated `AppTest`s.

## 4. System Architecture & Technical Approach
Pure analysis core: sanitise → mask → detect → invariant enforcement → risk. Risk per violation `c = w_sev·conf·m_cat` (halved if `needs_review`); repeats within a policy decay by 0.5^k; policies combine by noisy-OR: `score = 100(1−∏(1−p_policy))`; a deterministic CRITICAL floors the call at the CRITICAL threshold. Semantic detector: TF-IDF (1–2-gram) cosine similarity to violation exemplars, accepted only if it beats the nearest benign exemplar; confidence is a heuristic, not a probability. Negation is scope-aware. Process-pool parallel analysis, chunked transactions, partial unique indexes, content-hash idempotency (FastAPI, Pydantic, SQLAlchemy).

## 5. Invariants, Concurrency & Edge Conditions
Nine enforced invariants: critical never ignored (independent sentinel repairs and alerts); no duplicate audit/violation rows (unique indexes + idempotency); every call reaches a final status; every violation has evidence found in the transcript; semantic output can't weaken/raise critical; policy versions traceable (content hash); failures observable (audit + failure record + alert); risk ∈ [0,100] with consistent level; exactly one audit record per completed call. Each is tested for runtime enforcement and for detection of tampered data. Concurrency tests: 8 simultaneous identical submissions → one record; 6 concurrent finalisations → one. Edge/adversarial suites cover empty/null/oversized/malformed input, invalid timestamps, 500-turn calls, duplicates, conflicts, negation, quoting, zero-width/full-width evasion, prompt injection, ReDoS and SQL/HTML payloads; five known evasions are strict `xfail`.
**Result: 227 passed, 5 xfailed, 93% coverage.**

## 6. Empirical Benchmarks & Performance Metrics
Environment: 1 vCPU Xeon 2.30 GHz, 3.9 GB RAM, Python 3.12.3, SQLite WAL; seeded synthetic workload, ≈12.8 turns/call, ≈2% malformed; batches of 500.
- **100,000 calls end-to-end: 226.9 s, 440.7 calls/s**, error rate 0, peak RSS 256 MB, DB 427 MB, all 9 invariants hold afterwards.
- Analysis latency (per call): p50 1.06 ms, p95 1.86 ms, p99 3.35 ms.
- HTTP (uvicorn, 8 clients, load generator on same CPU): 163 req/s, p50 37 ms, p95 106 ms, p99 270 ms.
- Detection vs synthetic labels: dev precision 0.980 / recall 0.948 (FPR 0.0013, FNR 0.052); **held-out wording precision 0.980 / recall 0.725 (FNR 0.275)**.
Caveat: labels are synthetic; the 100k run is a replayed burst, not a production deployment.

## 7. Trade-Off Analysis & Scalability Limits
Negation/quote suppression lowers false positives but is heuristic (always logged). Pre-commit invariant checks are cheap and fail closed. SQLite favours reproducibility over write concurrency.
**At 10×:** (1) SQLite single writer and ≈4 GB/1M calls → PostgreSQL with daily partitions and bulk inserts; (2) GIL-bound ≈1.2 ms/call → queue (Kafka/SQS) plus stateless worker pool (pipeline already pure); (3) full-table invariant and percentile scans → incremental watermark sweeps and rollups; (4) dashboard aggregates → read replica/materialised views.

## 8. AI Assistance Audit Log
Tool: Claude (Anthropic), chat with code-execution sandbox, generated architecture, code, tests, data and docs; correctness was established by running the suite and benchmarks. Full log: `docs/AI_ASSISTANCE_LOG.md`. Real flaws found: (a) naive negation window suppressed *"Do not worry, I will waive the fee"* and conditional threats — found by missed-detection analysis, fixed with idiom handling and filler-only negation scope; (b) OTP masker missed "one time password and it is …" — found via per-scenario recall; (c) contextual rule flagged truthful risk acknowledgements and the generator mislabelled them; (d) suspiciously perfect dev metrics prompted a held-out set (recall 0.725). Each fix is locked by a test.
