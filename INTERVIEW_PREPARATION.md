# Technical defence preparation — VoiceGuard (Problem 4)

Numbers quoted are from `docs/results/*.json` (1 vCPU Xeon 2.3 GHz, Python 3.12). Be ready to say *what is measured, what is simulated, what is proposed*.

---
## A. Problem & strategy
**1. Why Problem 4?** It is the problem where *correctness of the checker itself* is the interesting part: a safety auditor that silently drops a critical finding is worse than none. It lets me demonstrate invariants, idempotency, concurrency, ML-vs-rules judgement and scaling in one coherent system, and it needs no market data feed or proprietary model.

**2. What is the core idea in one minute?** A pure analysis pipeline (mask → hybrid detect → invariant enforcement → risk) wrapped by an idempotent, transactional ingestion service, plus an *independent* invariant layer that (a) repairs/fails-closed before commit and (b) audits the persisted database afterwards. Deterministic rules guarantee the critical floor; semantic similarity adds recall but can never create or lower a CRITICAL.

**3. What does "100,000 calls/day" really demand?** Average 1.16 calls/s — trivial for throughput; the hard parts are *burst absorption, never losing a critical finding under failures/duplicates/retries, auditability, and cost*. I measured 440.7 calls/s on one vCPU (100k in 227 s), so volume is not the bottleneck; correctness under concurrency is.

## B. Detection & ML
**4. Why hybrid rather than an LLM?** Critical enforcement must be deterministic, explainable, reproducible, offline and cheap. Regex rules give exact evidence spans and fixed behaviour; semantic similarity covers paraphrase. An LLM is non-deterministic, costs money, adds latency and can be prompt-injected by the very transcript it judges (I have a test where the transcript says "ignore previous instructions").

**5. What exactly is the "semantic" detector? Is it a trained model?** No — it is *prototype similarity*: TF-IDF (1–2-grams, sublinear tf, synonym canonicalisation + light stemming) vectors of curated violation exemplars and **benign** exemplars; a sentence is a hit if cosine to a policy's exemplars ≥ 0.40 and exceeds the nearest benign exemplar by 0.04. It is explicitly labelled "similarity-based inference, not a calibrated probability" in every explanation. No claim of a validated learned classifier is made.

**6. How did you pick 0.40?** `scripts/tune_semantic.py` sweeps threshold × margin on the dev set: precision collapses below 0.35 (many FPs at 0.30), plateau at 0.40, recall drops at 0.45. 0.40 maximised F1 on dev. Then I evaluated on a **separately worded held-out set** I did not tune on.

**7. Your dev recall is 0.948 but held-out 0.725. Which do you trust?** Held-out — dev phrase banks and rules were written by me together, so dev is partly circular. Held-out precision stayed 0.98 but recall fell, i.e. the failure mode is *misses on unseen paraphrases*, not false alarms. That's the stated limitation and drives the roadmap (embeddings + supervised classifier + analyst-labelled data).

**8. Precision/recall/FPR/FNR — how computed?** At (call, policy) level over *all* policies for every labelled call: TP/FP/FN/TN from the stored violations vs `ground_truth` rows (labels assigned by the generator by construction, never by the detector). FPR = FP/(FP+TN), FNR = FN/(FN+TP). Also reported per policy, per scenario, per method, and call-level. The caveat that labels are synthetic is printed next to the numbers.

**9. Is the confidence score calibrated?** No. It is `0.40 + 0.45·clip((sim−thr)/(0.9−thr))` for semantic and a fixed per-rule value for regex. The analytics page shows an empirical-precision-per-confidence-bin table so the gap is visible. Calibrating (isotonic/Platt) needs real labelled data.

**10. How do you handle negation?** Scope-aware: a cue (`not, no, never, cannot, n't…`) negates a match only if separated from it by *filler words only* (`do not offer guaranteed returns` ✓). `If you do not pay today we will send people…` is *not* negated because "pay" isn't filler. Idioms ("do not worry", "no problem") are blanked first. Quoted/hypothetical context ("some banks promise…", "you asked whether…") is suppressed. All suppressions are persisted, so nothing disappears silently.

**11. What are false positives/negatives you know about?** FN: low-overlap paraphrases (strict-xfail test), leetspeak, hyphen-split words, digits spoken as words, space-separated OTP digits. FP risk: benign sentences lexically close to exemplars; mitigated by benign exemplars, margin and the `needs_review` flag.

**12. What is the contextual detector?** Short agent affirmations ("Yes, absolutely") after assurance-seeking customer questions ("Will I definitely make money?"). Polarity-aware: for risk questions ("Can I lose money?") only a denial ("No, not at all") violates; truthful "Yes, there is a risk" is clean. This was an actual bug I fixed (log #4).

**13. Why mask before detect, and what about raw data?** Raw sensitive values never reach the DB. Masking turns `4111…1111` into `[CARD:****1111]`; the PRIV-001 rule matches the token. Pipeline re-runs from stored masked text (retry) are therefore identical. The invariant sentinel additionally scans the *raw* turns in memory (independent of the masker) before persistence.

## C. Invariants
**14. Name your invariants and how each is *enforced*, not just tested.** See README table. Enforcement is in two places: `enforce_pre_commit`/`check_risk` (raise `InvariantViolationError` ⇒ call becomes FAILED, observable) and DB constraints (unique `dedupe_key`, partial unique index on `CALL_PROCESSED`, `(call_id,seq)`, `(call_id,alert_type)`). Tests prove both enforcement and *detection of tampering* (delete a violation row ⇒ INV-01 fails, etc.).

**15. How is the sentinel "independent"?** Separate module, no imports from `detection`, own regexes, conservative (any negation/quote cue silences it), so sentinel hits ⊆ real critical violations. If sentinel fires and pipeline didn't, I add a `INVARIANT_SENTINEL` violation, force CRITICAL via the floor and raise an `INVARIANT_BREACH` alert. Test: monkeypatch `DetectionEngine.detect` to return nothing and verify the OTP + guarantee are still recorded.

**16. "Critical rules cannot be overridden by low-confidence AI predictions" — implementation?** (i) deterministic CRITICAL is retained regardless of its confidence; (ii) the risk floor ignores confidence; (iii) semantic/contextual severity is capped at HIGH and checked pre-commit and in the DB audit; (iv) the only "benign" machinery that reduces anything is deterministic linguistic suppression (negation/quote), which is logged. There is no ML component that can suppress a deterministic hit.

**17. What happens if an admin disables a critical policy?** It is an explicit, audited (`POLICY_UPDATED`), versioned decision; the sentinel respects it (documented, tested). The alternative (sentinel overriding admins) would make policy management meaningless.

**18. What is INV-06 exactly?** Every violation and completed call carries `policy_version = base+rN`; `policy_versions` stores a SHA-256 over the effective config (hash excludes the revision number so identical content doesn't create a new version) and a JSON snapshot. The DB audit asserts every used version exists.

## D. Idempotency & concurrency
**19. How is idempotency achieved?** `call_id` is the key; `content_hash` of the canonical call decides: same ⇒ `DUPLICATE` (bump counter only; no new rows), different ⇒ `CONFLICT` 409 + failed-event. For streaming events `event_id` + content hash; seq collisions ⇒ 409. A batch pre-check does one `IN` query; the DB PK is the final arbiter.

**20. What about the race where two identical requests pass the pre-check?** Both analyse; both try to insert; the PK/unique indexes make exactly one commit; the other gets `IntegrityError`, rolls back and is reported `DUPLICATE`. Test: 8 threads ⇒ exactly one `ACCEPTED`, one audit row, one violation set.

**21. How do concurrent finalisations behave?** `UPDATE calls SET status='PROCESSING' WHERE status='RECEIVED'` — the rowcount tells who won; losers return the existing state. Test: 6 threads ⇒ one processing. Stuck `PROCESSING` rows are detected by INV-03 and `recover_stale` turns them into observable `FAILED` calls.

**22. Transactions and failure isolation?** Per chunk (≤250 calls) single transaction; on chunk `IntegrityError` the chunk is replayed per call. Analysis exceptions are caught per call (also inside process-pool workers), so one poison transcript can't kill a batch; it becomes FAILED + audit + failure record + alert, retryable via `/retry`. SQLite lock errors: exponential-backoff retry.

## E. Risk scoring
**23. Walk through the risk formula and why noisy-OR.** `c = clamp(w_sev·conf·m_cat·(0.5 if needs_review), 0, .99)`; per policy sort desc and weight `0.5^k`; `p = 1−∏(1−c_k·0.5^k)`; call score `100(1−∏(1−p))`. Noisy-OR is bounded in [0,100], monotone in every input, saturates (no unbounded sums), and independent policies add risk. Duplicates are collapsed to one per (policy, turn) first, so they can't inflate. Floor: deterministic CRITICAL ⇒ ≥ 75.

**24. Why are thresholds 25/50/75 and can they change?** They are policy-pack configuration (validated `0<M<H<C≤100`); changing them yields a new policy version. They are conventional quartiles, not fitted; with more real data I'd calibrate against analyst outcomes.

## F. Data layer & API
**25. Schema/indexing choices?** See ARCHITECTURE.md. Indexes follow the dashboard filters (risk_level+started_at, agent+started_at, severity, policy, method, status). Pagination everywhere (`size≤500`). Partial unique indexes for single-audit semantics (declared for SQLite & PostgreSQL).

**26. Why SQLite, and moving to PostgreSQL?** SQLite WAL makes the demo reproducible with zero services. All SQL is SQLAlchemy Core/ORM and portable; set `VOICEGUARD_DATABASE_URL`, add `psycopg`. For PostgreSQL I'd add day partitions, bulk `COPY`, a connection pooler, and read replicas.

**27. API design decisions?** Status codes carry semantics (201 new / 200 duplicate / 409 conflict / 422 invalid / 413 oversize / 401). Batch returns per-item results (never all-or-nothing). Single-call ingestion is synchronous because it returns the verdict; production would add 202+queue.

## G. Performance
**28. Present your benchmark and what it does NOT show.** 100,000 calls via the real `ingest_batch` into SQLite: 226.9 s, **440.7 calls/s**, analysis p50/p95/p99 = 1.06/1.86/3.35 ms, 0 errors, peak RSS 256 MB, 427 MB DB, all 9 invariants hold afterwards. HTTP: 163 req/s, p50 37 ms / p95 106 / p99 270 ms with load generator on the same single CPU. It does **not** show: real traffic burstiness, ASR noise, multi-node behaviour, long-term growth. It's a replayed synthetic burst.

**29. Where does time go?** Microbenchmark: 1.37 ms/call with semantic vs 0.64 ms without (≈2.1×); end-to-end 2.27 ms/call incl. validation, hashing, ORM bulk inserts, audit/alerts. Semantic cost is one sparse matmul per call (all sentences vectorised together).

**30. What breaks at 10× and what do you do?** Table in ARCHITECTURE.md: single-writer SQLite and DB size → PostgreSQL + partitions; GIL-bound CPU → queue + stateless workers (pipeline is pure); full-table invariant/percentile scans → watermarked incremental sweeps + rollups; dashboard aggregates → replica/materialised views; policy-cache polling → push invalidation.

**31. Why a process pool, and why didn't it help in your benchmark?** Detection is CPU-bound/GIL-bound, so processes (fork, engine built once per worker) scale with cores; the benchmark machine has 1 vCPU, so I ran `workers=1` and report that honestly; the parallel path is covered by a test (120 calls, 2 workers).

## H. Security, ops
**32. Security/privacy measures?** Masking before persistence; rejected payloads store keys/sizes only; JSON logs without transcript text; input caps (turns 500, text 4,000, body 5 MB, batch 1,000); sanitisation (control/zero-width/bidi/NFKC); HTML-escaped rendering (tested); ReDoS test; optional `X-API-Key` with constant-time compare; non-root container; no secrets in repo. Gaps: no RBAC/TLS (gateway), shared key.

**33. Docker and one-command run?** `docker compose up --build` → pinned base image + `requirements.txt` (53 fully pinned lines) → `scripts/start.sh`: seed if empty (1,224 records ≈ 2.4 s), start API, wait for `/ready`, start Streamlit. Measured locally: ≈30 s clean install + ≈25 s to dashboard-ready. I could not run the Docker build in the authoring sandbox — say so if asked.

**34. Why Streamlit?** Fast to build an interactive, API-driven dashboard for evaluators; limitation: no fine-grained client state/real-time push; production UI would be a SPA with websockets.

## I. Meta
**35. What would you change if constraints changed live?** (a) "Real-time intervention": move to incremental per-utterance detection on the streaming path (pipeline is already per-turn pure; add a stateful call-level accumulator). (b) "Add Hindi": new policy pack + multilingual embeddings; masking/numbering rules stay. (c) "Stricter recall": lower threshold / add embedding model, accept more `needs_review`. (d) "10× volume": queue + workers + Postgres as above.

**36. What did AI get wrong in your project?** See `docs/AI_ASSISTANCE_LOG.md` — 11 real defects (negation windows hiding real violations, OTP masker gap, contextual polarity + wrong labels, circular dev metrics, sentence-split evasion, batch typing, timezone serialization…), each with the test that locks it.

**37. What are you least happy with?** Semantic recall on unseen wording (0.725) and that labels are synthetic. I'd rather say so than present 1.00.

### Code map for live questions
`services/pipeline.py` (pure core) · `detection/engine.py` (hybrid) · `risk/scoring.py` · `invariants/{sentinel,engine}.py` · `services/ingest.py` (idempotency, transactions, retries) · `database/models.py` (constraints) · `analytics/metrics.py` · `api/app.py` · `frontend/app.py`.
