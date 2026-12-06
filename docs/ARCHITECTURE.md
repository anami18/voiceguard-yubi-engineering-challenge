# VoiceGuard architecture

## Processing flow
1. **API layer** (`api/app.py`) — authentication (optional `X-API-Key`, constant-time compare), body-size guard (413), request ids, latency ring buffer. No business logic.
2. **Validation** (`models/schemas.py`) — Pydantic v2, `extra="forbid"`, length/turn/timestamp bounds, text sanitisation (control, zero-width, bidi characters; NFKC). Malformed items are recorded in `failed_events` (keys + sizes only, never transcript text).
3. **Idempotency** — `content_hash = sha256(canonical call)`. Same `call_id` + same hash ⇒ `DUPLICATE` (counter bump only). Same `call_id` + different hash ⇒ `CONFLICT`. Concurrent identical requests are serialised by the primary key; the loser catches `IntegrityError` and reports `DUPLICATE`.
4. **Analysis (pure function, no I/O)** — `services/pipeline.py`: sanitise → mask PII → detect → **pre-commit invariant enforcement** → dedupe → risk → `check_risk`. Because it is pure it runs identically in-process, in a `ProcessPoolExecutor` (batches ≥ 64 with `workers>1`), or in a future queue worker.
5. **Persistence** — one transaction per ≤250-call chunk: `calls`, masked `events`, `violations`, `audit_log (CALL_PROCESSED)`, `alerts`. Unique constraints are the last line of defence (`violations.dedupe_key`, `(call_id, seq)`, partial unique index on `CALL_PROCESSED`, `(call_id, alert_type)`). On a chunk `IntegrityError` the chunk is replayed per call to isolate the offender. Transient SQLite lock errors are retried with exponential backoff.
6. **Failure path** — an exception in analysis marks the call `FAILED` and writes (atomically) a `failed_events` row, a `CALL_FAILED` audit entry and a `PROCESSING_FAILURE` alert. `POST /calls/{id}/retry` re-runs it from the stored masked transcript.
7. **Streaming** — events are stored (masked) as they arrive; `final=true` or `/finalize` atomically claims the call with `UPDATE … WHERE status='RECEIVED'` (so exactly one finaliser wins) and analyses the full ordered transcript.

## Detection (policy pack `config/policies.yaml`)
* **Deterministic**: per-policy regexes on masked sentences. *Scope-aware negation*: a cue negates a match only if separated from it by filler words (`cannot guarantee`, `do not offer guaranteed …`), so *"if you do not pay today we will send people to your house"* is still a threat. Idioms (`do not worry`, `no problem`) are neutralised. Quoted/hypothetical context ("some banks promise…", "you asked whether…") is suppressed. **Every suppression is stored** on the call (`suppressed_json`) — nothing is silently dropped.
* **Semantic similarity** (not a trained classifier): TF-IDF (1–2-grams, sublinear TF, synonym canonicalisation + light stemming) over curated violation exemplars **and benign exemplars**. A sentence is a hit for policy *p* iff `sim_p ≥ report_threshold` and it beats the nearest benign exemplar by `benign_margin`. Confidence = `0.40 + 0.45·clip((sim−thr)/(0.9−thr))` — a monotone heuristic, labelled as such in every explanation, with an empirical calibration table in the dashboard.
* **Contextual**: short agent affirmations after assurance-seeking customer questions; polarity-aware (a truthful "Yes, there is a risk of loss" is not flagged; "No, not at all" is).
* **Call-level**: missing recording disclosure; account figures before identity verification.
* Severity of semantic/contextual findings is **capped below CRITICAL**; they are `needs_review` below `enforce_threshold` and count at half weight in risk.

## Risk model
`c = clamp(w_sev · confidence · m_cat · (review ? 0.5 : 1), 0, 0.99)`; within a policy the k-th strongest occurrence is weighted `0.5^k`; `p_policy = 1 − ∏(1 − c_k·0.5^k)`; `score = 100·(1 − ∏(1 − p_policy))`. Deterministic/sentinel CRITICAL ⇒ score ≥ CRITICAL threshold (floor). Thresholds (25/50/75), weights, multipliers and decay are configuration. The explanation lists each policy's contribution and the final mapping.

## Invariant layer (`invariants/`)
* `sentinel.py` — independent, conservative re-implementation of must-detect critical cases (no imports from `detection`). Any negation/quote cue silences it, so its hits are a subset of true critical violations; if it fires and the pipeline did not, the pipeline failed and the violation is **repaired** (`INVARIANT_SENTINEL`) plus an `INVARIANT_BREACH` alert.
* `enforce_pre_commit` / `check_risk` — fail-closed checks (evidence present *and found in the transcript*, severity not downgraded/inflated, version stamp, score bounds, floor).
* `verify_database` — nine SQL/Python audits on persisted state; exposed at `GET /v1/invariants` and in the dashboard.

## Data model (SQLAlchemy 2, portable)
`calls` (PK call_id; indexes on agent, type, started_at, status, risk_level, flagged, processed_at; composites `(risk_level, started_at)`, `(agent_id, started_at)`) · `events` (masked text; unique `(call_id, seq)`) · `violations` (unique `dedupe_key`; indexed policy/category/severity/method/version/review) · `alerts` · `audit_log` · `failed_events` · `policy_versions` / `policy_state` · `ground_truth` (evaluation labels, **never read by the detector**). For PostgreSQL set `VOICEGUARD_DATABASE_URL` (partial indexes already declared for both dialects) and add `psycopg`.

## Security & privacy
Masking before persistence (card Luhn-validated, Aadhaar, PAN, OTP/CVV/PIN/password values, phone, email); rejected payloads are never stored; strict input limits; sanitisation against zero-width/bidi/full-width evasion; HTML-escaped evidence rendering; no secrets in code (env only); non-root container; constant-time key comparison; request ids; JSON logs that never include transcript text.

## Scaling to 10× and beyond
Measured here: 441 calls/s on one vCPU ⇒ 100k/day needs ≈ 0.3 % of one core on average. The 10× (1 M/day, ≈ 11.6 calls/s average, bursts of 100× average) problems and fixes:

| Bottleneck (observed/derived) | At 10× | Remediation |
|---|---|---|
| SQLite single writer + 427 MB per 100k calls (≈ 4.3 GB/1 M) | write lock contention across API workers; file growth | PostgreSQL, daily range partitions, `COPY`/multi-row inserts, text of events to compressed object storage |
| Python pipeline ≈ 1.2 ms/call CPU, GIL-bound | one core saturates at ~440/s | stateless worker pool (N processes/pods) consuming a durable queue (Kafka/SQS) — pipeline is already pure |
| Request-path synchronous processing | burst latency | accept → enqueue (202) → async result; keep sync endpoint for small calls |
| `verify_database` full scans & Python percentile over all latencies | minutes at 1 M rows | incremental sweeps by watermark, SQL `percentile_cont`, rollup tables / materialised views |
| Dashboard aggregate queries on `calls` | slow | read replica + pre-aggregated hourly rollups |
| Policy cache TTL polling | thundering herd | push invalidation (LISTEN/NOTIFY) |
