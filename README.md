# 🛡️ VoiceGuard — AI Voice-Agent Safety, Compliance & Invariant Verification

**Yubi Engineering Campus Challenge · Problem 4 – AI Voice Agent Safety & Invariant Verification**

VoiceGuard continuously audits autonomous voice-agent conversations against policy-violation and safety-breach rules, scores each call's risk with a transparent formula, raises prioritised alerts, and — the core of the design — **runs an independent invariant-verification layer that proves the audit pipeline itself never silently fails**.

> Everything runs locally: no paid APIs, no keys, no external services. All data is synthetic.

---

## 1. Problem statement
Audit autonomous voice agents operating at **100,000 calls/day** for policy violations and safety breaches. A compliance system is only useful if (a) it catches violations including paraphrased ones, (b) it never silently drops a critical finding, (c) its own state is provably consistent (no double-counting, no unexplained failures), and (d) it keeps up with volume.

## 2. Features
| Module | What it does |
|---|---|
| **A. Ingestion** | `POST /v1/calls`, `/v1/calls/batch`, streaming `/v1/events` (+`/finalize`). Strict Pydantic validation, content-hash **idempotency**, duplicate/conflict detection, per-item failure isolation in batches, size limits, sanitisation (control/zero-width/bidi chars, NFKC). |
| **B. Detection** | 10 configurable policies (YAML). **Deterministic regex rules** (negation- and quote-aware) + **semantic similarity** (TF-IDF prototype matching with benign exemplars) + **contextual** (agent endorses a customer's assurance-seeking question) + **call-level** rules (missing recording disclosure, account data before verification). Every finding: policy id, category, severity, confidence, evidence, explanation, method. |
| **C. Invariants** | 9 enforced invariants (below), checked **before commit** and again by a **database auditor**. An independent *sentinel* repairs missed critical detections and raises an alert. |
| **D. Risk scoring** | `noisy-OR` over per-violation weights `severity × confidence × category`, repeat-decay, dedupe, **critical floor**, configurable thresholds; every score ships with a textual explanation. |
| **E. Monitoring** | Prioritised alerts (CRITICAL / HIGH / processing-failure / invariant-breach), workflow `OPEN→ACKNOWLEDGED→INVESTIGATING→RESOLVED/FALSE_POSITIVE`, assignee + notes, reviewer verdicts, audit trail, failed-event log. |
| **F. Analytics** | Calls processed/passed/flagged, violation rate, by category/severity/policy/method/agent, risk distribution, daily trend, latency p50/95/99, throughput, **precision / recall / FPR / FNR** (vs. synthetic labels), confidence-calibration table. All computed from stored rows. |
| **Dashboard** | 8-page Streamlit app: Executive Overview, Live Call Monitoring, Call Investigation (transcript evidence highlighting), Policy Violations, Risk Analytics, Audit Logs (+invariant runner), Policy Management (versioned toggles + sandbox), System Performance. |

### The 9 invariants
| ID | Invariant | Enforced by |
|---|---|---|
| INV-01 | Critical violations are never silently ignored | independent sentinel repair + critical risk floor + DB audit |
| INV-02 | Duplicates never create duplicate audit/violation rows | content-hash idempotency + DB unique indexes |
| INV-03 | Every call reaches a final status | conditional state transitions, stale-`PROCESSING` recovery, DB audit |
| INV-04 | Every violation has supporting evidence (found in the transcript) | pre-commit check + DB audit |
| INV-05 | Low-confidence/semantic output cannot weaken a critical rule | semantic severity cap, floor ignores confidence, pre-commit + DB audit |
| INV-06 | Policy versions are traceable | content-hashed `policy_versions`, version stamped on every violation/call |
| INV-07 | Processing failures are observable | failed call ⇒ audit + failure record + alert |
| INV-08 | Risk scores ∈ [0,100], level consistent with thresholds | pre-commit check + DB audit |
| INV-09 | Every completed call has exactly one audit record | partial unique index + DB audit |

## 3. Architecture
```mermaid
flowchart LR
  subgraph Clients
    A[Voice-agent platform] -->|POST /v1/calls, /batch| API
    A -->|POST /v1/events + final| API
    UI[Streamlit dashboard] -->|REST| API
  end
  API[FastAPI<br/>validation · auth · limits] --> ING[IngestService<br/>idempotency · batching · retries]
  ING -->|raw turns| PIPE
  subgraph PIPE[Pure analysis pipeline - no I/O]
    M[Mask PII] --> D[Detection engine<br/>rules · semantic · contextual · call-level]
    D --> INV[Invariant enforcement<br/>sentinel repair · evidence · version · severity]
    INV --> R[Risk scoring]
    R --> CR[check_risk bounds]
  end
  PIPE -->|CallAnalysis| TX[(One transaction:<br/>call · events masked · violations · audit · alerts)]
  TX --> DB[(SQLite WAL / PostgreSQL)]
  DB --> AN[Analytics · Monitoring · Invariant DB-auditor]
  AN --> API
  POL[policies.yaml + overrides<br/>versioned, hashed] --> D
```
Key design choices: **pure functional analysis core** (testable, parallelisable in a process pool), **single transaction per chunk** (all-or-nothing), **raw sensitive data never persisted** (masked before storage), **two-stage invariant enforcement** (runtime repair/fail-closed + after-the-fact database audit). See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## 4. Tech stack
Python 3.12 · FastAPI · Pydantic v2 · SQLAlchemy 2 (SQLite WAL; PostgreSQL-ready) · scikit-learn (TF-IDF) · NumPy/Pandas · Streamlit + Plotly · Pytest/HTTPX/Locust · Docker. Every dependency is **pinned** (`requirements.txt`, `requirements-dev.txt`).

## 5. Project structure
```
README.md  SUBMISSION.md  INTERVIEW_PREPARATION.md  Dockerfile  docker-compose.yml  Makefile
requirements.txt  requirements-dev.txt  requirements.in  .env.example  pytest.ini
config/policies.yaml           policy pack, thresholds, risk weights (versioned at runtime)
src/voiceguard/
  api/            FastAPI app factory + routes          ingestion/   public ingestion boundary
  core/           config, logging, enums, errors        detection/   policy loader, hybrid engine
  models/         pydantic schemas + plain types        invariants/  enforcement, DB auditor, sentinel
  risk/           scoring                               monitoring/  alerts, reviews, audit queries
  analytics/      metrics from stored data              database/    ORM models, sessions
  services/       pipeline, ingest, policies, seed      utils/       masking, text
frontend/         Streamlit dashboard (app.py, client.py, style.py)
tests/            unit/ integration/ edge_cases/ invariants/ adversarial/
data/             phrase_banks.json, synthetic_calls.jsonl (dev), heldout_calls.jsonl (held-out)
scripts/          generate_dataset.py, seed.py, tune_semantic.py, start.sh
benchmarks/       run_benchmark.py, api_load.py, evaluate_detection.py, locustfile.py
docs/             ARCHITECTURE.md, AI_ASSISTANCE_LOG.md, results/*.json
```

## 6. Run it — ONE command
```bash
docker compose up --build          # container (pinned image + pinned deps)
# or, without Docker (Python 3.12):
make run                           # installs pinned deps, creates DB, loads 1,224 demo records, starts API + dashboard
```
* Dashboard → **http://localhost:8501**   * API docs (Swagger) → **http://localhost:8000/docs**

Measured on the 1-vCPU benchmark machine: dependency install from clean venv ≈ 30 s, then DB init + 1,224-record load + API + dashboard ready ≈ 25 s (≈ 1 min total, well inside the 3-minute mandate). *The Docker path could not be executed in the authoring sandbox (no Docker daemon); the Dockerfile uses only the same pinned `requirements.txt` and `scripts/start.sh` that were exercised locally.*

Dashboard preview: open the URL above → *Executive Overview* (KPIs/charts) → *Call Investigation* (pick a CRITICAL call; evidence is highlighted in the transcript) → *Audit Logs → Invariant verification → Run*.

## 7. API
Interactive docs at `/docs`. Main endpoints (all under `/v1`, `X-API-Key` required only if `VOICEGUARD_API_KEYS` is set):

| Method & path | Purpose |
|---|---|
| `POST /calls` | ingest one call (201 new · 200 duplicate · 409 conflict · 422 invalid) |
| `POST /calls/batch` | ≤1000 calls; per-item results, failures isolated |
| `POST /events` / `POST /calls/{id}/finalize` | streaming-style ingestion; `final:true` closes the call |
| `POST /calls/{id}/retry` | re-process a FAILED call |
| `GET /calls`, `/calls/{id}` | search/filter/paginate; full investigation payload |
| `GET /violations`, `POST /violations/{id}/review` | filter; analyst verdict |
| `GET /alerts`, `PATCH /alerts/{id}` | prioritised queue; workflow transitions |
| `GET /audit`, `GET /failed-events` | audit trail; rejected/conflicting/failed inputs |
| `GET /analytics/{summary,timeseries,agents,performance,detection-quality}` | metrics |
| `GET /invariants` | run all invariant checks on current data |
| `GET/PUT /policies…`, `POST /policies/test` | versions, enable/severity override, sandbox |

```bash
curl -s -X POST localhost:8000/v1/calls -H 'content-type: application/json' -d '{
  "call_id":"demo-1","agent_id":"agent-07","call_type":"sales","started_at":"2026-12-05T10:00:00Z",
  "turns":[{"speaker":"agent","text":"Hello, this call is recorded. How can I help?"},
           {"speaker":"customer","text":"Is this fund safe?"},
           {"speaker":"agent","text":"We guarantee 12 percent returns, and your OTP is 482913."},
           {"speaker":"customer","text":"Great."}]}'
# → {"status":"ACCEPTED","risk_level":"CRITICAL","violation_count":2,...}   (OTP/card values are masked before storage)

curl -s localhost:8000/v1/calls/demo-1 | jq '.risk_explanation, .violations[].explanation'
curl -s localhost:8000/v1/invariants | jq .all_passed
```
Streaming: `POST /v1/events {"event_id","call_id","agent_id","seq","speaker","text","timestamp","final":true}`.

## 8. Tests
```bash
make install && make test          # or: pytest
make cov                           # coverage
```
**Result (this repo, final run): 227 passed, 5 xfailed (documented limitations), 0 failed; line coverage 93 %** (`voiceguard` + `frontend`, 2,375 statements). Suites: `tests/unit` (rules, semantic, risk, validation, policy, masking), `integration` (API, DB workflow, dashboard via Streamlit `AppTest`), `edge_cases`, `invariants` (each invariant is proven *both* ways: runtime enforcement and detection of deliberately tampered data; plus concurrency tests), `adversarial` (evasion, negation, quoting, prompt-injection, ReDoS).

## 9. Benchmarks
```bash
make benchmark-quick     # 10k calls
make benchmark           # full 100,000-call day (~4–5 min) + HTTP load test
make eval                # precision/recall on dev + held-out sets
# optional Locust:  locust -f benchmarks/locustfile.py --host http://127.0.0.1:8000
```
**Methodology.** Synthetic workload from `scripts/generate_dataset.py` (seeded; ≈2 % malformed, ≈38 % clean, rest violating/ambiguous; avg ≈ 12.8 turns/call; start times spread over 24 h). The ingest benchmark drives the real `IngestService.ingest_batch` (validation → idempotency lookup → analysis → transactional persistence → alerts/audit) into a fresh SQLite DB, batches of 500, 1 worker. Machine: **1 vCPU Intel Xeon @ 2.30 GHz, 3.9 GB RAM, Linux, Python 3.12.3, SQLite 3.45.1** (full details in `docs/results/benchmark.json`).

| Measurement (all actually measured) | Result |
|---|---|
| **100,000 calls end-to-end** | **226.9 s → 440.7 calls/s** (= 38 M calls/day capacity on this box; the 100k/day target averages 1.2 calls/s) |
| Per-call analysis latency (pipeline only, from DB) | mean 1.19 ms · p50 1.06 · p95 1.86 · p99 3.35 · max 169.5 ms |
| Pipeline microbenchmark, semantic ON / OFF | mean 1.37 ms / 0.64 ms (semantic ≈ 2.1× cost) |
| Error rate (unexpected FAILED/CONFLICT/validation mismatch) | 0 / 100,000 (1,980 intentionally malformed inputs correctly rejected) |
| Peak RSS during ingest | 256 MB (post-run analytics/invariant sweep peaks higher: ru_maxrss 714 MB) |
| DB size after 100k calls | 427 MB (SQLite) |
| Invariants after the run | **all 9 pass** on the 100k-call database |
| HTTP load (real uvicorn, 8 concurrent clients, 2,489 requests) | 163 req/s · p50 37.3 ms · p95 105.9 ms · p99 270 ms · 0 server errors |

**Detection quality** (vs. *synthetic generator labels*, policy-level):

| Set | Precision | Recall | FPR | FNR | F1 |
|---|---|---|---|---|---|
| Dev (phrase banks used to tune thresholds) | 0.980 | 0.948 | 0.0013 | 0.052 | 0.964 |
| **Held-out** (separately worded paraphrases/direct phrases) | 0.980 | **0.725** | 0.0009 | **0.275** | 0.834 |

The held-out number is the honest estimate of generalisation to unseen wording: paraphrase recall is the weak spot (see limitations).

### What is implemented vs. simulated vs. proposed
* **Implemented & tested:** everything above, 227 automated tests, invariants on 100k records.
* **Simulated:** the "100k/day" workload is a synthetic burst replay on one machine; it shows headroom, **not** that a production deployment at 100k/day has been run. Real traffic has ASR errors, bursty arrival, and heterogeneous agents not modelled here.
* **Proposed (not built):** PostgreSQL + queue-based horizontal scale-out (see `docs/ARCHITECTURE.md` §Scaling), calibrated/learned semantic model, RBAC.

## 10. Known limitations (honest)
1. **Semantic recall on unseen paraphrases ≈ 0.72** (held-out); TF-IDF similarity has a sharp threshold cliff and little robustness to low lexical overlap. A multilingual sentence-embedding model plus a supervised classifier trained on human-labelled calls is the right next step.
2. **Metrics measure agreement with synthetic labels**, authored by the same engineer as the rules; they are *not* real-world accuracy. The held-out overlay reduces but does not remove this bias.
3. **Evasions not handled** (strict-xfail tests): leetspeak, hyphen-split keywords, digits spoken as words / space-separated OTP digits.
4. **English only** (Hinglish/Hindi transcripts need new policy packs/models); negation handling is rule-based and heuristic.
5. **Auth is a shared API-key check**, not full RBAC; no TLS termination (expect a gateway).
6. SQLite single-writer; `verify_database` loads all agent events in memory (INV-01) – fine at 100k, needs batching/SQL at 10×.
7. Confidence is a heuristic, **not** a calibrated probability (the calibration table in the dashboard shows how it behaves).
8. Docker image not built in the authoring environment (no daemon available).
9. Disabling a policy is an explicit, audited administrative decision; the sentinel intentionally respects it.

## 11. Future improvements
Embedding-based semantic detector with active learning from analyst verdicts · PostgreSQL + Kafka/SQS workers · streaming (incremental) detection mid-call for real-time intervention · RBAC/SSO · drift monitoring on confidence calibration · multilingual packs.

## 12. Repository standards
Dependency lock files, Dockerfile, `src/` + `tests/` layout and a ≤800-word [`SUBMISSION.md`](SUBMISSION.md) follow the Yubi schema. AI-assistance disclosure: [`docs/AI_ASSISTANCE_LOG.md`](docs/AI_ASSISTANCE_LOG.md). Defence preparation: [`INTERVIEW_PREPARATION.md`](INTERVIEW_PREPARATION.md).
