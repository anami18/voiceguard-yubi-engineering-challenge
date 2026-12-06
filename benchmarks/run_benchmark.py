#!/usr/bin/env python3
"""VoiceGuard benchmark suite.

phase `analysis`  : single-process pipeline latency (mask -> detect -> invariants -> risk), semantic ON vs OFF.
phase `ingest`    : end-to-end batch ingestion (validation, idempotency check, analysis, transactional persistence,
                    alerts, audit) of N synthetic calls into a fresh SQLite DB. RESUMABLE (state file) so very long runs can be
                    split across invocations: `--time-budget 240` stops gracefully and the next invocation continues.
Workload realism: calls come from scripts/generate_dataset.py (seeded). Start times are spread across ONE day to mimic a daily load.
"""
from __future__ import annotations

import argparse
import json
import resource
import sys
import time
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ROOT, environment, merge_results, pct  # noqa: E402

import psutil  # noqa: E402

OUT = ROOT / "benchmarks" / "out"


def make_gen(seed: int, n_hint: int = 0):
    from datetime import datetime
    from generate_dataset import SCENARIOS, Gen
    bank = json.loads((ROOT / "data" / "phrase_banks.json").read_text())
    g = Gen(bank, seed, datetime.fromisoformat("2026-12-04T23:59:00+00:00"))
    g.span_s = 86400
    return g, SCENARIOS


def gen_calls(g, scenarios, n: int, start_index: int, prefix: str = "bench"):
    names, weights = zip(*scenarios)
    out = []
    for i in range(n):
        rec = g.make_call(g.rng.choices(names, weights)[0])
        c = rec["call"]
        if isinstance(c.get("call_id"), str) and c["call_id"].startswith("call-"):
            c["call_id"] = f"{prefix}-{start_index + i:07d}"
        out.append(rec)
    return out


# ------------------------------------------------------------------------------------------------ phase: analysis
def phase_analysis(n: int) -> dict:
    from voiceguard.core.config import get_settings
    from voiceguard.detection.engine import DetectionEngine
    from voiceguard.detection.policy import build_policy_set, load_raw
    from voiceguard.models.schemas import CallIn
    from voiceguard.services.pipeline import analyze_raw
    g, sc = make_gen(1)
    recs = [r for r in gen_calls(g, sc, n, 0) if not r["ground_truth"]["expect_rejected"]]
    calls = [CallIn.model_validate(r["call"]) for r in recs]
    raw_turns = [[((t.event_id or f"e{k}"), t.speaker.value, t.text, t.timestamp) for k, t in enumerate(c.turns)] for c in calls]
    avg_turns = sum(map(len, raw_turns)) / len(raw_turns)
    res = {"calls": len(calls), "avg_turns_per_call": round(avg_turns, 1)}
    raw = load_raw(get_settings().policy_file)
    for label, sem in (("semantic_on", True), ("semantic_off", False)):
        r2 = json.loads(json.dumps(raw)); r2["semantic"]["enabled"] = sem
        ps = build_policy_set(r2, {}, 1); eng = DetectionEngine(ps)
        for rt in raw_turns[:50]:
            analyze_raw("w", rt, eng, ps)                            # warm-up
        lat = []
        t0 = time.perf_counter()
        for c, rt in zip(calls, raw_turns):
            s = time.perf_counter(); analyze_raw(c.call_id, rt, eng, ps); lat.append((time.perf_counter() - s) * 1000)
        wall = time.perf_counter() - t0
        res[label] = {"mean_ms": round(sum(lat) / len(lat), 3), "p50_ms": pct(lat, 50), "p95_ms": pct(lat, 95), "p99_ms": pct(lat, 99),
                      "max_ms": round(max(lat), 3), "single_core_calls_per_s": round(len(lat) / wall, 1)}
    res["semantic_overhead_factor"] = round(res["semantic_on"]["mean_ms"] / res["semantic_off"]["mean_ms"], 2)
    return res


# ------------------------------------------------------------------------------------------------ phase: ingest
def phase_ingest(n: int, batch: int, workers: int, budget: float, fresh: bool, seed: int) -> dict | None:
    from sqlalchemy import func, select
    from voiceguard.core.config import get_settings
    from voiceguard.database.models import Call, GroundTruth
    from voiceguard.database.session import init_db, make_engine, make_session_factory, session_scope
    from voiceguard.services.ingest import IngestService
    from voiceguard.services.policies import PolicyService

    OUT.mkdir(parents=True, exist_ok=True)
    db, state_f = OUT / f"bench_{n}.db", OUT / f"state_{n}.json"
    if fresh:
        for p in (state_f, *OUT.glob(f"bench_{n}.db*")):
            p.unlink(missing_ok=True)
    state = json.loads(state_f.read_text()) if state_f.exists() else {"done": 0, "wall_s": 0.0, "chunks": [], "statuses": {}, "peak_rss_mb": 0.0,
                                                                      "unexpected": 0, "labels": []}
    settings = replace(get_settings(), database_url=f"sqlite:///{db}", workers=workers, api_keys=frozenset())
    eng = make_engine(settings.database_url); init_db(eng); f = make_session_factory(eng)
    svc = IngestService(settings, f, PolicyService(settings, f))
    g, sc = make_gen(seed + state["done"])                        # distinct, deterministic stream per resume point
    proc = psutil.Process()
    t_start, spent = time.perf_counter(), 0.0
    while state["done"] < n and (time.perf_counter() - t_start) < budget:
        k = min(batch, n - state["done"])
        recs = gen_calls(g, sc, k, state["done"])
        payload = [r["call"] for r in recs]
        t0 = time.perf_counter()
        results = svc.ingest_batch(payload, workers=workers)
        dt = time.perf_counter() - t0
        for r, res in zip(recs, results):
            state["statuses"][res.status] = state["statuses"].get(res.status, 0) + 1
            if r["ground_truth"]["expect_rejected"] != (res.status == "REJECTED") or res.status in ("FAILED", "CONFLICT"):
                state["unexpected"] += 1
            if res.status == "ACCEPTED":
                state["labels"].append([res.call_id, r["ground_truth"]["policies"], r["ground_truth"]["scenario"]])
        state["done"] += k
        state["wall_s"] += dt
        state["chunks"].append([k, round(dt, 4)])
        rss = proc.memory_info().rss / 1024 / 1024
        state["peak_rss_mb"] = max(state["peak_rss_mb"], rss)
        state_f.write_text(json.dumps(state))
        print(f"  {state['done']:>7}/{n}  batch {dt:6.2f}s  ({k / dt:6.1f} calls/s)  rss {rss:6.0f} MB", flush=True)
    if state["done"] < n:
        print(f"[bench] time budget reached at {state['done']}/{n}; re-run the same command to resume")
        return None
    # ---- finalise: everything below is outside the timed region
    import numpy as np
    from voiceguard.analytics import metrics
    from voiceguard.invariants.engine import verify_database
    with session_scope(f) as s:
        have = {r for r in s.scalars(select(GroundTruth.call_id))}
        from voiceguard.database.models import GroundTruth as GT
        rows = [GT(call_id=c, scenario=sc_, policies_json=json.dumps(p), expect_rejected=False) for c, p, sc_ in state["labels"] if c not in have]
        s.add_all(rows)
    with session_scope(f) as s:
        lat = [r[0] for r in s.execute(select(Call.latency_ms).where(Call.status == "COMPLETED"))]
        inv = verify_database(s)
        ids = [p["id"] for p in svc.policies.raw["policies"]]
        q = metrics.detection_quality(s, ids)
        summ = metrics.summary(s)
    chunk_rates = [k / dt for k, dt in state["chunks"]]
    total = state["done"]
    res = {
        "workload": {"calls_submitted": total, "batch_size": batch, "workers": workers, "seed": seed, "span": "start times spread over 24h",
                     "mix": "see scripts/generate_dataset.py SCENARIOS (≈2% malformed, ≈38% clean, remainder violating/ambiguous)"},
        "total_wall_s": round(state["wall_s"], 2),
        "throughput_calls_per_s": round(total / state["wall_s"], 1),
        "projected_time_for_100k_s": round(100_000 / (total / state["wall_s"]), 1),
        "batch_amortised_latency_ms_per_call": round(state["wall_s"] / total * 1000, 3),
        "analysis_latency_ms": {"mean": round(float(np.mean(lat)), 3), "p50": pct(lat, 50), "p95": pct(lat, 95), "p99": pct(lat, 99), "max": round(max(lat), 3)},
        "per_batch_throughput_calls_per_s": {"min": round(min(chunk_rates), 1), "p50": round(float(np.median(chunk_rates)), 1), "max": round(max(chunk_rates), 1)},
        "status_counts": state["statuses"],
        "error_rate": round(state["unexpected"] / total, 6),
        "error_rate_definition": "FAILED/CONFLICT results plus validation outcomes that disagree with the generator's expectation, divided by calls submitted",
        "peak_rss_mb": round(state["peak_rss_mb"], 1),
        "ru_maxrss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1),
        "db_size_mb": round(db.stat().st_size / 1024 / 1024, 1),
        "invariants_all_passed": all(r.passed for r in inv),
        "invariants": {r.id: r.passed for r in inv},
        "flagged_calls": summ["flagged"], "critical_calls": summ["critical_calls"],
        "detection_quality_synthetic_labels": {k: q["policy_level_overall"][k] for k in ("precision", "recall", "false_positive_rate", "false_negative_rate", "f1")},
    }
    return res


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", choices=["analysis", "ingest", "all"], default="all")
    ap.add_argument("--analysis-n", type=int, default=3000)
    ap.add_argument("--n", type=int, default=100_000, help="calls for the ingest phase (100000 = one day at the stated scale)")
    ap.add_argument("--batch", type=int, default=500)
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--time-budget", type=float, default=1e9, help="seconds of ingest work per invocation (resumable)")
    ap.add_argument("--fresh", action="store_true")
    ap.add_argument("--seed", type=int, default=2026)
    a = ap.parse_args()
    if a.phase in ("analysis", "all"):
        print("[bench] analysis phase"); r = phase_analysis(a.analysis_n); print(json.dumps(r, indent=1)); merge_results("analysis_pipeline", r)
    if a.phase in ("ingest", "all"):
        print(f"[bench] ingest phase: {a.n} calls, batch {a.batch}, workers {a.workers}")
        r = phase_ingest(a.n, a.batch, a.workers, a.time_budget, a.fresh, a.seed)
        if r:
            print(json.dumps(r, indent=1)); merge_results(f"ingest_{a.n}", r)


if __name__ == "__main__":
    main()
