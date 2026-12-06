#!/usr/bin/env python3
"""HTTP load test: starts a real uvicorn server on a fresh DB and posts single calls concurrently (end-to-end latency)."""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ROOT, merge_results, pct  # noqa: E402
from run_benchmark import gen_calls, make_gen  # noqa: E402

import httpx  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=3000)
    ap.add_argument("--concurrency", type=int, default=8)
    ap.add_argument("--port", type=int, default=8765)
    a = ap.parse_args()
    db = ROOT / "benchmarks" / "out" / "api_load.db"
    db.parent.mkdir(parents=True, exist_ok=True)
    for p in db.parent.glob("api_load.db*"):
        p.unlink()
    env = {**os.environ, "VOICEGUARD_DATABASE_URL": f"sqlite:///{db}", "PYTHONPATH": str(ROOT / "src"), "VOICEGUARD_LOG_LEVEL": "WARNING"}
    srv = subprocess.Popen([sys.executable, "-m", "uvicorn", "--factory", "voiceguard.api.app:app_factory", "--port", str(a.port), "--log-level", "warning"],
                           env=env, cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    base = f"http://127.0.0.1:{a.port}"
    try:
        for _ in range(60):
            try:
                if httpx.get(base + "/ready", timeout=1).status_code == 200:
                    break
            except httpx.HTTPError:
                time.sleep(0.5)
        g, sc = make_gen(99)
        calls = [r["call"] for r in gen_calls(g, sc, a.n, 0, prefix="api") if isinstance(r["call"].get("turns"), list)]
        lat, codes, lock, idx = [], {}, threading.Lock(), [0]

        def worker():
            with httpx.Client(base_url=base, timeout=30) as c:
                while True:
                    with lock:
                        i = idx[0]; idx[0] += 1
                    if i >= len(calls):
                        return
                    t0 = time.perf_counter()
                    try:
                        r = c.post("/v1/calls", json=calls[i]); code = r.status_code
                    except httpx.HTTPError:
                        code = -1
                    dt = (time.perf_counter() - t0) * 1000
                    with lock:
                        lat.append(dt); codes[code] = codes.get(code, 0) + 1

        t0 = time.perf_counter()
        ts = [threading.Thread(target=worker) for _ in range(a.concurrency)]
        [t.start() for t in ts]; [t.join() for t in ts]
        wall = time.perf_counter() - t0
        ok = sum(v for k, v in codes.items() if k in (200, 201, 422))      # 422 = intentionally malformed inputs, correctly rejected
        res = {"requests": len(lat), "concurrency": a.concurrency, "wall_s": round(wall, 2), "requests_per_s": round(len(lat) / wall, 1),
               "latency_ms": {"mean": round(sum(lat) / len(lat), 2), "p50": pct(lat, 50), "p95": pct(lat, 95), "p99": pct(lat, 99), "max": round(max(lat), 1)},
               "status_codes": {str(k): v for k, v in sorted(codes.items())}, "error_rate": round(1 - ok / len(lat), 6),
               "server": "single uvicorn worker process, SQLite WAL, 1 vCPU shared with the load generator",
               "note": "client and server compete for the same CPU, so latencies are pessimistic versus a separate load generator"}
        print(json.dumps(res, indent=1)); merge_results("api_load", res)
    finally:
        srv.terminate()
        try:
            srv.wait(10)
        except subprocess.TimeoutExpired:
            srv.kill()


if __name__ == "__main__":
    main()
