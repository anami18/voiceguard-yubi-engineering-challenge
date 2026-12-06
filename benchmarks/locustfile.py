"""Optional Locust scenario:  locust -f benchmarks/locustfile.py --host http://127.0.0.1:8000 --headless -u 20 -r 5 -t 60s"""
import itertools
import json
import random
import sys
import uuid
from pathlib import Path

from locust import HttpUser, between, task

ROOT = Path(__file__).resolve().parents[1]
RECORDS = [json.loads(l)["call"] for l in open(ROOT / "data" / "heldout_calls.jsonl")][:400]
RECORDS = [c for c in RECORDS if isinstance(c, dict) and isinstance(c.get("turns"), list)]


class Caller(HttpUser):
    wait_time = between(0.0, 0.2)

    @task(8)
    def ingest(self):
        c = dict(random.choice(RECORDS))
        c["call_id"] = f"lc-{uuid.uuid4().hex[:16]}"
        with self.client.post("/v1/calls", json=c, catch_response=True) as r:
            if r.status_code not in (200, 201, 422):
                r.failure(f"unexpected {r.status_code}")

    @task(2)
    def dashboard_queries(self):
        self.client.get("/v1/analytics/summary")
        self.client.get("/v1/calls", params={"risk_level": "CRITICAL", "size": 20})

    @task(1)
    def alerts(self):
        self.client.get("/v1/alerts", params={"status": "OPEN", "size": 20})
