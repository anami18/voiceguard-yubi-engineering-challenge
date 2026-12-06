"""Load a JSONL demonstration dataset through the *real* ingestion service (no shortcuts)."""
from __future__ import annotations

import json
import time
from collections import Counter
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from voiceguard.database.models import GroundTruth
from voiceguard.database.session import session_scope
from voiceguard.services.ingest import IngestService


def load_dataset(path: Path, ingest: IngestService, factory: sessionmaker[Session], batch_size: int = 250,
                 workers: int | None = None, limit: int | None = None) -> dict[str, Any]:
    records = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                records.append(json.loads(line))
            if limit and len(records) >= limit:
                break
    t0 = time.perf_counter()
    statuses: Counter[str] = Counter()
    mismatches = 0
    for i in range(0, len(records), batch_size):
        chunk = records[i:i + batch_size]
        results = ingest.ingest_batch([r["call"] for r in chunk], workers=workers)
        labels = []
        for rec, res in zip(chunk, results):
            gt = rec["ground_truth"]
            statuses[res.status] += 1
            if gt.get("expect_rejected") != (res.status == "REJECTED"):
                mismatches += 1
            if gt["scenario"] != "duplicate" and res.status in ("ACCEPTED", "DUPLICATE") and res.call_id:
                labels.append(GroundTruth(call_id=res.call_id, scenario=gt["scenario"], policies_json=json.dumps(gt["policies"]),
                                          expect_rejected=False))
        if labels:
            with session_scope(factory) as s:
                have = {r for r in s.scalars(select(GroundTruth.call_id).where(GroundTruth.call_id.in_([l.call_id for l in labels])))}
                s.add_all([l for l in labels if l.call_id not in have])
    return {"records": len(records), "statuses": dict(statuses), "validation_expectation_mismatches": mismatches,
            "elapsed_s": round(time.perf_counter() - t0, 2)}
