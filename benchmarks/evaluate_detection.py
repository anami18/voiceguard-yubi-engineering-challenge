#!/usr/bin/env python3
"""Detection-quality evaluation on labelled JSONL sets (in-memory DB through the real ingestion path).

Reports dev set (phrase banks the policy thresholds were tuned on) and held-out set (separately worded overlay, never used for tuning)."""
from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import ROOT, merge_results  # noqa: E402

from voiceguard.analytics import metrics  # noqa: E402
from voiceguard.core.config import get_settings  # noqa: E402
from voiceguard.database.session import init_db, make_engine, make_session_factory, session_scope  # noqa: E402
from voiceguard.services.ingest import IngestService  # noqa: E402
from voiceguard.services.policies import PolicyService  # noqa: E402
from voiceguard.services.seed import load_dataset  # noqa: E402


def evaluate(path: Path) -> dict:
    st = replace(get_settings(), database_url="sqlite://", api_keys=frozenset(), workers=1)
    eng = make_engine(st.database_url); init_db(eng); f = make_session_factory(eng)
    ps = PolicyService(st, f)
    svc = IngestService(st, f, ps)
    load = load_dataset(path, svc, f, workers=1)
    with session_scope(f) as s:
        q = metrics.detection_quality(s, [p["id"] for p in ps.raw["policies"]])
    return {"records": load["records"], "statuses": load["statuses"], "validation_mismatches": load["validation_expectation_mismatches"],
            "policy_level": q["policy_level_overall"], "call_level": q["call_level"],
            "per_policy": {k: {m: v[m] for m in ("tp", "fp", "fn", "precision", "recall")} for k, v in q["per_policy"].items()},
            "by_scenario": {k: {m: v[m] for m in ("calls", "tp", "fp", "fn", "recall")} for k, v in q["by_scenario"].items()},
            "by_method": q["by_method"], "calibration": q["calibration"]}


def main() -> None:
    out = {"dev_set": evaluate(ROOT / "data" / "synthetic_calls.jsonl"), "heldout_set": evaluate(ROOT / "data" / "heldout_calls.jsonl")}
    for k, v in out.items():
        o = v["policy_level"]
        print(f"{k}: precision {o['precision']} recall {o['recall']} FPR {o['false_positive_rate']} FNR {o['false_negative_rate']} f1 {o['f1']}")
    merge_results("detection_quality", out)
    (ROOT / "docs" / "results" / "detection_quality.json").write_text(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
