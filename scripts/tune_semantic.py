#!/usr/bin/env python3
"""Sweep semantic thresholds on a labelled JSONL set (no database). Use a DEV set; report on a held-out set."""
from __future__ import annotations

import argparse
import itertools
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from voiceguard.core.config import get_settings  # noqa: E402
from voiceguard.detection.engine import DetectionEngine  # noqa: E402
from voiceguard.detection.policy import build_policy_set, load_raw  # noqa: E402
from voiceguard.models.schemas import CallIn  # noqa: E402
from voiceguard.services.pipeline import analyze_raw  # noqa: E402


def evaluate(path: Path, raw: dict, report: float, margin: float, limit: int | None = None) -> dict:
    raw = json.loads(json.dumps(raw))
    raw.setdefault("semantic", {}).update({"report_threshold": report, "benign_margin": margin})
    ps = build_policy_set(raw, {}, 1)
    eng = DetectionEngine(ps)
    ids = [p["id"] for p in raw["policies"]]
    tp = fp = fn = 0
    sem_tp = sem_fp = 0
    for n, line in enumerate(open(path)):
        if limit and n >= limit:
            break
        rec = json.loads(line)
        if rec["ground_truth"].get("expect_rejected") or rec["ground_truth"]["scenario"] == "duplicate":
            continue
        call = CallIn.model_validate(rec["call"])
        turns = [((t.event_id or f"e{i}"), t.speaker.value, t.text, t.timestamp) for i, t in enumerate(call.turns)]
        res = analyze_raw(call.call_id, turns, eng, ps)
        pred = {v.policy_id for v in res.violations}
        gt = set(rec["ground_truth"]["policies"])
        tp += len(pred & gt); fp += len(pred - gt); fn += len(gt - pred)
        for v in res.violations:
            if v.method in ("SEMANTIC_SIMILARITY",):
                sem_tp += v.policy_id in gt; sem_fp += v.policy_id not in gt
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    return {"report": report, "margin": margin, "precision": round(p, 4), "recall": round(r, 4),
            "f1": round(2 * p * r / (p + r), 4) if p + r else 0.0, "semantic_tp": sem_tp, "semantic_fp": sem_fp}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--report", type=float, nargs="+", default=[0.25, 0.3, 0.35, 0.4, 0.45, 0.5])
    ap.add_argument("--margin", type=float, nargs="+", default=[0.0, 0.04, 0.08])
    a = ap.parse_args()
    raw = load_raw(get_settings().policy_file)
    for rep, mar in itertools.product(a.report, a.margin):
        print(json.dumps(evaluate(Path(a.data), raw, rep, mar)))


if __name__ == "__main__":
    main()
