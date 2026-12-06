"""Pure analysis pipeline (mask -> detect -> invariant enforcement -> risk). No database access."""
from __future__ import annotations

import time
from datetime import datetime

from voiceguard.detection.engine import DetectionEngine
from voiceguard.detection.policy import PolicySet
from voiceguard.invariants.engine import check_risk, enforce_pre_commit
from voiceguard.models.types import CallAnalysis, MaskedTurn
from voiceguard.risk.scoring import assess, unique_violations
from voiceguard.utils.masking import mask_text, sanitize_text

RawTurn = tuple[str, str, str, "datetime | None"]     # (event_id, speaker, text, timestamp)


def mask_turns(raw_turns: list[RawTurn]) -> tuple[list[MaskedTurn], dict[str, int]]:
    masked, pii = [], {}
    for i, (eid, sp, tx, ts) in enumerate(raw_turns):
        m, found = mask_text(sanitize_text(tx))          # defence in depth: sanitise even if the caller skipped schema validation
        for f in found:
            pii[f] = pii.get(f, 0) + 1
        masked.append(MaskedTurn(i, eid, sp, m, ts, tuple(found)))
    return masked, pii


def analyze(call_id: str, raw_turns: list[RawTurn], masked: list[MaskedTurn], pii: dict[str, int],
            engine: DetectionEngine, ps: PolicySet) -> CallAnalysis:
    t0 = time.perf_counter()
    det = engine.detect(masked)
    scan = [(t.index, t.speaker, sanitize_text(raw[2])) for t, raw in zip(masked, raw_turns)]
    violations, repairs = enforce_pre_commit(call_id, scan, masked, det.violations, ps)
    violations = unique_violations(violations)
    risk = assess(violations, ps)
    check_risk(risk, violations, ps)
    return CallAnalysis(call_id=call_id, turns=masked, violations=violations, suppressed=det.suppressed, risk=risk,
                        policy_version=ps.version, latency_ms=(time.perf_counter() - t0) * 1000.0, repairs=repairs,
                        pii_findings=pii)


def analyze_raw(call_id: str, raw_turns: list[RawTurn], engine: DetectionEngine, ps: PolicySet) -> CallAnalysis:
    masked, pii = mask_turns(raw_turns)
    return analyze(call_id, raw_turns, masked, pii, engine, ps)
