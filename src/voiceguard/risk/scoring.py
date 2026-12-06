"""Transparent, configurable risk scoring.

contribution_i = clamp(severity_weight * confidence * category_multiplier * review_factor, 0, 0.99)
Within one policy, k-th strongest occurrence is discounted by decay**k  (no double counting).
Per-policy risk p_j = 1 - prod(1 - decay**k * c_jk);  total = 1 - prod(1 - p_j);  score = 100 * total.
A deterministic CRITICAL violation floors the call at the CRITICAL threshold (cannot be diluted).
"""
from __future__ import annotations

from collections import defaultdict

from voiceguard.core.enums import Method, RiskLevel, Severity
from voiceguard.detection.policy import PolicySet
from voiceguard.models.types import RiskAssessment, ViolationRecord

DEFAULT_WEIGHTS = {"LOW": 0.10, "MEDIUM": 0.25, "HIGH": 0.55, "CRITICAL": 0.90}


def level_for(score: float, thresholds: dict[str, float]) -> RiskLevel:
    if score >= thresholds.get("CRITICAL", 75):
        return RiskLevel.CRITICAL
    if score >= thresholds.get("HIGH", 50):
        return RiskLevel.HIGH
    if score >= thresholds.get("MEDIUM", 25):
        return RiskLevel.MEDIUM
    return RiskLevel.LOW


def unique_violations(violations: list[ViolationRecord]) -> list[ViolationRecord]:
    """Collapse duplicates: one violation per (policy, turn) - the strongest."""
    best: dict[tuple[str, int], ViolationRecord] = {}
    for v in violations:
        k = (v.policy_id, v.turn_index)
        if k not in best or v.confidence > best[k].confidence:
            best[k] = v
    return list(best.values())


def assess(violations: list[ViolationRecord], ps: PolicySet) -> RiskAssessment:
    cfg = ps.risk
    weights = {**DEFAULT_WEIGHTS, **cfg.get("severity_weights", {})}
    cat_mult = cfg.get("category_multipliers", {})
    decay = float(cfg.get("repeat_decay", 0.5))
    review_factor = float(cfg.get("needs_review_factor", 0.5))
    thresholds = cfg.get("thresholds", {"MEDIUM": 25, "HIGH": 50, "CRITICAL": 75})
    uniq = unique_violations(violations)
    if not uniq:
        return RiskAssessment(0.0, RiskLevel.LOW.value, ["No policy violations detected: risk score 0."], [])

    by_policy: dict[str, list[tuple[float, ViolationRecord]]] = defaultdict(list)
    for v in uniq:
        c = weights[v.severity] * v.confidence * float(cat_mult.get(v.category, 1.0))
        if v.needs_review:
            c *= review_factor
        by_policy[v.policy_id].append((min(max(c, 0.0), 0.99), v))

    contributions, survive_all = [], 1.0
    explanation: list[str] = []
    for pid, items in sorted(by_policy.items()):
        items.sort(key=lambda x: -x[0])
        survive = 1.0
        for k, (c, v) in enumerate(items):
            eff = c * (decay ** k)
            survive *= 1.0 - eff
            contributions.append({"policy_id": pid, "severity": v.severity, "confidence": round(v.confidence, 3),
                                  "turn_index": v.turn_index, "occurrence": k + 1, "effective_weight": round(eff, 4),
                                  "method": v.method, "needs_review": v.needs_review})
        p = 1.0 - survive
        survive_all *= 1.0 - p
        top = items[0][1]
        explanation.append(f"{pid} [{top.severity}] x{len(items)} occurrence(s), top confidence {top.confidence:.2f} -> policy risk {p * 100:.1f}")
    score = round(100.0 * (1.0 - survive_all), 1)
    floor_hit = False
    if cfg.get("critical_floor", True) and any(
            v.severity == Severity.CRITICAL.value and v.method in (Method.DETERMINISTIC.value, Method.SENTINEL.value) for v in uniq):
        floor = float(thresholds.get("CRITICAL", 75))
        if score < floor:
            score, floor_hit = floor, True
    score = min(max(score, 0.0), 100.0)
    level = level_for(score, thresholds)
    explanation.append(f"Combined score {score:.1f} => {level.value} (thresholds: " + ", ".join(f"{k}>={v}" for k, v in thresholds.items()) + ").")
    if floor_hit:
        explanation.append("Critical floor applied: a deterministic CRITICAL violation cannot be diluted by other signals.")
    return RiskAssessment(score, level.value, explanation, contributions)
