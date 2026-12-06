"""Plain data containers shared across the pipeline (no I/O, no ORM)."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass(frozen=True)
class MaskedTurn:
    index: int
    event_id: str
    speaker: str
    text: str                     # masked text only
    timestamp: datetime | None = None
    pii_types: tuple[str, ...] = ()


@dataclass
class ViolationRecord:
    policy_id: str
    category: str
    severity: str                 # effective severity
    base_severity: str
    confidence: float
    evidence: str
    explanation: str
    method: str
    turn_index: int
    event_id: str
    rule_id: str = ""
    needs_review: bool = False
    policy_version: str = ""

    def dedupe_key(self, call_id: str) -> str:
        import hashlib
        raw = f"{call_id}|{self.policy_id}|{self.event_id}|{self.rule_id}|{self.method}"
        return hashlib.sha1(raw.encode()).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in (
            "policy_id", "category", "severity", "base_severity", "confidence", "evidence",
            "explanation", "method", "turn_index", "event_id", "rule_id", "needs_review", "policy_version")}


@dataclass
class DetectionResult:
    violations: list[ViolationRecord] = field(default_factory=list)
    suppressed: list[dict[str, Any]] = field(default_factory=list)   # matches dropped by negation/benign context


@dataclass
class RiskAssessment:
    score: float
    level: str
    explanation: list[str]
    contributions: list[dict[str, Any]]


@dataclass
class CallAnalysis:
    call_id: str
    turns: list[MaskedTurn]
    violations: list[ViolationRecord]
    suppressed: list[dict[str, Any]]
    risk: RiskAssessment
    policy_version: str
    latency_ms: float
    repairs: list[str] = field(default_factory=list)       # invariant repairs applied
    pii_findings: dict[str, int] = field(default_factory=dict)
