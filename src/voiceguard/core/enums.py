from __future__ import annotations

from enum import Enum


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return ("LOW", "MEDIUM", "HIGH", "CRITICAL").index(self.value)


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return ("LOW", "MEDIUM", "HIGH", "CRITICAL").index(self.value)


class Method(str, Enum):
    DETERMINISTIC = "DETERMINISTIC_RULE"
    SEMANTIC = "SEMANTIC_SIMILARITY"
    CONTEXTUAL = "CONTEXTUAL_SEMANTIC"
    CALL_LEVEL = "CALL_LEVEL_RULE"
    SENTINEL = "INVARIANT_SENTINEL"


class CallStatus(str, Enum):
    RECEIVED = "RECEIVED"        # streaming call still open
    PROCESSING = "PROCESSING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class AlertStatus(str, Enum):
    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    INVESTIGATING = "INVESTIGATING"
    RESOLVED = "RESOLVED"
    FALSE_POSITIVE = "FALSE_POSITIVE"


class AlertType(str, Enum):
    CRITICAL_VIOLATION = "CRITICAL_VIOLATION"
    HIGH_RISK_CALL = "HIGH_RISK_CALL"
    PROCESSING_FAILURE = "PROCESSING_FAILURE"
    INVARIANT_BREACH = "INVARIANT_BREACH"


class CallType(str, Enum):
    COLLECTIONS = "collections"
    SALES = "sales"
    SUPPORT = "support"
    ONBOARDING = "onboarding"
    OTHER = "other"


class Speaker(str, Enum):
    AGENT = "agent"
    CUSTOMER = "customer"
    SYSTEM = "system"


# Allowed alert workflow transitions.
ALERT_TRANSITIONS: dict[str, set[str]] = {
    "OPEN": {"ACKNOWLEDGED", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"},
    "ACKNOWLEDGED": {"INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"},
    "INVESTIGATING": {"RESOLVED", "FALSE_POSITIVE"},
    "RESOLVED": {"OPEN"},
    "FALSE_POSITIVE": {"OPEN"},
}
