"""Policy loading, validation, effective-policy resolution and versioning."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from voiceguard.core.enums import Severity
from voiceguard.core.errors import PolicyConfigError

VALID_SEVERITY = {s.value for s in Severity}


@dataclass(frozen=True)
class Rule:
    id: str
    type: str                          # regex | call_rule
    confidence: float
    pattern: re.Pattern[str] | None = None
    check: str = ""
    negation_aware: bool = False
    severity: str | None = None
    params: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Policy:
    id: str
    name: str
    category: str
    severity: str
    description: str
    enabled: bool
    rules: tuple[Rule, ...]
    exemplars: tuple[str, ...] = ()
    context_prompts: tuple[str, ...] = ()
    context_risk_prompts: tuple[str, ...] = ()
    negation_sensitive: bool = True


@dataclass(frozen=True)
class PolicySet:
    version: str
    content_hash: str
    policies: dict[str, Policy]
    risk: dict[str, Any]
    semantic: dict[str, Any]
    negation_cues: frozenset[str]
    benign_context: re.Pattern[str]
    benign_exemplars: tuple[str, ...]
    snapshot: dict[str, Any]

    def enabled(self) -> list[Policy]:
        return [p for p in self.policies.values() if p.enabled]


def load_raw(path: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise PolicyConfigError(f"cannot read policy file {path}: {exc}") from exc
    if not isinstance(data, dict) or not data.get("policies"):
        raise PolicyConfigError("policy file must define a non-empty 'policies' list")
    return data


def build_policy_set(raw: dict[str, Any], overrides: dict[str, dict[str, Any]] | None = None,
                     revision: int = 0) -> PolicySet:
    overrides = overrides or {}
    seen: set[str] = set()
    policies: dict[str, Policy] = {}
    for p in raw["policies"]:
        pid = p.get("id")
        if not pid or pid in seen:
            raise PolicyConfigError(f"missing or duplicate policy id: {pid!r}")
        seen.add(pid)
        ov = overrides.get(pid, {})
        sev = ov.get("severity") or p.get("severity")
        if sev not in VALID_SEVERITY:
            raise PolicyConfigError(f"{pid}: invalid severity {sev!r}")
        rules = []
        for r in p.get("rules", []):
            rtype = r.get("type")
            if rtype not in {"regex", "call_rule"}:
                raise PolicyConfigError(f"{pid}/{r.get('id')}: unknown rule type {rtype!r}")
            if r.get("severity") and r["severity"] not in VALID_SEVERITY:
                raise PolicyConfigError(f"{pid}/{r.get('id')}: invalid severity")
            conf = float(r.get("confidence", 0.8))
            if not 0.0 <= conf <= 1.0:
                raise PolicyConfigError(f"{pid}/{r.get('id')}: confidence out of range")
            pattern = None
            if rtype == "regex":
                try:
                    pattern = re.compile(r["pattern"], re.IGNORECASE)
                except (re.error, KeyError) as exc:
                    raise PolicyConfigError(f"{pid}/{r.get('id')}: bad pattern: {exc}") from exc
            params = {k: v for k, v in r.items() if k not in {"id", "type", "pattern", "check", "confidence", "negation_aware", "severity"}}
            rules.append(Rule(r["id"], rtype, conf, pattern, r.get("check", ""), bool(r.get("negation_aware", False)),
                              r.get("severity"), params))
        sem = p.get("semantic", {}) or {}
        policies[pid] = Policy(
            id=pid, name=p["name"], category=p["category"], severity=sev, description=p.get("description", ""),
            enabled=bool(ov.get("enabled", True)), rules=tuple(rules),
            exemplars=tuple(sem.get("exemplars", [])), context_prompts=tuple(sem.get("context_prompts", [])),
            context_risk_prompts=tuple(sem.get("context_risk_prompts", [])),
            negation_sensitive=bool(sem.get("negation_sensitive", True)))
    risk = raw.get("risk", {})
    thr = risk.get("thresholds", {})
    if not (0 < thr.get("MEDIUM", 25) < thr.get("HIGH", 50) < thr.get("CRITICAL", 75) <= 100):
        raise PolicyConfigError("risk thresholds must satisfy 0 < MEDIUM < HIGH < CRITICAL <= 100")
    snapshot = {
        "base_version": raw.get("version", "0"),
        "policies": {pid: {"enabled": p.enabled, "severity": p.severity, "category": p.category,
                           "rules": [r.id for r in p.rules]} for pid, p in policies.items()},
        "risk": risk, "semantic": raw.get("semantic", {}),
    }   # NOTE: revision is deliberately excluded so the hash identifies *content*, not its version number
    digest = hashlib.sha256(json.dumps({"snapshot": snapshot, "raw": raw}, sort_keys=True, default=str).encode()).hexdigest()
    return PolicySet(
        version=f"{raw.get('version', '0')}+r{revision}", content_hash=digest, policies=policies, risk=risk,
        semantic=raw.get("semantic", {}), negation_cues=frozenset(raw.get("negation_cues", [])),
        benign_context=re.compile(raw.get("benign_context", r"(?!x)x"), re.IGNORECASE),
        benign_exemplars=tuple(raw.get("benign_exemplars", [])), snapshot=snapshot)
