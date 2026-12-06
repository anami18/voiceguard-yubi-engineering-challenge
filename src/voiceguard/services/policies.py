"""Policy lifecycle: load base YAML, apply DB overrides, version + hash every effective change."""
from __future__ import annotations

import json
import threading
import time
from typing import Any

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from voiceguard.core.config import Settings
from voiceguard.core.errors import NotFoundError, PolicyConfigError
from voiceguard.database.models import AuditLog, PolicyState, PolicyVersion, utcnow
from voiceguard.database.session import session_scope
from voiceguard.detection.engine import DetectionEngine
from voiceguard.detection.policy import PolicySet, build_policy_set, load_raw


class PolicyService:
    def __init__(self, settings: Settings, factory: sessionmaker[Session], ttl: float = 2.0):
        self._settings = settings
        self._factory = factory
        self._ttl = ttl
        self._lock = threading.Lock()
        self._cached: tuple[PolicySet, DetectionEngine] | None = None
        self._loaded_at = 0.0
        self.raw = load_raw(settings.policy_file)

    # ------------------------------------------------------------------
    def _overrides(self, s: Session) -> dict[str, dict[str, Any]]:
        return {r.policy_id: {"enabled": r.enabled, "severity": r.severity_override} for r in s.scalars(select(PolicyState))}

    def _resolve(self, s: Session) -> PolicySet:
        overrides = self._overrides(s)
        probe = build_policy_set(self.raw, overrides, 0)
        latest = s.scalars(select(PolicyVersion).order_by(PolicyVersion.revision.desc())).first()
        if latest and latest.content_hash == probe.content_hash:
            return build_policy_set(self.raw, overrides, latest.revision)
        rev = (latest.revision if latest else 0) + 1
        ps = build_policy_set(self.raw, overrides, rev)
        s.add(PolicyVersion(version=ps.version, content_hash=ps.content_hash, snapshot_json=json.dumps(ps.snapshot, default=str)))
        s.flush()
        return ps

    def current(self, force: bool = False) -> tuple[PolicySet, DetectionEngine]:
        with self._lock:
            if not force and self._cached and time.monotonic() - self._loaded_at < self._ttl:
                return self._cached
            for attempt in range(3):
                try:
                    with session_scope(self._factory) as s:
                        ps = self._resolve(s)
                    break
                except IntegrityError:        # another worker registered the same version first
                    if attempt == 2:
                        raise
            if self._cached and self._cached[0].version == ps.version and self._cached[0].content_hash == ps.content_hash:
                eng = self._cached[1]
            else:
                eng = DetectionEngine(ps)
            self._cached, self._loaded_at = (ps, eng), time.monotonic()
            return self._cached

    def update(self, policy_id: str, enabled: bool | None, severity: str | None, actor: str) -> PolicySet:
        if policy_id not in {p["id"] for p in self.raw["policies"]}:
            raise NotFoundError(f"unknown policy {policy_id}")
        with session_scope(self._factory) as s:
            st = s.get(PolicyState, policy_id) or PolicyState(policy_id=policy_id, enabled=True)
            before = {"enabled": st.enabled, "severity": st.severity_override}
            if enabled is not None:
                st.enabled = enabled
            if severity is not None:
                st.severity_override = severity
            st.updated_at, st.updated_by = utcnow(), actor
            s.add(st)
            s.flush()
            try:
                ps = self._resolve(s)
            except PolicyConfigError:
                s.rollback()
                raise
            s.add(AuditLog(actor=actor, action="POLICY_UPDATED", entity_type="policy", entity_id=policy_id,
                           detail=json.dumps({"before": before, "after": {"enabled": st.enabled, "severity": st.severity_override}}),
                           policy_version=ps.version))
        return self.current(force=True)[0]

    def describe(self) -> list[dict[str, Any]]:
        ps, _ = self.current()
        out = []
        for p in ps.policies.values():
            out.append({"id": p.id, "name": p.name, "category": p.category, "severity": p.severity, "enabled": p.enabled,
                        "description": p.description, "rule_count": len(p.rules), "exemplar_count": len(p.exemplars),
                        "rules": [{"id": r.id, "type": r.type, "confidence": r.confidence, "negation_aware": r.negation_aware} for r in p.rules],
                        "policy_version": ps.version})
        return out

    def versions(self) -> list[dict[str, Any]]:
        with session_scope(self._factory) as s:
            return [{"revision": v.revision, "version": v.version, "content_hash": v.content_hash, "created_at": v.created_at.isoformat(),
                     "created_by": v.created_by} for v in s.scalars(select(PolicyVersion).order_by(PolicyVersion.revision.desc()))]
