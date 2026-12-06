"""Pydantic request schemas with strict validation."""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from voiceguard.core.enums import CallType, Speaker
from voiceguard.utils.masking import sanitize_text

ID_PATTERN = r"^[A-Za-z0-9_\-:.]{1,64}$"
EVENT_ID_PATTERN = r"^[A-Za-z0-9_\-:.]{1,96}$"
MIN_TS = datetime(2000, 1, 1, tzinfo=timezone.utc)
MAX_TEXT = 4000
MAX_TURNS = 500


def _utc(v: datetime) -> datetime:
    return v.replace(tzinfo=timezone.utc) if v.tzinfo is None else v.astimezone(timezone.utc)


def _check_ts(v: datetime | None) -> datetime | None:
    if v is None:
        return None
    v = _utc(v)
    if v < MIN_TS:
        raise ValueError("timestamp before 2000-01-01")
    if v > datetime.now(timezone.utc) + timedelta(minutes=10):
        raise ValueError("timestamp is in the future")
    return v


class TurnIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    event_id: str | None = Field(default=None, pattern=EVENT_ID_PATTERN)
    speaker: Speaker
    text: str = Field(min_length=1, max_length=MAX_TEXT)
    timestamp: datetime | None = None

    @field_validator("text")
    @classmethod
    def _clean(cls, v: str) -> str:
        v = sanitize_text(v)
        if not v:
            raise ValueError("text is empty after sanitisation")
        return v

    @field_validator("timestamp")
    @classmethod
    def _ts(cls, v):
        return _check_ts(v)


class CallIn(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    call_id: str = Field(pattern=ID_PATTERN)
    agent_id: str = Field(pattern=ID_PATTERN)
    call_type: CallType = CallType.OTHER
    started_at: datetime
    turns: list[TurnIn] = Field(min_length=1, max_length=MAX_TURNS)
    metadata: dict[str, Any] = Field(default_factory=dict)

    @field_validator("started_at")
    @classmethod
    def _ts(cls, v):
        return _check_ts(v)

    @field_validator("metadata")
    @classmethod
    def _meta(cls, v):
        if len(v) > 20 or len(json.dumps(v, default=str)) > 4000:
            raise ValueError("metadata too large (max 20 keys / 4000 chars)")
        return v

    @model_validator(mode="after")
    def _ordering(self):
        for t in self.turns:
            if t.timestamp is not None and t.timestamp < self.started_at - timedelta(seconds=1):
                raise ValueError("turn timestamp precedes call start")
        ids = [t.event_id for t in self.turns if t.event_id]
        if len(ids) != len(set(ids)):
            raise ValueError("duplicate event_id inside call")
        return self

    def content_hash(self) -> str:
        canon = {"call_id": self.call_id, "agent_id": self.agent_id, "call_type": self.call_type.value,
                 "started_at": self.started_at.isoformat(),
                 "turns": [[t.speaker.value, t.text, t.timestamp.isoformat() if t.timestamp else None] for t in self.turns]}
        return hashlib.sha256(json.dumps(canon, sort_keys=True).encode()).hexdigest()


class EventIn(BaseModel):
    """Streaming-style single utterance event."""
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    event_id: str = Field(pattern=EVENT_ID_PATTERN)
    call_id: str = Field(pattern=ID_PATTERN)
    agent_id: str = Field(pattern=ID_PATTERN)
    call_type: CallType = CallType.OTHER
    seq: int = Field(ge=0, le=100000)
    speaker: Speaker
    text: str = Field(min_length=1, max_length=MAX_TEXT)
    timestamp: datetime
    final: bool = False

    @field_validator("text")
    @classmethod
    def _clean(cls, v: str) -> str:
        v = sanitize_text(v)
        if not v:
            raise ValueError("text is empty after sanitisation")
        return v

    @field_validator("timestamp")
    @classmethod
    def _ts(cls, v):
        return _check_ts(v)

    def content_hash(self) -> str:
        return hashlib.sha256(json.dumps([self.call_id, self.seq, self.speaker.value, self.text, self.timestamp.isoformat()]).encode()).hexdigest()


class BatchIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    calls: list[Any] = Field(min_length=1)


class AlertUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: str | None = None
    assignee: str | None = Field(default=None, max_length=64)
    notes: str | None = Field(default=None, max_length=2000)
    actor: str = Field(default="analyst", max_length=64)


class ReviewIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    verdict: str = Field(pattern="^(CONFIRMED|FALSE_POSITIVE)$")
    actor: str = Field(default="analyst", max_length=64)


class PolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    severity: str | None = Field(default=None, pattern="^(LOW|MEDIUM|HIGH|CRITICAL)$")
    actor: str = Field(default="admin", max_length=64)


class PolicyTest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    text: str = Field(min_length=1, max_length=MAX_TEXT)
    speaker: Speaker = Speaker.AGENT
