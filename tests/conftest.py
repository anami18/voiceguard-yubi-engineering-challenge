from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from voiceguard.api.app import create_app
from voiceguard.core.config import ROOT, Settings, get_settings
from voiceguard.database.session import init_db, make_engine, make_session_factory
from voiceguard.services.ingest import IngestService
from voiceguard.services.policies import PolicyService

DATASET = ROOT / "data" / "synthetic_calls.jsonl"


def start_iso(minutes_ago: int = 30) -> str:
    return (datetime.now(timezone.utc) - timedelta(minutes=minutes_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_call(call_id: str = "t-1", turns: list[tuple[str, str]] | None = None, agent: str = "agent-t", ctype: str = "sales") -> dict:
    turns = turns or [("agent", "Hello, this call is recorded. How may I help?"), ("customer", "Tell me about the plan."),
                      ("agent", "Please read the terms carefully."), ("customer", "Thanks.")]
    return {"call_id": call_id, "agent_id": agent, "call_type": ctype, "started_at": start_iso(),
            "turns": [{"speaker": s, "text": t} for s, t in turns]}


@pytest.fixture()
def settings(tmp_path) -> Settings:
    base = get_settings()
    return Settings(**{**base.__dict__, "database_url": f"sqlite:///{tmp_path / 'test.db'}", "api_keys": frozenset(), "workers": 1})


@pytest.fixture()
def factory(settings):
    eng = make_engine(settings.database_url)
    init_db(eng)
    yield make_session_factory(eng)
    eng.dispose()


@pytest.fixture()
def policies(settings, factory) -> PolicyService:
    return PolicyService(settings, factory, ttl=0.0)


@pytest.fixture()
def ingest(settings, factory, policies) -> IngestService:
    return IngestService(settings, factory, policies)


@pytest.fixture()
def client(settings, factory):
    app = create_app(settings, factory)
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def seeded_client(client, settings):
    """API client over a database loaded (through the real ingestion path) with 250 dataset records."""
    from voiceguard.services.seed import load_dataset
    load_dataset(DATASET, client.app.state.ingest, client.app.state.factory, batch_size=125, workers=1, limit=250)
    return client
