"""Environment-driven configuration (no secrets in code)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def _int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    database_url: str
    policy_file: Path
    api_keys: frozenset[str]          # empty => auth disabled (local demo)
    max_body_bytes: int
    max_batch_size: int
    max_turns: int
    max_turn_chars: int
    workers: int
    log_level: str
    api_url: str
    dataset_path: Path

    @property
    def auth_enabled(self) -> bool:
        return bool(self.api_keys)


def get_settings() -> Settings:
    keys = os.environ.get("VOICEGUARD_API_KEYS", "")
    return Settings(
        database_url=os.environ.get("VOICEGUARD_DATABASE_URL", f"sqlite:///{ROOT / 'data' / 'voiceguard.db'}"),
        policy_file=Path(os.environ.get("VOICEGUARD_POLICY_FILE", ROOT / "config" / "policies.yaml")),
        api_keys=frozenset(k.strip() for k in keys.split(",") if k.strip()),
        max_body_bytes=_int("VOICEGUARD_MAX_BODY_BYTES", 5_000_000),
        max_batch_size=_int("VOICEGUARD_MAX_BATCH_SIZE", 1000),
        max_turns=_int("VOICEGUARD_MAX_TURNS", 500),
        max_turn_chars=_int("VOICEGUARD_MAX_TURN_CHARS", 4000),
        workers=_int("VOICEGUARD_WORKERS", 2),
        log_level=os.environ.get("VOICEGUARD_LOG_LEVEL", "INFO"),
        api_url=os.environ.get("VOICEGUARD_API_URL", "http://127.0.0.1:8000"),
        dataset_path=Path(os.environ.get("VOICEGUARD_DATASET", ROOT / "data" / "synthetic_calls.jsonl")),
    )
