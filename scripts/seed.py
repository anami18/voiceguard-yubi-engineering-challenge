#!/usr/bin/env python3
"""Initialise the database and load the demonstration dataset (idempotent)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sqlalchemy import func, select  # noqa: E402

from voiceguard.core.config import get_settings  # noqa: E402
from voiceguard.core.logging import configure_logging  # noqa: E402
from voiceguard.database.models import Call  # noqa: E402
from voiceguard.database.session import init_db, make_engine, make_session_factory, session_scope  # noqa: E402
from voiceguard.services.ingest import IngestService  # noqa: E402
from voiceguard.services.policies import PolicyService  # noqa: E402
from voiceguard.services.seed import load_dataset  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default=None)
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--workers", type=int, default=None)
    ap.add_argument("--if-empty", action="store_true", help="skip when the database already contains calls")
    a = ap.parse_args()
    st = get_settings()
    configure_logging("WARNING")
    eng = make_engine(st.database_url)
    init_db(eng)
    f = make_session_factory(eng)
    with session_scope(f) as s:
        existing = s.scalar(select(func.count()).select_from(Call)) or 0
    if a.if_empty and existing:
        print(f"[seed] database already holds {existing} calls - skipping")
        return
    svc = IngestService(st, f, PolicyService(st, f))
    out = load_dataset(Path(a.dataset) if a.dataset else st.dataset_path, svc, f, workers=a.workers, limit=a.limit)
    print("[seed]", json.dumps(out))


if __name__ == "__main__":
    main()
