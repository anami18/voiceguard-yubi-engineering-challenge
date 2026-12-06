from __future__ import annotations

import json
import os
import platform
import sqlite3
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "scripts"))
RESULTS = ROOT / "docs" / "results" / "benchmark.json"


def environment() -> dict:
    import numpy, sklearn, sqlalchemy, fastapi, pydantic
    cpu = "unknown"
    try:
        for line in open("/proc/cpuinfo"):
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip(); break
    except OSError:
        pass
    mem = None
    try:
        mem = round(int([l for l in open("/proc/meminfo") if l.startswith("MemTotal")][0].split()[1]) / 1024 / 1024, 2)
    except OSError:
        pass
    return {"platform": platform.platform(), "cpu_model": cpu, "logical_cpus": os.cpu_count(), "ram_gb": mem,
            "python": platform.python_version(), "sqlite": sqlite3.sqlite_version, "numpy": numpy.__version__,
            "scikit_learn": sklearn.__version__, "sqlalchemy": sqlalchemy.__version__, "fastapi": fastapi.__version__,
            "pydantic": pydantic.__version__}


def pct(vals, q):
    import numpy as np
    return round(float(np.percentile(vals, q)), 3) if len(vals) else None


def merge_results(key: str, value: dict) -> None:
    RESULTS.parent.mkdir(parents=True, exist_ok=True)
    data = json.loads(RESULTS.read_text()) if RESULTS.exists() else {}
    data[key] = value
    data["environment"] = environment()
    RESULTS.write_text(json.dumps(data, indent=2))
