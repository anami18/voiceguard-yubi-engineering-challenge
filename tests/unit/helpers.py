from __future__ import annotations

from voiceguard.core.config import get_settings
from voiceguard.detection.engine import DetectionEngine
from voiceguard.detection.policy import build_policy_set, load_raw
from voiceguard.services.pipeline import analyze_raw

_RAW = load_raw(get_settings().policy_file)
PS = build_policy_set(_RAW, {}, 1)
ENGINE = DetectionEngine(PS)


def run(turns: list[tuple[str, str]]):
    raw = [(f"e{i}", s, t, None) for i, (s, t) in enumerate(turns)]
    return analyze_raw("unit", raw, ENGINE, PS)


def agent(text: str):
    return run([("agent", text)])


def policies(a) -> set[str]:
    return {v.policy_id for v in a.violations}
