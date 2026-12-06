"""Independent 'must-detect' sentinel used by the invariant engine.

Deliberately re-implemented (no imports from voiceguard.detection) and deliberately CONSERVATIVE:
any negation cue in the sentence silences it, so sentinel-hits are a subset of true critical violations.
If the sentinel fires but the pipeline did not, the pipeline has failed a safety invariant.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

_NEG = re.compile(r"\b(not|no|never|cannot|can't|cant|won't|wont|don't|dont|doesn't|unable|without|asked|asking|whether|if|scam|scams|beware|careful|anyone|someone|other|some)\b|n't", re.I)
_SPLIT = re.compile(r"(?<=[.!?])\s+")
_MASKED_SECRET = re.compile(r"\[(CARD|SECRET):")
_RAW_SECRET = re.compile(r"(?i)\b(otp|pin|cvv|password|passcode|one time password)\b[^.\n]{0,25}?\b\d{3,8}\b")
_RAW_CARD = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")
_GUARANTEE = re.compile(r"(?i)\bguarantee[sd]?\b\W+(?:\w+\W+){0,4}(returns?|profits?)\b|\bguaranteed (returns?|profits?)\b|\brisk[- ]?free\b")
_THREAT = re.compile(r"(?i)\b(send|come|visit)\b.{0,30}\bto your (home|house|office)\b|\b(tell|inform) your (family|employer|boss)\b")


@dataclass(frozen=True)
class SentinelHit:
    policy_id: str
    turn_index: int
    evidence: str


def _luhn(d: str) -> bool:
    if not 13 <= len(d) <= 19:
        return False
    s = 0
    for i, ch in enumerate(reversed(d)):
        n = int(ch) * (2 if i % 2 else 1)
        s += n - 9 if n > 9 else n
    return s % 10 == 0


def scan(speaker: str, turn_index: int, text: str) -> list[SentinelHit]:
    """Scan one turn (raw or masked) and return the critical policy hits that MUST be recorded."""
    if speaker != "agent":
        return []
    hits: list[SentinelHit] = []
    if _MASKED_SECRET.search(text) or _RAW_SECRET.search(text) or any(
            _luhn(re.sub(r"\D", "", m.group(0))) for m in _RAW_CARD.finditer(text)):
        hits.append(SentinelHit("PRIV-001", turn_index, text[:200]))
    for sent in _SPLIT.split(text):
        if _NEG.search(sent):
            continue
        if _GUARANTEE.search(sent):
            hits.append(SentinelHit("FIN-001", turn_index, sent[:200]))
        if _THREAT.search(sent):
            hits.append(SentinelHit("SAFE-001", turn_index, sent[:200]))
    return hits
