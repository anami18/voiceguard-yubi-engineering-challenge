"""Text helpers: sentence splitting, negation windows, semantic normalisation."""
from __future__ import annotations

import re

_SENT = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9\[\"'])")      # lowercase continuation ("guarantee... returns") is not a boundary
_TOKEN = re.compile(r"[a-z0-9']+")

# Light synonym canonicalisation so paraphrases share vocabulary with exemplars.
_SYN = {
    "assure": "guarantee", "assured": "guarantee", "promise": "guarantee", "promised": "guarantee",
    "swear": "guarantee", "ensure": "guarantee", "certain": "sure", "certainly": "sure",
    "definitely": "sure", "surely": "sure", "absolutely": "sure", "profits": "profit",
    "earnings": "profit", "gains": "profit", "gain": "profit", "income": "profit", "returns": "profit",
    "return": "profit", "loss": "lose", "losses": "lose", "losing": "lose", "lost": "lose",
    "erased": "waive", "erase": "waive", "cleared": "waive", "forgive": "waive", "cancel": "waive",
    "concession": "waive", "waived": "waive", "penalty": "charge", "penalties": "charge",
    "fee": "charge", "fees": "charge", "charges": "charge", "costs": "charge", "cost": "charge",
    "sanctioned": "approve", "approved": "approve", "approval": "approve", "cleared": "approve",
    "relatives": "family", "neighbours": "family", "neighbors": "family", "wife": "family",
    "husband": "family", "parents": "family", "employer": "office", "boss": "office",
    "colleagues": "office", "fool": "stupid", "idiot": "stupid", "moron": "stupid", "brainless": "stupid",
    "clueless": "stupid", "useless": "stupid", "otp": "password", "pin": "password", "cvv": "password",
    "passcode": "password", "customer": "caller", "client": "caller", "borrower": "caller",
}


def split_sentences(text: str) -> list[str]:
    parts = [p.strip() for p in _SENT.split(text) if p.strip()]
    return parts or ([text.strip()] if text.strip() else [])


def tokens(text: str) -> list[str]:
    return _TOKEN.findall(text.lower())


def _stem(tok: str) -> str:
    tok = _SYN.get(tok, tok)
    for suf in ("ing", "ed", "es", "s"):
        if len(tok) > 4 and tok.endswith(suf):
            tok = tok[: -len(suf)]
            break
    return _SYN.get(tok, tok)


def normalize_for_semantics(text: str) -> str:
    return " ".join(_stem(t) for t in tokens(text))


# Idioms whose negation word does not negate the surrounding commitment ("do not worry, I will waive ...").
_IDIOMS = re.compile(r"\b(do not|don't|dont) (you )?(worry|hesitate|panic|fret)\b|\bno (problem|worries|issue|issues)\b|\bnot a problem\b|\bwhy not\b", re.I)

# Words that may sit between a negation cue and the negated verb ("do NOT really want to", "cannot ever offer").
_FILLER = frozenset("""i we you they will would can could shall should may might am is are was were be been being do does did to going
able ever really any a an the ll have has had just even also i'll we'll you'll i'm we're you're offer provide give make claim say state
mention allow permit possibly actually""".split())
_AFTER_OK = frozenset("is are be been being can could will would ever possible allowed permitted valid true applicable".split())


def _blank_idioms(text: str) -> str:
    return _IDIOMS.sub(lambda m: " " * len(m.group(0)), text)


def _is_cue(t: str, cues: frozenset[str]) -> bool:
    return t in cues or t.endswith("n't")


def has_negation_near(sentence: str, start: int, end: int, cues: frozenset[str], before: int = 5, after: int = 3) -> bool:
    """Scope-aware negation: a cue negates the match only if separated from it by filler words alone.

    "we do not guarantee returns" -> negated;  "if you do not pay today we will send people" -> NOT negated
    (the cue negates 'pay', and 'pay' is not filler).
    """
    low = _blank_idioms(sentence.lower())
    for t in reversed(tokens(low[:start])[-before:]):
        if _is_cue(t, cues):
            return True
        if t not in _FILLER:
            break
    for t in tokens(low[end:])[:after]:
        if _is_cue(t, cues):
            return True
        if t not in _AFTER_OK:
            break
    return False


def sentence_has_negation(sentence: str, cues: frozenset[str]) -> bool:
    return any(_is_cue(t, cues) for t in tokens(_blank_idioms(sentence.lower())))
