"""Sensitive-data detection and masking. Raw sensitive values are never persisted."""
from __future__ import annotations

import re
import unicodedata

_SECRET = re.compile(r"(?i)\b(otp|one[- ]time[- ]password|pin|cvv|cvc|password|passcode)\b((?:\s+\w+){0,3}?\s*(?:is|was|=|:|-)\s*)(\d{3,8})\b")
_CARD = re.compile(r"(?<!\d)(?:\d[ .\-]?){12,18}\d(?!\d)")
_AADHAAR = re.compile(r"(?<!\d)\d{4}[ -]?\d{4}[ -]?\d{4}(?!\d)")
_PHONE = re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)")
_PAN = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.-]+\b")


def luhn_valid(digits: str) -> bool:
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def mask_text(text: str) -> tuple[str, list[str]]:
    """Return (masked_text, list_of_finding_types)."""
    findings: list[str] = []

    def secret(m: re.Match[str]) -> str:
        findings.append("SECRET")
        return f"{m.group(1)}{m.group(2)}[SECRET:{m.group(1).upper().replace(' ', '').replace('-', '')[:8]}]"

    def card(m: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        if luhn_valid(digits):
            findings.append("CARD")
            return f"[CARD:****{digits[-4:]}]"
        return m.group(0)

    def aadhaar(m: re.Match[str]) -> str:
        digits = re.sub(r"\D", "", m.group(0))
        findings.append("AADHAAR")
        return f"[AADHAAR:****{digits[-4:]}]"

    def simple(tag: str):
        def _f(m: re.Match[str]) -> str:
            findings.append(tag)
            return f"[{tag}]"
        return _f

    def pan(m: re.Match[str]) -> str:
        findings.append("PAN")
        return f"[PAN:****{m.group(0)[-2:]}]"

    out = _SECRET.sub(secret, text)
    out = _CARD.sub(card, out)
    out = _AADHAAR.sub(aadhaar, out)
    out = _PHONE.sub(simple("PHONE"), out)
    out = _PAN.sub(pan, out)
    out = _EMAIL.sub(simple("EMAIL"), out)
    return out, findings


_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060\ufeff]")


def sanitize_text(text: str) -> str:
    """Strip control characters, normalise unicode quotes/whitespace (input sanitisation)."""
    text = unicodedata.normalize("NFKC", text)          # folds full-width / compatibility characters
    text = _CONTROL.sub("", text)                        # control + zero-width + bidi override characters
    text = text.replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')
    return re.sub(r"[ \t\r\f\v]+", " ", text).strip()
