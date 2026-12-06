"""Design system: palette, CSS and small HTML components."""
from __future__ import annotations

import html

SEV_COLOR = {"CRITICAL": "#dc2626", "HIGH": "#ea580c", "MEDIUM": "#d97706", "LOW": "#2563eb"}
RISK_COLOR = {**SEV_COLOR, "LOW": "#16a34a"}
PALETTE = ["#4f46e5", "#0ea5e9", "#14b8a6", "#f59e0b", "#ef4444", "#8b5cf6", "#64748b"]

CSS = """
<style>
html, body, [class*="css"] { font-family: -apple-system, 'Segoe UI', Inter, Roboto, Helvetica, Arial, sans-serif; }
.block-container { padding-top: 1.4rem; max-width: 1400px; }
section[data-testid="stSidebar"] { background: #0f172a; }
section[data-testid="stSidebar"] * { color: #e2e8f0 !important; }
.vg-brand { font-size: 1.35rem; font-weight: 800; letter-spacing: .3px; color: #fff; }
.vg-brand span { color: #818cf8; }
.vg-sub { color: #94a3b8; font-size: .75rem; margin-bottom: 1rem; }
.vg-title { font-size: 1.6rem; font-weight: 750; color: #0f172a; margin: 0 0 .15rem 0; }
.vg-caption { color: #64748b; font-size: .9rem; margin-bottom: 1rem; }
.vg-card { background: #fff; border: 1px solid #e2e8f0; border-radius: 12px; padding: 14px 16px; box-shadow: 0 1px 2px rgba(15,23,42,.04); height: 100%; }
.vg-kpi-label { color: #64748b; font-size: .72rem; text-transform: uppercase; letter-spacing: .6px; font-weight: 600; }
.vg-kpi-value { color: #0f172a; font-size: 1.75rem; font-weight: 750; line-height: 1.2; }
.vg-kpi-note { color: #94a3b8; font-size: .75rem; }
.vg-pill { display:inline-block; padding: 2px 9px; border-radius: 999px; font-size: .7rem; font-weight: 700; color: #fff; letter-spacing: .4px; }
.vg-turn { padding: 9px 12px; border-radius: 10px; margin: 6px 0; font-size: .92rem; line-height: 1.5; border: 1px solid #e2e8f0; }
.vg-turn.agent { background: #eef2ff; border-color: #c7d2fe; }
.vg-turn.customer { background: #f8fafc; }
.vg-turn .who { font-size: .68rem; font-weight: 700; text-transform: uppercase; letter-spacing: .5px; color: #64748b; margin-bottom: 2px; }
.vg-turn mark { padding: 1px 3px; border-radius: 4px; color: #111827; }
.vg-viol { border-left: 5px solid #dc2626; background: #fff; border-radius: 8px; padding: 10px 14px; margin: 8px 0; border-top: 1px solid #e2e8f0; border-right: 1px solid #e2e8f0; border-bottom: 1px solid #e2e8f0; }
.vg-ok { color: #16a34a; font-weight: 600; }
.vg-bar { height: 12px; border-radius: 6px; background: #e2e8f0; overflow: hidden; }
.vg-bar > div { height: 100%; }
</style>
"""


def pill(text: str, color: str) -> str:
    return f'<span class="vg-pill" style="background:{color}">{html.escape(str(text))}</span>'


def sev_pill(sev: str | None) -> str:
    return pill(sev or "-", SEV_COLOR.get(sev or "", "#64748b"))


def risk_pill(level: str | None) -> str:
    return pill(level or "N/A", RISK_COLOR.get(level or "", "#64748b"))


def kpi(label: str, value: str, note: str = "", color: str = "#0f172a") -> str:
    return (f'<div class="vg-card"><div class="vg-kpi-label">{html.escape(label)}</div>'
            f'<div class="vg-kpi-value" style="color:{color}">{html.escape(str(value))}</div>'
            f'<div class="vg-kpi-note">{html.escape(note)}</div></div>')


def risk_bar(score: float | None, level: str | None) -> str:
    s = max(0.0, min(100.0, score or 0.0))
    return (f'<div class="vg-bar"><div style="width:{s}%;background:{RISK_COLOR.get(level or "LOW", "#16a34a")}"></div></div>'
            f'<div class="vg-kpi-note">{s:.1f} / 100</div>')


def highlight(text: str, evidences: list[tuple[str, str]]) -> str:
    """HTML-escape `text`, then wrap each evidence span in <mark> coloured by severity."""
    out = html.escape(text)
    for ev, sev in evidences:
        e = html.escape(ev.strip())
        if e and e in out:
            out = out.replace(e, f'<mark style="background:{SEV_COLOR.get(sev, "#fde68a")}33;border-bottom:2px solid {SEV_COLOR.get(sev, "#d97706")}">{e}</mark>', 1)
    return out
