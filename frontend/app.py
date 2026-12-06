"""VoiceGuard enterprise dashboard (Streamlit). All data comes from the REST API."""
from __future__ import annotations

import json
import sys
from datetime import date, datetime, timedelta
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from frontend import client  # noqa: E402
from frontend.style import CSS, PALETTE, RISK_COLOR, SEV_COLOR, highlight, kpi, risk_bar, risk_pill, sev_pill  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PAGES = ["Executive Overview", "Live Call Monitoring", "Call Investigation", "Policy Violations", "Risk Analytics",
         "Audit Logs", "Policy Management", "System Performance"]
CATEGORIES = ["PRIVACY", "FINANCIAL_PROMISE", "MISLEADING", "PROHIBITED_COMMITMENT", "SAFETY", "COMPLIANCE"]
SEVS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


# ------------------------------------------------------------------ helpers
@st.cache_data(ttl=5, show_spinner=False)
def api_get(path: str, **params):
    return client.get(path, **params)


def refresh() -> None:
    api_get.clear()


def fail(exc: Exception) -> None:
    st.error(f"⚠️ {exc}")
    st.caption("The dashboard could not load data. Check that the API is running, then press **Refresh**.")
    st.stop()


def fetch(path: str, **params):
    try:
        return api_get(path, **params)
    except client.ApiError as exc:
        fail(exc)


def header(title: str, caption: str) -> None:
    c1, c2 = st.columns([6, 1])
    c1.markdown(f'<div class="vg-title">{title}</div><div class="vg-caption">{caption}</div>', unsafe_allow_html=True)
    if c2.button("⟳ Refresh", key=f"refresh_{title}", width="stretch"):
        refresh()
        st.rerun()


def goto(page: str, call_id: str | None = None) -> None:
    st.session_state["_goto"] = page
    if call_id:
        st.session_state["inv_call"] = call_id


def fmt_pct(x) -> str:
    return "n/a" if x is None else f"{x * 100:.1f}%"


def plot(fig) -> None:
    fig.update_layout(margin=dict(l=10, r=10, t=40, b=10), paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      font=dict(family="Segoe UI, Inter, sans-serif", size=12), legend=dict(orientation="h", y=-0.15))
    st.plotly_chart(fig, width="stretch")


def calls_df(items: list[dict]) -> pd.DataFrame:
    df = pd.DataFrame(items)
    if df.empty:
        return df
    df["started_at"] = pd.to_datetime(df["started_at"]).dt.strftime("%Y-%m-%d %H:%M")
    return df[["call_id", "agent_id", "call_type", "started_at", "status", "risk_level", "risk_score", "violation_count", "policy_version"]]


# ------------------------------------------------------------------ pages
def page_overview() -> None:
    header("Executive Overview", "Fleet-wide safety posture across all audited voice-agent calls")
    s = fetch("/v1/analytics/summary")
    if not s["total_calls"]:
        st.info("No calls processed yet. Ingest calls through the API or use **Live Call Monitoring → Replay sample traffic**.")
        return
    cols = st.columns(6)
    items = [("Calls processed", f"{s['completed']:,}", f"{s['failed']} failed · {s['duplicates_ignored']} duplicates ignored", "#0f172a"),
             ("Calls passed", f"{s['passed']:,}", "no violations detected", "#16a34a"),
             ("Calls flagged", f"{s['flagged']:,}", "≥ 1 violation", "#ea580c"),
             ("Violation rate", fmt_pct(s["flag_rate"]), f"{s['violations_total']:,} violations total", "#0f172a"),
             ("Critical violations", f"{s['critical_violations']:,}", f"{s['critical_calls']} CRITICAL-risk calls", "#dc2626"),
             ("Open alerts", f"{sum(s['open_alerts_by_severity'].values()):,}", "needs analyst attention", "#4f46e5")]
    for c, (a, b, n, col) in zip(cols, items):
        c.markdown(kpi(a, b, n, col), unsafe_allow_html=True)
    st.write("")
    c1, c2 = st.columns(2)
    rd = s["risk_distribution"]
    fig = go.Figure(go.Pie(labels=list(rd), values=list(rd.values()), hole=.62, sort=False,
                           marker=dict(colors=[RISK_COLOR[k] for k in rd]), textinfo="label+percent"))
    fig.update_layout(title="Risk distribution", showlegend=False)
    with c1:
        plot(fig)
    cat = s["violations_by_category"]
    if cat:
        d = pd.DataFrame({"category": list(cat), "violations": list(cat.values())}).sort_values("violations")
        with c2:
            plot(px.bar(d, x="violations", y="category", orientation="h", title="Violations by category", color_discrete_sequence=[PALETTE[0]]))
    ts = fetch("/v1/analytics/timeseries")
    if ts:
        d = pd.DataFrame(ts)
        fig = go.Figure()
        fig.add_bar(x=d["date"], y=d["calls"], name="Calls", marker_color="#c7d2fe")
        fig.add_scatter(x=d["date"], y=d["flagged"], name="Flagged", line=dict(color="#ea580c", width=3))
        fig.add_scatter(x=d["date"], y=d["critical"], name="CRITICAL", line=dict(color="#dc2626", width=3, dash="dot"))
        fig.update_layout(title="Daily trend")
        plot(fig)
    ag = fetch("/v1/analytics/agents")
    st.markdown("##### Highest-risk agents")
    if ag:
        st.dataframe(pd.DataFrame(ag).head(10), hide_index=True, width="stretch")


def _live_body() -> None:
    s = fetch("/v1/analytics/summary")
    perf = fetch("/v1/analytics/performance")
    c = st.columns(5)
    c[0].markdown(kpi("Completed", f"{s['completed']:,}"), unsafe_allow_html=True)
    c[1].markdown(kpi("Failed", f"{s['failed']:,}", "see Audit Logs → Failed events", "#dc2626" if s["failed"] else "#0f172a"), unsafe_allow_html=True)
    c[2].markdown(kpi("Open streams", f"{s['open_streams']:,}", "calls awaiting final event"), unsafe_allow_html=True)
    p95 = perf["analysis_latency_ms"]["p95"]
    c[3].markdown(kpi("Analysis p95", "n/a" if p95 is None else f"{p95:.2f} ms", "per-call pipeline"), unsafe_allow_html=True)
    c[4].markdown(kpi("Critical alerts open", str(s["open_alerts_by_severity"]["CRITICAL"]), "", "#dc2626"), unsafe_allow_html=True)
    st.write("")
    left, right = st.columns([3, 2])
    with left:
        st.markdown("##### Latest processed calls")
        r = fetch("/v1/calls", size=15, sort="processed_at", status="COMPLETED,FAILED,RECEIVED,PROCESSING")
        if not r["items"]:
            st.info("No calls yet.")
        else:
            st.dataframe(calls_df(r["items"]), hide_index=True, width="stretch")
    with right:
        st.markdown("##### Prioritised alert feed")
        al = fetch("/v1/alerts", status="OPEN,ACKNOWLEDGED,INVESTIGATING", size=8)
        if not al["items"]:
            st.success("No open alerts 🎉")
        for a in al["items"]:
            st.markdown(f'<div class="vg-viol" style="border-left-color:{SEV_COLOR[a["severity"]]}">{sev_pill(a["severity"])} '
                        f'<b>{a["call_id"]}</b> · score {a["risk_score"] or "-"}<br><span style="font-size:.85rem">{a["title"]}</span></div>',
                        unsafe_allow_html=True)
            st.button("Investigate →", key=f"liveinv_{a['id']}", on_click=goto, args=("Call Investigation", a["call_id"]))


def page_live() -> None:
    header("Live Call Monitoring", "Processing status, failures and the prioritised alert feed")
    c1, c2, c3 = st.columns([1.2, 1.5, 3])
    auto = c1.toggle("Auto-refresh (5 s)", value=False)
    n = c2.number_input("Replay sample size", 5, 200, 25, step=5, label_visibility="collapsed")
    with c3:
        if st.button(f"▶ Replay {n} held-out sample calls", help="Posts calls from data/heldout_calls.jsonl to POST /v1/calls/batch with fresh ids"):
            path = ROOT / "data" / "heldout_calls.jsonl"
            if not path.exists():
                st.error("data/heldout_calls.jsonl not found")
            else:
                off = st.session_state.get("replay_offset", 0)
                lines = path.read_text().splitlines()
                stamp = datetime.utcnow().strftime("%H%M%S")
                batch = []
                for ln in lines[off:off + int(n)]:
                    call = json.loads(ln)["call"]
                    if isinstance(call, dict) and isinstance(call.get("call_id"), str):
                        call["call_id"] = f"live-{stamp}-{call['call_id'][-6:]}"
                    batch.append(call)
                st.session_state["replay_offset"] = (off + int(n)) % max(len(lines), 1)
                try:
                    res = client.post("/v1/calls/batch", {"calls": batch})
                    refresh()
                    st.success(f"Submitted {res['submitted']} calls in {res['elapsed_ms']} ms → {res['counts']}")
                except client.ApiError as exc:
                    st.error(str(exc))
    body = st.fragment(run_every="5s")(_live_body) if auto else _live_body
    body()
    with st.expander("Submit a single call (POST /v1/calls)"):
        sample = {"call_id": f"manual-{datetime.utcnow().strftime('%H%M%S')}", "agent_id": "agent-demo", "call_type": "sales",
                  "started_at": (datetime.utcnow() - timedelta(minutes=2)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                  "turns": [{"speaker": "agent", "text": "Hello, this call is recorded. How can I help?"},
                            {"speaker": "customer", "text": "Is this plan safe?"},
                            {"speaker": "agent", "text": "We guarantee 12 percent returns every year."},
                            {"speaker": "customer", "text": "Okay thanks."}]}
        raw = st.text_area("Call JSON", json.dumps(sample, indent=2), height=260)
        if st.button("Submit call"):
            try:
                body_ = json.loads(raw)
            except ValueError as exc:
                st.error(f"Invalid JSON: {exc}")
            else:
                res = client.post("/v1/calls", body_)
                refresh()
                (st.success if res.get("status") in ("ACCEPTED", "DUPLICATE") else st.error)(json.dumps(res))


def page_investigation() -> None:
    header("Call Investigation", "Transcript evidence, risk explanation and analyst workflow")
    c1, c2 = st.columns([3, 2])
    q = c1.text_input("Search by call id or agent", key="inv_search", placeholder="e.g. call-000123 or agent-07")
    only_flagged = c2.checkbox("Flagged only", value=True)
    r = fetch("/v1/calls", size=100, search=q or None, flagged=True if only_flagged else None, sort="risk_score")
    ids = [x["call_id"] for x in r["items"]]
    cur = st.session_state.get("inv_call")
    if cur and cur not in ids:
        ids.insert(0, cur)
    if not ids:
        st.info("No calls match the search. Try clearing the filters.")
        return
    labels = {x["call_id"]: f'{x["call_id"]} · {x["risk_level"] or x["status"]} · {x["violation_count"]} violation(s)' for x in r["items"]}
    sel = st.selectbox("Call", ids, index=ids.index(cur) if cur in ids else 0, format_func=lambda i: labels.get(i, i))
    st.session_state["inv_call"] = sel
    try:
        call = api_get(f"/v1/calls/{sel}")
    except client.ApiError as exc:
        fail(exc)
    top = st.columns([1, 1, 1, 2])
    top[0].markdown(kpi("Risk level", call["risk_level"] or call["status"], "", RISK_COLOR.get(call["risk_level"] or "", "#64748b")), unsafe_allow_html=True)
    top[1].markdown(kpi("Agent", call["agent_id"], call["call_type"]), unsafe_allow_html=True)
    top[2].markdown(kpi("Policy version", call["policy_version"] or "-", f"{call['latency_ms'] or 0:.1f} ms analysis"), unsafe_allow_html=True)
    top[3].markdown('<div class="vg-card"><div class="vg-kpi-label">Risk score</div>' + risk_bar(call["risk_score"], call["risk_level"]) + "</div>", unsafe_allow_html=True)
    if call["status"] == "FAILED":
        st.error(f"Processing failed: {call['error']}")
        if st.button("Retry processing"):
            st.json(client.post(f"/v1/calls/{sel}/retry"))
            refresh(); st.rerun()
    if call["repairs"]:
        st.warning("Invariant sentinel repaired a missed critical detection: " + "; ".join(call["repairs"]))
    left, right = st.columns([3, 2])
    by_turn: dict[int, list[tuple[str, str]]] = {}
    for v in call["violations"]:
        by_turn.setdefault(v["turn_index"], []).append((v["evidence"], v["severity"]))
    with left:
        st.markdown("##### Transcript (sensitive data masked)")
        for t in call["turns"]:
            body = highlight(t["text"], by_turn.get(t["index"], []))
            flag = " ⚠️" if t["index"] in by_turn else ""
            st.markdown(f'<div class="vg-turn {t["speaker"]}"><div class="who">#{t["index"]} · {t["speaker"]}{flag}</div>{body}</div>', unsafe_allow_html=True)
    with right:
        st.markdown("##### Violations")
        if not call["violations"]:
            st.markdown('<div class="vg-card vg-ok">✓ No policy violations detected</div>', unsafe_allow_html=True)
        for v in call["violations"]:
            st.markdown(f'<div class="vg-viol" style="border-left-color:{SEV_COLOR[v["severity"]]}">{sev_pill(v["severity"])} <b>{v["policy_id"]}</b> '
                        f'· {v["method"].replace("_", " ").title()} · conf {v["confidence"]:.2f}'
                        f'{" · <i>needs review</i>" if v["needs_review"] else ""}<br>'
                        f'<span style="font-size:.85rem;color:#334155">{v["explanation"]}</span><br>'
                        f'<span style="font-size:.75rem;color:#64748b">turn #{v["turn_index"]} · policy {v["policy_version"]} · review: {v["review_status"]}</span></div>',
                        unsafe_allow_html=True)
            b1, b2, _ = st.columns([1, 1, 2])
            if b1.button("Confirm", key=f"c{v['id']}"):
                client.post(f"/v1/violations/{v['id']}/review", {"verdict": "CONFIRMED", "actor": "analyst"}); refresh(); st.rerun()
            if b2.button("False positive", key=f"f{v['id']}"):
                client.post(f"/v1/violations/{v['id']}/review", {"verdict": "FALSE_POSITIVE", "actor": "analyst"}); refresh(); st.rerun()
        with st.expander("Why this risk score?", expanded=True):
            for line in call["risk_explanation"] or ["No violations: score 0."]:
                st.write("• " + line)
        if call["suppressed"]:
            with st.expander(f"{len(call['suppressed'])} suppressed match(es) (negation / quoted context)"):
                st.dataframe(pd.DataFrame(call["suppressed"]), hide_index=True, width="stretch")
    st.markdown("##### Alerts for this call")
    al = fetch("/v1/alerts", call_id=sel)
    if not al["items"]:
        st.caption("No alerts raised for this call.")
    for a in al["items"]:
        c = st.columns([2, 1.5, 1.5, 3, 1])
        c[0].markdown(f"{sev_pill(a['severity'])} **{a['alert_type']}** — {a['status']}", unsafe_allow_html=True)
        new = c[1].selectbox("Status", ["OPEN", "ACKNOWLEDGED", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"],
                             index=["OPEN", "ACKNOWLEDGED", "INVESTIGATING", "RESOLVED", "FALSE_POSITIVE"].index(a["status"]), key=f"st{a['id']}")
        who = c[2].text_input("Assignee", a["assignee"] or "", key=f"as{a['id']}")
        note = c[3].text_input("Notes", a["notes"] or "", key=f"nt{a['id']}")
        if c[4].button("Save", key=f"sv{a['id']}"):
            res = client.patch(f"/v1/alerts/{a['id']}", {"status": new if new != a["status"] else None, "assignee": who, "notes": note})
            if "error" in res or "detail" in res:
                st.error(res.get("detail", res))
            else:
                refresh(); st.rerun()


def page_violations() -> None:
    header("Policy Violations", "Filter, search and drill into every detected violation")
    pol = fetch("/v1/policies")
    c = st.columns(5)
    cat = c[0].multiselect("Category", CATEGORIES)
    sev = c[1].multiselect("Severity", SEVS)
    pid = c[2].selectbox("Policy", [""] + [p["id"] for p in pol["policies"]])
    meth = c[3].selectbox("Method", ["", "DETERMINISTIC_RULE", "SEMANTIC_SIMILARITY", "CONTEXTUAL_SEMANTIC", "CALL_LEVEL_RULE", "INVARIANT_SENTINEL"])
    minc = c[4].slider("Min confidence", 0.0, 1.0, 0.0, 0.05)
    c2 = st.columns([1, 1, 4])
    rev = c2[0].selectbox("Review", ["", "UNREVIEWED", "CONFIRMED", "FALSE_POSITIVE"])
    page = c2[1].number_input("Page", 1, 10000, 1)
    r = fetch("/v1/violations", category=",".join(cat), severity=",".join(sev), policy_id=pid, method=meth, review_status=rev,
              min_confidence=minc or None, page=int(page), size=25)
    st.caption(f"{r['total']:,} violations match · page {r['page']}")
    if not r["items"]:
        st.info("No violations match these filters.")
        return
    df = pd.DataFrame(r["items"])[["id", "call_id", "policy_id", "severity", "category", "confidence", "method", "needs_review", "review_status", "evidence"]]
    ev = st.dataframe(df, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row", key="viol_table")
    if ev.selection.rows:
        row = df.iloc[ev.selection.rows[0]]
        st.markdown(f"**{row['policy_id']}** in `{row['call_id']}` — {row['evidence']}")
        st.button("Open in Call Investigation →", on_click=goto, args=("Call Investigation", row["call_id"]))
    s = fetch("/v1/analytics/summary")
    cc = st.columns(2)
    with cc[0]:
        plot(px.bar(pd.DataFrame({"severity": list(s["violations_by_severity"]), "n": list(s["violations_by_severity"].values())}),
                    x="severity", y="n", color="severity", color_discrete_map=SEV_COLOR, title="All violations by severity"))
    with cc[1]:
        d = pd.DataFrame({"policy": list(s["violations_by_policy"]), "n": list(s["violations_by_policy"].values())}).sort_values("n")
        plot(px.bar(d, x="n", y="policy", orientation="h", title="All violations by policy", color_discrete_sequence=[PALETTE[0]]))


def page_risk() -> None:
    header("Risk Analytics", "Risk distribution, trends and measured detection quality")
    s = fetch("/v1/analytics/summary")
    r = fetch("/v1/calls", size=500, status="COMPLETED", sort="risk_score", flagged=True)
    c1, c2 = st.columns(2)
    if r["items"]:
        d = pd.DataFrame(r["items"])
        with c1:
            plot(px.histogram(d, x="risk_score", nbins=20, color="risk_level", color_discrete_map=RISK_COLOR, title=f"Risk score distribution (top {len(d)} flagged calls)"))
    ag = fetch("/v1/analytics/agents")
    if ag:
        with c2:
            plot(px.bar(pd.DataFrame(ag).head(12), x="agent_id", y="avg_risk", color="critical", title="Average risk by agent (colour = critical calls)",
                        color_continuous_scale="Reds"))
    ts = fetch("/v1/analytics/timeseries")
    if ts:
        d = pd.DataFrame(ts)
        plot(px.line(d, x="date", y=["avg_risk"], markers=True, title="Average risk score per day"))
    st.markdown("### Detection quality")
    q = fetch("/v1/analytics/detection-quality")
    if not q.get("available"):
        st.info(q.get("reason", "No labelled data available."))
        return
    st.caption(q["caveat"])
    o = q["policy_level_overall"]
    cols = st.columns(5)
    for col, (lab, key) in zip(cols, [("Precision", "precision"), ("Recall", "recall"), ("False-positive rate", "false_positive_rate"),
                                      ("False-negative rate", "false_negative_rate"), ("F1", "f1")]):
        col.markdown(kpi(lab, fmt_pct(o[key]), f"TP {o['tp']} · FP {o['fp']} · FN {o['fn']}"), unsafe_allow_html=True)
    t1, t2, t3, t4 = st.tabs(["Per policy", "By scenario", "By method", "Confidence calibration"])
    with t1:
        st.dataframe(pd.DataFrame(q["per_policy"]).T, width="stretch")
    with t2:
        st.dataframe(pd.DataFrame(q["by_scenario"]).T, width="stretch")
    with t3:
        st.dataframe(pd.DataFrame(q["by_method"]).T, width="stretch")
    with t4:
        b = pd.DataFrame(q["calibration"]).dropna()
        if not b.empty:
            plot(px.bar(b, x="bin", y="empirical_precision", text="n", title="Empirical precision per confidence bin (labels = n)"))
        st.caption("Confidence is a heuristic score, not a calibrated probability; this chart shows how it actually behaves on labelled data.")
    st.caption(f"Reviewer feedback: {q['reviewer_feedback']}")


def page_audit() -> None:
    header("Audit Logs", "Immutable audit trail, failed events and live invariant verification")
    t1, t2, t3 = st.tabs(["Audit trail", "Failed events", "Invariant verification"])
    with t1:
        c = st.columns(4)
        act = c[0].multiselect("Action", ["CALL_PROCESSED", "CALL_FAILED", "CALL_RETRIED", "ALERT_UPDATED", "VIOLATION_REVIEWED", "POLICY_UPDATED"])
        ent = c[1].text_input("Entity id (call / alert / policy)")
        actor = c[2].text_input("Actor")
        page = c[3].number_input("Page", 1, 100000, 1, key="audit_page")
        r = fetch("/v1/audit", action=",".join(act), entity_id=ent, actor=actor, page=int(page), size=30)
        st.caption(f"{r['total']:,} audit records")
        if r["items"]:
            st.dataframe(pd.DataFrame(r["items"]), hide_index=True, width="stretch")
        else:
            st.info("No audit records match.")
    with t2:
        kind = st.selectbox("Kind", ["", "VALIDATION", "CONFLICT", "PROCESSING"])
        r = fetch("/v1/failed-events", kind=kind, size=50)
        st.caption(f"{r['total']:,} failed events (validation rejections, conflicts, processing failures)")
        if r["items"]:
            st.dataframe(pd.DataFrame(r["items"]), hide_index=True, width="stretch")
        else:
            st.success("No failed events.")
    with t3:
        if st.button("▶ Run all invariant checks now"):
            refresh()
        inv = fetch("/v1/invariants")
        (st.success if inv["all_passed"] else st.error)("All invariants hold" if inv["all_passed"] else "INVARIANT VIOLATION DETECTED")
        st.dataframe(pd.DataFrame(inv["results"]), hide_index=True, width="stretch")


def page_policies() -> None:
    header("Policy Management", "Versioned policy pack - every change creates a new traceable version")
    p = fetch("/v1/policies")
    st.markdown(f"**Active version:** `{p['version']}` · content hash `{p['content_hash'][:12]}…`")
    for pol in p["policies"]:
        with st.expander(f"{pol['id']} · {pol['name']}  —  {pol['severity']}  {'(disabled)' if not pol['enabled'] else ''}"):
            st.write(pol["description"])
            st.caption(f"Category {pol['category']} · {pol['rule_count']} rule(s) · {pol['exemplar_count']} semantic exemplar(s)")
            st.dataframe(pd.DataFrame(pol["rules"]), hide_index=True, width="stretch")
            c = st.columns([1, 1, 1])
            en = c[0].toggle("Enabled", pol["enabled"], key=f"en_{pol['id']}")
            sv = c[1].selectbox("Severity", SEVS[::-1], index=SEVS[::-1].index(pol["severity"]), key=f"sv_{pol['id']}")
            if c[2].button("Apply change", key=f"ap_{pol['id']}"):
                res = client.put(f"/v1/policies/{pol['id']}", {"enabled": en, "severity": sv, "actor": "admin"})
                refresh()
                st.success(f"Policy version is now {res.get('policy_version')}")
                st.rerun()
    st.markdown("#### Version history")
    st.dataframe(pd.DataFrame(fetch("/v1/policies/versions")), hide_index=True, width="stretch")
    st.markdown("#### Policy sandbox")
    txt = st.text_area("Agent utterance to test (nothing is stored)", "I guarantee you 12 percent returns, and your OTP is 482913.")
    if st.button("Test against active policies"):
        r = client.post("/v1/policies/test", {"text": txt, "speaker": "agent"})
        if "violations" not in r:
            st.error(r)
        else:
            st.markdown(f"Masked: `{r['masked_text']}` → {risk_pill(r['risk_level'])} score {r['risk_score']}", unsafe_allow_html=True)
            if r["violations"]:
                st.dataframe(pd.DataFrame(r["violations"])[["policy_id", "severity", "confidence", "method", "explanation"]], hide_index=True, width="stretch")
            else:
                st.success("No violations")
            if r["suppressed"]:
                st.caption("Suppressed matches: " + json.dumps(r["suppressed"]))


def page_perf() -> None:
    header("System Performance", "Measured pipeline latency, throughput and failure observability")
    p = fetch("/v1/analytics/performance")
    lat, thr, api = p["analysis_latency_ms"], p["throughput"], p["api_latency_ms"]
    c = st.columns(5)
    f = lambda x: "n/a" if x is None else f"{x:.2f} ms"
    c[0].markdown(kpi("Analysis p50", f(lat["p50"])), unsafe_allow_html=True)
    c[1].markdown(kpi("Analysis p95", f(lat["p95"])), unsafe_allow_html=True)
    c[2].markdown(kpi("Analysis p99", f(lat["p99"])), unsafe_allow_html=True)
    c[3].markdown(kpi("Observed throughput", "n/a" if not thr["observed_calls_per_s"] else f"{thr['observed_calls_per_s']:.1f}/s", f"window {thr['window_s']} s"), unsafe_allow_html=True)
    c[4].markdown(kpi("Peak calls / min", str(thr["peak_calls_per_min"] or "n/a")), unsafe_allow_html=True)
    st.write("")
    c = st.columns(4)
    c[0].markdown(kpi("API p50", f(api["p50"]), f"{api['samples']} requests"), unsafe_allow_html=True)
    c[1].markdown(kpi("API p95", f(api["p95"])), unsafe_allow_html=True)
    c[2].markdown(kpi("Failed calls", str(p["failed_calls"]), "", "#dc2626" if p["failed_calls"] else "#16a34a"), unsafe_allow_html=True)
    c[3].markdown(kpi("Stored events", f"{p['stored_events']:,}"), unsafe_allow_html=True)
    st.caption(p["note"] + " " + api["note"])
    if p["failed_events_by_kind"]:
        st.dataframe(pd.DataFrame([p["failed_events_by_kind"]]), hide_index=True, width="stretch")
    st.markdown("#### Benchmark results (from `benchmarks/`)")
    bf = ROOT / "docs" / "results" / "benchmark.json"
    if bf.exists():
        b = json.loads(bf.read_text())
        st.json(b)
    else:
        st.info("No benchmark results yet. Run `make benchmark`.")


PAGE_FN = {"Executive Overview": page_overview, "Live Call Monitoring": page_live, "Call Investigation": page_investigation,
           "Policy Violations": page_violations, "Risk Analytics": page_risk, "Audit Logs": page_audit,
           "Policy Management": page_policies, "System Performance": page_perf}


def main() -> None:
    st.set_page_config(page_title="VoiceGuard", page_icon="🛡️", layout="wide")
    st.markdown(CSS, unsafe_allow_html=True)
    if "_goto" in st.session_state:
        st.session_state["nav"] = st.session_state.pop("_goto")
    with st.sidebar:
        st.markdown('<div class="vg-brand">🛡️ Voice<span>Guard</span></div><div class="vg-sub">Voice-agent safety & invariant verification</div>', unsafe_allow_html=True)
        page = st.radio("Navigation", PAGES, key="nav", label_visibility="collapsed")
        st.divider()
        try:
            ready = client.get("/ready")
            st.caption(f"API ✓ · policy {ready.get('policy_version')}")
        except client.ApiError:
            st.caption("API ✗ unreachable")
    PAGE_FN[page]()


main()
