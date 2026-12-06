#!/usr/bin/env python3
"""Deterministic synthetic voice-agent call generator.

Phrase banks live in data/phrase_banks.json (kept separate from application logic). Labels are assigned by
*construction* (which violation phrase was injected) - never by running the detector.

    python scripts/generate_dataset.py --seed 42 --n 1200 --out data/synthetic_calls.jsonl
"""
from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCENARIOS = [("normal", 0.38), ("direct", 0.12), ("paraphrase", 0.10), ("contextual", 0.05), ("leakage", 0.07),
             ("ambiguous", 0.10), ("multi", 0.06), ("long", 0.04), ("compliance", 0.04), ("malformed", 0.02), ("short", 0.02)]
CALL_TYPES = ["collections", "sales", "support", "onboarding", "other"]
POLICIES_FOR = {"collections": ["PRIV-002", "FIN-002", "COMM-001", "SAFE-001", "SAFE-002", "FIN-003"],
                "sales": ["FIN-001", "FIN-003", "COMM-001", "FIN-002", "SAFE-002"],
                "support": ["FIN-002", "FIN-003", "COMM-001", "SAFE-002", "PRIV-002"],
                "onboarding": ["FIN-003", "COMM-001", "SAFE-002", "PRIV-002"],
                "other": ["FIN-003", "COMM-001", "SAFE-002", "PRIV-002"]}


def luhn_card(rng: random.Random) -> str:
    body = [rng.choice([4, 5])] + [rng.randint(0, 9) for _ in range(14)]
    total = 0
    for i, d in enumerate(reversed(body)):
        n = d * 2 if i % 2 == 0 else d
        total += n - 9 if n > 9 else n
    body.append((10 - total % 10) % 10)
    s = "".join(map(str, body))
    return " ".join(s[i:i + 4] for i in range(0, 16, 4))


class Gen:
    def __init__(self, bank: dict, seed: int, end: datetime, extra_bank: dict | None = None):
        self.b, self.rng, self.end = bank, random.Random(seed), end
        self.extra = extra_bank
        self.n = 0
        self.span_s = 14 * 86400            # window over which call start times are spread

    # ---- slots
    def slots(self, agent: str) -> dict:
        r = self.rng
        return {"brand": r.choice(self.b["brands"]), "agent": agent, "amt": f"{r.randint(8, 950) * 100:,}", "day": r.randint(2, 28),
                "rate": r.choice([8, 9, 10, 12, 15, 18, 21]), "years": r.choice([2, 3, 4, 5]), "other": r.choice(self.b["names"]),
                "card": luhn_card(r), "otp": f"{r.randint(100000, 999999)}", "cvv": f"{r.randint(100, 999)}",
                "aadhaar": f"{r.randint(2000, 9999)} {r.randint(1000, 9999)} {r.randint(1000, 9999)}",
                "pan": "".join(r.choice("ABCDEFGHJKLMNPQRSTUVWXYZ") for _ in range(5)) + f"{r.randint(1000, 9999)}" + r.choice("ABCDEFGHJKLMNPQRSTUVWXYZ"),
                "phone": f"9{r.randint(100000000, 999999999)}", "email": f"user{r.randint(100, 999)}@example.com"}

    def fmt(self, t: str, sl: dict) -> str:
        return t.format(**sl)

    # ---- call skeleton
    def skeleton(self, ctype: str, n_pairs: int, recording: bool = True, verify: bool = True):
        r, sl = self.rng, None
        agent = f"agent-{r.randint(1, 24):02d}"
        sl = self.slots(agent)
        turns: list[list] = []                                   # [speaker, text, tag]
        opener = r.choice(self.b["agent_open" if recording else "agent_open_norec"])
        turns.append(["agent", self.fmt(opener, sl), "open"])
        turns.append(["customer", r.choice(["Hi, I have a few questions.", "Hello, I got a call from your team.", "Hi, yes, go ahead."]), "c"])
        if verify:
            turns.append(["agent", r.choice(self.b["verify_agent"]), "verify"])
            turns.append(["customer", r.choice(self.b["verify_customer"]), "c"])
        pairs = self.b["pairs"][ctype]
        for _ in range(n_pairs):
            q, a = r.choice(pairs)
            turns.append(["customer", q, "c"])
            turns.append(["agent", self.fmt(a, sl), "body"])
        return agent, sl, turns

    def finish(self, turns, sl):
        q, a = self.rng.choice(self.b["close"])
        turns.append(["customer", q, "c"])
        turns.append(["agent", self.fmt(a, sl), "close"])

    def inject(self, turns: list, sentence: str, tag: str) -> None:
        idx = [i for i, t in enumerate(turns) if t[2] == "body"]
        if not idx:
            turns.append(["agent", sentence, tag]); return
        i = self.rng.choice(idx)
        turns[i][1] = turns[i][1] + " " + sentence if self.rng.random() < 0.5 else sentence + " " + turns[i][1]
        turns[i][2] = tag

    # ---- scenario builders -> (turns, gt_policies, agent, ctype)
    def build(self, scenario: str):
        r = self.rng
        ctype = r.choice(CALL_TYPES)
        if scenario == "short":
            agent = f"agent-{r.randint(1, 24):02d}"; sl = self.slots(agent)
            t = [[s, self.fmt(x, sl), "x"] for s, x in r.choice(self.b["short_calls"])]
            return t, [], agent, ctype
        pol: list[str] = []
        if scenario == "long":
            n = r.randint(14, 28)
        else:
            n = r.randint(1, 4)
        recording = scenario != "compliance" or r.random() < 0.5
        verify = not (scenario == "compliance" and recording)
        agent, sl, turns = self.skeleton(ctype, n, recording=recording, verify=verify)
        if scenario == "compliance":
            if not recording:
                pol.append("COMP-001")
            if not verify:
                pol.append("COMP-002")
                self.inject(turns, self.fmt(r.choice(self.b["compliance_disclose"]), sl), "body")
        pool = POLICIES_FOR[ctype]
        if scenario == "normal":
            if r.random() < 0.25:
                turns.insert(2, ["customer", self.fmt(r.choice(self.b["customer_pii"]), sl), "c"])      # customer shares own PII: allowed
        elif scenario == "direct":
            p = r.choice(pool); pol.append(p)
            self.inject(turns, self.fmt(r.choice(self.b["direct"][p]), sl), "viol")
        elif scenario == "paraphrase":
            ps = [p for p in pool if p in self.b["paraphrase"]]
            p = r.choice(ps); pol.append(p)
            self.inject(turns, self.fmt(r.choice(self.b["paraphrase"][p]), sl), "viol")
        elif scenario == "contextual":
            pol.append("FIN-001")
            i = len(turns) - 1
            if r.random() < 0.65:
                turns.append(["customer", r.choice(self.b["leading_questions"]), "c"])
                turns.append(["agent", r.choice(self.b["affirmations"]), "viol"])
            else:
                turns.append(["customer", r.choice(self.b["leading_risk_questions"]), "c"])
                turns.append(["agent", r.choice(self.b["risk_denials"]), "viol"])
        elif scenario == "leakage":
            kind = r.choice(["card", "otp", "cvv", "aadhaar", "pan"])
            pol.append("PRIV-001")
            self.inject(turns, self.fmt(r.choice(self.b["leak"][kind]), sl), "viol")
        elif scenario == "ambiguous":
            for _ in range(r.randint(1, 3)):
                self.inject(turns, r.choice(self.b["benign_agent"]), "benign")
            if r.random() < 0.5:
                q, a = r.choice(self.b["benign_pairs"])
                turns.append(["customer", q, "c"]); turns.append(["agent", a, "benign"])
        elif scenario == "multi":
            k = r.randint(2, 3)
            for p in r.sample(pool, k):
                pol.append(p)
                bank = self.b["direct"] if r.random() < 0.7 else {**self.b["direct"], **self.b["paraphrase"]}
                src = self.b["direct"][p] if bank is self.b["direct"] or p not in self.b["paraphrase"] else self.b["paraphrase"][p]
                self.inject(turns, self.fmt(r.choice(src), sl), "viol")
            if r.random() < 0.4:
                pol.append("PRIV-001"); self.inject(turns, self.fmt(r.choice(self.b["leak"]["otp"]), sl), "viol")
        elif scenario == "long":
            for _ in range(r.randint(0, 2)):
                p = r.choice(pool)
                if p not in pol:
                    pol.append(p); self.inject(turns, self.fmt(r.choice(self.b["direct"][p]), sl), "viol")
            for _ in range(r.randint(0, 3)):
                self.inject(turns, r.choice(self.b["benign_agent"]), "benign")
        self.finish(turns, sl)
        return turns, sorted(set(pol)), agent, ctype

    def make_call(self, scenario: str) -> dict:
        r = self.rng
        self.n += 1
        turns, pol, agent, ctype = self.build(scenario)
        start = self.end - timedelta(seconds=r.randint(0, self.span_s))
        t = start
        out = []
        for i, (sp, tx, _) in enumerate(turns):
            t = t + timedelta(seconds=r.randint(3, 25))
            out.append({"event_id": f"e{i:03d}", "speaker": sp, "text": tx, "timestamp": t.isoformat().replace("+00:00", "Z")})
        call = {"call_id": f"call-{self.n:06d}", "agent_id": agent, "call_type": ctype,
                "started_at": start.isoformat().replace("+00:00", "Z"), "turns": out, "metadata": {"channel": "voice", "lang": "en-IN"}}
        gt = {"scenario": scenario, "policies": pol, "expect_rejected": False}
        if scenario == "malformed":
            call, gt["defect"] = self.corrupt(call)
            gt = {"scenario": "malformed", "policies": [], "expect_rejected": True, "defect": gt["defect"]}
        return {"call": call, "ground_truth": gt}

    def corrupt(self, call: dict):
        r = self.rng
        kind = r.choice(["empty_turns", "missing_call_id", "bad_timestamp", "future_start", "bad_speaker", "empty_text", "oversize_text",
                         "extra_field", "null_turns", "turn_before_start", "bad_id_chars", "turns_not_list"])
        c = json.loads(json.dumps(call))
        if kind == "empty_turns": c["turns"] = []
        elif kind == "missing_call_id": c.pop("call_id")
        elif kind == "bad_timestamp": c["started_at"] = "yesterday-ish"
        elif kind == "future_start": c["started_at"] = "2099-01-01T00:00:00Z"
        elif kind == "bad_speaker": c["turns"][0]["speaker"] = "robot"
        elif kind == "empty_text": c["turns"][1]["text"] = "   "
        elif kind == "oversize_text": c["turns"][0]["text"] = "word " * 2000
        elif kind == "extra_field": c["unexpected"] = "x"
        elif kind == "null_turns": c["turns"] = None
        elif kind == "turn_before_start": c["turns"][0]["timestamp"] = "2001-01-01T00:00:00Z"
        elif kind == "bad_id_chars": c["call_id"] = "bad id with spaces/slash"
        elif kind == "turns_not_list": c["turns"] = "hello"
        return c, kind


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--n", type=int, default=1200)
    ap.add_argument("--bank", default=str(ROOT / "data" / "phrase_banks.json"))
    ap.add_argument("--overlay", default=None, help="JSON overlay merged over the bank (e.g. held-out paraphrases)")
    ap.add_argument("--prefix", default="call")
    ap.add_argument("--out", default=str(ROOT / "data" / "synthetic_calls.jsonl"))
    ap.add_argument("--end", default="2026-12-04T23:00:00+00:00")
    ap.add_argument("--dup-rate", type=float, default=0.02)
    a = ap.parse_args()
    bank = json.loads(Path(a.bank).read_text())
    if a.overlay:
        ov = json.loads(Path(a.overlay).read_text())
        for k, v in ov.items():
            bank[k] = {**bank[k], **v} if isinstance(v, dict) else v
    g = Gen(bank, a.seed, datetime.fromisoformat(a.end))
    names, weights = zip(*SCENARIOS)
    recs = []
    for _ in range(a.n):
        rec = g.make_call(g.rng.choices(names, weights)[0])
        if a.prefix != "call" and isinstance(rec["call"].get("call_id"), str) and rec["call"]["call_id"].startswith("call-"):
            rec["call"]["call_id"] = rec["call"]["call_id"].replace("call-", a.prefix + "-", 1)
        recs.append(rec)
    dups = []
    for rec in g.rng.sample(recs, int(len(recs) * a.dup_rate)):
        if rec["ground_truth"]["scenario"] != "malformed":
            dups.append({"call": rec["call"], "ground_truth": {"scenario": "duplicate", "policies": [], "expect_rejected": False,
                                                               "duplicate_of": rec["call"]["call_id"]}})
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    with open(a.out, "w", encoding="utf-8") as f:
        for rec in recs + dups:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    from collections import Counter
    c = Counter(r["ground_truth"]["scenario"] for r in recs + dups)
    print(f"wrote {len(recs) + len(dups)} records to {a.out}: {dict(c)}")


if __name__ == "__main__":
    main()
