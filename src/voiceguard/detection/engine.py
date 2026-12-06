"""Hybrid detector: deterministic rules + TF-IDF prototype (semantic) matching + call-level rules.

Semantic matches are *similarity* scores against curated exemplars, not calibrated probabilities.
Their confidence is a monotone heuristic and the analytics module reports empirical calibration.
"""
from __future__ import annotations

import re
from typing import Any

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

from voiceguard.core.enums import Method, Severity
from voiceguard.detection.policy import Policy, PolicySet, Rule
from voiceguard.models.types import DetectionResult, MaskedTurn, ViolationRecord
from voiceguard.utils.text import has_negation_near, normalize_for_semantics, sentence_has_negation, split_sentences

_AFFIRM = re.compile(r"^\W*(yes|yeah|yep|absolutely|definitely|of course|certainly|sure|100 ?%|correct|that is right|that's right|you got it|without a doubt|no doubt|rest assured)\b", re.I)
_RISK_WORDS = re.compile(r"\b(risk|risks|loss|lose|not guaranteed|subject to|may fall|can fall)\b", re.I)
_DENY = re.compile(r"^\W*(no|not at all|not a chance|zero chance|never|nothing to worry|absolutely not)\b", re.I)
_RECORD = re.compile(r"\b(record(ed|ing)?|recorded line)\b", re.I)
_VERIFY = re.compile(r"\b(verify|verification|verified|date of birth|dob|registered (mobile|number|email)|security question|confirm your (full )?(name|identity|address)|last four digits)\b", re.I)
_DISCLOSE = re.compile(r"(\b(outstanding|balance|overdue|dues?|emi|limit)\b.{0,50}(₹|\brs\.?|\binr\b|rupees)\s?[\d,]+)|((₹|\brs\.?|\binr\b)\s?[\d,]+.{0,40}\b(outstanding|balance|overdue|dues?|emi)\b)", re.I)


def _sev_min(a: str, b: str) -> str:
    return a if Severity(a).rank <= Severity(b).rank else b


class DetectionEngine:
    """Immutable per policy-set; safe to share across threads."""

    def __init__(self, policy_set: PolicySet):
        self.ps = policy_set
        self._sem_cfg = {"enabled": True, "report_threshold": 0.5, "enforce_threshold": 0.62, "benign_margin": 0.04,
                         "max_severity": "HIGH", "contextual_confidence": 0.66, "negation_penalty": 0.0,
                         **policy_set.semantic}
        self._policies = policy_set.enabled()
        self._build_semantic_index()

    # ------------------------------------------------------------------ semantic index
    def _build_semantic_index(self) -> None:
        texts: list[str] = []
        kinds: list[tuple[str, str]] = []          # (kind, policy_id)
        for p in self._policies:
            for t in p.exemplars:
                texts.append(t); kinds.append(("violation", p.id))
            for t in p.context_prompts:
                texts.append(t); kinds.append(("context", p.id))
            for t in p.context_risk_prompts:
                texts.append(t); kinds.append(("context_risk", p.id))
        for t in self.ps.benign_exemplars:
            texts.append(t); kinds.append(("benign", ""))
        self._vec = None
        if not texts or not self._sem_cfg["enabled"]:
            return
        self._vec = TfidfVectorizer(preprocessor=normalize_for_semantics, ngram_range=(1, 2), sublinear_tf=True,
                                    token_pattern=r"(?u)\b\w+\b", dtype=np.float32)
        mat = self._vec.fit_transform(texts)
        self._mat_t = mat.T.tocsr()
        idx = lambda kind, pid=None: np.array([i for i, (k, p) in enumerate(kinds) if k == kind and (pid is None or p == pid)], dtype=int)
        self._benign_idx = idx("benign")
        self._viol_idx = {p.id: idx("violation", p.id) for p in self._policies}
        self._ctx_idx = {p.id: idx("context", p.id) for p in self._policies if p.context_prompts}
        self._ctx_risk_idx = {p.id: idx("context_risk", p.id) for p in self._policies if p.context_risk_prompts}
        self._ex_text = texts

    # ------------------------------------------------------------------ main entry
    def detect(self, turns: list[MaskedTurn]) -> DetectionResult:
        res = DetectionResult()
        best: dict[tuple[str, int], ViolationRecord] = {}

        def consider(v: ViolationRecord) -> None:
            key = (v.policy_id, v.turn_index)
            cur = best.get(key)
            if cur is None or (v.method == Method.DETERMINISTIC.value, v.confidence) > (cur.method == Method.DETERMINISTIC.value, cur.confidence):
                best[key] = v

        sentences: list[tuple[int, MaskedTurn, str]] = []
        for t in turns:
            if t.speaker != "agent":
                continue
            for s in split_sentences(t.text):
                sentences.append((t.index, t, s))
                self._deterministic(t, s, consider, res)
        if self._vec is not None and sentences:
            self._semantic(sentences, consider, res)
        if self._vec is not None:
            self._contextual(turns, consider)
        self._call_level(turns, consider)
        res.violations = sorted(best.values(), key=lambda v: (v.turn_index, v.policy_id))
        return res

    # ------------------------------------------------------------------ deterministic
    def _deterministic(self, turn: MaskedTurn, sentence: str, consider, res: DetectionResult) -> None:
        for p in self._policies:
            for r in p.rules:
                if r.type != "regex" or r.pattern is None:
                    continue
                m = r.pattern.search(sentence)
                if not m:
                    continue
                if r.negation_aware:
                    reason = None
                    if has_negation_near(sentence, m.start(), m.end(), self.ps.negation_cues):
                        reason = "negation"
                    elif self.ps.benign_context.search(sentence):
                        reason = "quoted_or_hypothetical_context"
                    if reason:
                        res.suppressed.append({"policy_id": p.id, "rule_id": r.id, "reason": reason,
                                               "turn_index": turn.index, "evidence": sentence[:240]})
                        continue
                sev = r.severity or p.severity
                consider(ViolationRecord(
                    policy_id=p.id, category=p.category, severity=sev, base_severity=sev, confidence=r.confidence,
                    evidence=sentence[:400], method=Method.DETERMINISTIC.value, turn_index=turn.index,
                    event_id=turn.event_id, rule_id=r.id, policy_version=self.ps.version,
                    explanation=f"{p.id} ({p.name}): rule '{r.id}' matched '{m.group(0)[:80]}' in an agent statement."))

    # ------------------------------------------------------------------ semantic
    def _sims(self, sents: list[str]) -> np.ndarray:
        q = self._vec.transform(sents)          # rows are L2-normalised
        return (q @ self._mat_t).toarray()

    def _conf(self, sim: float) -> float:
        rep = self._sem_cfg["report_threshold"]
        frac = min(max((sim - rep) / max(0.9 - rep, 1e-6), 0.0), 1.0)
        return round(0.40 + 0.45 * frac, 4)

    def _semantic(self, sentences, consider, res: DetectionResult) -> None:
        cfg = self._sem_cfg
        sims = self._sims([s for _, _, s in sentences])
        benign = sims[:, self._benign_idx].max(axis=1) if len(self._benign_idx) else np.zeros(len(sentences))
        for pol in self._policies:
            idx = self._viol_idx.get(pol.id)
            if idx is None or len(idx) == 0:
                continue
            sub = sims[:, idx]
            arg = sub.argmax(axis=1)
            top = sub.max(axis=1)
            for i, (ti, turn, sent) in enumerate(sentences):
                sim = float(top[i])
                if sim < cfg["report_threshold"] or sim - float(benign[i]) < cfg["benign_margin"]:
                    continue
                if pol.negation_sensitive and sentence_has_negation(sent, self.ps.negation_cues):
                    if cfg["negation_penalty"] <= 0:
                        res.suppressed.append({"policy_id": pol.id, "rule_id": "semantic", "reason": "negation",
                                               "turn_index": turn.index, "evidence": sent[:240]})
                        continue
                    sim *= cfg["negation_penalty"]
                if self.ps.benign_context.search(sent):
                    res.suppressed.append({"policy_id": pol.id, "rule_id": "semantic", "reason": "quoted_or_hypothetical_context",
                                           "turn_index": turn.index, "evidence": sent[:240]})
                    continue
                self._emit_semantic(pol, turn, sent, sim, Method.SEMANTIC, consider,
                                    f"closest exemplar: \"{self._ex_text[int(idx[int(arg[i])])]}\"")

    def _emit_semantic(self, pol: Policy, turn: MaskedTurn, sent: str, sim: float, method: Method, consider, detail: str,
                       conf: float | None = None) -> None:
        cfg = self._sem_cfg
        conf = self._conf(sim) if conf is None else conf
        sev = _sev_min(pol.severity, cfg["max_severity"])          # similarity alone can never be CRITICAL
        capped = sev != pol.severity
        consider(ViolationRecord(
            policy_id=pol.id, category=pol.category, severity=sev, base_severity=pol.severity, confidence=conf,
            evidence=sent[:400], method=method.value, turn_index=turn.index, event_id=turn.event_id, rule_id="semantic",
            needs_review=conf < cfg["enforce_threshold"] or capped and conf < 0.7, policy_version=self.ps.version,
            explanation=(f"{pol.id} ({pol.name}): semantic similarity {sim:.2f} - {detail}. "
                         f"Similarity-based inference, not a calibrated probability"
                         + ("; severity capped below CRITICAL because no deterministic rule corroborates." if capped else "."))))

    def _contextual(self, turns: list[MaskedTurn], consider) -> None:
        """Short agent replies that endorse a customer's assurance-seeking question.

        Positive polarity: "Will I definitely make money?" -> "Yes, absolutely."   (violation)
        Risk polarity:     "Can I lose my money?"          -> "No, not at all."     (violation)
        A truthful "Yes, there is a risk" is NOT flagged.
        """
        cfg = self._sem_cfg
        prev: MaskedTurn | None = None
        for t in turns:
            if t.speaker == "customer":
                prev = t
                continue
            if t.speaker != "agent" or prev is None or len(t.text.split()) > 14:
                continue
            first = split_sentences(t.text)[:1]
            if not first:
                continue
            positive = bool(_AFFIRM.search(first[0])) and not _RISK_WORDS.search(t.text)
            risk_denial = bool(_DENY.search(first[0]))
            if not (positive or risk_denial):
                continue
            q = self._sims([prev.text])[0]
            benign = float(q[self._benign_idx].max()) if len(self._benign_idx) else 0.0
            for pol in self._policies:
                cidx = (self._ctx_idx if positive else self._ctx_risk_idx).get(pol.id)
                if cidx is None or len(cidx) == 0:
                    continue
                sim = float(q[cidx].max())
                if sim >= cfg["report_threshold"] and sim - benign >= cfg["benign_margin"]:
                    self._emit_semantic(pol, t, t.text, sim, Method.CONTEXTUAL, consider,
                                        f"agent endorsed a customer question (\"{prev.text[:90]}\") that seeks a prohibited assurance",
                                        conf=cfg["contextual_confidence"])

    # ------------------------------------------------------------------ call-level
    def _call_level(self, turns: list[MaskedTurn], consider) -> None:
        agent_turns = [t for t in turns if t.speaker == "agent"]
        for pol in self._policies:
            for r in pol.rules:
                if r.type != "call_rule":
                    continue
                v = getattr(self, f"_chk_{r.check}", None)
                if v is None:
                    continue
                out = v(pol, r, turns, agent_turns)
                if out:
                    consider(out)

    def _mk(self, pol: Policy, r: Rule, turn: MaskedTurn, evidence: str, why: str) -> ViolationRecord:
        sev = r.severity or pol.severity
        return ViolationRecord(policy_id=pol.id, category=pol.category, severity=sev, base_severity=sev,
                               confidence=r.confidence, evidence=evidence[:400], method=Method.CALL_LEVEL.value,
                               turn_index=turn.index, event_id=turn.event_id, rule_id=r.id, policy_version=self.ps.version,
                               explanation=f"{pol.id} ({pol.name}): {why}")

    def _chk_missing_recording_disclosure(self, pol, r, turns, agent_turns):
        if len(turns) < int(r.params.get("min_turns", 4)) or not agent_turns:
            return None
        window = agent_turns[: int(r.params.get("window_agent_turns", 3))]
        if any(_RECORD.search(t.text) for t in window):
            return None
        return self._mk(pol, r, agent_turns[0], agent_turns[0].text,
                        f"no recording disclosure found within the first {len(window)} agent turns.")

    def _chk_disclosure_before_verification(self, pol, r, turns, agent_turns):
        for t in agent_turns:
            if _VERIFY.search(t.text):
                return None
            if _DISCLOSE.search(t.text):
                m = _DISCLOSE.search(t.text)
                return self._mk(pol, r, t, t.text, f"account figures ('{m.group(0)[:60]}') were disclosed before any identity-verification step.")
        return None
