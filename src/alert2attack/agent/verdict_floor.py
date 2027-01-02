"""Deterministic post-verify verdict floor (EXP-002 / DR-013).

Lifts a conservative write to malicious when the case file already cites
high-severity ATT&CK tactics (or surviving scope.persistence). Never invents
techniques, never reads gold, never downgrades malicious.
"""

from __future__ import annotations

from alert2attack.domain.casefile import CaseFile, NextAction, Verdict
from alert2attack.knowledge.base import KnowledgeBase

HIGH_SEV_TACTICS = frozenset(
    {
        "persistence",
        "privilege-escalation",
        "credential-access",
        "defense-evasion",
        "command-and-control",
        "lateral-movement",
    }
)

FLOOR_NOTE = (
    "Cited high-severity ATT&CK tactics (persistence / privilege-escalation / "
    "credential-access / defense-evasion / command-and-control / lateral-movement) "
    "require verdict malicious."
)


def _norm_tactic(tactic: str) -> str:
    return tactic.strip().lower().replace("_", "-")


def cited_high_severity_tactics(case_file: CaseFile, knowledge: KnowledgeBase) -> frozenset[str]:
    found: set[str] = set()
    if case_file.scope.persistence:
        found.add("persistence")
    for tech in case_file.techniques:
        rec = knowledge.technique(tech.technique_id)
        if rec is None:
            continue
        for tactic in rec.tactics:
            norm = _norm_tactic(tactic)
            if norm in HIGH_SEV_TACTICS:
                found.add(norm)
    return frozenset(found)


def apply_verdict_floor(case_file: CaseFile, knowledge: KnowledgeBase) -> CaseFile:
    if case_file.verdict is Verdict.MALICIOUS:
        return case_file
    if not cited_high_severity_tactics(case_file, knowledge):
        return case_file
    questions = list(case_file.open_questions)
    if FLOOR_NOTE not in questions:
        questions.append(FLOOR_NOTE)
    return case_file.model_copy(update={"verdict": Verdict.MALICIOUS, "open_questions": questions})


UNSURE_REASON = "the agent was not sure this is harmless, so a person decides"


def reopen_unsure(case_file: CaseFile) -> CaseFile:
    """A harmless verdict closes the alert, so one given with low confidence goes to a person instead."""
    if case_file.verdict is not Verdict.LIKELY_BENIGN or case_file.confidence != "low":
        return case_file
    actions = [
        a.model_copy(update={"action": NextAction.ESCALATE}) if a.action is NextAction.CLOSE_AS_BENIGN else a
        for a in case_file.next_actions
    ]
    return case_file.model_copy(update={"verdict": Verdict.SUSPICIOUS, "next_actions": actions})


def floor_reason(case_file: CaseFile, knowledge: KnowledgeBase) -> str:
    """'it cites credential-access (T1003.003)': the tactics and the techniques behind them."""
    parts: list[str] = []
    for tactic in sorted(cited_high_severity_tactics(case_file, knowledge)):
        ids = [
            t.technique_id
            for t in case_file.techniques
            if (rec := knowledge.technique(t.technique_id)) is not None
            and tactic in {_norm_tactic(x) for x in rec.tactics}
        ]
        parts.append(f"{tactic} ({', '.join(ids)})" if ids else tactic)
    return "the case file cites " + ", ".join(parts)
