"""Keep the summary in step with the verdict. The verdict is the source of truth.

The model writes the summary before the deterministic levers run, so a lever can
move the verdict and leave a summary arguing for the old one ("ambiguous" under
a malicious verdict). This is the last step on every path out of the graph: it
drops summary sentences that state a different verdict, and when a lever decided
the verdict it opens the summary with that verdict and the reason for it.
"""

from __future__ import annotations

import re

from alert2attack.domain.casefile import (
    MAX_SUMMARY_SENTENCES,
    CaseFile,
    Verdict,
    _mask_non_sentence_periods,
    clip_summary_sentences,
)

VERDICT_LABEL = {
    Verdict.MALICIOUS: "Malicious",
    Verdict.SUSPICIOUS: "Suspicious",
    Verdict.LIKELY_BENIGN: "Likely benign",
    Verdict.NOT_ENOUGH_EVIDENCE: "Not enough evidence",
}

_CALLED_MALICIOUS = r"(?:is|are|was|confirmed(?: as)?|clearly|definitely)\s+malicious|malicious verdict"
_CALLED_BENIGN = r"\bbenign\b|false positive|legitimate (?:admin|administrative|activity)"
_UNDECIDED = (
    r"\bambiguous\b|\binconclusive\b|\bunclear\b|not enough evidence|insufficient evidence"
    r"|cannot (?:be )?(?:determine|confirm)|could not (?:be )?(?:determine|confirm)"
)
# A sentence matching its verdict's pattern argues for a different verdict.
_CONFLICTS = {
    Verdict.MALICIOUS: re.compile(f"{_UNDECIDED}|{_CALLED_BENIGN}", re.IGNORECASE),
    Verdict.SUSPICIOUS: re.compile(f"{_CALLED_MALICIOUS}|{_CALLED_BENIGN}", re.IGNORECASE),
    Verdict.LIKELY_BENIGN: re.compile(f"{_CALLED_MALICIOUS}|{_UNDECIDED}", re.IGNORECASE),
    Verdict.NOT_ENOUGH_EVIDENCE: re.compile(f"{_CALLED_MALICIOUS}|{_CALLED_BENIGN}", re.IGNORECASE),
}
# Decoding is deterministic now; a sentence saying it failed is stale once a payload decoded.
DECODE_FAILED = re.compile(
    r"could not (?:be )?decode|not (?:be )?decoded|decod\w* failed|padding error|unable to decode",
    re.IGNORECASE,
)


def split_sentences(text: str) -> list[str]:
    masked = _mask_non_sentence_periods(text)
    out: list[str] = []
    start = 0
    for i, ch in enumerate(masked):
        if ch in ".!?" and (i + 1 == len(masked) or masked[i + 1].isspace()):
            out.append(text[start : i + 1].strip())
            start = i + 1
    tail = text[start:].strip()
    if tail:
        out.append(tail)
    return [s for s in out if s]


def conflicting_sentences(summary: str, verdict: Verdict, *, decoded: bool = False) -> list[str]:
    pattern = _CONFLICTS[verdict]
    return [s for s in split_sentences(summary) if pattern.search(s) or (decoded and DECODE_FAILED.search(s))]


def summary_agrees(case_file: CaseFile, *, decoded: bool = False) -> bool:
    return not conflicting_sentences(case_file.summary, case_file.verdict, decoded=decoded)


def reconcile_summary(case_file: CaseFile, reasons: list[str], *, decoded: bool = False) -> CaseFile:
    """Return the case file with a summary that states, and never contradicts, its verdict."""
    sentences = split_sentences(case_file.summary)
    dropped = set(conflicting_sentences(case_file.summary, case_file.verdict, decoded=decoded))
    kept = [s for s in sentences if s not in dropped]
    if not reasons and not dropped:
        return case_file
    label = VERDICT_LABEL[case_file.verdict]
    lead = f"{label}: {'; '.join(reasons)}." if reasons else f"Verdict: {label.lower()}."
    summary = clip_summary_sentences(" ".join([lead, *kept]), max_sentences=MAX_SUMMARY_SENTENCES)
    return case_file.model_copy(update={"summary": summary})
