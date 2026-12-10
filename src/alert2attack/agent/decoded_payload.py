"""Verdict from a decoded -EncodedCommand payload the run actually fetched.

When the ledger holds a ``dec-ev-NNNN`` id, the agent was shown the decoded
script. If that script disables logging, bypasses AMSI or carries C2 settings,
the case is malicious whatever the window looks like: those lines are the
attacker's code, not an inference from surrounding telemetry. This runs after
the ceilings, so it has the last word on the verdict, and it adds a timeline
entry citing the decoded payload so the finding is checkable.
"""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Iterable

from alert2attack.agent import lsass_fp, thin_window
from alert2attack.domain.casefile import CaseFile, TimelineEntry, Verdict
from alert2attack.domain.events import Event
from alert2attack.domain.evidence import DECODED_PREFIX
from alert2attack.knowledge.powershell import Indicator
from alert2attack.store.case_store import CaseStore
from alert2attack.tools.telemetry import DecodedCommand, decode_event

_CEILING_NOTES = (thin_window.CEILING_NOTE, lsass_fp.CEILING_NOTE)


def decoded_in_ledger(ledger_ids: Iterable[str], store: CaseStore, case_id: str) -> list[tuple[Event, DecodedCommand]]:
    found: list[tuple[Event, DecodedCommand]] = []
    for eid in sorted(i for i in ledger_ids if i.startswith(DECODED_PREFIX)):
        event = store.get_event(case_id, eid.removeprefix(DECODED_PREFIX))
        decoded = decode_event(event) if event is not None else None
        if event is not None and decoded is not None:
            found.append((event, decoded))
    return found


def describe(indicators: list[Indicator]) -> str:
    """'disables script-block logging, bypasses AMSI and beacons to http://x/admin/get.php ...'"""
    by_kind = {i.kind: i for i in indicators}
    parts: list[str] = []
    if "script_block_logging_disabled" in by_kind:
        parts.append("disables PowerShell script-block logging")
    if "amsi_bypass" in by_kind:
        parts.append("bypasses AMSI (amsiInitFailed)")
    server = by_kind["c2_server"].value if "c2_server" in by_kind else ""
    path = by_kind["c2_path"].value if "c2_path" in by_kind else ""
    if server or path:
        target = f"{server}{path}" if server else f"the C2 path {path}"
        ua = by_kind.get("user_agent")
        suffix = f" with the {ua.label}" if ua is not None and ua.high_severity else ""
        parts.append(f"beacons to {target}{suffix}")
    if "download_execute" in by_kind:
        parts.append("runs the downloaded stage in memory")
    if not parts:
        return ""
    return parts[0] if len(parts) == 1 else ", ".join(parts[:-1]) + " and " + parts[-1]


def _ts(event: Event) -> str:
    return event.ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def apply_decoded_payload(
    case_file: CaseFile, decoded: list[tuple[Event, DecodedCommand]]
) -> tuple[CaseFile, str | None]:
    """Lift to malicious on high-severity indicators. Returns the case file and the reason, if any."""
    hits = [(e, d) for e, d in decoded if any(i.high_severity for i in d.indicators)]
    if not hits:
        return case_file, None
    timeline = list(case_file.timeline)
    cited = {eid for entry in timeline for eid in entry.evidence}
    reasons: list[str] = []
    for event, dec in hits:
        what = describe(dec.indicators)
        own = dec.field == "command_line"
        image = ((event.image if own else event.parent_image) or "powershell.exe").rsplit("\\", 1)[-1]
        pid = event.pid if own else event.ppid
        reasons.append(f"the decoded PowerShell payload ({dec.evidence_id}) {what}")
        if dec.evidence_id not in cited:
            entry = TimelineEntry(
                ts=_ts(event),
                text=f"Decoded -EncodedCommand of {image} (pid {pid}): it {what}.",
                evidence=[dec.evidence_id, event.event_id],
            )
            timeline.insert(bisect_right([t.ts for t in timeline], entry.ts), entry)
    questions = [q for q in case_file.open_questions if q not in _CEILING_NOTES]
    updated = case_file.model_copy(
        update={"verdict": Verdict.MALICIOUS, "confidence": "high", "timeline": timeline, "open_questions": questions}
    )
    return updated, "; ".join(reasons)
