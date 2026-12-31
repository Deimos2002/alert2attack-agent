"""Thin boxed-window abstain ceiling (EXP-002 lever 5).

NEE twins are catalog-truncated to trigger ± parent process_create. A writer
that calls those windows malicious is labeling a truncated box, not a full
attack chain. Cap to not_enough_evidence. Never reads gold.
"""

from __future__ import annotations

import re
from collections.abc import Sequence

from alert2attack.domain.casefile import CaseFile, Verdict
from alert2attack.domain.events import Event, EventKind

THIN_MAX_PROCESS_CREATES = 2


def _explicit_proxy_attempt(trigger: Event, events: Sequence[Event]) -> bool:
    """A shell directing a DLL host to an executable records an attempt even without a child start."""
    if not (trigger.image or "").lower().endswith("\\rundll32.exe"):
        return False
    if not re.search(r'(?i)\.dll"?\s*,\s*\w+\s+"?[a-z]:\\[^"\r\n]+\.exe"?(?:\s|$)', trigger.command_line or ""):
        return False
    return trigger.ppid is not None and any(
        e.host == trigger.host
        and e.ts <= trigger.ts
        and e.pid == trigger.ppid
        and e.pid != trigger.pid
        and e.image
        and e.image.casefold() == (trigger.parent_image or "").casefold()
        and re.search(r"(?i)\\(?:cmd|powershell|pwsh|python|wscript|cscript)\.exe$", e.image)
        for e in events
    )


def is_thin_trigger_window(events: Sequence[Event]) -> bool:
    if not events:
        return False
    n_pc = 0
    for event in events:
        if event.kind is not EventKind.PROCESS_CREATE:
            return False
        n_pc += 1
    return 1 <= n_pc <= THIN_MAX_PROCESS_CREATES


def apply_thin_window_ceiling(
    case_file: CaseFile, events: Sequence[Event], *, trigger: Event | None = None
) -> CaseFile:
    if not is_thin_trigger_window(events):
        return case_file
    if case_file.verdict is Verdict.NOT_ENOUGH_EVIDENCE:
        return case_file
    # A recorded child is follow-on activity even if those two starts are the whole window.
    if (
        case_file.verdict is Verdict.MALICIOUS
        and trigger is not None
        and trigger.pid is not None
        and trigger.image
        and (
            _explicit_proxy_attempt(trigger, events)
            or any(
                e.ppid == trigger.pid
                and e.pid is not None
                and e.pid != trigger.pid
                and e.host == trigger.host
                and e.ts >= trigger.ts
                and (e.parent_image or "").casefold() == trigger.image.casefold()
                for e in events
                if e.event_id != trigger.event_id
            )
        )
    ):
        return case_file
    return case_file.model_copy(update={"verdict": Verdict.NOT_ENOUGH_EVIDENCE})
