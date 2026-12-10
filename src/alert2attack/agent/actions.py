"""Turn next_actions into an ordered handoff an L2 analyst can execute.

The model picks the actions; it tends to justify them in general terms
("investigate further"). This rewrites each one from the evidence it cites:
which host, which account, which process and pid, which file or hash, what to
do. Actions are ordered contain, then scope, then eradicate, then follow-up,
and each line says which step it is. The model's own reason is kept after
"Why:" so nothing it saw is lost. Deterministic; cites only ledger ids.
"""

from __future__ import annotations

import re

from alert2attack.agent.verdict_summary import DECODE_FAILED
from alert2attack.domain.alert import Alert
from alert2attack.domain.casefile import ActionRecommendation, CaseFile, Claim, NextAction, Verdict
from alert2attack.domain.events import Event, EventKind
from alert2attack.knowledge.powershell import Indicator
from alert2attack.tools.telemetry import DecodedCommand

_PHASE = {
    NextAction.ISOLATE_HOST: (0, "Contain"),
    NextAction.KILL_PROCESS: (1, "Contain"),
    NextAction.COLLECT_MEMORY: (2, "Scope"),
    NextAction.COLLECT_SCRIPT: (3, "Scope"),
    NextAction.ESCALATE: (4, "Scope"),
    NextAction.BLOCK_HASH: (5, "Eradicate"),
    NextAction.RESET_CREDENTIALS: (6, "Eradicate"),
    NextAction.MONITOR: (7, "Follow-up"),
    NextAction.CLOSE_AS_BENIGN: (8, "Close"),
}
_PHASE_PREFIXES = ("Contain:", "Scope:", "Eradicate:", "Follow-up:", "Close:")
_CONTAINMENT = {NextAction.ISOLATE_HOST, NextAction.KILL_PROCESS}


def _base(path: str | None) -> str:
    return (path or "").rsplit("\\", 1)[-1]


def _is_windows_binary(path: str | None) -> bool:
    """A binary shipped in the Windows directory (cmd.exe, mshta.exe, whoami.exe, ...)."""
    return (path or "").lower().replace("/", "\\").startswith(("c:\\windows\\", "\\systemroot\\", "%systemroot%\\"))


def _subject(events: list[Event]) -> Event | None:
    """The process the action is about: a cited process_create first, else any cited event with a pid."""
    for creates_only in (True, False):
        for e in events:
            if e.pid is not None and (e.kind is EventKind.PROCESS_CREATE or not creates_only):
                return e
    return None


def _proc(e: Event | None) -> str:
    if e is None:
        return "the process named in the alert"
    return f"{_base(e.image) or 'process'} (pid {e.pid})"


def _c2(indicators: list[Indicator]) -> str:
    by_kind = {i.kind: i.value for i in indicators}
    target = by_kind.get("c2_server", "") + by_kind.get("c2_path", "")
    if not target:
        return ""
    ua = by_kind.get("user_agent")
    return target + (f" (user agent '{ua}')" if ua else "")


def _instruction(
    action: NextAction, host: str, user: str, subject: Event | None, decoded: list[DecodedCommand]
) -> str:
    proc = _proc(subject)
    c2 = next((_c2(d.indicators) for d in decoded if _c2(d.indicators)), "")
    if action is NextAction.ISOLATE_HOST:
        return f"Isolate {host} from the network with EDR containment; keep it powered on for memory capture."
    if action is NextAction.KILL_PROCESS:
        return f"Kill {proc} on {host} and its child processes, after recording the process tree."
    if action is NextAction.COLLECT_MEMORY:
        return f"Capture a memory image of {host} (at minimum a dump of {proc}) before any reboot or kill."
    if action is NextAction.COLLECT_SCRIPT:
        if decoded:
            ids = ", ".join(d.evidence_id for d in decoded)
            return (
                f"Attach the decoded payload ({ids}) to the ticket and pull PowerShell Operational events "
                f"4103/4104 from {host} for {user}'s session."
            )
        return f"Collect the command line and any script run by {proc} on {host}, plus PowerShell events 4103/4104."
    if action is NextAction.ESCALATE:
        hunt = f" Hunt proxy and EDR logs for other hosts reaching {c2}." if c2 else ""
        return f"Escalate to incident response with this case file for {host} and account {user}.{hunt}"
    if action is NextAction.BLOCK_HASH:
        if subject is not None and _is_windows_binary(subject.image):
            # Blocking cmd.exe or whoami.exe by hash fleet-wide breaks every host that uses it.
            return (
                f"Do not block the hash of {_base(subject.image)}: it is a Windows system binary. "
                f"Restrict it on {host} with an application-control rule (WDAC or AppLocker) and block "
                "the tooling that launched it instead."
            )
        if subject is not None and subject.sha256:
            return f"Block SHA-256 {subject.sha256} ({_base(subject.image)}) across the fleet."
        return f"Block the hash of {proc} across the fleet once it is confirmed as attacker tooling."
    if action is NextAction.RESET_CREDENTIALS:
        return (
            f"Reset the password of {user} and of accounts that logged on to {host}; "
            "revoke their sessions and Kerberos tickets."
        )
    if action is NextAction.MONITOR:
        return f"Watch {host} for 24 hours: alert on new launches of {proc} and on its outbound connections."
    return f"Close the alert on {host} as benign and record the evidence that supports that call."


# Reasons that add nothing to the instruction, or that a decoded payload has made untrue.
_FILLER = re.compile(r"^(?:investigate(?: further)?|further investigation|review|needs review|tbd)$", re.IGNORECASE)


def _why(text: str, *, decoded: bool) -> str:
    text = text.strip().rstrip(".")
    if not text or _FILLER.match(text) or (decoded and DECODE_FAILED.search(text)):
        return ""
    return f" Why: {text}."


def rewrite_actions(
    case_file: CaseFile,
    alert: Alert,
    events: dict[str, Event],
    decoded: list[DecodedCommand],
) -> CaseFile:
    actions = list(case_file.next_actions)
    if case_file.verdict is Verdict.MALICIOUS and not any(a.action in _CONTAINMENT for a in actions):
        basis = [decoded[0].evidence_id] if decoded else [alert.trigger_event_id]
        actions.insert(
            0,
            ActionRecommendation(
                action=NextAction.ISOLATE_HOST,
                rationale=Claim(text="The verdict is malicious and no containment step was listed", evidence=basis),
            ),
        )
    trigger = events.get(alert.trigger_event_id)
    out: list[ActionRecommendation] = []
    for item in sorted(actions, key=lambda a: _PHASE[a.action][0]):
        if item.rationale.text.startswith(_PHASE_PREFIXES):
            out.append(item)  # already rewritten: the degrade path can run the levers twice
            continue
        cited = [events[eid] for eid in item.rationale.evidence if eid in events]
        subject = _subject(cited) or (trigger if trigger is not None and trigger.pid is not None else None)
        context = [*cited, *([trigger] if trigger is not None else [])]
        user = next((e.user for e in context if e.user), "the alert's user")
        phase = _PHASE[item.action][1]
        why = _why(item.rationale.text, decoded=bool(decoded))
        text = f"{phase}: {_instruction(item.action, alert.host, user, subject, decoded)}{why}"
        evidence = list(item.rationale.evidence)
        if item.action is NextAction.COLLECT_SCRIPT:
            evidence += [d.evidence_id for d in decoded if d.evidence_id not in evidence]
        out.append(item.model_copy(update={"rationale": Claim(text=text, evidence=evidence)}))
    return case_file.model_copy(update={"next_actions": out})
