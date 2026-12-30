"""Next steps for a one-read case, worked out from the verdict and the recorded events.

The model used to write these. It named one process in the instruction and another in the reason, told people to
reset the password of SYSTEM and to isolate a host on a benign case. What to do follows from the verdict, the
technique and the process tree, and all three are known here, so every target is read from an event. No model tokens.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Sequence

from alert2attack.agent.lsass_fp import PROCESS_VM_READ
from alert2attack.domain.alert import Alert
from alert2attack.domain.casefile import ActionRecommendation, CaseFile, Claim, NextAction, Verdict
from alert2attack.domain.events import Event, EventKind
from alert2attack.tools.telemetry import DecodedCommand

# Ending one of these stops Windows or logs the user off, so the process that used it is the target instead.
CORE_PROCESS = re.compile(
    r"\\(?:lsass|csrss|services|svchost|wininit|winlogon|smss|explorer|taskhostw|dwm|wmiprvse|userinit)\.exe$|^system$",
    re.IGNORECASE,
)
_NO_PASSWORD = re.compile(r"(?:^|\\)(?:system|local service|network service|.*\$)$", re.IGNORECASE)
_FILE = re.compile(
    r"[a-z]:\\(?:[^\\\"/:*?<>|\r\n']+\\)*?[^\\\"/:*?<>|\s',]+\."
    r"(?:ps1|hta|sct|dll|exe|vbs|js|bat|cmd|xsl|dmp|dit|save|hive|xml)\b",
    re.IGNORECASE,
)
_ADDRESS = re.compile(r"\bhttps?://[^\s\"'<>)]+", re.IGNORECASE)
# Windows itself and installed software: nothing to collect or to hunt for by name.
_INSTALLED = re.compile(
    r"^(?:c:\\windows|%systemroot%|\\systemroot|c:\\program files)|\\appdata\\local\\programs\\", re.IGNORECASE
)


def _name(path: str | None) -> str:
    return (path or "").rsplit("\\", 1)[-1] or "the process"


def _proc(image: str | None, pid: int | None) -> str:
    return _name(image) + (f" (pid {pid})" if pid is not None else "")


def chain(trigger: Event, events: Iterable[Event]) -> list[tuple[str, int | None, str]]:
    """The program that raised the alert and what started it, nearest first, as (image, pid, event that shows it)."""
    starts = {e.pid: e for e in events if e.kind is EventKind.PROCESS_CREATE and e.pid is not None}
    found = [(trigger.image or "", trigger.pid, trigger.event_id)]
    born = trigger if trigger.kind is EventKind.PROCESS_CREATE else starts.get(trigger.pid or -1)
    while born is not None and born.parent_image and (born.ppid is None or born.ppid not in {p for _, p, _ in found}):
        found.append((born.parent_image, born.ppid, born.event_id))
        born = starts.get(born.ppid or -1)
    return found


def _culprit(trigger: Event, events: Sequence[Event]) -> tuple[str, int | None, str] | None:
    """The highest recorded ancestor of the trigger that can be ended without breaking Windows."""
    found = None
    for step in chain(trigger, events):
        if not step[0] or CORE_PROCESS.search(step[0]):
            break
        found = step
    return found


def _files(events: Sequence[Event]) -> list[str]:
    """Files these events wrote or ran, other than installed software."""
    found: dict[str, str] = {}
    for e in events:
        written = e.target_path if e.kind is EventKind.FILE_CREATE else None
        for path in [written, *_FILE.findall(f"{e.command_line or ''}\n{e.details or ''}")]:
            if path and not _INSTALLED.search(path):
                found.setdefault(path.lower(), path)
    return list(found.values())


def reads_memory(e: Event) -> bool:
    try:
        return bool(int(e.details or "", 16) & PROCESS_VM_READ)
    except ValueError:
        return False


def _and(items: Sequence[str]) -> str:
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def _credential_step(techniques: set[str], host: str, user: str | None) -> str | None:
    if "T1003.003" in techniques:
        return (
            "Treat every domain password as stolen. Reset krbtgt twice, then the admin and service accounts, then "
            "everyone else."
        )
    steps = []
    if "T1003.002" in techniques:
        steps.append(f"Change the local administrator password on {host}, and on every machine that shares it.")
    if any(t.split(".")[0] in {"T1003", "T1550", "T1555", "T1558"} for t in techniques - {"T1003.002"}):
        who = f", starting with {user}" if user and not _NO_PASSWORD.search(user) else ""
        steps.append(f"Reset the password of every account that was logged on to {host}{who}, and end their sessions.")
    return " ".join(steps) or None


def next_steps(case_file: CaseFile, alert: Alert, events: Sequence[Event], decoded: list[DecodedCommand]) -> CaseFile:
    by_id = {e.event_id: e for e in events}
    trigger = by_id[alert.trigger_event_id]
    host, when = alert.host, f"{trigger.ts:%H:%M} UTC"
    actor = _proc(trigger.image, trigger.pid)
    steps: list[ActionRecommendation] = []

    def add(action: NextAction, text: str, evidence: Sequence[str] = ()) -> None:
        cited = list(dict.fromkeys(evidence)) or [trigger.event_id]
        steps.append(ActionRecommendation(action=action, rationale=Claim(text=text, evidence=cited)))

    culprit = _culprit(trigger, events)
    cited_ids = {i for t in case_file.timeline for i in t.evidence} | {trigger.event_id}
    shown = [e for e in events if e.event_id in cited_ids]
    files = _files(shown)[:3]
    file_ids = [e.event_id for e in shown if set(_files([e])) & set(files)]
    if case_file.verdict is Verdict.MALICIOUS:
        add(NextAction.ISOLATE_HOST, f"Isolate {host} from the network, but leave it powered on.")
        if decoded:
            add(
                NextAction.COLLECT_MEMORY,
                f"Capture memory from {host} before you end anything. The script ran in memory and may not be on disk.",
                [d.evidence_id for d in decoded],
            )
        if culprit:
            image, pid, evidence = culprit
            started = "" if pid == trigger.pid and image == trigger.image else f", which led to {actor}"
            add(NextAction.KILL_PROCESS, f"End {_proc(image, pid)}{started}, and everything it started.", [evidence])
        if files:
            add(NextAction.COLLECT_SCRIPT, f"Save a copy of {_and(files)} before cleanup.", file_ids)
        elif decoded:
            add(
                NextAction.COLLECT_SCRIPT,
                "Attach the decoded script to the ticket, with PowerShell log events 4103 and 4104.",
                [d.evidence_id for d in decoded],
            )
        credentials = _credential_step({t.technique_id for t in case_file.techniques}, host, trigger.user)
        if credentials:
            basis = [i for t in case_file.techniques for i in t.evidence if i in by_id]
            add(NextAction.RESET_CREDENTIALS, credentials, basis)
        by_kind = [{i.kind: i.value for i in d.indicators} for d in decoded]
        servers = [k["c2_server"] + k.get("c2_path", "") for k in by_kind if k.get("c2_server")]
        servers += [a for e in shown for a in _ADDRESS.findall(e.command_line or "")]
        servers += [e.dest_ip for e in shown if e.dest_ip]
        hunt = list(dict.fromkeys([*servers, *map(_name, files)]))[:3]
        keys = [trigger, *(by_id[i] for c in case_file.scope.persistence for i in c.evidence if i in by_id)]
        keys = [e for e in dict.fromkeys(keys) if e.kind is EventKind.REGISTRY_SET and e.target_path]
        undo = _and([e.target_path or "" for e in keys][:2] or [""])
        text = "Open an incident" + (f" and search other hosts for {_and(hunt)}." if hunt else ".")
        add(
            NextAction.ESCALATE,
            text + (f" Undo the change to {undo} during cleanup." if undo else ""),
            [trigger.event_id, *(k.event_id for k in keys)],
        )
    elif case_file.verdict is Verdict.SUSPICIOUS:
        person = trigger.user if trigger.user and not _NO_PASSWORD.search(trigger.user) else f"the owner of {host}"
        add(NextAction.ESCALATE, f"Ask {person} whether they expected {actor} to run at {when}.")
        saved = f"Save a copy of {_and(files)}. " if files else ""
        add(
            NextAction.COLLECT_SCRIPT,
            f"{saved}Pull the hour around {when} on {host}: what {actor} started, wrote and connected to.",
            [trigger.event_id, *file_ids],
        )
    elif case_file.verdict is Verdict.NOT_ENOUGH_EVIDENCE:
        add(
            NextAction.COLLECT_SCRIPT,
            f"Pull the hour around {when} on {host}: what {actor} started, wrote and connected to.",
        )
        add(
            NextAction.ESCALATE,
            f"If it downloaded, started or changed anything, treat this as an attack and isolate {host}.",
        )
    else:
        add(NextAction.CLOSE_AS_BENIGN, "Close the alert.")
        if (trigger.target_image or "").lower().endswith("lsass.exe") and not reads_memory(trigger):
            tune = "limit the rule to programs that can read LSASS memory. This one could not."
        else:
            what = "registry value" if trigger.kind is EventKind.REGISTRY_SET else "command line"
            what = "pair of programs" if trigger.target_image else what
            tune = f"add an exception for this exact {what}, not for every use of {_name(trigger.image)}."
        add(NextAction.MONITOR, f"If it keeps firing, {tune}")

    questions = list(case_file.open_questions)  # says why, when an answer could not be used
    if case_file.verdict is Verdict.MALICIOUS:
        person = trigger.user if trigger.user and not _NO_PASSWORD.search(trigger.user) else "an administrator"
        questions.append(f"Did {person} run {actor} on purpose at {when}, for example in a security test?")
    root = case_file.scope.root_process
    if culprit and root is None:
        root = Claim(text=_proc(culprit[0], culprit[1]), evidence=[culprit[2]])
    scope = case_file.scope.model_copy(update={"root_process": root})
    return case_file.model_copy(update={"next_actions": steps, "scope": scope, "open_questions": questions})
