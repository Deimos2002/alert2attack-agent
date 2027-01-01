"""Next steps for a one-read case, worked out from the verdict and the recorded events.

The model used to write these. It named one process in the instruction and another in the reason, told people to
reset the password of SYSTEM and to isolate a host on a benign case. What to do follows from the verdict, the
technique and the process tree, and all three are known here, so every target is read from an event. No model tokens.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Sequence

from alert2attack.agent.lsass_fp import LSASS_ALERT_RULE, PROCESS_VM_READ, dump_signs
from alert2attack.domain.alert import Alert
from alert2attack.domain.casefile import ActionRecommendation, CaseFile, Claim, NextAction, Verdict
from alert2attack.domain.events import Event, EventKind
from alert2attack.tools.telemetry import DecodedCommand

# Ending one of these stops Windows or logs the user off, so the process that used it is the target instead.
CORE_PROCESS = re.compile(
    r"(?:^|[\\/])(?:lsass|csrss|services|svchost|wininit|winlogon|smss|explorer|taskhostw|dwm|wmiprvse|userinit)\.exe$"
    r"|^system$",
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


def process_start(at: Event, pid: int | None, image: str | None, events: Iterable[Event]) -> Event | None:
    """Resolve the PID at this observation. Never skip a newer conflicting start to find a matching image."""
    if pid is None or not image or image == "-":
        return None
    starts = [
        e for e in events
        if e.kind is EventKind.PROCESS_CREATE and e.host == at.host and e.pid == pid and e.ts <= at.ts
    ]
    latest = max((e.ts for e in starts), default=None)
    matches = [e for e in starts if e.ts == latest]
    if len(matches) == 1 and (matches[0].image or "").casefold() == image.casefold():
        return matches[0]
    return None


def chain(trigger: Event, events: Iterable[Event]) -> list[tuple[str, int | None, str]]:
    """The program that raised the alert and what started it, nearest first, as (image, pid, event that shows it)."""
    starts = [e for e in events if e.kind is EventKind.PROCESS_CREATE]
    found = [(trigger.image or "", trigger.pid, trigger.event_id)]
    born = (
        trigger if trigger.kind is EventKind.PROCESS_CREATE
        else process_start(trigger, trigger.pid, trigger.image, starts)
    )
    while born is not None and born.parent_image and (born.ppid is None or born.ppid not in {p for _, p, _ in found}):
        found.append((born.parent_image, born.ppid, born.event_id))
        born = process_start(born, born.ppid, born.parent_image, starts)
    return found


def _processes(
    trigger: Event, events: Sequence[Event], citable: Collection[str] | None
) -> tuple[Claim | None, Event | None]:
    """A child can identify a parent for scope. Stopping it requires its own unambiguous start record."""
    root = target = None
    at: Event | None = trigger
    for image, pid, evidence in chain(trigger, events):
        if image in {"", "-"} or CORE_PROCESS.search(image) or (citable is not None and evidence not in citable):
            break
        root = Claim(text=_proc(image, pid), evidence=[evidence])
        if at is None or not pid or pid < 0:
            at = None
            continue
        start = process_start(at, pid, image, events)
        if start is None or (citable is not None and start.event_id not in citable):
            at = None
            continue
        at = start
        # A later owner of this PID means the process is gone. It still says who started it.
        if not any(
            e.host == trigger.host and e.kind is EventKind.PROCESS_CREATE and e.pid == pid and e.ts > start.ts
            for e in events
        ):
            target = start
    return root, target


def _seen_acting(trigger: Event, events: Sequence[Event], citable: Collection[str] | None) -> bool:
    """Whether the alert itself shows a stoppable process whose start is missing. Any start of that PID conflicts."""
    return (
        bool(trigger.pid and trigger.pid > 0)
        and trigger.image not in (None, "", "-") and not CORE_PROCESS.search(trigger.image or "")
        and (citable is None or trigger.event_id in citable)
        and not any(
            e.kind is EventKind.PROCESS_CREATE and e.host == trigger.host and e.pid == trigger.pid for e in events
        )
    )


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


_SERVICE_DLL = re.compile(
    r'"?c:\\windows\\system32\\rundll32\.exe"?\s+'
    r"(?:/d\s+[\w.-]+\.dll,\w+|c:\\windows\\system32\\[\w.-]+\.dll,\w+\s+"
    r"\{[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}\s+-Embedding)",
    re.IGNORECASE,
)
_SCRIPT_OR_REMOTE = re.compile(
    r"https?://|\\\\[^\\\s]+\\|\b(?:powershell|pwsh|wscript|cscript|mshta|wsmprovhost|python|rundll32|"
    r"regsvr32|wmic|certutil|bitsadmin|ppldump|cmd)\b",
    re.IGNORECASE,
)
_WINDOWS_CMD = r"c:\\windows\\(?:system32|syswow64)\\cmd\.exe"
_LOCAL_COPY = re.compile(
    rf'"?{_WINDOWS_CMD}"? /c copy "c:\\[^"&|<>%]+" '
    r'"c:\\program files(?: \(x86\))?\\[^"&|<>%]+"',
    re.IGNORECASE,
)


def _setup_worker(start: Event) -> bool:
    """Require both sides of a service handoff or a silent install launched from a staging directory."""
    image = (start.image or "").casefold()
    parent = (start.parent_image or "").casefold()
    command = start.command_line or ""
    if not command or not start.parent_command_line or ".." in image or ".." in parent:
        return False
    installed = ("c:\\windows\\system32\\", "c:\\program files\\", "c:\\program files (x86)\\")
    if image == parent and image.startswith(installed):
        return bool(re.search(r"(?i)\s/(?:v|svc|service)\s*$", start.parent_command_line))
    return all(p.startswith("c:\\") and "\\temp\\" in p for p in (image, parent)) and bool(
        re.search(r"(?i)\s/(?:s|silent|verysilent|quiet)(?:\s|$)", command)
    )


def _setup_child(child: Event, events: Sequence[Event]) -> bool:
    """Local setup helpers may run. A second reader, a dump or a script needs immediate attention."""
    command = child.command_line or ""
    if not child.pid or not child.image or not command or ".." in command:
        return False
    # WOW64 can redirect a System32 command to the 32-bit Windows shell.
    if _SCRIPT_OR_REMOTE.search(child.search_text()) and not (
        re.fullmatch(_WINDOWS_CMD, child.image, re.IGNORECASE) and _LOCAL_COPY.fullmatch(command)
    ):
        return False
    for e in events:
        if e.host != child.host or e.ts < child.ts:
            continue
        if e.kind is EventKind.PROCESS_CREATE:
            if e.ppid != child.pid or not (
                _SCRIPT_OR_REMOTE.search(f"{e.image} {e.command_line}") or dump_signs([e], child.pid)
            ):
                continue
        elif e.pid != child.pid or e.kind is EventKind.IMAGE_LOAD:
            continue
        if process_start(e, child.pid, child.image, events) == child:
            return False
    return True


def _review_before_containment(
    alert: Alert, trigger: Event, events: Sequence[Event], citable: Collection[str] | None
) -> list[str] | None:
    """Return the evidence for urgent review before disruption. Never clear the alert."""
    dll = alert.rule_id == "win_susp_rundll32" and trigger.kind is EventKind.PROCESS_CREATE
    access = (
        alert.rule_id == LSASS_ALERT_RULE and trigger.kind is EventKind.PROCESS_ACCESS
        and (trigger.target_image or "").casefold() == r"c:\windows\system32\lsass.exe" and reads_memory(trigger)
    )
    if not (dll or access) or not trigger.pid or trigger.pid < 0 or trigger.host != alert.host:
        return None
    start = process_start(trigger, trigger.pid, trigger.image, events)
    if start is None or (citable is not None and not {start.event_id, trigger.event_id}.issubset(citable)):
        return None
    if dll:
        if (
            (start.image or "").casefold() != r"c:\windows\system32\rundll32.exe"
            or (start.parent_image or "").casefold() != r"c:\windows\system32\svchost.exe"
            or not _SERVICE_DLL.fullmatch(start.command_line or "")
        ):
            return None
    elif not _setup_worker(start) or _SCRIPT_OR_REMOTE.search(start.search_text()):
        return None

    # Check the whole recorded lifetime, including uncited counterevidence, but never a later owner of this PID.
    host = [e for e in events if e.host == start.host and e.ts >= start.ts]
    end = min(
        (e.ts for e in host if e.pid == start.pid and e.kind is EventKind.PROCESS_CREATE and e != start),
        default=None,
    )
    related = [start]
    binaries: list[str] = []
    for e in host:
        if e in (trigger, start) or (end is not None and e.ts >= end):
            continue
        is_child = e.kind is EventKind.PROCESS_CREATE and e.ppid == start.pid
        if not is_child and e.pid != start.pid:
            continue
        if dll or (not is_child and (e.image or "").casefold() != (start.image or "").casefold()):
            return None
        if is_child:
            if not _setup_child(e, events):
                return None
        elif e.kind is EventKind.REGISTRY_SET and "\\muicache\\" in (e.target_path or "").casefold():
            continue
        elif e.kind is not EventKind.FILE_CREATE or not e.target_path or e.target_path.casefold().endswith(
            (".dmp", ".mdmp", ".dump", ".ps1", ".bat", ".cmd", ".vbs", ".hta", ".sys", ".com", ".scr")
        ):
            return None
        elif e.target_path.casefold().endswith((".exe", ".dll")):
            binaries.append(e.target_path.casefold())
        related.append(e)
    if dump_signs(related, start.pid):
        return None
    evidence = [trigger.event_id, start.event_id]
    if binaries:
        # A silent switch alone cannot explain dropping code. Require the same binary running from the install tree.
        if not re.fullmatch(r"[a-fA-F0-9]{64}", start.sha256 or ""):
            return None
        for child in related:
            image = (child.image or "").casefold()
            if (
                child.kind is EventKind.PROCESS_CREATE and child.ppid == start.pid
                and (child.parent_image or "").casefold() == (start.image or "").casefold()
                and child.sha256 == start.sha256 and (citable is None or child.event_id in citable)
                and re.fullmatch(r"c:\\program files(?: \(x86\))?\\[^\\]+\\.+\.exe", image)
                and ".." not in image
            ):
                folder = image.rsplit("\\", 1)[0] + "\\"
                if all(path.startswith(folder) and ".." not in path for path in binaries):
                    return [*evidence, child.event_id]
        return None
    return evidence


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


def next_steps(
    case_file: CaseFile, alert: Alert, events: Sequence[Event], decoded: list[DecodedCommand],
    *, citable: Collection[str] | None = None,
) -> CaseFile:
    by_id = {e.event_id: e for e in events}
    trigger = by_id[alert.trigger_event_id]
    host, when = alert.host, f"{trigger.ts:%H:%M} UTC"
    actor = _proc(trigger.image, trigger.pid)
    steps: list[ActionRecommendation] = []

    def add(action: NextAction, text: str, evidence: Sequence[str] = ()) -> None:
        cited = list(dict.fromkeys(evidence)) or [trigger.event_id]
        steps.append(ActionRecommendation(action=action, rationale=Claim(text=text, evidence=cited)))

    root, target = _processes(trigger, events, citable)
    cited_ids = {i for t in case_file.timeline for i in t.evidence} | {trigger.event_id}
    shown = [e for e in events if e.event_id in cited_ids]
    files = _files(shown)[:3]
    file_ids = [e.event_id for e in shown if set(_files([e])) & set(files)]
    review = None
    if (
        case_file.verdict is Verdict.MALICIOUS and not case_file.scope.persistence
        and not any(i.high_severity for d in decoded for i in d.indicators)
    ):
        review = _review_before_containment(alert, trigger, events, citable)
    if review:
        reason = (
            "The command resembles setup. LSASS read rights alone do not prove theft. Check for a memory dump."
            if trigger.kind is EventKind.PROCESS_ACCESS else
            "A Windows service started rundll32. Verify the DLL path, signature and entry point."
        )
        add(NextAction.ESCALATE, f"Open an incident now. {reason} Confirm the activity before containment.", review)
        add(
            NextAction.COLLECT_SCRIPT,
            f"Preserve the launch command and collect the process tree, file writes and connections for {actor} "
            f"on {host} around {when}.",
            review,
        )
    elif case_file.verdict is Verdict.MALICIOUS:
        add(NextAction.ISOLATE_HOST, f"Isolate {host} from the network, but leave it powered on.")
        if decoded:
            add(
                NextAction.COLLECT_MEMORY,
                f"Capture memory from {host} before you end anything. The script ran in memory and may not be on disk.",
                [d.evidence_id for d in decoded],
            )
        if target:
            started = "" if target.pid == trigger.pid else f", which led to {actor}"
            add(
                NextAction.KILL_PROCESS,
                f"Verify the start time ({target.ts:%Y-%m-%d %H:%M:%S.%f} UTC) before ending "
                f"{_proc(target.image, target.pid)}{started}, and everything it started.",
                [target.event_id],
            )
        elif _seen_acting(trigger, events, citable):
            add(
                NextAction.KILL_PROCESS,
                f"The start of {actor} was not recorded. Confirm that this PID still belongs to "
                f"{_name(trigger.image)} on {host} before ending it and everything it started.",
            )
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
    scope = case_file.scope.model_copy(update={"root_process": case_file.scope.root_process or root})
    return case_file.model_copy(update={"next_actions": steps, "scope": scope, "open_questions": questions})
