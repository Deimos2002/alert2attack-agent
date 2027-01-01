"""Corroborate Windows utility activity using recorded process lifetimes."""

import ntpath
import re
from collections.abc import Collection, Sequence

from alert2attack.agent.lsass_fp import dump_signs
from alert2attack.agent.next_steps import process_start, reads_memory
from alert2attack.domain.events import Event, EventKind

_SHELL = re.compile(r"\\(?:cmd|powershell|pwsh)\.exe$", re.I)
_TEMP = re.compile(r"\\(?:temp|tmp)\\", re.I)
_RUN = re.compile(r"\\currentversion\\run\\[^\\]+$", re.I)
_REMOTE = re.compile(r"\\(?:winrshost|wsmprovhost)\.exe$", re.I)
_INF = re.compile(r"\.dll\s*,\s*(?:launchinfsection|setupinfobjectinstallaction|installhinfsection)\s", re.I)
_SYSTEM_DLL = re.compile(
    r'(?P<exe_quote>"?)c:\\windows\\system32\\rundll32\.exe(?P=exe_quote)\s+'
    r'(?P<quote>"?)(?P<dll>c:\\windows\\system32\\[\w.-]+\.dll)(?P=quote),\w+\s*', re.I,
)
_MAINTENANCE = re.compile(
    r'"?c:\\windows\\system32\\rundll32\.exe"?\s+'
    r"(?:startupscan\.dll,SusRunTask|/d acproxy\.dll,PerformAutochkOperations)", re.I,
)

Finding = tuple[str, str, list[Event]]


def unlinked_transfer(
    trigger: Event, events: Sequence[Event], cited: Collection[str], available: Collection[str],
) -> bool:
    """Only challenge a local DLL launch when the cited transfer belongs to a different process."""
    if (
        trigger.kind is not EventKind.PROCESS_CREATE or not trigger.pid or trigger.pid < 0
        or (trigger.image or "").casefold() != r"c:\windows\system32\rundll32.exe"
        or trigger.parent_image not in (None, "", "-") or trigger.parent_command_line not in (None, "", "-")
        or process_start(trigger, trigger.pid, trigger.image, events) != trigger
    ):
        return False
    command = _SYSTEM_DLL.fullmatch(trigger.command_line or "")
    if not command:
        return False
    dll = ntpath.basename(command["dll"]).casefold()
    end = min(
        (e.ts for e in events if e.host == trigger.host and e.kind is EventKind.PROCESS_CREATE
         and e.pid == trigger.pid and e.ts > trigger.ts),
        default=None,
    )
    separate = False
    for e in events:
        if e == trigger:
            continue
        transfer = e.event_id in cited and e.kind in (EventKind.FILE_CREATE, EventKind.NETWORK_CONNECT)
        if e.host != trigger.host:
            if transfer:
                return False
            continue
        if trigger.ppid and e.pid == trigger.ppid and e.ts <= trigger.ts:
            return False
        if e.kind is EventKind.FILE_CREATE:
            # Device paths and drive paths can refer to the same DLL. Err on the side of keeping the alert.
            name = ntpath.basename(e.target_path or "").rstrip(" .").casefold()
            if name in ("", "-", dll):
                return False
        # A recorded descendant needs a first child. Even an uncited child or ambiguous activity warrants caution.
        if e.ts >= trigger.ts and (end is None or e.ts < end) and trigger.pid in (e.pid, e.ppid, e.target_pid):
            return False
        if not transfer:
            continue
        owner = process_start(e, e.pid, e.image, events)
        if (
            owner is None or owner.event_id not in available or not owner.pid or owner.pid < 0
            or owner.pid in (trigger.pid, trigger.ppid)
        ):
            return False
        separate = True
    return separate


def _names(command: str, filename: str) -> bool:
    return re.search(r"(?<![\w.-])" + re.escape(filename) + r"(?![\w.-])", command) is not None


def _remote_chain(parent: Event, events: Sequence[Event]) -> list[Event]:
    path = [parent]
    while len(path) <= 8:
        e = path[-1]
        caller = process_start(e, e.ppid, e.parent_image, events)
        if caller is None or caller in path:
            break
        if _REMOTE.search(caller.image or ""):
            return [*path, caller]
        if not _SHELL.search(caller.image or ""):
            break
        path.append(caller)
    return []


def _run_key(t: Event, start: Event, parent: Event, events: Sequence[Event]) -> Finding | None:
    value = (t.details or "").strip('"').casefold()
    if not _RUN.search(t.target_path or "") or not re.fullmatch(r'[a-z]:\\[^"]+\.exe', value) or ".." in value:
        return None
    image = (start.image or "").casefold()
    if (
        image.endswith(r"\reg.exe") and _SHELL.search(parent.image or "")
        and _names((start.command_line or "").casefold(), value)
        and _names((parent.command_line or "").casefold(), value)
        and not value.startswith(("c:\\windows\\", "c:\\program files\\", "c:\\program files (x86)\\"))
        and (path := _remote_chain(parent, events))
    ):
        summary = "A remote shell registered an executable outside the system and application folders."
        return "set_up_autostart", summary, [*reversed(path), start, t]
    if not _TEMP.search(parent.image or "") or not (
        image.endswith(r"\regsvcs.exe") or (_TEMP.search(image) and image.endswith(".tmp"))
    ):
        return None
    if re.search(r"\b(?:setup|install|update|silent|msiexec)\b", start.search_text(), re.I):
        return None
    for e in events:
        if (
            e.kind is EventKind.FILE_CREATE and e.pid == t.pid and e.host == t.host
            and (e.target_path or "").casefold() == value and 0 <= (t.ts - e.ts).total_seconds() <= 10
            and process_start(e, e.pid, e.image, events) == start
        ):
            records = [parent, start, e, t]
            if image.endswith(".tmp"):
                # Installers can also write, register and launch their own application.
                if value.rsplit("\\", 1)[-1] not in {"rstrui.exe", "svchost.exe", "csrss.exe", "lsass.exe"}:
                    return None
                if value.startswith("c:\\windows\\"):
                    return None
                child = next((c for c in events if (
                    c.kind is EventKind.PROCESS_CREATE and c.host == t.host and c.ppid == t.pid
                    and c.pid and c.pid != t.pid
                    and (c.image or "").casefold() == value and 0 <= (c.ts - t.ts).total_seconds() <= 10
                    and process_start(c, c.ppid, c.parent_image, events) == start
                )), None)
                if child is None:
                    return None
                records.append(child)
            summary = "A process started by a program in a temporary folder wrote and registered the logon executable."
            return "set_up_autostart", summary, records
    return None


_SHELL_TASK = re.compile(
    r'schtasks(?:\.exe)? /create /tn "(?P<name>[^"]+)" /sc (?P<when>onlogon|onstart /ru system) '
    r'/tr "(?P<action>cmd\.exe /c [^"]+)"'
)


def _remote_task_pair(t: Event, parent: Event, events: Sequence[Event]) -> Finding | None:
    """Correlate two requests for the same shell action. Neither request proves successful registration."""
    if not t.user or t.user == "-" or t.user != parent.user or t.parent_command_line != parent.command_line:
        return None
    caller = " ".join((parent.command_line or "").casefold().split())
    command = " ".join((t.command_line or "").casefold().split())
    first = _SHELL_TASK.fullmatch(command)
    if not first or command not in caller:
        return None
    path = _remote_chain(parent, events)
    if not path or any(e.user != t.user for e in path):
        return None
    for e in events:
        if (
            e.kind is not EventKind.PROCESS_CREATE or e.host != t.host or e.user != t.user
            or not e.pid or e.pid < 0 or e.pid == t.pid or e.ppid != parent.pid
            or e.parent_command_line != parent.command_line or (e.image or "").casefold() != (t.image or "").casefold()
            or abs((e.ts - t.ts).total_seconds()) > 1
            or process_start(e, e.pid, e.image, events) != e
            or process_start(e, e.ppid, e.parent_image, events) != parent
        ):
            continue
        other = " ".join((e.command_line or "").casefold().split())
        second = _SHELL_TASK.fullmatch(other)
        if (
            second and other in caller and first["name"] != second["name"]
            and first["when"] != second["when"] and first["action"] == second["action"]
        ):
            summary = "A remote shell requested the same command at logon and at startup, the latter as SYSTEM."
            return "attempted_abuse", summary, [*reversed(path), t, e]
    return None


def _names_output(caller: str, dll: str) -> bool:
    """Require a literal output filename or a variable assigned that filename in the recorded script."""
    script = caller.replace('\\"', '"')
    settings = list(re.finditer(r"\boutputassembly(?:filename)?\s*=\s*([^;\r\n]+)", script))
    if len(settings) != 1:
        return False
    value = settings[0][1].strip()
    if re.fullmatch(r"\$\w+", value):
        assignments = list(re.finditer(r"(?<!\w)" + re.escape(value) + r"\s*=\s*([^;\r\n]+)", script))
        if len(assignments) != 1 or assignments[0].start() >= settings[0].start():
            return False
        value = assignments[0][1].strip()
    return re.fullmatch(r"""("{1,2}|')(?:\$env:temp\\)?""" + re.escape(dll) + r"\1", value) is not None


def _installer_without_parent(t: Event, events: Sequence[Event]) -> Finding | None:
    """Use the child's recorded arguments and activity. Never synthesize a PowerShell start."""
    image = (t.image or "").casefold()
    shell = (t.parent_image or "").casefold()
    if (
        not re.fullmatch(r"c:\\windows\\microsoft\.net\\framework(?:64)?\\v[\d.]+\\installutil\.exe", image)
        or shell != r"c:\windows\system32\windowspowershell\v1.0\powershell.exe"
        or not t.user or t.user == "-"
        or any(e.kind is EventKind.PROCESS_CREATE and e.host == t.host and e.pid == t.ppid and e.ts <= t.ts
               for e in events)
    ):
        return None
    command = (t.command_line or "").casefold().strip()
    match = re.fullmatch(
        r'("?)' + re.escape(image) + r'\1\s+'
        r'(?P<flags>/logfile=\s+/logtoconsole=false(?:\s+/installtype=notransaction\s+/action=(?:un)?install)?)\s+'
        r'("?)c:\\(?:users\\[\w.~-]+\\appdata\\local\\)?temp\\(?:[\w.-]+\\)*(?P<dll>[\w.-]+\.dll)\3',
        command,
    )
    if not match or ".." in command:
        return None
    caller = re.sub(r"(?m)#.*$", "", (t.parent_command_line or "").casefold())
    if not (
        caller.startswith((f'"{shell}" ', shell + " ")) and re.search(r"\$env:temp\b", caller)
        and re.search(r"(?<!\S)" + re.escape(match["flags"]) + r"(?!\S)", caller.replace('"', " "))
        and _names_output(caller, match["dll"])
    ):
        return None
    for e in events:
        if (
            e.kind is EventKind.IMAGE_LOAD and e.host == t.host and e.pid == t.pid
            and 0 < (e.ts - t.ts).total_seconds() <= 1
            and re.fullmatch(r"c:\\windows\\assembly\\nativeimages_[\w.]+\\[^\\]+\\[^\\]+\\"
                             r"system\.configuration\.install\.ni\.dll", (e.target_path or "").casefold())
            and process_start(e, e.pid, e.image, events) == t
        ):
            summary = (
                "The PowerShell output filename matches the temporary DLL requested by InstallUtil "
                "with file and console logging disabled."
            )
            return "attempted_abuse", summary, [t, e]
    return None


_SCRIPT_HOST = re.compile(r"c:\\windows\\(?:system32|syswow64)\\(?P<name>mshta|rundll32)\.exe")
_INLINE_SCRIPT = re.compile(r"""mshta(?:\.exe)?"?\s+["']?(?:(?:javascript|vbscript):|about:\s*<)""")
_HTML_HOST = re.compile(
    r"""rundll32(?:\.exe)?"?\s+["']?(?:javascript|vbscript|about):.*mshtml\s*,\s*runhtmlapplication"""
)
_INTERPRETER = re.compile(r"\\(?:cmd|powershell|pwsh|wscript|cscript|mshta)\.exe$", re.I)
_INSTALLED = re.compile(r"c:\\program files(?: \(x86\))?\\(?!.*\.\.)", re.I)
_SCAN = 5  # other processes opened with the same kind of access, next to the LSASS handle


def _inline_script(t: Event, image: str, events: Sequence[Event]) -> Finding | None:
    """Script text passed to an HTML application host, which then started an interpreter."""
    host = _SCRIPT_HOST.fullmatch(image)
    command = (t.command_line or "").casefold()
    if not host or not (_INLINE_SCRIPT if host["name"] == "mshta" else _HTML_HOST).search(command):
        return None
    for e in events:
        if (
            e.kind is EventKind.PROCESS_CREATE and e.ppid == t.pid and e.pid != t.pid
            and _INTERPRETER.search(e.image or "") and 0 < (e.ts - t.ts).total_seconds() <= 5
            and process_start(e, e.ppid, e.parent_image, events) == t
        ):
            child = ntpath.basename(e.image or "")
            summary = f"{host['name']}.exe ran script from its command line and started {child}."
            return "ran_outside_code", summary, [t, e]
    return None


def _lsass_read(act: str, t: Event, events: Sequence[Event]) -> Finding | None:
    """A file named after the LSASS process ID shows a copy. One handle among many shows a scan, not a target."""
    if not t.pid or t.pid < 0 or not (t.target_image or "").casefold().endswith("\\lsass.exe") or not reads_memory(t):
        return None
    name = ntpath.basename(t.image or "") or "A program"
    replaced = [e.ts for e in events if e.kind is EventKind.PROCESS_CREATE and e.host == t.host
                and e.pid == t.pid and e.ts > t.ts]
    own = [
        e for e in events
        if e != t and e.host == t.host and e.pid == t.pid and (e.image or "").casefold() == (t.image or "").casefold()
        and not any(at <= e.ts for at in replaced)
    ]
    if t.target_pid and t.target_pid >= 100:  # shorter numbers turn up in file names by chance
        pid = re.compile(rf"(?<!\d){t.target_pid}(?!\d)")
        for e in own:
            if (
                e.kind is EventKind.FILE_CREATE and 0 <= (e.ts - t.ts).total_seconds() <= 300
                and pid.search(ntpath.basename(e.target_path or ""))
            ):
                summary = f"{name} could read LSASS memory and then wrote a file named after the LSASS process ID."
                return "copied_passwords", summary, [t, e]
    if (
        act != "attempted_abuse" or not _INSTALLED.match(t.image or "") or dump_signs(events, t.pid)
        or any(e.kind is EventKind.PROCESS_CREATE and e.host == t.host and e.ppid == t.pid
               and _INTERPRETER.search(e.image or "") for e in events)
    ):
        return None
    scanned = {
        e.target_pid: e for e in own
        if e.kind is EventKind.PROCESS_ACCESS and e.target_pid and e.target_pid != t.target_pid
        and reads_memory(e) and abs((e.ts - t.ts).total_seconds()) <= 1
    }
    if len(scanned) < _SCAN:
        return None
    summary = (
        f"{name} opened LSASS and {len(scanned)} other processes with memory-read access within a second. "
        "No dump was recorded."
    )
    return "unexplained", summary, [t, next(iter(scanned.values()))]


def corroborate(act: str, t: Event, events: Sequence[Event]) -> Finding | None:
    """Return a replacement act, a factual summary and the records needed to support it."""
    if t.kind is EventKind.PROCESS_ACCESS:
        return _lsass_read(act, t, events)
    if t.kind not in (EventKind.PROCESS_CREATE, EventKind.REGISTRY_SET) or not t.pid or t.pid < 0:
        return None
    start = process_start(t, t.pid, t.image, events)
    if start is None or not start.ppid or start.ppid < 0 or start.ppid == t.pid:
        return None
    image = (start.image or "").casefold()
    command = (start.command_line or "").casefold()
    if (
        act == "ran_outside_code" and t.kind is EventKind.PROCESS_CREATE
        and image == r"c:\windows\system32\rundll32.exe" and _MAINTENANCE.fullmatch(command)
        and (
            (start.parent_image in (None, "", "-") and start.parent_command_line in (None, "", "-"))
            or (
                (start.parent_image or "").casefold() == r"c:\windows\system32\svchost.exe"
                and re.fullmatch(r'(?i)"?c:\\windows\\system32\\svchost\.exe"? -k netsvcs(?: -p)? -s schedule',
                                 start.parent_command_line or "")
            )
        )
        and not any(
            e != t and e.host == t.host and e.ts >= t.ts and (e.pid == t.pid or e.ppid == t.pid) for e in events
        )
        and not any(e.host == t.host and e.pid == t.ppid and e.ts <= t.ts for e in events)
        and not any(
            e.host == t.host and e.kind in (EventKind.FILE_CREATE, EventKind.IMAGE_LOAD)
            and (e.target_path or "").casefold().endswith(("\\startupscan.dll", "\\acproxy.dll"))
            for e in events
        )
    ):
        return "unexplained", "The maintenance command names a DLL without its path. Verify the file and parent.", [t]
    if act not in ("normal_work", "unexplained", "set_up_autostart"):
        return None
    if t.kind is EventKind.PROCESS_CREATE and act != "set_up_autostart" and (ran := _inline_script(t, image, events)):
        return ran
    parent = process_start(start, start.ppid, start.parent_image, events)
    if parent is None:
        if act != "set_up_autostart" and t.kind is EventKind.PROCESS_CREATE and image.endswith(r"\installutil.exe"):
            return _installer_without_parent(t, events)
        return None
    if t.kind is EventKind.REGISTRY_SET:
        if image.endswith(".tmp") and act != "set_up_autostart":
            return None
        return _run_key(t, start, parent, events)
    if act == "set_up_autostart" or not _SHELL.search(parent.image or ""):
        return None
    if image == r"c:\windows\system32\schtasks.exe":
        return _remote_task_pair(t, parent, events)
    caller = (parent.command_line or "").casefold()
    if image.endswith(r"\installutil.exe") and re.search(r"\\(?:powershell|pwsh)\.exe$", parent.image or "", re.I):
        dll = re.search(r'\\(?:temp|tmp)\\([\w.-]+\.dll)"?(?:\s|$)', command)
        if dll and _names(caller, dll[1]) and re.search(r"\binstallutil\b", caller):
            for e in events:
                if (
                    e.kind is EventKind.PROCESS_CREATE and e.host == t.host and e.ppid == parent.pid
                    and (e.image or "").casefold().endswith(("\\csc.exe", "\\vbc.exe"))
                    and 0 < (t.ts - e.ts).total_seconds() <= 5 and t.user and e.user == t.user == parent.user
                    and process_start(e, e.ppid, e.parent_image, events) == parent
                ):
                    summary = "PowerShell started a compiler and then directed InstallUtil to a temporary DLL."
                    return "attempted_abuse", summary, [parent, e, t]
    if image.endswith(r"\rundll32.exe") and "rundll32" in caller:
        if (
            _INF.search(command) and (inf := re.search(r'\\([\w.-]+\.inf)\b', command)) and _names(caller, inf[1])
            and not re.search(r"\\(?:windows|program files(?: \(x86\))?)\\", command.split(",", 1)[1])
            and (path := _remote_chain(parent, events))
        ):
            summary = "A remote shell directed rundll32 to process an external setup file."
            return "attempted_abuse", summary, [*reversed(path), t]
        if re.search(r"(?:vbscript:|javascript:|\.dll\s*,\s*launchapplication\b)", command):
            for e in events:
                child = (e.image or "").casefold().rsplit("\\", 1)[-1]
                if (
                    e.kind is EventKind.PROCESS_CREATE and e.host == t.host and e.ppid == t.pid
                    and e.pid and e.pid != t.pid and child.endswith(".exe")
                    and _names(command, child) and _names(caller, child)
                    and 0 < (e.ts - t.ts).total_seconds() <= 5
                    and process_start(e, e.ppid, e.parent_image, events) == t
                ):
                    summary = "A shell used rundll32 to start the executable named in both commands."
                    return "ran_outside_code", summary, [parent, t, e]
    if image.endswith(r"\wmic.exe") and "wmic" in caller:
        create = re.search(r'\bprocess\s+call\s+create\s+"?([^"\s]+\.exe)\b', command)
        if create and _names(caller, create[1]) and all(
            f"/{flag}:" in command for flag in ("node", "user", "password")
        ):
            summary = "A shell requested WMI process creation with explicit credentials and a target node."
            if create[1].rsplit("\\", 1)[-1] in ("powershell.exe", "pwsh.exe") and re.match(
                r'"?\s+[-/]encodedcommand\s+\S+', command[create.end():]
            ):
                return "attempted_abuse", summary + " The request includes an encoded PowerShell command.", [parent, t]
            return "unexplained", summary, [parent, t]
    return None
