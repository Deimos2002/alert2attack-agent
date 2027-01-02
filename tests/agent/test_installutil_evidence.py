import json
from datetime import UTC, datetime, timedelta

import pytest

from alert2attack.agent.investigator import Investigator
from alert2attack.agent.llm import ChatResponse, ScriptedChat
from alert2attack.agent.window_read import expand
from alert2attack.domain.events import Event, EventKind

UTILITY = r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe"
SHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
MODULE = r"C:\Windows\assembly\NativeImages_v4.0.30319_64\System.Config\cache\System.Configuration.Install.ni.dll"
FLAGS = "/logfile= /logtoconsole=false"
LIBRARY = r"C:\Users\analyst\AppData\Local\Temp\stage\module.dll"


@pytest.fixture
def launch() -> tuple[Event, Event]:
    t = Event(
        event_id="ev-0001", kind=EventKind.PROCESS_CREATE, ts=datetime(2026, 1, 1, tzinfo=UTC),
        host="test", user="analyst", pid=11, ppid=9, image=UTILITY, parent_image=SHELL,
        command_line=f'"{UTILITY}" {FLAGS} "{LIBRARY}"',
        parent_command_line=f'"{SHELL}" OutputAssembly = "$env:TEMP\\module.dll"; InstallUtil {FLAGS} module.dll',
    )
    load = Event(
        event_id="ev-0002", kind=EventKind.IMAGE_LOAD, ts=t.ts + timedelta(seconds=1),
        host=t.host, pid=t.pid, image=t.image, target_path=MODULE,
    )
    return t, load


def assess(t, load, *others, act="normal_work", ledger=None):
    answer = {"events": [{"id": t.event_id}], "act": act, "context": "routine", "confidence": "high"}
    return expand(answer, [t, load, *others], t, {}, ledger)


def test_missing_parent_needs_citable_installation_activity(launch) -> None:
    t, load = launch
    result = assess(t, load)
    assert result["verdict"] == "malicious" and result["confidence"] == "medium"
    assert [item["evidence"] for item in result["timeline"]] == [[t.event_id], [load.event_id]]
    assert "outcome is unknown" in result["summary"]
    for event in launch:
        assert assess(t, load, ledger={event.event_id})["verdict"] != "malicious"
    assert assess(t, load, act="unexplained")["verdict"] == "malicious"
    for changes in (
        {"host": "other"}, {"pid": 42}, {"image": "unrelated.exe"}, {"kind": EventKind.FILE_CREATE},
        {"ts": t.ts}, {"ts": load.ts + timedelta(microseconds=1)}, {"target_path": LIBRARY},
        {"target_path": r"C:\Temp\System.Configuration.Install.ni.dll"},
    ):
        assert assess(t, load.model_copy(update=changes))["verdict"] != "malicious"


def test_parent_and_pid_conflicts_cannot_be_bypassed(launch) -> None:
    t, load = launch
    for changes in (
        {"pid": t.ppid, "image": "other.exe"}, {"pid": t.ppid, "image": t.parent_image},
        {"ts": t.ts}, {"ts": load.ts},
    ):
        conflict = t.model_copy(update={"event_id": "ev-0003", **changes})
        assert assess(t, load, conflict)["verdict"] != "malicious"


def test_missing_parent_never_becomes_a_termination_target(launch, downloader_scenario) -> None:
    t, load = launch
    alert = downloader_scenario.alert.model_copy(update={
        "rule_id": "win_susp_installutil", "trigger_event_id": t.event_id, "host": t.host, "fired_at": t.ts,
    })
    window = downloader_scenario.window.model_copy(update={"start": t.ts, "end": load.ts})
    case = downloader_scenario.model_copy(update={"events": list(launch), "alert": alert, "window": window})
    answer = {"events": [{"id": t.event_id}], "act": "normal_work", "context": "routine", "confidence": "high"}
    llm = ScriptedChat([ChatResponse(content=json.dumps(answer))])
    result = Investigator(llm=llm, read_window=True).run_scenario(case)
    assert result.verification.passed
    assert result.case_file.verdict == "malicious"
    stop, = [a.rationale for a in result.case_file.next_actions if a.action == "kill_process"]
    assert stop.evidence == [t.event_id]
    assert "InstallUtil.exe" in stop.text and "powershell" not in stop.text.casefold()


def test_assembly_output_must_name_the_requested_dll(launch) -> None:
    t, load = launch
    parent = f'"{SHELL}" $file = "module.dll"; $dir = $env:TEMP; OutputAssemblyFileName = $file; InstallUtil {FLAGS}'
    assert assess(t.model_copy(update={"parent_command_line": parent}), load)["verdict"] == "malicious"
    for command in (
        parent.replace("module.dll", "another.dll") + " module.dll",
        parent.replace("OutputAssemblyFileName", '$file = "other.dll"; OutputAssemblyFileName'),
        parent.replace("= $file;", "= $other;"),
        parent.replace('$file = "module.dll";', "") + '; $file = "module.dll"',
        parent + '; OutputAssemblyFileName = "another.dll"',
        parent.replace('"module.dll"', "'module.dll\""),
    ):
        assert assess(t.model_copy(update={"parent_command_line": command}), load)["verdict"] != "malicious"


def test_routine_installer_or_inconsistent_commands_stay_with_analyst(launch) -> None:
    t, load = launch
    for change in (
        {"parent_command_line": None}, {"parent_image": "other.exe"},
        {"parent_command_line": t.parent_command_line.replace("module.dll", "other-module.dll")},
        {"parent_command_line": t.parent_command_line.replace(FLAGS, "")},
        {"parent_command_line": t.parent_command_line.replace(FLAGS, FLAGS + "more")},
        {"parent_command_line": f'"{SHELL}" # OutputAssembly = "$env:TEMP\\module.dll"; InstallUtil {FLAGS}'},
        {"parent_command_line": t.parent_command_line.replace("OutputAssembly", "package")},
        {"parent_command_line": t.parent_command_line.replace("$env:TEMP", "C:\\Program Files")},
        {"parent_command_line": t.parent_command_line.replace(SHELL, "other.exe")},
        {"command_line": t.command_line.replace(FLAGS, "/logfile=service.log /logtoconsole=false")},
        {"command_line": t.command_line.replace(LIBRARY, r"C:\Program Files\Vendor\module.dll")},
        {"command_line": t.command_line.replace(LIBRARY, r"C:\Temp\..\Vendor\module.dll")},
        {"command_line": t.command_line + " extra.dll"}, {"command_line": t.command_line.replace(UTILITY, "other.exe")},
        {"ppid": None}, {"user": None},
    ):
        assert assess(t.model_copy(update=change), load)["verdict"] != "malicious"
