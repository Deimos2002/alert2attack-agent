"""A malicious verdict alone should not turn routine setup into disruptive advice."""

from datetime import timedelta

import pytest

from alert2attack.agent.next_steps import next_steps
from alert2attack.domain.alert import Alert
from alert2attack.domain.casefile import CaseFile, Claim, Scope, TechniqueClaim
from alert2attack.domain.events import Event, EventKind
from alert2attack.domain.scenario import Scenario
from alert2attack.knowledge.powershell import Indicator
from alert2attack.tools.telemetry import DecodedCommand


@pytest.fixture
def setup(downloader_scenario: Scenario) -> tuple[Alert, Event, Event]:
    alert = downloader_scenario.alert.model_copy(update={
        "rule_id": "win_susp_lsass_access", "trigger_event_id": "ev-0002",
    })
    image = r"C:\Temp\stage\worker.exe"
    start = Event(
        event_id="ev-0001", kind=EventKind.PROCESS_CREATE, ts=alert.fired_at - timedelta(seconds=1),
        host=alert.host, pid=300, image=image, command_line=f"{image} /silent",
        ppid=200, parent_image=r"C:\Temp\package.exe", parent_command_line=r"C:\Temp\package.exe /install",
    )
    access = Event(
        event_id="ev-0002", kind=EventKind.PROCESS_ACCESS, ts=alert.fired_at, host=alert.host, pid=300,
        image=image, target_image=r"C:\Windows\System32\lsass.exe", details="0x1410",
    )
    return alert, start, access


def _draft(trigger: Event) -> CaseFile:
    return CaseFile(
        verdict="malicious", confidence="high", summary="Review the alert.",
        techniques=[TechniqueClaim(technique_id="T1003.001", evidence=[trigger.event_id])],
    )


def test_setup_keeps_verdict_and_escalates_with_both_records(setup: tuple[Alert, Event, Event]) -> None:
    alert, start, access = setup
    for image, command, parent in [
        (start.image, start.command_line, start.parent_command_line),
        (r"C:\Windows\System32\msiexec.exe", "msiexec.exe -Embedding ABC", "msiexec.exe /V"),
        (r"C:\Program Files\Vendor\worker.exe", "worker.exe /check", "worker.exe /svc"),
    ]:
        worker = start.model_copy(update={
            "image": image, "command_line": command, "parent_command_line": parent,
            "parent_image": image if image != start.image else start.parent_image,
        })
        trigger = access.model_copy(update={"image": image})
        out = next_steps(_draft(trigger), alert, [trigger, worker], [])
        assert out.verdict == "malicious"
        assert [a.action for a in out.next_actions] == ["escalate", "collect_script"]
        assert "LSASS" in out.next_actions[0].rationale.text
        assert all(a.rationale.evidence == [trigger.event_id, worker.event_id] for a in out.next_actions)


def test_setup_requires_citable_unambiguous_launch_and_context(setup: tuple[Alert, Event, Event]) -> None:
    alert, start, access = setup
    for events in (
        [access],
        [access, start.model_copy(update={"command_line": "worker.exe"})],
        [access, start.model_copy(update={"parent_image": "unknown.exe"})],
        [access, start.model_copy(update={"command_line": "worker.exe /silent https://example.invalid"})],
        [access, start.model_copy(update={"host": "other"})],
        [access, start.model_copy(update={"ts": access.ts + timedelta(seconds=1)})],
        [access, start, start.model_copy(update={"event_id": "ev-0003"})],
    ):
        out = next_steps(_draft(access), alert, events, [])
        assert "isolate_host" in {a.action for a in out.next_actions}
    out = next_steps(_draft(access), alert, [access, start], [], citable={access.event_id})
    assert "isolate_host" in {a.action for a in out.next_actions}


def test_setup_never_overrides_stronger_evidence(setup: tuple[Alert, Event, Event]) -> None:
    alert, start, access = setup
    extra = Event(
        event_id="ev-0003", kind=EventKind.FILE_CREATE, ts=access.ts + timedelta(seconds=1),
        host=access.host, pid=start.pid, image=start.image, target_path=r"C:\Temp\memory.DMP",
    )
    child = start.model_copy(update={
        "event_id": "ev-0004", "ts": access.ts, "pid": 400, "ppid": start.pid, "parent_image": start.image,
        "image": "helper.exe", "command_line": "helper.exe",
    })
    for records in (
        [extra],
        [extra.model_copy(update={"kind": EventKind.NETWORK_CONNECT})],
        [extra.model_copy(update={"kind": EventKind.REGISTRY_SET, "target_path": r"HKCU\Run\app"})],
        [child, extra.model_copy(update={"pid": child.pid, "image": child.image})],
        [child.model_copy(update={"image": "powershell.exe"})],
        [child.model_copy(update={"image": "cmd.exe", "command_line": "cmd.exe /c other.cmd"})],
        [child.model_copy(update={"image": "procdump.exe"})],
    ):
        fetched = {access.event_id, start.event_id}
        out = next_steps(_draft(access), alert, [access, start, *records], [], citable=fetched)
        assert {"isolate_host", "kill_process", "reset_credentials"} <= {a.action for a in out.next_actions}
    decoded = DecodedCommand(
        event_id=start.event_id, evidence_id="dec-ev-0001", field="command_line", text="script",
        indicators=[Indicator(kind="test", label="test", high_severity=True)],
    )
    out = next_steps(_draft(access), alert, [access, start], [decoded])
    assert {"isolate_host", "collect_memory"} <= {a.action for a in out.next_actions}
    persistence = Scope(persistence=[Claim(text="Logon entry", evidence=[start.event_id])])
    draft = _draft(access).model_copy(update={"scope": persistence})
    out = next_steps(draft, alert, [access, start], [])
    assert "isolate_host" in {a.action for a in out.next_actions}


@pytest.mark.parametrize("filename", ["helper.exe", "module.dll"])
def test_code_writes_require_a_matching_installed_child(setup: tuple[Alert, Event, Event], filename: str) -> None:
    alert, start, access = setup
    start = start.model_copy(update={"sha256": "ab" * 32})
    write = Event(
        event_id="ev-0003", kind=EventKind.FILE_CREATE, ts=access.ts, host=start.host, pid=start.pid,
        image=start.image, target_path=rf"C:\Program Files\Vendor\1.0\{filename}",
    )
    child = start.model_copy(update={
        "event_id": "ev-0004", "ts": access.ts, "pid": 401, "ppid": start.pid, "parent_image": start.image,
        "image": r"C:\Program Files\Vendor\worker.exe", "command_line": "worker.exe /check",
    })
    records = [start, access, write]
    out = next_steps(_draft(access), alert, [*records, child], [])
    assert [a.action for a in out.next_actions] == ["escalate", "collect_script"]
    assert child.event_id in out.next_actions[0].rationale.evidence
    for extra in (
        [], [child.model_copy(update={"sha256": None})], [child.model_copy(update={"sha256": "cd" * 32})],
        [child.model_copy(update={"image": r"C:\Program Files\Other\worker.exe"})],
    ):
        out = next_steps(_draft(access), alert, [*records, *extra], [])
        assert "isolate_host" in {a.action for a in out.next_actions}
    out = next_steps(_draft(access), alert, [*records, child], [], citable={e.event_id for e in records})
    assert "isolate_host" in {a.action for a in out.next_actions}


def test_dump_from_another_process_does_not_trigger_containment(setup: tuple[Alert, Event, Event]) -> None:
    alert, start, access = setup
    reuse = start.model_copy(update={"event_id": "ev-0003", "ts": access.ts + timedelta(seconds=2)})
    dump = Event(
        event_id="ev-0004", kind=EventKind.FILE_CREATE, ts=reuse.ts + timedelta(seconds=1),
        host=access.host, pid=start.pid, image=start.image, target_path=r"C:\Temp\memory.dmp",
    )
    for records in ([reuse, dump], [dump.model_copy(update={"host": "other"})], [dump.model_copy(update={"pid": 88})]):
        out = next_steps(_draft(access), alert, [access, *records, start], [])
        assert [a.action for a in out.next_actions] == ["escalate", "collect_script"]


def test_redirected_windows_shell_only_allows_a_local_setup_copy(setup: tuple[Alert, Event, Event]) -> None:
    alert, start, access = setup
    command = r'"C:\Windows\system32\cmd.exe" /C copy "C:\Temp\app.exe" "C:\Program Files (x86)\App\app.exe"'
    child = start.model_copy(update={
        "event_id": "ev-0003", "pid": 401, "ppid": start.pid, "image": r"C:\Windows\SysWOW64\cmd.exe",
        "parent_image": start.image, "ts": access.ts, "command_line": command,
    })
    out = next_steps(_draft(access), alert, [access, start, child], [])
    assert [a.action for a in out.next_actions] == ["escalate", "collect_script"]
    script = child.model_copy(update={
        "event_id": "ev-0004", "pid": 402, "ppid": child.pid, "image": "pwsh.exe", "command_line": "pwsh.exe",
    })
    for extra in (
        [child, script],
        [child.model_copy(update={"image": r"C:\Temp\cmd.exe"})],
        [child.model_copy(update={"command_line": command + " & other.exe"})],
    ):
        result = next_steps(_draft(access), alert, [access, start, *extra], [])
        assert "isolate_host" in {a.action for a in result.next_actions}


@pytest.mark.parametrize("args", [
    r"/d local.dll,Check",
    r"C:\Windows\System32\shell32.dll,SHCreateLocalServerRunDll {00000000-0000-0000-0000-000000000001} -Embedding",
])
def test_service_launch_requires_local_command_and_no_follow_up(
    setup: tuple[Alert, Event, Event], args: str
) -> None:
    alert, start, _ = setup
    alert = alert.model_copy(update={"rule_id": "win_susp_rundll32", "trigger_event_id": start.event_id})
    image = r"C:\Windows\System32\rundll32.exe"
    dll = start.model_copy(update={
        "image": image, "command_line": f"{image} {args}", "parent_image": r"C:\Windows\System32\svchost.exe",
        "parent_command_line": "svchost.exe -k netsvcs",
    })
    draft = CaseFile(verdict="malicious", confidence="medium", summary="DLL launch.")
    out = next_steps(draft, alert, [dll], [])
    assert out.verdict == "malicious"
    assert [a.action for a in out.next_actions] == ["escalate", "collect_script"]
    assert out.next_actions[0].rationale.evidence == [dll.event_id]
    for events in (
        [dll.model_copy(update={"parent_image": r"C:\Temp\svchost.exe"})],
        [dll.model_copy(update={"command_line": f"{image} {args} https://example.invalid"})],
        [dll.model_copy(update={"command_line": f"{image} /d local.dll,MiniDump"})],
        [dll, start.model_copy(update={"event_id": "ev-0003", "ppid": dll.pid, "pid": 501})],
        [dll, dll.model_copy(update={"event_id": "ev-0003", "kind": EventKind.NETWORK_CONNECT})],
    ):
        assert "isolate_host" in {a.action for a in next_steps(draft, alert, events, []).next_actions}
