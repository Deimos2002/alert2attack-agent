from datetime import UTC, datetime, timedelta

import pytest

from alert2attack.agent.window_read import expand
from alert2attack.domain.events import Event, EventKind


def start(n: int, image: str, parent: Event | None = None, command: str = "") -> Event:
    return Event(
        event_id=f"ev-{n:04d}", ts=datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=n),
        host="test", user="analyst", pid=n, ppid=parent.pid if parent else None,
        image=image if "\\" in image else "C:\\Windows\\System32\\" + image,
        kind=EventKind.PROCESS_CREATE, parent_image=parent.image if parent else None, command_line=command,
    )


def assess(t: Event, *others: Event, act: str = "normal_work", omit: Event | None = None) -> dict:
    events = [t, *others]
    sure = {"context": "routine", "confidence": "high"}
    answer = {"events": [{"id": t.event_id}], "act": act, "summary": "Original assessment."} | sure
    return expand(answer, events, t, {}, {e.event_id for e in events if e != omit})


def test_installutil_requires_the_same_shell_lifetime_and_a_citable_compiler() -> None:
    ps = start(1, "powershell.exe", command="InstallUtil module.dll")
    compiler = start(2, "csc.exe", ps)
    t = start(3, "InstallUtil.exe", ps, r"C:\Temp\module.dll")
    result = assess(t, compiler, ps)
    assert result["verdict"] == "malicious"
    assert result["confidence"] == "medium"
    assert [i["evidence"][0] for i in result["timeline"]] == [ps.event_id, compiler.event_id, t.event_id]
    for event in (ps, compiler, t):
        assert assess(t, compiler, ps, omit=event)["verdict"] == "suspicious"
    for change in (
        {"user": "other"}, {"host": "other"}, {"ts": t.ts}, {"ppid": 20}, {"parent_image": "unrelated"},
        {"image": "unrelated"}, {"ts": t.ts - timedelta(seconds=6)},
    ):
        assert assess(t, ps, compiler.model_copy(update=change))["verdict"] == "suspicious"
    reuse = ps.model_copy(update={"event_id": "ev-0004", "ts": t.ts})
    assert assess(t, ps, compiler, reuse)["verdict"] == "suspicious"
    other = ps.model_copy(update={"command_line": "InstallUtil other.dll"})
    assert assess(t, compiler, other)["verdict"] == "suspicious"
    suffix = ps.model_copy(update={"command_line": "InstallUtil other-module.dll"})
    assert assess(t, compiler, suffix)["verdict"] == "suspicious"


def test_compiler_cutoff_is_inclusive() -> None:
    ps = start(1, "powershell.exe", command="InstallUtil module.dll")
    compiler = start(2, "csc.exe", ps)
    t = start(7, "InstallUtil.exe", ps, r"C:\Temp\module.dll")
    assert assess(t, compiler, ps)["verdict"] == "malicious"
    late = t.model_copy(update={"ts": t.ts + timedelta(microseconds=1)})
    assert assess(late, compiler, ps)["verdict"] == "suspicious"


def test_proxy_child_must_match_both_commands_and_the_active_process() -> None:
    shell = start(1, "cmd.exe", command="rundll32 report.exe")
    t = start(2, "rundll32.exe", shell, "example.dll,LaunchApplication report.exe")
    child = start(3, "report.exe", t)
    assert assess(t, shell, child)["verdict"] == "malicious"
    assert assess(t, shell, start(3, "other.exe", t))["verdict"] == "suspicious"
    assert assess(t, shell, child, omit=child)["verdict"] == "suspicious"
    reuse = t.model_copy(update={"event_id": "ev-0004", "ts": child.ts})
    assert assess(t, shell, child, reuse)["verdict"] == "suspicious"


def test_inf_requires_remote_ancestry_and_external_target() -> None:
    remote = start(1, "winrshost.exe")
    shell = start(2, "cmd.exe", remote, "rundll32 example.inf")
    t = start(3, "rundll32.exe", shell, r"test.dll,LaunchINFSection C:\Temp\example.inf")
    assert assess(t, remote, shell)["verdict"] == "malicious"
    assert assess(t, shell)["verdict"] == "suspicious"
    assert assess(t, shell, remote, omit=remote)["verdict"] == "suspicious"
    system = t.model_copy(update={"command_line": r"test.dll,LaunchINFSection C:\Windows\INF\example.inf"})
    assert assess(system, shell, remote)["verdict"] == "suspicious"


def test_corrected_timeline_retains_related_observations_only() -> None:
    remote = start(1, "winrshost.exe")
    shell = start(2, "cmd.exe", remote, "rundll32 example.inf")
    t = start(3, "rundll32.exe", shell, r"test.dll,LaunchINFSection C:\Temp\example.inf")
    connection = start(4, "rundll32.exe").model_copy(update={
        "kind": EventKind.NETWORK_CONNECT, "pid": t.pid, "dest_ip": "192.0.2.1",
    })
    other = connection.model_copy(update={"event_id": "ev-0005", "pid": 88})
    sure = {"context": "routine", "confidence": "high"}
    answer = {"act": "normal_work", "events": [{"id": e.event_id} for e in (connection, other)]} | sure
    events = [remote, shell, t, connection, other]
    result = expand(answer, events, t, {})
    assert [i["evidence"][0] for i in result["timeline"]] == [e.event_id for e in events[:-1]]
    reuse = t.model_copy(update={"ts": connection.ts, "event_id": "ev-0006"})
    for items, ledger in (([*events, reuse], None), (events, {e.event_id for e in events[:3]})):
        revised = expand(answer, items, t, {}, ledger)
        assert [i["evidence"][0] for i in revised["timeline"]] == [e.event_id for e in events[:3]]


def test_wmi_credentials_alone_require_review_and_are_not_repeated() -> None:
    shell = start(1, "cmd.exe", command="wmic powershell.exe")
    command = "wmic /user:example /password:[masked] /node:localhost process call create powershell.exe"
    t = start(2, "wmic.exe", shell, command)
    result = assess(t, shell)
    assert result["verdict"] == "suspicious" and "credentials" in result["summary"]
    assert "[masked]" not in str(result)
    encoded = t.model_copy(update={"command_line": command + " -EncodedCommand [redacted]"})
    assert assess(encoded, shell)["verdict"] == "malicious"
    assert assess(encoded, shell, omit=shell)["verdict"] == "suspicious"


def test_registration_checks_the_exact_file_and_writer() -> None:
    parent = start(1, r"C:\Temp\stage.exe")
    writer = start(2, "RegSvcs.exe", parent)
    target = r"C:\Program Files\Vendor\helper.exe"
    write = start(3, "RegSvcs.exe").model_copy(update={
        "kind": EventKind.FILE_CREATE, "pid": writer.pid, "target_path": target,
    })
    t = start(4, "RegSvcs.exe").model_copy(update={
        "kind": EventKind.REGISTRY_SET, "pid": writer.pid,
        "target_path": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Example", "details": f'"{target}"',
    })
    result = assess(t, parent, writer, write, act="set_up_autostart")
    assert result["verdict"] == "malicious" and result["scope"]["persistence"][0]["evidence"] == [t.event_id]
    for change in ({"pid": 88}, {"host": "other"}, {"target_path": target + ".old"}, {"ts": parent.ts}):
        other = write.model_copy(update=change)
        assert assess(t, parent, writer, other, act="set_up_autostart")["verdict"] == "suspicious"
    assert assess(t, parent, writer, write, act="set_up_autostart", omit=write)["verdict"] == "suspicious"


def test_remote_run_key_needs_the_registered_value_in_both_processes() -> None:
    value = r"C:\Staging\example.exe"
    remote = start(1, "winrshost.exe")
    shell = start(2, "cmd.exe", remote, value)
    writer = start(3, "reg.exe", shell, value)
    t = start(4, "reg.exe").model_copy(update={
        "kind": EventKind.REGISTRY_SET, "pid": writer.pid, "details": value,
        "target_path": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Example",
    })
    assert assess(t, remote, shell, writer)["verdict"] == "malicious"
    assert assess(t, remote, shell, writer, omit=remote)["verdict"] == "suspicious"
    assert assess(t, remote, shell, start(3, "reg.exe", shell, "other"))["verdict"] == "suspicious"


def test_temporary_installer_needs_an_impostor_and_its_launch() -> None:
    parent = start(1, r"C:\Temp\stage.exe")
    writer = start(2, r"C:\Temp\stage.tmp", parent)
    for name in ("app.exe", "svchost.exe"):
        value = "C:\\Program Files\\Vendor\\" + name
        write = writer.model_copy(update={
            "event_id": "ev-0003", "kind": EventKind.FILE_CREATE, "target_path": value,
        })
        t = writer.model_copy(update={
            "event_id": "ev-0004", "kind": EventKind.REGISTRY_SET, "details": value,
            "target_path": r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Example",
        })
        child = start(5, value, writer)
        assert assess(t, parent, writer, write, act="set_up_autostart")["verdict"] == "suspicious"
        result = assess(t, parent, writer, write, child, act="set_up_autostart")
        assert result["verdict"] == ("malicious" if name == "svchost.exe" else "suspicious")


@pytest.mark.parametrize("kind", [EventKind.FILE_CREATE, EventKind.NETWORK_CONNECT, EventKind.PROCESS_CREATE])
def test_maintenance_goes_to_review_only_without_counterevidence(kind: EventKind) -> None:
    t = start(2, "rundll32.exe").model_copy(update={
        "ppid": 1, "parent_image": "-", "command_line": r"C:\Windows\System32\rundll32.exe Startupscan.dll,SusRunTask",
    })
    assert assess(t, act="ran_outside_code")["verdict"] == "suspicious"
    other = start(3, "helper.exe", t).model_copy(update={
        "kind": kind, "pid": 3 if kind != EventKind.NETWORK_CONNECT else t.pid,
        "ppid": t.pid if kind == EventKind.PROCESS_CREATE else None, "target_path": r"C:\Temp\Startupscan.dll",
    })
    assert assess(t, other, act="ran_outside_code", omit=other)["verdict"] == "malicious"
    extra = t.model_copy(update={"command_line": f"{t.command_line} other"})
    assert assess(extra, act="ran_outside_code")["verdict"] == "malicious"
