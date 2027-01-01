import json
from datetime import UTC, datetime, timedelta

import pytest

from alert2attack.agent.investigator import Investigator
from alert2attack.agent.llm import ChatResponse, ScriptedChat
from alert2attack.agent.window_read import expand
from alert2attack.domain.events import Event, EventKind

SYSTEM = "C:\\Windows\\System32\\"
DLL = SYSTEM + "example.dll"


@pytest.fixture
def activity() -> tuple[Event, Event, Event]:
    t = Event(
        event_id="ev-0001", kind=EventKind.PROCESS_CREATE, ts=datetime(2026, 1, 1, tzinfo=UTC),
        host="test", image=SYSTEM + "rundll32.exe", command_line=f"{SYSTEM}rundll32.exe {DLL},Check",
        pid=10, ppid=9, parent_image="-", parent_command_line="-",
    )
    writer = Event(
        event_id="ev-0002", kind=EventKind.PROCESS_CREATE, host=t.host, ts=t.ts + timedelta(seconds=1),
        pid=20, ppid=18, image=r"C:\Program Files\Vendor\sync.exe", parent_image=SYSTEM + "explorer.exe",
    )
    write = Event(
        event_id="ev-0003", kind=EventKind.FILE_CREATE, host=t.host, ts=t.ts + timedelta(seconds=2),
        pid=writer.pid, image=writer.image, target_path=r"C:\Temp\unrelated.zip",
    )
    return t, writer, write


def assess(t: Event, writer: Event, write: Event, *extra: Event, act: str = "downloaded_file") -> dict:
    answer = {
        "act": act, "confidence": "high", "summary": "The alerting program downloaded unrelated.zip.",
        "events": [{"id": writer.event_id}, {"id": write.event_id}],
    }
    return expand(answer, [t, writer, write, *extra], t, {"T1218.011": t.event_id},
                  {t.event_id, writer.event_id, write.event_id})


@pytest.mark.parametrize("act", ["downloaded_file", "ran_outside_code"])
@pytest.mark.parametrize("kind", [EventKind.FILE_CREATE, EventKind.NETWORK_CONNECT])
def test_unlinked_activity_goes_to_review_before_technique_mapping(activity, act, kind) -> None:
    t, writer, write = activity
    result = assess(t, writer, write.model_copy(update={"kind": kind}), act=act)
    assert result["verdict"] == "suspicious"
    assert "unrelated.zip" not in str(result) and "downloaded" not in result["summary"]
    assert result["timeline"][0]["evidence"] == [t.event_id]
    assert result["confidence"] != "high"


def test_direct_and_descendant_activity_preserves_containment_even_when_uncited(activity) -> None:
    t, writer, write = activity
    child = writer.model_copy(update={"event_id": "ev-0004", "pid": 30, "ppid": t.pid, "parent_image": t.image})
    grandchild = writer.model_copy(update={"ppid": child.pid, "parent_image": child.image})
    assert assess(t, grandchild, write, child)["verdict"] == "malicious"
    direct = writer.model_copy(update={"ppid": t.pid, "parent_image": t.image})
    assert assess(t, direct, write)["verdict"] == "malicious"
    for kind in (EventKind.FILE_CREATE, EventKind.NETWORK_CONNECT, EventKind.REGISTRY_SET, EventKind.PROCESS_ACCESS):
        observed = write.model_copy(update={"kind": kind, "event_id": "ev-0004", "image": t.image, "pid": t.pid})
        assert assess(t, writer, write, observed)["verdict"] == "malicious"
    assert assess(t, writer, write.model_copy(update={"target_path": DLL}))["verdict"] == "malicious"


@pytest.mark.parametrize("path", [r"\\?\C:\Windows\System32\Example.dll", "C:/Windows/System32/example.dll", None])
def test_potential_library_write_prevents_downgrade(activity, path) -> None:
    t, writer, write = activity
    assert assess(t, writer, write.model_copy(update={"target_path": path}))["verdict"] == "malicious"


def test_access_to_the_launch_and_unresolved_writers_prevent_downgrade(activity) -> None:
    t, writer, write = activity
    access = write.model_copy(update={"event_id": "ev-0004", "kind": EventKind.PROCESS_ACCESS, "target_pid": t.pid})
    assert assess(t, writer, write, access)["verdict"] == "malicious"
    assert assess(t, writer, write.model_copy(update={"pid": None}))["verdict"] == "malicious"


def test_wrong_host_or_pid_lifetime_cannot_support_a_transfer(activity) -> None:
    t, writer, write = activity
    child = writer.model_copy(update={"event_id": "ev-0004", "pid": 30, "ppid": t.pid, "parent_image": t.image})
    reuse = t.model_copy(update={"event_id": "ev-0005", "ts": t.ts + timedelta(milliseconds=500)})
    for extra in (
        [child.model_copy(update={"host": "other"})],
        [child.model_copy(update={"ts": t.ts - timedelta(seconds=1)})],
        [reuse, child],
    ):
        assert assess(t, writer, write, *extra)["verdict"] == "suspicious"
    conflict = writer.model_copy(update={"event_id": "ev-0006", "image": "different.exe"})
    assert assess(t, writer, write, conflict)["verdict"] == "malicious"
    assert assess(t, writer, write.model_copy(update={"host": "other"}))["verdict"] == "malicious"


def test_each_transfer_needs_an_available_owner_even_when_omitted_from_the_answer(activity) -> None:
    t, writer, write = activity
    second = writer.model_copy(update={"event_id": "ev-0004", "pid": 21})
    connection = write.model_copy(update={
        "event_id": "ev-0005", "pid": second.pid, "kind": EventKind.NETWORK_CONNECT,
    })
    events = [t, writer, write, second, connection]
    answer = {"act": "downloaded_file", "events": [{"id": e.event_id} for e in (t, writer, write, connection)]}
    assert expand(answer, events, t, {})["verdict"] == "suspicious"
    ids = {e.event_id for e in events if e != second}
    assert expand(answer, events, t, {}, ids)["verdict"] == "malicious"
    mixed = [t, writer, write, second, connection.model_copy(update={"host": "other"})]
    assert expand(answer, mixed, t, {})["verdict"] == "malicious"


def test_unrelated_writer_cannot_excuse_independent_evidence(activity) -> None:
    t, writer, write = activity
    for changes in (
        {"command_line": f"{t.command_line} https://example.invalid/"},
        {"command_line": rf"{t.image} C:\Temp\example.dll,Check"},
        {"parent_image": SYSTEM + "cmd.exe"},
        {"parent_command_line": "script.ps1"},
        {"image": r"C:\Temp\rundll32.exe"},
        {"pid": None},
    ):
        assert assess(t.model_copy(update=changes), writer, write)["verdict"] == "malicious"


def test_review_does_not_send_the_analyst_after_the_other_process(activity, downloader_scenario) -> None:
    t, writer, write = activity
    alert = downloader_scenario.alert.model_copy(update={
        "rule_id": "win_susp_rundll32", "trigger_event_id": t.event_id, "host": t.host, "fired_at": t.ts,
    })
    window = downloader_scenario.window.model_copy(update={"start": t.ts, "end": write.ts})
    case = downloader_scenario.model_copy(update={"events": list(activity), "alert": alert, "window": window})
    answer = {"act": "downloaded_file", "confidence": "high", "summary": "It downloaded unrelated.zip.",
              "events": [{"id": writer.event_id}, {"id": write.event_id}]}
    llm = ScriptedChat([ChatResponse(content=json.dumps(answer))])
    result = Investigator(llm=llm, read_window=True).run_scenario(case)
    assert result.verification.passed
    cf = result.case_file
    assert cf.verdict == "suspicious"
    assert {a.action for a in cf.next_actions} == {"escalate", "collect_script"}
    assert all(a.rationale.evidence == [t.event_id] for a in cf.next_actions)
    assert not any(name in cf.model_dump_json() for name in ("unrelated.zip", "sync.exe", "started rundll32.exe"))
