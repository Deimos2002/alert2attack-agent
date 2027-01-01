"""Next steps: every target comes from a recorded event, and what is asked of a person can be done."""

from datetime import timedelta

import pytest

from alert2attack.agent.next_steps import chain, next_steps
from alert2attack.domain.casefile import CaseFile, TechniqueClaim
from alert2attack.domain.events import Event, EventKind
from alert2attack.domain.scenario import SCENARIOS_ROOT, Scenario, iter_scenarios, load_scenario

CONTAINMENT = {"isolate_host", "kill_process", "reset_credentials", "block_hash"}


def _steps(scenario: Scenario, verdict: str, techniques: tuple[str, ...] = ()) -> dict[str, str]:
    cited = [scenario.alert.trigger_event_id]
    claims = [TechniqueClaim(technique_id=t, evidence=cited) for t in techniques]
    case_file = CaseFile(verdict=verdict, confidence="high", summary="s", techniques=claims)
    out = next_steps(case_file, scenario.alert, scenario.events, [])
    return {a.action.value: a.rationale.text for a in out.next_actions}


@pytest.mark.parametrize("scenario", list(iter_scenarios(SCENARIOS_ROOT)), ids=lambda s: s.scenario_id)
def test_only_an_attack_is_contained_and_windows_is_never_ended(scenario: Scenario) -> None:
    for verdict in ("likely_benign", "not_enough_evidence", "suspicious"):
        assert not CONTAINMENT & set(_steps(scenario, verdict))
    kill = _steps(scenario, "malicious").get("kill_process", "").lower()
    for core in ("lsass", "csrss", "services", "svchost", "wininit", "winlogon", "explorer"):
        assert f"ending {core}.exe " not in kill


def test_missing_parent_start_only_allows_stopping_the_recorded_child() -> None:
    steps = _steps(load_scenario(SCENARIOS_ROOT / "otrf_psh_mshta_html_application_execution"), "malicious")
    assert "mshta.exe (pid 9160)" in steps["kill_process"]
    assert "10848" not in steps["kill_process"]
    assert "2020-10-22 07:52:05.773000 UTC" in steps["kill_process"]


def test_reused_pid_does_not_link_an_alert_to_a_later_process_tree(downloader_scenario: Scenario) -> None:
    alert = downloader_scenario.alert
    trigger = Event(event_id=alert.trigger_event_id, kind=EventKind.PROCESS_ACCESS, host=alert.host,
                    ts=alert.fired_at, pid=42, image="update.exe")
    start = trigger.model_copy(update={
        "event_id": "ev-0001", "kind": EventKind.PROCESS_CREATE, "image": "UPDATE.exe",
        "ts": trigger.ts - timedelta(seconds=2), "parent_image": "setup.exe", "ppid": 40,
    })
    reused = start.model_copy(update={
        "event_id": "ev-0002", "ts": trigger.ts + timedelta(hours=23),
        "image": "cmd.exe", "parent_image": "python.exe", "ppid": 99,
    })
    parent_reused = reused.model_copy(update={
        "event_id": "ev-0003", "ts": trigger.ts - timedelta(seconds=1), "image": "setup.exe", "pid": 40,
    })
    other_host = reused.model_copy(update={"event_id": "ev-0005", "ts": trigger.ts, "host": "other"})
    events = [trigger, start, parent_reused, reused, other_host]
    assert chain(trigger, reversed(events)) == [("update.exe", 42, trigger.event_id), ("setup.exe", 40, "ev-0001")]
    out = next_steps(CaseFile(verdict="malicious", confidence="high", summary="s"), alert, events, [])
    assert out.scope.root_process and out.scope.root_process.text == "setup.exe (pid 40)"
    assert out.scope.root_process.evidence == [start.event_id]
    assert "kill_process" not in {a.action for a in out.next_actions}
    assert "isolate_host" in {a.action for a in out.next_actions}
    for when in (start.ts, trigger.ts):
        conflict = reused.model_copy(update={"ts": when})
        assert len(chain(trigger, [trigger, start, conflict])) == 1
        case = downloader_scenario.model_copy(update={"events": [trigger, start, conflict]})
        assert "kill_process" not in _steps(case, "malicious")


def test_reuse_of_parent_pid_limits_stop_to_child(downloader_scenario: Scenario) -> None:
    case = downloader_scenario
    trigger = next(e for e in case.events if e.event_id == case.alert.trigger_event_id)
    parent = next(e for e in case.events if e.pid == trigger.ppid and e.kind is EventKind.PROCESS_CREATE)
    draft = CaseFile(verdict="malicious", confidence="high", summary="s")
    reuse = parent.model_copy(update={"event_id": "ev-0030", "ts": trigger.ts + timedelta(seconds=2)})
    for events, expected in [([parent, trigger], parent), ([parent, trigger, reuse], trigger)]:
        result = next_steps(draft, case.alert, events, [])
        kill = next(a.rationale for a in result.next_actions if a.action == "kill_process")
        assert kill.evidence == [expected.event_id]
        assert f"pid {expected.pid}" in kill.text
        assert f"{expected.ts:%Y-%m-%d %H:%M:%S.%f} UTC" in kill.text


def test_unfetched_start_cannot_be_cited_but_can_disprove_identity(downloader_scenario: Scenario) -> None:
    case = downloader_scenario
    trigger = next(e for e in case.events if e.event_id == case.alert.trigger_event_id)
    parent = next(e for e in case.events if e.pid == trigger.ppid and e.kind is EventKind.PROCESS_CREATE)
    draft = CaseFile(verdict="malicious", confidence="high", summary="s")
    fetched = {trigger.event_id}
    out = next_steps(draft, case.alert, [parent, trigger], [], citable=fetched)
    kill = next(a.rationale for a in out.next_actions if a.action == "kill_process")
    assert kill.evidence == [trigger.event_id]
    later = trigger.model_copy(update={"event_id": "ev-0030", "ts": trigger.ts + timedelta(seconds=2)})
    out = next_steps(draft, case.alert, [parent, trigger, later], [], citable=fetched)
    assert "kill_process" not in {a.action for a in out.next_actions}


def test_a_windows_process_that_raised_the_alert_is_not_ended(downloader_scenario: Scenario) -> None:
    trigger = Event(
        event_id=downloader_scenario.alert.trigger_event_id,
        kind=EventKind.REGISTRY_SET,
        ts=downloader_scenario.alert.fired_at,
        host="h",
        pid=700,
        image="C:\\Windows\\System32\\services.exe",
        target_path="HKLM\\System\\CurrentControlSet\\Services\\EventLog\\Start",
    )
    steps = _steps(downloader_scenario.model_copy(update={"events": [trigger]}), "malicious")
    assert "kill_process" not in steps
    assert "Undo the change to HKLM\\System\\CurrentControlSet\\Services\\EventLog\\Start" in steps["escalate"]


@pytest.mark.parametrize(
    ("technique", "words"),
    [("T1003.001", "logged on to"), ("T1003.002", "local administrator"), ("T1003.003", "krbtgt"), ("T1105", None)],
)
def test_the_credentials_to_reset_follow_from_what_was_stolen(technique: str, words: str | None) -> None:
    scenario = load_scenario(SCENARIOS_ROOT / "otrf_cmd_lsass_memory_dumpert_syscalls")
    text = _steps(scenario, "malicious", (technique,)).get("reset_credentials")
    assert (text is None) if words is None else (text is not None and words in text)
    assert "SYSTEM" not in (text or "")


def test_a_false_alarm_never_earns_a_blanket_exception() -> None:
    steps = _steps(
        load_scenario(SCENARIOS_ROOT / "otrf_cmd_dumping_ntds_dit_file_ntdsutil_benign_rundll32"), "likely_benign"
    )
    assert "this exact command line, not for every use of rundll32.exe" in steps["monitor"]


def test_observed_process_without_a_start_is_confirmed_before_it_is_ended(downloader_scenario: Scenario) -> None:
    alert = downloader_scenario.alert
    seen = Event(
        event_id=alert.trigger_event_id, kind=EventKind.PROCESS_ACCESS, ts=alert.fired_at, host=alert.host, pid=700,
        image="C:\\Tools\\reader.exe", target_image="C:\\Windows\\System32\\lsass.exe", details="0x1010",
    )
    draft = CaseFile(verdict="malicious", confidence="high", summary="s")

    def stop(trigger, *others, citable=None):
        out = next_steps(draft, alert, [trigger, *others], [], citable=citable)
        return next((a.rationale for a in out.next_actions if a.action == "kill_process"), None)

    claim = stop(seen)
    assert claim is not None and claim.evidence == [seen.event_id]
    assert "start of reader.exe (pid 700) was not recorded" in claim.text and "Confirm" in claim.text
    assert stop(seen, citable=set()) is None
    for update in ({"pid": None}, {"pid": 0}, {"image": None}, {"image": "C:\\Windows\\System32\\svchost.exe"}):
        assert stop(seen.model_copy(update=update)) is None
    for seconds in (-5, 5):  # another program held this PID before, or holds it now
        other = Event(
            event_id="ev-0900", kind=EventKind.PROCESS_CREATE, ts=seen.ts + timedelta(seconds=seconds),
            host=alert.host, pid=700, image="C:\\Windows\\System32\\notepad.exe",
        )
        assert stop(seen, other) is None
        assert stop(seen, other.model_copy(update={"host": "elsewhere"})) is not None


def test_later_reuse_of_the_child_pid_still_allows_stopping_its_parent(downloader_scenario: Scenario) -> None:
    alert = downloader_scenario.alert
    dropper = Event(
        event_id="ev-0900", kind=EventKind.PROCESS_CREATE, ts=alert.fired_at - timedelta(seconds=2), host=alert.host,
        pid=500, image="C:\\Temp\\dropper.exe",
    )
    child = Event(
        event_id=alert.trigger_event_id, kind=EventKind.PROCESS_CREATE, ts=alert.fired_at, host=alert.host, pid=600,
        image="C:\\Windows\\System32\\schtasks.exe", ppid=500, parent_image=dropper.image,
    )
    later = Event(
        event_id="ev-0901", kind=EventKind.PROCESS_CREATE, ts=alert.fired_at + timedelta(seconds=90), host=alert.host,
        pid=600, image="C:\\Program Files\\Updater\\updater.exe",
    )
    draft = CaseFile(verdict="malicious", confidence="high", summary="s")

    def stop(*events):
        out = next_steps(draft, alert, list(events), [])
        return [a.rationale.evidence for a in out.next_actions if a.action == "kill_process"]

    assert stop(dropper, child, later) == [[dropper.event_id]]
    assert stop(child, later) == []
    gone = later.model_copy(update={"event_id": "ev-0902", "pid": 500})
    assert stop(dropper, child, later, gone) == []
