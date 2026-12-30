"""Next steps: every target comes from a recorded event, and what is asked of a person can be done."""

import pytest

from alert2attack.agent.next_steps import next_steps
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


@pytest.mark.parametrize("scenario", iter_scenarios(SCENARIOS_ROOT), ids=lambda s: s.scenario_id)
def test_only_an_attack_is_contained_and_windows_is_never_ended(scenario: Scenario) -> None:
    for verdict in ("likely_benign", "not_enough_evidence", "suspicious"):
        assert not CONTAINMENT & set(_steps(scenario, verdict))
    kill = _steps(scenario, "malicious").get("kill_process", "End other.exe").lower()
    for core in ("lsass", "csrss", "services", "svchost", "wininit", "winlogon", "explorer"):
        assert not kill.startswith(f"end {core}.exe")


def test_the_process_that_started_the_tool_is_ended_with_it() -> None:
    steps = _steps(load_scenario(SCENARIOS_ROOT / "otrf_psh_mshta_html_application_execution"), "malicious")
    assert steps["kill_process"] == (
        "End powershell.exe (pid 10848), which led to mshta.exe (pid 9160), and everything it started."
    )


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
