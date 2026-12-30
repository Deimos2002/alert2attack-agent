"""An alert has to be one its own rule can raise. The published cases broke this in 16 of 33."""

import pytest

from alert2attack.domain.events import Event, EventKind
from alert2attack.domain.scenario import SCENARIOS_ROOT, iter_scenario_dirs, load_scenario
from alert2attack.knowledge.base import KnowledgeBase
from alert2attack.knowledge.sigma_match import rule_matches

KB = KnowledgeBase.load_default()


def _event(kind: EventKind = EventKind.PROCESS_CREATE, **fields: object) -> Event:
    return Event.model_validate(
        {"event_id": "ev-0001", "kind": kind, "ts": "2024-01-01T00:00:00Z", "host": "H", "pid": 1, **fields}
    )


def _fires(slug: str, event: Event) -> bool:
    rule = KB.rule(slug)
    assert rule is not None
    return rule_matches(rule, event)


def test_every_selection_must_hold() -> None:
    ps = {"image": r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.exe"}
    assert _fires("win_powershell_encoded_command", _event(**ps, command_line="powershell -NoP -enc AAAA"))
    assert not _fires("win_powershell_encoded_command", _event(**ps, command_line="powershell -enc AAAA"))
    assert not _fires("win_powershell_encoded_command", _event(image="C:\\smartscreen.exe", command_line="-Embedding"))


def test_contains_all_needs_every_word() -> None:
    wmic = {"image": r"C:\Windows\System32\wbem\WMIC.exe"}
    assert _fires("win_susp_wmic_process_create", _event(**wmic, command_line="wmic process call create calc"))
    assert not _fires("win_susp_wmic_process_create", _event(**wmic, command_line="wmic process list"))


def test_a_rule_reads_the_event_kind_its_field_comes_from() -> None:
    load = _event(EventKind.IMAGE_LOAD, image="C:\\Windows\\System32\\mshta.exe", target_path="C:\\x.dll")
    assert not _fires("win_susp_mshta", load)
    key = r"HKU\S-1-5-21\Software\Microsoft\Windows\CurrentVersion\Run\Updater"
    assert _fires("win_susp_run_key", _event(EventKind.REGISTRY_SET, target_path=key))


SETS = (SCENARIOS_ROOT, SCENARIOS_ROOT.parent / "holdout2", SCENARIOS_ROOT.parent / "holdout3")


@pytest.mark.parametrize("path", [p for root in SETS for p in iter_scenario_dirs(root)], ids=lambda p: p.name)
def test_every_shipped_alert_fires_on_its_own_trigger(path) -> None:
    scenario = load_scenario(path)
    trigger = next(e for e in scenario.events if e.event_id == scenario.alert.trigger_event_id)
    rule = KB.rule(scenario.alert.rule_id)
    assert rule is not None and rule_matches(rule, trigger)
