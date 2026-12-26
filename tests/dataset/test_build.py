import json
import re
from base64 import b64encode
from pathlib import Path

import pytest

from alert2attack.dataset.build import box_around, build_scenario_from_records, pick_alert, write_scenario_dir
from alert2attack.dataset.catalog import CatalogEntry, load_catalog
from alert2attack.domain.events import Event, EventKind
from alert2attack.domain.scenario import Provenance, load_scenario
from alert2attack.knowledge.base import KnowledgeBase

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "otrf" / "sample_sysmon.jsonl"


def test_build_scenario_from_fixture(tmp_path: Path) -> None:
    # This test writes the log to disk, where an antivirus deletes the recorded payload. Any encoded command will do.
    harmless = b64encode("Write-Output harmless".encode("utf-16-le")).decode()
    lines = re.sub(r"[A-Za-z0-9+/]{100,}={0,2}", harmless, FIXTURE.read_text()).splitlines()
    records = [json.loads(line) for line in lines if line.strip()]
    scenario = build_scenario_from_records(
        records,
        scenario_id="otrf_empire_vbs_001",
        techniques=["T1059.001", "T1027"],
        preferred_host_substring="WORKSTATION5",
        provenance=Provenance(
            catalog_id="empire_launcher_vbs",
            source_url="https://example.test/empire.zip",
            source_sha256="a" * 64,
        ),
        gold_narrative="GOLD-MARKER-OTRF. Empire VBS launcher encoded PowerShell on WORKSTATION5.",
    )
    assert scenario.origin == "otrf"
    assert scenario.gold is not None and scenario.gold.verdict == "malicious"
    assert scenario.provenance is not None and scenario.provenance.catalog_id == "empire_launcher_vbs"
    assert any(e.kind.value == "process_create" for e in scenario.events)
    out = write_scenario_dir(scenario, tmp_path / scenario.scenario_id)
    reloaded = load_scenario(out)
    assert reloaded.scenario_id == scenario.scenario_id
    assert reloaded.gold is not None and "GOLD-MARKER" in reloaded.gold.narrative


def _event(second: int, kind: EventKind = EventKind.PROCESS_CREATE, **fields: object) -> Event:
    return Event.model_validate(
        {"event_id": "ev-0000", "kind": kind, "ts": f"2024-01-01T00:{second // 60:02d}:{second % 60:02d}Z", "host": "H"}
        | fields
    )


SMARTSCREEN = _event(0, pid=10, ppid=1, image="C:\\smartscreen.exe", command_line="smartscreen.exe -Embedding")
SHELL = _event(20, pid=20, ppid=5, image="C:\\cmd.exe", command_line="cmd.exe")
LSASS_QUERY = _event(
    30, EventKind.PROCESS_ACCESS, pid=7, image="C:\\svchost.exe", target_image="C:\\lsass.exe", details="0x1000"
)
NTDSUTIL = _event(95, pid=30, ppid=20, image="C:\\ntdsutil.exe", command_line='ntdsutil "create full C:\\t"')


def test_the_alert_is_the_detection_the_attack_raises_not_the_first_process() -> None:
    rule, trigger = pick_alert([SMARTSCREEN, SHELL, LSASS_QUERY, NTDSUTIL], ["T1003.003"], KnowledgeBase.load_default())
    assert (rule.slug, trigger.pid) == ("win_susp_ntdsutil", 30)


def test_an_lsass_handle_without_memory_read_is_not_the_attack() -> None:
    dump = LSASS_QUERY.model_copy(update={"pid": 99, "details": "0x1010"})
    _, trigger = pick_alert([LSASS_QUERY, dump], ["T1003.001"], KnowledgeBase.load_default())
    assert trigger.pid == 99


def test_a_recording_no_rule_fires_on_has_no_alert() -> None:
    with pytest.raises(ValueError, match="no detection rule fires"):
        pick_alert([SMARTSCREEN, SHELL], ["T1059.001"], KnowledgeBase.load_default())


def test_the_window_keeps_the_process_tree_before_nearer_noise() -> None:
    child = _event(150, pid=40, ppid=30, image="C:\\child.exe")
    noise = [
        _event(96, EventKind.IMAGE_LOAD, pid=7, image="C:\\svchost.exe", target_path=f"C:\\{n}.dll") for n in range(60)
    ]
    boxed = box_around([SMARTSCREEN, SHELL, NTDSUTIL, child, *noise], NTDSUTIL, 48)
    assert len(boxed) == 48
    assert {20, 30, 40} <= {e.pid for e in boxed}


def test_the_window_keeps_the_other_processes_of_the_same_parent() -> None:
    server = _event(400, pid=50, ppid=20, image="C:\\python.exe", command_line="python -m http.server")
    noise = [_event(96, EventKind.IMAGE_LOAD, pid=7, target_path=f"C:\\{n}.dll") for n in range(60)]
    assert server in box_around([SHELL, NTDSUTIL, server, *noise], NTDSUTIL, 10)


def test_the_window_keeps_what_the_process_started_before_the_alert() -> None:
    dump = _event(300, EventKind.PROCESS_ACCESS, pid=20, image="C:\\cmd.exe", target_image="C:\\lsass.exe")
    whoami = _event(60, pid=60, ppid=20, image="C:\\whoami.exe")
    beacons = [_event(290 + n % 9, EventKind.NETWORK_CONNECT, pid=20, dest_ip="10.0.0.5") for n in range(60)]
    boxed = box_around([SHELL, whoami, *beacons, dump], dump, 10)
    assert SHELL in boxed and whoami in boxed


def test_events_without_a_pid_are_not_one_process() -> None:
    trigger = _event(10, image="C:\\InstallUtil.exe")
    other = [_event(200 + n, EventKind.REGISTRY_SET, image="C:\\other.exe", target_path="k") for n in range(5)]
    beacon = _event(300, EventKind.NETWORK_CONNECT, image="C:\\InstallUtil.exe", dest_ip="10.0.0.5")
    assert box_around([trigger, *other, beacon], trigger, 2) == [trigger, beacon]


def test_load_catalog(tmp_path: Path) -> None:
    path = tmp_path / "catalog.yaml"
    path.write_text(
        """
datasets:
  - id: empire_launcher_vbs
    url: https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/execution/host/empire_launcher_vbs.zip
    sha256: "876430f905878589738d79dd434bd128dda50054aaaaaaaaaaaaaaaaaaaaaaaa"
    techniques: [T1059.001]
    preferred_host_substring: WORKSTATION5
    notes: empire vbs launcher
"""
    )
    # sha must be 64 hex — fix
    path.write_text(
        """
datasets:
  - id: empire_launcher_vbs
    url: https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/execution/host/empire_launcher_vbs.zip
    sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    techniques: [T1059.001]
    preferred_host_substring: WORKSTATION5
"""
    )
    entries = load_catalog(path)
    assert len(entries) == 1
    assert isinstance(entries[0], CatalogEntry)
    assert entries[0].id == "empire_launcher_vbs"
