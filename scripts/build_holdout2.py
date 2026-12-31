#!/usr/bin/env python3
"""Build the second held-out set from OTRF recordings no earlier case used.

    python scripts/build_holdout2.py <folder with the OTRF zips> [output folder]

The first 13 test cases were scored three times and a three-line rule gets all of them right. This set was fixed
before any model saw it, by these rules:

- Attacks: every unused atomic Windows host recording in which a vendored rule fires on the attack itself. The
  techniques are the ones OTRF's own metadata lists, plus T1059.001 when the trigger is an encoded PowerShell command.
- False alarms: the same rules firing on Windows or vendor software in those recordings, with no attacker process in
  the window. LSASS opened without the right to read memory is left out: the older cases already hold nine of those.
  Defender writing its own Run key is left out too: the same window shows it recording exclusions for .exe and .ps1.
"""

import re
import subprocess
import sys
from pathlib import Path

from alert2attack.dataset.build import (
    _reads_memory,
    build_scenario_from_records,
    load_otrf_records,
    sha256_file,
    write_scenario_dir,
)
from alert2attack.dataset.otrf import iter_normalized
from alert2attack.domain.events import Event
from alert2attack.domain.scenario import Provenance
from alert2attack.knowledge.base import KnowledgeBase
from alert2attack.knowledge.sigma_match import rule_matches

HOLDOUT2_ROOT = Path(__file__).resolve().parents[1] / "datasets" / "holdout2"
URL = "https://raw.githubusercontent.com/OTRF/Security-Datasets/master/datasets/atomic/windows/{}/host/{}.zip"

# recording: (tactic folder, host, rule, image that fires it, techniques in OTRF's metadata)
ATTACKS: dict[str, tuple[str, str, str, str, list[str]]] = {
    "cmd_netsh_fw_mod_open_ports": (
        "defense_evasion",
        "WORKSTATION5",
        "win_firewall_rule_added",
        "netsh.exe",
        ["T1562.004"],
    ),
    "empire_mimikatz_lsadump_patch": (
        "credential_access",
        "WORKSTATION5",
        "win_susp_lsass_access",
        "powershell.exe",
        ["T1003.001"],
    ),
    "empire_msbuild_dcerpc_wmi_smb": (
        "lateral_movement",
        "WORKSTATION6",
        "win_powershell_encoded_command",
        "powershell.exe",
        ["T1047"],
    ),
    "empire_ninjacopy_dumping_ntds_dit_file": (
        "credential_access",
        "DC01",
        "win_powershell_encoded_command",
        "powershell.exe",
        ["T1003.003"],
    ),
    "empire_over_pth_patch_lsass": (
        "credential_access",
        "WORKSTATION6",
        "win_susp_lsass_access",
        "powershell.exe",
        ["T1550.002"],
    ),
    "empire_powerdump_sam_access": (
        "credential_access",
        "WORKSTATION5",
        "win_susp_lsass_access",
        "powershell.exe",
        ["T1003.002"],
    ),
    "empire_psexec_dcerpc_tcp_svcctl": (
        "lateral_movement",
        "WORKSTATION6",
        "win_powershell_encoded_command",
        "powershell.exe",
        ["T1021"],
    ),
    "empire_psremoting_stager": (
        "lateral_movement",
        "WORKSTATION6",
        "win_powershell_encoded_command",
        "powershell.exe",
        ["T1021.006"],
    ),
    "empire_schtasks_creation_standard_user": (
        "persistence",
        "WORKSTATION5",
        "win_susp_schtask_creation",
        "schtasks.exe",
        ["T1053.005"],
    ),
    "empire_shell_reg_dump_sam": (
        "credential_access",
        "WORKSTATION5",
        "win_susp_reg_save_hive",
        "reg.exe",
        ["T1003.002"],
    ),
    "empire_smbexec_dcerpc_smb_svcctl": (
        "lateral_movement",
        "WORKSTATION6",
        "win_powershell_encoded_command",
        "powershell.exe",
        ["T1021.002"],
    ),
    "empire_uac_shellapi_fodhelper": (
        "privilege_escalation",
        "WORKSTATION5",
        "win_powershell_encoded_command",
        "powershell.exe",
        ["T1548.002"],
    ),
    "empire_wmi_dcerpc_wmi_IWbemServices_ExecMethod": (
        "lateral_movement",
        "WORKSTATION6",
        "win_powershell_encoded_command",
        "powershell.exe",
        ["T1047"],
    ),
    "psh_control_panel_execution": (
        "defense_evasion",
        "WORKSTATION5",
        "win_susp_rundll32",
        "rundll32.exe",
        ["T1218.002"],
    ),
    "psh_disable_eventlog_service_startuptype_modification": (
        "defense_evasion",
        "Pedro01",
        "win_eventlog_service_start_changed",
        "services.exe",
        ["T1562.002"],
    ),
    "psh_lsass_memory_dump_comsvcs": (
        "credential_access",
        "WORKSTATION5",
        "win_susp_lsass_access",
        "rundll32.exe",
        ["T1003.001"],
    ),
    "rdp_interactive_taskmanager_lsass_dump": (
        "credential_access",
        "WORKSTATION5",
        "win_susp_lsass_access",
        "taskmgr.exe",
        ["T1003.001"],
    ),
    "reg_disable_eventlog_service_startuptype_modification_via_registry": (
        "defense_evasion",
        "Pedro01",
        "win_eventlog_service_start_changed",
        "payload.exe",
        ["T1562.002"],
    ),
    "schtask_create": ("lateral_movement", "WORKSTATION5", "win_susp_schtask_creation", "schtasks.exe", ["T1053.005"]),
}

GUEST = "CollectGuestLogs.exe, the Azure guest agent's log collector, opened LSASS while listing every process."
# (recording, case suffix): (tactic folder, host, rule, image, why it is benign)
FALSE_ALARMS: dict[tuple[str, str], tuple[str, str, str, str, str]] = {
    ("empire_dcom_shellwindows_stager", "fa_lsass"): (
        "lateral_movement",
        "WORKSTATION6",
        "win_susp_lsass_access",
        "collectguestlogs.exe",
        GUEST,
    ),
    ("empire_smbexec_dcerpc_smb_svcctl", "fa_lsass"): (
        "lateral_movement",
        "WORKSTATION5",
        "win_susp_lsass_access",
        "collectguestlogs.exe",
        GUEST,
    ),
    ("covenant_wmi_wbemcomn_dll_hijack", "fa_lsass"): (
        "lateral_movement",
        "MORDORDC",
        "win_susp_lsass_access",
        "collectguestlogs.exe",
        GUEST,
    ),
    ("empire_wmi_local_event_subscriptions_elevated_user", "fa_lsass"): (
        "persistence",
        "WORKSTATION5",
        "win_susp_lsass_access",
        "wininit.exe",
        "wininit.exe opened LSASS at boot, right after starting it.",
    ),
    ("covenant_dcom_iertutil_dll_hijack", "fa_rundll32"): (
        "lateral_movement",
        "WORKSTATION5",
        "win_susp_rundll32",
        "rundll32.exe",
        "svchost.exe started rundll32.exe to host a Windows shell component.",
    ),
    ("empire_dcom_shellwindows_stager", "fa_run_teams"): (
        "lateral_movement",
        "WORKSTATION6",
        "win_susp_run_key",
        "teams.exe",
        "Microsoft Teams wrote its own autostart entry.",
    ),
}


def has_payload(folder: Path) -> bool:
    """An encoded command anywhere in the log. Antivirus blocks these files on sight."""
    return re.search(r"(?i)-enc|[a-z0-9+/]{200}", (folder / "events.jsonl").read_text(encoding="utf-8")) is not None


def zip_events(folder: Path) -> None:
    """Logs with a live payload ship as the repository's other samples do: zipped, password "infected"."""
    subprocess.run(
        [
            "tar",
            "--options",
            "zip:encryption=zipcrypt",
            "--passphrase",
            "infected",
            "-acf",
            "events.zip",
            "events.jsonl",
        ],
        cwd=folder,
        check=True,
    )
    (folder / "events.jsonl").unlink()


def build(archive: Path, name: str, tactic: str, host: str, rule_slug: str, image: str, **gold: object) -> None:
    rule = KnowledgeBase.load_default().rule(rule_slug)
    assert rule is not None
    records = load_otrf_records(archive)

    def fires(e: Event) -> bool:
        reads = rule_slug != "win_susp_lsass_access" or _reads_memory(e.details)
        by = host.lower() in e.host.lower() and (e.image or "").lower().endswith(image)
        return by and reads and rule_matches(rule, e)

    trigger = min((e for e in iter_normalized(records) if fires(e)), key=lambda e: e.ts)
    techniques = list(gold.pop("techniques", []))  # type: ignore[call-overload]
    if rule_slug == "win_powershell_encoded_command" and "T1059.001" not in techniques:
        techniques.append("T1059.001")
    scenario = build_scenario_from_records(
        records,
        scenario_id=f"{PREFIX}_{name}".lower(),
        split="test",
        techniques=techniques,
        preferred_host_substring=trigger.host,
        rule_id=rule.slug,
        rule_title=rule.title,
        provenance=Provenance(
            catalog_id=archive.stem.lower(),
            source_url=URL.format(tactic, archive.stem),
            source_sha256=sha256_file(archive),
        ),
        trigger=trigger,
        **gold,  # type: ignore[arg-type]
    )
    fired = next(e for e in scenario.events if e.event_id == scenario.alert.trigger_event_id)
    assert rule_matches(rule, fired), f"{scenario.scenario_id}: the alert does not fire on its own trigger"
    folder = write_scenario_dir(scenario, OUT / scenario.scenario_id)
    if has_payload(folder):
        zip_events(folder)
    print(f"{scenario.gold.verdict if scenario.gold else '':14} {scenario.scenario_id}: {len(scenario.events)} events")


def main(zips: Path) -> None:
    for name, (tactic, host, rule, image, techniques) in ATTACKS.items():
        build(zips / f"{name}.zip", name, tactic, host, rule, image, techniques=techniques)
    for (name, suffix), (tactic, host, slug, image, why) in FALSE_ALARMS.items():
        build(
            zips / f"{name}.zip",
            f"{name}_{suffix}",
            tactic,
            host,
            slug,
            image,
            gold_verdict="likely_benign",
            gold_narrative=f"GOLD-MARKER-OTRF-BENIGN. Real OTRF telemetry. {why} No attacker activity in this window.",
            description=f"OTRF false alarm: {why}",
        )


PREFIX = "h2"
OUT = Path(sys.argv[2]) if len(sys.argv) > 2 else HOLDOUT2_ROOT

if __name__ == "__main__":
    main(Path(sys.argv[1]))
