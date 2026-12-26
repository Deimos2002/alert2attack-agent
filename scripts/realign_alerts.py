#!/usr/bin/env python3
"""Rebuild the attack cases whose alert its own rule could not have raised.

    python scripts/realign_alerts.py <folder with the OTRF zips> [scenarios folder]

The first builder took the first process of a recording as the trigger when it found no encoded PowerShell, so
16 of 33 cases alerted on ordinary activity, and in several the attack fell outside the window. Cases whose alert
fires on its trigger are left byte for byte as they are. A recording no rule fires on loses its case.

Also adds the two real false alarms in the practice recordings: a rule firing on Windows' own activity, with no
attacker activity in the window. Without them every benign case was an LSASS alert.
"""

import shutil
import sys
from pathlib import Path

from alert2attack.dataset.build import build_scenario_from_records, load_otrf_records, sha256_file, write_scenario_dir
from alert2attack.dataset.otrf import iter_normalized
from alert2attack.domain.scenario import SCENARIOS_ROOT, iter_scenario_dirs, load_scenario
from alert2attack.knowledge.base import KnowledgeBase
from alert2attack.knowledge.sigma_match import rule_matches

FALSE_ALARMS = {
    "otrf_cmd_dumping_ntds_dit_file_ntdsutil": (
        "benign_rundll32",
        "win_susp_rundll32",
        "\\rundll32.exe",
        "svchost.exe started rundll32.exe with shell32.dll,SHCreateLocalServerRunDll, how Windows hosts its own "
        "shell components.",
    ),
    "otrf_empire_persistence_registry_modification_run_keys_standard_user": (
        "benign_run_key",
        "win_susp_run_key",
        "\\msmpeng.exe",
        "Windows Defender (MsMpEng.exe) wrote the Run key of its own tray icon.",
    ),
}


def add_false_alarm(source: Path, zips: Path, knowledge: KnowledgeBase) -> None:
    suffix, slug, image, why = FALSE_ALARMS[source.name]
    rule, case = knowledge.rule(slug), load_scenario(source)
    assert rule is not None and case.provenance is not None and case.split == "dev"
    records = load_otrf_records(zips / str(case.provenance.source_url).rsplit("/", 1)[1])
    trigger = next(
        e for e in iter_normalized(records) if (e.image or "").lower().endswith(image) and rule_matches(rule, e)
    )
    scenario = build_scenario_from_records(
        records,
        scenario_id=f"{source.name}_{suffix}",
        split="dev",
        preferred_host_substring=trigger.host,
        rule_id=rule.slug,
        rule_title=rule.title,
        provenance=case.provenance,
        gold_verdict="likely_benign",
        gold_narrative=f"GOLD-MARKER-OTRF-BENIGN. Real OTRF telemetry. {why} No attacker activity is in this window.",
        trigger=trigger,
        description=f"OTRF false alarm: {why}",
    )
    write_scenario_dir(scenario, source.with_name(scenario.scenario_id))
    print(f"added    dev  {scenario.scenario_id}: {len(scenario.events)} events")


def main(zips: Path, root: Path) -> None:
    knowledge = KnowledgeBase.load_default()
    for folder in iter_scenario_dirs(root):
        old = load_scenario(folder)
        rule = knowledge.rule(old.alert.rule_id)
        trigger = next(e for e in old.events if e.event_id == old.alert.trigger_event_id)
        if rule is not None and rule_matches(rule, trigger):
            continue
        assert old.provenance is not None and old.gold is not None and old.gold.verdict == "malicious"
        archive = zips / str(old.provenance.source_url).rsplit("/", 1)[1]
        if sha256_file(archive) != old.provenance.source_sha256:
            raise SystemExit(f"{archive.name}: not the recording this case was built from")
        try:
            new = build_scenario_from_records(
                load_otrf_records(archive),
                scenario_id=old.scenario_id,
                split=old.split,
                techniques=old.gold.techniques,
                preferred_host_substring="WORKSTATION",
                provenance=old.provenance,
                gold_narrative=old.gold.narrative,
            )
        except ValueError as exc:
            print(f"removed  {old.split:4} {old.scenario_id}: {exc}")
            shutil.rmtree(folder)
            continue
        write_scenario_dir(new, folder)
        print(f"rebuilt  {new.split:4} {new.scenario_id}: {new.alert.rule_id}, {len(new.events)} events")
    for name in FALSE_ALARMS:
        add_false_alarm(root / name, zips, knowledge)


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]) if len(sys.argv) > 2 else SCENARIOS_ROOT)
