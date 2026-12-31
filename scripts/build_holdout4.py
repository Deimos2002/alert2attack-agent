#!/usr/bin/env python3
"""Build the fourth held-out set, the first one that does not come from OTRF. The agent was frozen before it was built.

    uv run --with evtx python scripts/build_holdout4.py <folder with the unpacked sources>

The folder holds four sub-folders:

- sbous: github.com/sbousseaden/EVTX-ATTACK-SAMPLES at 4ceed2f (GPL-3.0)
- mitre: github.com/mdecrevoisier/EVTX-to-MITRE-Attack (CC0-1.0)
- base-win7 and base-win2022: win7-x86.tgz and win2022-evtx.tgz from github.com/NextronSystems/evtx-baseline
  (Apache-2.0), recorded on clean Windows installs

The cases go to the gitignored datasets/raw: a GPL recording cannot ship under this repository's MIT license.

Nothing is chosen by hand except the labels, and those were fixed before any model saw a case:

- One case per (recording, rule): the first event the rule fires on. LSASS counts only when opened with the right to
  read memory, as in the other sets.
- An alert in an attack recording is an attack, unless LEFT_OUT names it. An alert on a clean install is a false alarm.
- A recording of a single moment is left out: a case needs a window.
- The sources do not label techniques the way OTRF does, so the key repeats the rule's. Do not score technique F1 here.
"""

import json
import shutil
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any

from build_holdout2 import zip_events
from evtx import PyEvtxParser

from alert2attack.dataset.build import _reads_memory, build_scenario_from_records, sha256_file, write_scenario_dir
from alert2attack.dataset.otrf import iter_normalized
from alert2attack.domain.events import EventKind
from alert2attack.domain.scenario import Provenance
from alert2attack.knowledge.base import KnowledgeBase
from alert2attack.knowledge.sigma_match import rule_matches

OUT = Path(__file__).resolve().parents[1] / "datasets" / "raw" / "holdout4"
SOURCES = {
    "sbous": "https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES",
    "mitre": "https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack",
    "base-win7": "https://github.com/NextronSystems/evtx-baseline",
    "base-win2022": "https://github.com/NextronSystems/evtx-baseline",
}
KEEP = {
    "Microsoft-Windows-Sysmon/Operational": {1, 3, 7, 10, 11, 13, 22},
    "System": {7045},
    "Security": {4698},
}
# (recording, rule, program). The first two are Windows' own work, but the attack is in the same window. For the others
# the recording does not settle whether the attack caused them.
LEFT_OUT = {
    ("persistence_sysmon_11_13_1_shime_appfix", "win_susp_schtask_creation", "schtasks.exe"),
    ("privesc_unquoted_svc_sysmon_1_11", "win_susp_rundll32", "rundll32.exe"),
    ("ppl_bypass_ppldump_knowdll_hijack_sysmon_security", "win_susp_lsass_access", "services.exe"),
    ("persistence_sysmon_11_13_1_shime_appfix", "win_susp_rundll32", "rundll32.exe"),
    ("panachesysmon_vs_atomicredteam01", "win_susp_rundll32", "rundll32.exe"),
    ("sysmon_13_rdp_settings_tampering", "win_susp_rundll32", "rundll32.exe"),
}


def records(path: Path) -> list[dict[str, Any]]:
    """The events the agent knows, flat like OTRF's. Damaged records are skipped: some samples are cut short."""
    out: list[dict[str, Any]] = []
    rows = iter(PyEvtxParser(str(path)).records_json())
    while True:
        try:
            event = json.loads(next(rows)["data"])["Event"]
        except StopIteration:
            return out
        except (RuntimeError, OSError, ValueError):
            continue
        system = event["System"]
        code = system["EventID"]
        code = int(code["#text"] if isinstance(code, dict) else code)
        if code not in KEEP.get(system.get("Channel"), ()):
            continue
        fields = {k: v for k, v in (event.get("EventData") or {}).items() if v is not None and not isinstance(v, dict)}
        written = system["TimeCreated"]["#attributes"]["SystemTime"].replace(" UTC", "Z").replace(" ", "T")
        known = {"Channel": system["Channel"], "EventID": code, "Computer": system["Computer"], "@timestamp": written}
        out.append(fields | known)


def main(root: Path) -> None:
    knowledge = KnowledgeBase.load_default()
    rules = [rule for slug in knowledge.rule_slugs() if (rule := knowledge.rule(slug)) is not None]
    shutil.rmtree(OUT, ignore_errors=True)
    count: dict[str, int] = defaultdict(int)
    for source, url in SOURCES.items():
        clean = source.startswith("base-")
        for path in sorted((root / source).rglob("*.evtx")):
            if clean and "Sysmon" not in path.name:
                continue
            raw = records(path)
            events = sorted(iter_normalized(raw), key=lambda e: e.ts)
            recording = path.stem.lower()
            for rule in rules:
                for trigger in events:
                    if trigger.kind is EventKind.PROCESS_ACCESS and not _reads_memory(trigger.details):
                        continue
                    program = (trigger.image or "").rsplit("\\", 1)[-1].lower()
                    key = (recording, rule.slug, program)
                    if key in LEFT_OUT or not rule_matches(rule, trigger):
                        continue
                    if len({e.ts for e in events if e.host == trigger.host}) < 2:
                        print(f"left out    one moment only: {path.name}")
                        break
                    why = "Recorded on a clean Windows install." if clean else ""
                    count[source] += 1
                    number = f"{source.replace('-', '_')}_{count[source]:02d}"
                    scenario = build_scenario_from_records(
                        raw,
                        scenario_id=f"h4_{number}_{rule.slug.removeprefix('win_')}",
                        split="test",
                        techniques=[] if why else list(rule.attack_technique_ids),
                        preferred_host_substring=trigger.host,
                        rule_id=rule.slug,
                        rule_title=rule.title,
                        trigger=trigger,
                        gold_verdict="likely_benign" if why else "malicious",
                        gold_narrative=f"GOLD-MARKER-EVTX. {path.name}. {why or 'Attack recording.'}",
                        description="Held-out case from a public Windows event log",
                        provenance=Provenance(catalog_id=recording, source_url=url, source_sha256=sha256_file(path)),
                    )
                    fired = next(e for e in scenario.events if e.event_id == scenario.alert.trigger_event_id)
                    assert rule_matches(rule, fired), f"{scenario.scenario_id}: the alert does not fire on its trigger"
                    folder = write_scenario_dir(scenario, OUT / scenario.scenario_id)
                    if any("-enc" in (e.command_line or e.parent_command_line or "").lower() for e in scenario.events):
                        zip_events(folder)
                    label = "false alarm" if why else "attack"
                    print(f"{label:11} {len(scenario.events):2} events {scenario.scenario_id} {program} {path.name}")
                    if not clean:
                        break  # one per recording and rule; a clean install has too few alerts to drop any
    print(dict(count))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
