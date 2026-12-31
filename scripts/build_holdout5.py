"""Build the clean-install holdout: python scripts/build_holdout5.py <archive-dir> <new-output-dir>.

Use the two v0.8.5 archives from NextronSystems/evtx-baseline. Requires evtx.
Keep the first hit per host, rule and program in each supported log. Case ids do not encode labels.
"""

import hashlib
import shutil
import sys
import tarfile
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

from build_holdout4 import records

from alert2attack.dataset.build import (
    _reads_memory,
    box_around,
    build_scenario_from_records,
    sha256_file,
    write_scenario_dir,
)
from alert2attack.dataset.otrf import iter_normalized
from alert2attack.domain.events import Event, EventKind
from alert2attack.domain.scenario import Provenance, load_scenario
from alert2attack.knowledge.base import KnowledgeBase
from alert2attack.knowledge.sigma_match import rule_matches

BASE = "https://github.com/NextronSystems/evtx-baseline/releases/download/v0.8.5/"
ARCHIVES = {
    "win10-client.tgz": ("Logs_Client", "d48f1b328d48db6c6dfaa9b6e232dbb454d93e833c6e1248efc0faf690b6808e"),
    "win2022-ad.tgz": ("Win2022-AD", "dde89557c8dd19756d1fb4797f566aaa94509847c2740968bf04b5bea0b34ec1"),
}
LOGS = ("Microsoft-Windows-Sysmon%4Operational.evtx", "Security.evtx", "System.evtx")


def build(archives: Path, output: Path) -> None:
    kb = KnowledgeBase.load_default()
    rules = [rule for slug in sorted(kb.rule_slugs()) if (rule := kb.rule(slug))]
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise FileExistsError(output)
    with TemporaryDirectory(dir=output.parent) as temp:
        work = Path(temp)
        cases = work / "cases"
        cases.mkdir()
        for name, (directory, digest) in ARCHIVES.items():
            path = archives / name
            if sha256_file(path).lower() != digest:
                raise ValueError(f"{name}: release checksum mismatch")
            with tarfile.open(path) as archive:
                for log in LOGS:
                    member = archive.extractfile(f"{directory}/{log}")
                    if member is None:
                        raise ValueError(f"Missing log: {log}")
                    evtx = work / log
                    with member, evtx.open("wb") as stream:
                        shutil.copyfileobj(member, stream)
                    raw = records(evtx)
                    hosts: dict[str, list[Event]] = defaultdict(list)
                    for event in iter_normalized(raw):
                        hosts[event.host].append(event)
                    seen = set()
                    for host, events in sorted(hosts.items()):
                        events.sort(key=lambda e: e.ts)
                        for trigger in events:
                            if trigger.kind is EventKind.PROCESS_ACCESS and not _reads_memory(trigger.details):
                                continue
                            for rule in rules:
                                key = (host, rule.slug, (trigger.image or "").casefold())
                                if key in seen or not rule_matches(rule, trigger):
                                    continue
                                window = box_around(events, trigger, 48)
                                if len({e.ts for e in window}) < 2:
                                    continue
                                rows = [raw[int(e.event_id[3:]) - 1] for e in window]
                                case_id = f"h5_{len(list(cases.iterdir())) + 1:04d}"
                                scenario = build_scenario_from_records(
                                    rows,
                                    scenario_id=case_id,
                                    split="test",
                                    techniques=[],
                                    trigger=trigger,
                                    rule_id=rule.slug,
                                    rule_title=rule.title,
                                    gold_verdict="likely_benign",
                                    description="Held-out alert from a Windows event log.",
                                    gold_narrative="GOLD-MARKER-EVTX. Recorded on a baseline Windows installation.",
                                    provenance=Provenance(
                                        catalog_id=f"{directory}/{log}", source_url=BASE + name, source_sha256=digest
                                    ),
                                )
                                loaded = load_scenario(write_scenario_dir(scenario, cases / case_id))
                                fired = next(e for e in loaded.events if e.event_id == loaded.alert.trigger_event_id)
                                assert fired.model_copy(update={"event_id": trigger.event_id}) == trigger
                                assert rule_matches(rule, fired) and loaded.public().gold is None
                                seen.add(key)
                    print(f"{name} {log}: {len(seen)} cases", flush=True)
        if not any(cases.iterdir()):
            raise ValueError("No matching alerts")
        lines = [
            f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(cases).as_posix()}"
            for p in sorted(cases.glob("*/*"))
        ]
        (cases / "SHA256SUMS").write_text("\n".join(lines) + "\n", encoding="ascii", newline="\n")
        cases.rename(output)


if __name__ == "__main__":
    build(Path(sys.argv[1]), Path(sys.argv[2]))
