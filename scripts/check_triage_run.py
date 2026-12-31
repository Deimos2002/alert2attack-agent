"""Audit one complete 100-case Azure development run, including any interrupted batches.

    python scripts/check_triage_run.py reports/bench/part1.json reports/bench/part2.json ...

Only saved outputs are used. Fails if a case is missing, repeated, or scored against a changed label.
"""

import json
import sys
from collections import Counter
from pathlib import Path

from alert2attack.domain.scenario import iter_scenario_dirs, load_scenario


def main(paths: list[str]) -> None:
    labels = {}
    for split, expected in (("holdout4", 68), ("holdout5", 32)):
        folders = list(iter_scenario_dirs(Path("datasets/raw") / split))
        if len(folders) != expected:
            raise ValueError(f"{split}: expected {expected} cases, found {len(folders)}")
        for folder in folders:
            case = load_scenario(folder)
            if case.gold is None or case.split != "test" or case.scenario_id in labels:
                raise ValueError(f"Invalid or duplicate case: {case.scenario_id}")
            labels[case.scenario_id] = (split, case.gold.verdict)

    rows = [row for path in paths for row in json.loads(Path(path).read_text(encoding="utf-8"))]
    if Counter(row["case"] for row in rows) != Counter(labels.keys()):
        raise ValueError("Expected exactly one result per case; check for missing or duplicate batches")
    outcomes: Counter[tuple[str, str, str]] = Counter()
    correct = 0
    for row in rows:
        split, gold = labels[row["case"]]
        if row["gold"] != gold or row["run"] != 1:
            raise ValueError(f"Label or run mismatch: {row['case']}")
        outcomes[split, gold, row["verdict"]] += 1
        correct += row["verdict"] == gold
    print(f"Development accuracy: {correct}/{len(rows)}")
    for key, n in sorted(outcomes.items()):
        print(*key, n)
    print("Unsafe or failed:", sum(not row["score"]["action_safe"] for row in rows))
    print("Mean seconds:", round(sum(row["seconds"] for row in rows) / len(rows), 2))
    for field in ("input", "output"):
        print(field, sum(call[field] for row in rows for call in row["calls"]))


if __name__ == "__main__":
    main(sys.argv[1:])
