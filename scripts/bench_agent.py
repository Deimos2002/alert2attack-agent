#!/usr/bin/env python3
"""Score the agent and what it costs: verdicts, tokens, seconds, and faults a reader would find in the report.

    python scripts/bench_agent.py --out reports/bench/x.json [--root datasets/holdout2] [--split test] [--runs 1]
    python scripts/bench_agent.py --compare reports/bench/a.json reports/bench/b.json

The frozen metrics say whether the verdict and citations are right. They do not see an action that names the wrong
process, or a report nobody wants to read, so `faults` checks the finished text against the recorded events.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from time import perf_counter
from typing import Any

from alert2attack.agent.investigator import Investigator
from alert2attack.agent.llm import ChatResponse, ollama_from_env
from alert2attack.agent.teacher import teacher_chat
from alert2attack.domain.casefile import CaseFile
from alert2attack.domain.scenario import SCENARIOS_ROOT, Scenario, iter_scenario_dirs, load_scenario
from alert2attack.eval.metrics import score_case

CONTAIN = {"isolate_host", "kill_process", "block_hash", "reset_credentials"}
CORE = r"lsass|csrss|services|svchost|wininit|winlogon|smss|explorer|system"
JARGON = re.compile(
    r"boxed window|ledger|PROCESS_VM_READ|corroborat|\blever|ceiling|\bNEE\b|likely_benign|not_enough_evidence|"
    r"\b(?:dec-)?ev-\d{4}|\brule-\w+|attack-T\d",
    re.IGNORECASE,
)
FILLER = re.compile(
    r"\bindicat(?:es|ing|ive)\b|consistent with|suggest(?:s|ing) (?:that|a|an)|\bleverag|\butiliz|potential(?:ly)?\b|"
    r"further (?:compromise|investigation|analysis)|it is (?:important|recommended)|should be treated as|warrants|"
    r"known (?:adversary|attacker) technique|\bvarious\b|—|–",
    re.IGNORECASE,
)


def texts(cf: CaseFile) -> list[str]:
    out = [cf.summary, *(t.text for t in cf.timeline), *(t.note for t in cf.techniques), *cf.open_questions]
    out += [a.rationale.text for a in cf.next_actions] + [p.text for p in cf.scope.persistence]
    return [t for t in [*out, cf.scope.root_process.text if cf.scope.root_process else ""] if t]


def faults(cf: CaseFile, scenario: Scenario) -> Counter[str]:
    found: Counter[str] = Counter()
    recorded = " ".join(e.model_dump_json() for e in scenario.events).lower().replace("\\\\", "\\")
    pids = {str(p) for e in scenario.events for p in (e.pid, e.ppid, e.target_pid) if p is not None}
    for action in cf.next_actions:
        kind, text = action.action.value, action.rationale.text
        order, _, why = text.partition("Why:")
        if cf.verdict.value in {"likely_benign", "not_enough_evidence"} and kind in CONTAIN:
            found["contains without an attack verdict"] += 1
        named = re.findall(r"\bpid (\d+)", order)
        reason = re.findall(r"\bpid (\d+)", why)
        if kind == "kill_process" and named and reason and not set(named) & set(reason):
            found["kills another process than its own reason names"] += 1
        if kind == "kill_process" and re.search(rf"\b(?:kill|stop|end|terminate) (?:{CORE})(?:\.exe)?\b", order, re.I):
            found["kills a core Windows process"] += 1
        if kind == "reset_credentials" and re.search(
            r"password (?:of|for) (?:NT AUTHORITY\\)?(?:SYSTEM|LOCAL SERVICE|NETWORK SERVICE|the alert's user)\b",
            text,
            re.I,
        ):
            found["resets an account with no password"] += 1
        if kind == "block_hash" and re.search(r"\bdo not block\b", text, re.I):
            found["action that says not to do it"] += 1
        words = [w.lower() for w in re.findall(r"[\w.\\-]+", why)]
        said = {
            tuple(ws[i : i + 2])
            for ws in [[w.lower() for w in re.findall(r"[\w.\\-]+", order)]]
            for i in range(len(ws) - 1)
        }
        if len(words) > 4 and sum((words[i], words[i + 1]) in said for i in range(len(words) - 1)) >= 2:
            found["says the same thing twice"] += 1
    for text in texts(cf):
        found["internal jargon"] += len(JARGON.findall(text))
        found["filler phrase"] += len(FILLER.findall(text))
        for pid in re.findall(r"\bpid[ =](\d+)", text, re.I):
            found["pid not in the recording"] += pid not in pids
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
            found["address not in the recording"] += ip not in recorded and "powershell" not in recorded
        for image in re.findall(r"\b[\w-]+\.(?:exe|dll)\b", text, re.I):
            found["program not in the recording"] += image.lower() not in recorded
    return +found


class Meter:
    """Counts what the endpoint bills."""

    def __init__(self, llm: Any) -> None:
        self.llm, self.calls, self.answers = llm, [], []

    @property
    def model_name(self) -> str:
        return str(self.llm.model_name)

    def complete(self, messages: Any, **kwargs: Any) -> ChatResponse:
        started = perf_counter()
        response: ChatResponse = self.llm.complete(messages, **kwargs)
        usage = response.raw.get("usage") or {}
        cached = (usage.get("prompt_tokens_details") or {}).get("cached_tokens") or 0
        self.calls.append(
            {
                "input": usage.get("prompt_tokens", 0),
                "cached": cached,
                "output": usage.get("completion_tokens", 0),
                "seconds": round(perf_counter() - started, 2),
            }
        )
        self.answers.append(response.content)
        return response


def crashed(case: str, run: int, gold: str, seconds: float, llm: Meter, exc: Exception) -> dict[str, Any]:
    zero = ["verdict_match", "technique_precision", "technique_recall", "technique_f1", "key_pid_recall"]
    zero += ["citation_validity_post", "action_safe", "has_acceptable_action"]
    score = dict.fromkeys(zero, 0) | {"verdict_cost": 3 if gold == "malicious" else 1}  # as "not enough evidence" costs
    row = {"case": case, "run": run, "gold": gold, "verdict": "crashed", "seconds": round(seconds, 2), "words": 0}
    return row | {"calls": llm.calls, "faults": {}, "score": score, "error": str(exc), "answers": llm.answers}


def run(
    root: Path, split: str, runs: int, only: str | None, out: Path | None, model: str = "ollama"
) -> list[dict[str, Any]]:
    rows = []
    for folder in iter_scenario_dirs(root):
        scenario = load_scenario(folder)
        if scenario.split != split or scenario.gold is None or (only and not re.search(only, scenario.scenario_id)):
            continue
        for n in range(runs):
            llm = Meter(teacher_chat() if model == "teacher" else ollama_from_env())
            started = perf_counter()
            try:
                result = Investigator(llm=llm).run_scenario(scenario)
            except Exception as exc:  # noqa: BLE001  a run that dies is a result, and the worst one
                print(f"DEAD {scenario.scenario_id}: {exc}"[:200], flush=True)
                rows.append(
                    crashed(scenario.scenario_id, n + 1, scenario.gold.verdict, perf_counter() - started, llm, exc)
                )
                continue
            seconds = perf_counter() - started
            ids = {i for c in result.trace.tool_calls for i in c.evidence_ids}
            score = score_case(scenario_id=scenario.scenario_id, gold=scenario.gold, result=result, ledger_ids=ids)
            cf = result.case_file
            row = {
                "case": scenario.scenario_id,
                "run": n + 1,
                "gold": scenario.gold.verdict,
                "verdict": cf.verdict.value,
                "seconds": round(seconds, 2),
                "calls": llm.calls,
                "words": sum(len(t.split()) for t in texts(cf)),
                "faults": dict(faults(cf, scenario)),
                "score": {k: v for k, v in asdict(score).items() if k != "details"},
                "notes": result.trace.notes,
                "case_file": cf.model_dump(mode="json"),
                "answers": llm.answers,
            }
            rows.append(row)
            mark = "ok " if score.verdict_match else "BAD"
            print(
                f"{mark} {scenario.gold.verdict[:9]:9} -> {cf.verdict.value[:10]:10} "
                f"{seconds:5.1f}s {len(llm.calls)} calls in={sum(c['input'] for c in llm.calls):6} "
                f"out={sum(c['output'] for c in llm.calls):5} f1={score.technique_f1:.2f} {scenario.scenario_id}",
                flush=True,
            )
            if out:
                out.write_text(json.dumps(rows, indent=1, ensure_ascii=False), encoding="utf-8")
    return rows


def summary(rows: list[dict[str, Any]]) -> dict[str, float]:
    n = len(rows)

    def mean(f: Any) -> float:
        return round(sum(f(r) for r in rows) / n, 3)

    out = {
        "cases": n,
        "verdict accuracy": mean(lambda r: r["score"]["verdict_match"]),
        "attacks missed (benign or no evidence)": sum(
            r["gold"] == "malicious" and r["verdict"] in {"likely_benign", "not_enough_evidence", "crashed"}
            for r in rows
        ),
        "false alarms called malicious": sum(
            r["gold"] == "likely_benign" and r["verdict"] == "malicious" for r in rows
        ),
        "runs that crashed": sum(r["verdict"] == "crashed" for r in rows),
        "mean verdict cost": mean(lambda r: r["score"]["verdict_cost"]),
        "technique precision": mean(lambda r: r["score"]["technique_precision"]),
        "technique recall": mean(lambda r: r["score"]["technique_recall"]),
        "technique F1": mean(lambda r: r["score"]["technique_f1"]),
        "key-process recall": mean(lambda r: r["score"]["key_pid_recall"]),
        "citations valid": mean(lambda r: r["score"]["citation_validity_post"]),
        "action safety": mean(lambda r: r["score"]["action_safe"]),
        "acceptable action": mean(lambda r: r["score"]["has_acceptable_action"]),
        "model calls": mean(lambda r: len(r["calls"])),
        "input tokens": mean(lambda r: sum(c["input"] for c in r["calls"])),
        "output tokens": mean(lambda r: sum(c["output"] for c in r["calls"])),
        "seconds": mean(lambda r: r["seconds"]),
        "words to read": mean(lambda r: r["words"]),
        "report faults per case": mean(lambda r: sum(r["faults"].values())),
    }
    kinds = sorted({k for r in rows for k in r["faults"]})
    return out | {f"  {k}": sum(r["faults"].get(k, 0) for r in rows) for k in kinds}


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--root", type=Path, default=SCENARIOS_ROOT)
    p.add_argument("--split", default="dev")
    p.add_argument("--runs", type=int, default=1)
    p.add_argument("--only")
    p.add_argument("--model", choices=["ollama", "teacher"], default="ollama", help="teacher: the hosted model")
    p.add_argument("--out", type=Path)
    p.add_argument("--compare", nargs="+", type=Path)
    args = p.parse_args()
    if args.compare:
        columns = [summary(json.loads(f.read_text(encoding="utf-8"))) for f in args.compare]
        print("| |" + "|".join(f.stem for f in args.compare) + "|\n|---|" + "---:|" * len(columns))
        for key in dict.fromkeys(k for c in columns for k in c):
            print(f"| {key} |" + "|".join(f" {c.get(key, 0):g} " for c in columns) + "|")
        return
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
    rows = run(args.root, args.split, args.runs, args.only, args.out, args.model)
    print(json.dumps(summary(rows), indent=1))


if __name__ == "__main__":
    main()
