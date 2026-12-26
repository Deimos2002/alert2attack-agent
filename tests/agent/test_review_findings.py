"""Regressions for the product review of 2026-12-09.

1. The Empire stager's -EncodedCommand was never decoded; the case ended suspicious.
2. A BAM registry write was labelled persistence, the verdict floor lifted the case
   to malicious, and the summary still called it ambiguous.
3. The summary and the verdict must never disagree, on any path.
"""

from __future__ import annotations

import json
from typing import Any

import pytest

from alert2attack.agent.budget import Budget
from alert2attack.agent.investigator import InvestigationResult, Investigator
from alert2attack.agent.llm import ChatResponse, ScriptedChat, ToolCallRequest
from alert2attack.agent.replay import ReplayChat
from alert2attack.agent.verdict_summary import reconcile_summary, summary_agrees
from alert2attack.domain.casefile import CaseFile, NextAction, Verdict
from alert2attack.domain.events import Event, EventKind
from alert2attack.domain.scenario import SCENARIOS_ROOT, Scenario, iter_scenarios, load_scenario

EMPIRE_CASES = {
    # The reviewer's case: a 5,008-character stager on whoami's parent PowerShell.
    "otrf_empire_mimikatz_logonpasswords": "ev-0006",
    "otrf_empire_schtasks_creation_execution_elevated_user": "ev-0010",
}
NTDS = "otrf_cmd_dumping_ntds_dit_file_ntdsutil"
NTDS_TRIGGER = "ev-0007"
BAM_WRITE = "ev-0049"


def _write(payload: dict[str, Any]) -> list[ChatResponse]:
    raw = json.dumps(payload)
    return [ChatResponse(content=raw)] * 4


def _run(scenario: str | Scenario, responses: list[ChatResponse]) -> InvestigationResult:
    return Investigator(
        llm=ScriptedChat(responses), budget=Budget(max_tool_calls=12, max_llm_calls=12), max_repairs=1
    ).run_scenario(load_scenario(SCENARIOS_ROOT / scenario) if isinstance(scenario, str) else scenario)


# -- 1. encoded PowerShell ------------------------------------------------------


@pytest.mark.parametrize(("scenario_id", "trigger"), sorted(EMPIRE_CASES.items()))
def test_empire_stager_is_decoded_and_called_malicious(scenario_id: str, trigger: str) -> None:
    """The writer repeats the review's run: suspicious, 'could not be decoded'."""
    responses = [
        ChatResponse(content="plan: read the alert, decode the parent command line"),
        ChatResponse(
            tool_calls=(ToolCallRequest(id="s1", name="search_events", arguments={"kind": "process_create"}),)
        ),
        ChatResponse(content="ready to write"),
        *_write(
            {
                "verdict": "suspicious",
                "confidence": "medium",
                "summary": (
                    "PowerShell launched an encoded command. "
                    "The encoded payload could not be decoded because of padding errors."
                ),
                "timeline": [{"ts": "2020-01-01T00:00:00Z", "text": "encoded parent", "evidence": [trigger]}],
                "techniques": [],
                "scope": {"involved_pids": [], "persistence": [], "beyond_process": False},
                "next_actions": [
                    {"action": "collect_script", "rationale": {"text": "investigate further", "evidence": [trigger]}}
                ],
                "open_questions": [],
            }
        ),
    ]
    result = _run(scenario_id, responses)
    cf = result.case_file
    decoded_id = f"dec-{trigger}"

    assert cf.verdict is Verdict.MALICIOUS
    assert result.verification is not None and result.verification.passed
    summary = cf.summary.lower()
    for indicator in ("script-block logging", "amsi", "/admin/get.php", "empire default user agent"):
        assert indicator in summary, (indicator, cf.summary)
    assert "padding" not in summary and "could not be decoded" not in summary
    assert any(decoded_id in entry.evidence for entry in cf.timeline)
    assert summary_agrees(cf, decoded=True)

    # Contain before scope; the decoded payload rides on the script-collection step.
    order = [a.action for a in cf.next_actions]
    assert order[0] is NextAction.ISOLATE_HOST
    collect = next(a for a in cf.next_actions if a.action is NextAction.COLLECT_SCRIPT)
    assert decoded_id in collect.rationale.evidence
    assert collect.rationale.text.startswith("Scope: ")
    assert "WORKSTATION5.theshire.local" in collect.rationale.text


# -- 2. BAM is bookkeeping, not persistence --------------------------------------


def _ntds_with_a_bam_write() -> Scenario:
    """The recording holds this write; the published window, 48 events around the alert, does not."""
    scenario = load_scenario(SCENARIOS_ROOT / NTDS)
    bam = Event(
        event_id=BAM_WRITE,
        kind=EventKind.REGISTRY_SET,
        ts=scenario.window.end,
        host=scenario.alert.host,
        image="C:\\Windows\\system32\\svchost.exe",
        target_path="HKLM\\System\\CurrentControlSet\\Services\\bam\\State\\UserSettings\\S-1-5-21\\conhost.exe",
        details="Binary Data",
    )
    return scenario.model_copy(update={"events": [*scenario.events, bam]})


def _ntds_writer(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "verdict": "suspicious",
        "confidence": "low",
        "summary": "cmd.exe ran on DC01 and wrote a service registry key. The activity is ambiguous.",
        "timeline": [
            {"ts": "2023-07-19T16:02:23.992Z", "text": "cmd.exe started", "evidence": [NTDS_TRIGGER]},
            {"ts": "2023-07-19T16:02:24.101Z", "text": "registry write under Services", "evidence": [BAM_WRITE]},
        ],
        "techniques": [{"technique_id": "T1543.003", "evidence": [BAM_WRITE], "note": "service key"}],
        "scope": {
            "involved_pids": [],
            "persistence": [{"text": "Service registry key written", "evidence": [BAM_WRITE]}],
            "beyond_process": False,
        },
        "next_actions": [{"action": "escalate", "rationale": {"text": "review", "evidence": [NTDS_TRIGGER]}}],
        "open_questions": [],
    }
    base.update(overrides)
    return base


def _ntds_responses(payload: dict[str, Any], *extra_tools: ToolCallRequest) -> list[ChatResponse]:
    tools = (
        ToolCallRequest(id="s1", name="search_events", arguments={"kind": "registry_set", "limit": 50}),
        *extra_tools,
    )
    return [
        ChatResponse(content="plan"),
        ChatResponse(tool_calls=tools),
        ChatResponse(content="ready to write"),
        *_write(payload),
    ]


def test_bam_write_is_not_persistence_and_does_not_lift_the_verdict() -> None:
    result = _run(_ntds_with_a_bam_write(), _ntds_responses(_ntds_writer()))
    cf = result.case_file
    assert cf.scope.persistence == []
    assert all(t.technique_id != "T1543.003" for t in cf.techniques)
    assert cf.verdict is Verdict.SUSPICIOUS
    assert summary_agrees(cf)
    assert any("bookkeeping_registry" in n for n in result.trace.notes)


def test_credential_dumping_still_drives_the_verdict_on_its_own() -> None:
    payload = _ntds_writer(
        techniques=[
            {"technique_id": "T1543.003", "evidence": [BAM_WRITE], "note": "service key"},
            {"technique_id": "T1003.003", "evidence": [NTDS_TRIGGER, "attack-T1003.003"], "note": "NTDS"},
        ]
    )
    lookup = ToolCallRequest(id="a1", name="lookup_attack_technique", arguments={"technique_id": "T1003.003"})
    cf = _run(_ntds_with_a_bam_write(), _ntds_responses(payload, lookup)).case_file
    assert cf.verdict is Verdict.MALICIOUS
    assert [t.technique_id for t in cf.techniques] == ["T1003.003"]
    assert "credential-access (T1003.003)" in cf.summary
    assert "ambiguous" not in cf.summary.lower()
    assert summary_agrees(cf)


# -- 3. summary and verdict agree -----------------------------------------------


@pytest.mark.parametrize("verdict", list(Verdict))
@pytest.mark.parametrize(
    "sentence",
    [
        "The activity is ambiguous.",
        "This is malicious.",
        "Most likely a benign admin task.",
        "There is not enough evidence to decide.",
    ],
)
def test_reconciled_summary_never_contradicts_its_verdict(verdict: Verdict, sentence: str) -> None:
    cf = CaseFile(verdict=verdict, confidence="low", summary=f"cmd.exe started. {sentence}")
    out = reconcile_summary(cf, [])
    assert summary_agrees(out), (verdict, out.summary)
    assert out.verdict is verdict


def test_every_scenario_ends_with_a_summary_that_matches_its_verdict() -> None:
    """The full pipeline, every committed scenario: levers fire, the summary must follow."""
    for scenario in iter_scenarios(SCENARIOS_ROOT):
        chat = ReplayChat(delay_s=0)
        result = Investigator(llm=chat, budget=Budget(max_tool_calls=8, max_llm_calls=12)).run_scenario(scenario)
        cf = result.case_file
        assert summary_agrees(cf), (scenario.scenario_id, cf.verdict, cf.summary)


# -- 4. actions never hash-block a Windows binary ------------------------------


@pytest.mark.parametrize(
    ("image", "blocked"),
    [
        (r"C:\Windows\System32\cmd.exe", False),
        (r"C:\windows\system32\whoami.exe", False),
        (r"C:\Windows\SysWOW64\mshta.exe", False),
        (r"C:\Users\pgustavo\AppData\Local\Temp\loader.exe", True),
    ],
)
def test_block_hash_never_targets_a_windows_binary(image: str, blocked: bool) -> None:
    from datetime import UTC, datetime

    from alert2attack.agent.actions import rewrite_actions
    from alert2attack.domain.alert import Alert
    from alert2attack.domain.casefile import ActionRecommendation, Claim
    from alert2attack.domain.events import Event, EventKind

    event = Event(
        event_id="ev-0001",
        kind=EventKind.PROCESS_CREATE,
        ts=datetime(2026, 1, 1, tzinfo=UTC),
        host="WS1",
        user=r"CORP\alice",
        pid=42,
        image=image,
        sha256="ab" * 32,
    )
    alert = Alert(
        alert_id="a",
        host="WS1",
        fired_at=event.ts,
        rule_id="r",
        rule_title="t",
        severity="high",
        trigger_event_id="ev-0001",
    )
    cf = CaseFile(
        verdict=Verdict.MALICIOUS,
        confidence="high",
        summary="Test.",
        next_actions=[
            ActionRecommendation(
                action=NextAction.BLOCK_HASH, rationale=Claim(text="block it", evidence=["ev-0001"])
            )
        ],
    )
    out = rewrite_actions(cf, alert, {"ev-0001": event}, [])
    text = next(a for a in out.next_actions if a.action is NextAction.BLOCK_HASH).rationale.text
    assert ("across the fleet" in text) is blocked, text
    if not blocked:
        assert "Do not block the hash" in text and "WS1" in text
