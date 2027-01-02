"""LangGraph investigation graph: plan → investigate (ReAct tool loop) → write.

Architectural rules (design §5.5):
- plan proposes hypotheses (optional ablation: skip_plan).
- investigate is a *continuing* tool-calling conversation: assistant tool_calls +
  role=tool results stay in the message thread (required for 7B tool use).
- stop on no tool calls, optional tool/LLM/time caps (default unbounded), or a turn cap (0 = none).
- write sees only the ledger digest + compact tool summaries — never invents ids.
- Side-effect handles (store/ledger/budget) live on the runner; graph state is the
  serializable conversation + outputs.
"""

from __future__ import annotations

import json
from time import perf_counter
from typing import Any, Literal, TypedDict, cast

from langgraph.graph import END, START, StateGraph

from alert2attack.agent.actions import rewrite_actions
from alert2attack.agent.bookkeeping import drop_bookkeeping_persistence
from alert2attack.agent.budget import Budget
from alert2attack.agent.decoded_payload import apply_decoded_payload, decoded_in_ledger
from alert2attack.agent.jsonutil import parse_case_file
from alert2attack.agent.llm import ChatMessage, ChatModel, ChatResponse, ToolCallRequest
from alert2attack.agent.lsass_fp import apply_lsass_fp_ceiling, close_as_benign, is_lsass_fp_window, only_queried
from alert2attack.agent.next_steps import next_steps
from alert2attack.agent.progress import ProgressEmitter
from alert2attack.agent.prompts import (
    CASEFILE_JSON_SCHEMA_HINT,
    INVESTIGATE_SYSTEM,
    PLAN_SYSTEM,
    REPAIR_SYSTEM,
    WRITE_SYSTEM,
    analyst_guidance,
    investigate_user,
    plan_user,
    repair_user,
    write_user,
)
from alert2attack.agent.scope import known_pids_from_store
from alert2attack.agent.technique_candidates import technique_candidates_from_ledger
from alert2attack.agent.technique_grounding import GROUND_K, grounding_query, propose_techniques
from alert2attack.agent.thin_window import apply_thin_window_ceiling
from alert2attack.agent.trace import Trace, llm_call_record
from alert2attack.agent.verdict_floor import UNSURE_REASON, apply_verdict_floor, floor_reason, reopen_unsure
from alert2attack.agent.verdict_summary import VERDICT_LABEL, reconcile_summary
from alert2attack.agent.window_read import (
    WINDOW_SYSTEM,
    answer_schema,
    event_lines,
    event_sentence,
    expand,
    facts_only,
    shown_techniques,
    window_user,
)
from alert2attack.domain.casefile import (
    ActionRecommendation,
    CaseFile,
    Claim,
    NextAction,
    Scope,
    TimelineEntry,
    Verdict,
    clip_summary_sentences,
)
from alert2attack.domain.events import Event
from alert2attack.domain.evidence import technique_evidence_id
from alert2attack.domain.scope import hydrate_involved_pids
from alert2attack.retrieval.retriever import Retriever
from alert2attack.tools.context import ToolContext, ToolResult
from alert2attack.tools.registry import ToolRegistry
from alert2attack.tools.telemetry import MAX_PAGE
from alert2attack.verify import VerificationReport, degrade_casefile, verify
from alert2attack.verify.models import VerificationError, VerificationStatus

# Keep each investigate model turn small for 7B reliability.
_MAX_TOOL_CALLS_PER_TURN = 3
# 0 = no turn cap, matching Investigator. Budgets and the recursion limit stop the loop.
_DEFAULT_MAX_INVESTIGATE_TURNS = 0
_MAX_REPAIRS = 2
_TOOL_RESULT_CHARS = 1800
_DIGEST_PARTS_FOR_WRITE = 12


class GraphState(TypedDict, total=False):
    plan: str
    investigate_messages: list[ChatMessage]
    last_tool_summary: str
    tool_digest_parts: list[str]
    case_file: CaseFile | None
    pre_repair_case_file: CaseFile | None
    done_investigating: bool
    investigate_turns: int
    alert_preview: dict[str, Any]
    rule: dict[str, Any] | None
    window_events: str
    verification: VerificationReport | None
    repairs_used: int
    pre_repair_errors: list[dict[str, str]]
    verify_done: bool


def _summarize_tool(name: str, result: ToolResult, *, limit: int = _TOOL_RESULT_CHARS) -> str:
    if not result.ok:
        return f"{name}: ERROR {result.error}"
    payload = json.dumps(result.data, default=str)
    if len(payload) > limit:
        payload = payload[:limit] + "…(truncated)"
    return f"{name}: ok evidence={result.evidence_ids} truncated={result.truncated}\n{payload}"


def _degraded_casefile(reason: str, ledger_ids: list[str]) -> CaseFile:
    # An empty ledger means no action: every Claim has to cite something, and a
    # placeholder id would be exactly the fabricated citation this repo exists to
    # prevent. The reason still reaches the reader through open_questions.
    actions = (
        [
            ActionRecommendation(
                action=NextAction.ESCALATE,
                rationale=Claim(text=reason, evidence=[ledger_ids[0]]),
            )
        ]
        if ledger_ids
        else []
    )
    return CaseFile(
        verdict=Verdict.NOT_ENOUGH_EVIDENCE,
        confidence="low",
        summary="Investigation could not produce a reliable case file from available tool results.",
        timeline=[],
        techniques=[],
        scope=Scope(),
        next_actions=actions,
        open_questions=[reason, "Re-run with a stronger model or collect more telemetry."],
    )


def _tool_fingerprint(tc: ToolCallRequest) -> tuple[str, str]:
    return tc.name, json.dumps(tc.arguments, sort_keys=True, default=str)


class InvestigationGraph:
    def __init__(
        self,
        *,
        llm: ChatModel,
        registry: ToolRegistry,
        ctx: ToolContext,
        budget: Budget,
        trace: Trace,
        skip_plan: bool = False,
        max_investigate_turns: int = _DEFAULT_MAX_INVESTIGATE_TURNS,
        max_tools_per_turn: int = _MAX_TOOL_CALLS_PER_TURN,
        max_repairs: int = _MAX_REPAIRS,
        progress: ProgressEmitter | None = None,
        retriever: Retriever | None = None,
        guidance: str | None = None,
        read_window: bool = False,
    ) -> None:
        self.llm = llm
        self.read_window = read_window
        self.whole_window = False  # set once the first page turns out to be the whole case
        # Only the API's guided re-run sets this; eval never does, so measured runs are unchanged.
        self.guidance = (guidance or "").strip() or None
        # None keeps the graph the frozen OTRF rows were measured on: no ground step.
        self.retriever = retriever
        self.registry = registry
        self.ctx = ctx
        self.budget = budget
        self.trace = trace
        # Defaults to a NullSink emitter: no caller outside the API observes this.
        self.progress = progress or ProgressEmitter()
        self.skip_plan = skip_plan
        self.max_investigate_turns = max_investigate_turns
        self.max_tools_per_turn = max_tools_per_turn
        self.max_repairs = max_repairs
        self._tools = registry.openai_schemas()
        self._recent_tool_fps: list[tuple[str, str]] = []

    def _llm(
        self,
        role: str,
        messages: list[ChatMessage],
        *,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str | dict[str, Any] | None = None,
        json_object: bool | dict[str, Any] = False,
    ) -> ChatResponse:
        if not self.budget.consume_llm():
            self.trace.add_note(f"{role}: llm budget exhausted")
            return ChatResponse(content="BUDGET_EXHAUSTED")
        started = perf_counter()
        resp = self.llm.complete(messages, tools=tools, tool_choice=tool_choice, json_object=json_object)
        record = llm_call_record(
            seq=len(self.trace.llm_calls) + 1,
            role=role,
            model=self.llm.model_name,
            messages=messages,
            response=resp,
            duration_ms=(perf_counter() - started) * 1000.0,
        )
        self.trace.add_llm(record)
        self.progress.llm_call(record)
        return resp

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> ToolResult | None:
        if not self.budget.consume_tool():
            self.trace.add_note(f"tool budget exhausted before {name}")
            return None
        result = self.registry.call(self.ctx, name, arguments)
        # registry.call just appended this run's record to the ledger; emitting
        # from there keeps the stream and the trace built from one source.
        if self.ctx.ledger.calls:
            self.progress.tool_call(self.ctx.ledger.calls[-1])
        return result

    def bootstrap_alert(self) -> tuple[dict[str, Any], str]:
        """Always start from get_alert so the ledger has the trigger evidence id."""
        result = self._call_tool("get_alert", {})
        if result is None:
            return {"error": "tool budget exhausted before get_alert"}, "get_alert: skipped (budget)"
        preview = result.data if result.ok and isinstance(result.data, dict) else {"error": result.error}
        return preview, _summarize_tool("get_alert", result)

    def _read_window(self, preview: dict[str, Any], digest: str) -> GraphState:
        """Fetch the rule and the first page of events. If that is the whole window, no search is left to do."""
        self.progress.phase("investigate")
        alert = self.ctx.store.get_alert(self.ctx.case_id)
        rule = self._call_tool("lookup_sigma_rule", {"rule_id": alert.rule_id})
        for technique_id in self._techniques():
            self._call_tool("lookup_attack_technique", {"technique_id": technique_id})
        page = self._call_tool("search_events", {"limit": MAX_PAGE})
        events = event_lines(page.data["events"]) if page is not None and page.ok else ""
        self.whole_window = whole = page is not None and page.ok and not page.truncated
        self.trace.add_note(f"read_window: {'whole window' if whole else 'first page'} in one read")
        return {
            "plan": "Page through the remaining events with search_events, then write."
            + (analyst_guidance(self.guidance) if self.guidance else ""),
            "alert_preview": preview,
            "rule": rule.data if rule is not None and rule.ok else None,
            "window_events": events,
            "last_tool_summary": f"{digest}\n\nFirst {MAX_PAGE} events:\n{events}",
            "tool_digest_parts": [],
            "investigate_messages": [],
            "investigate_turns": 0,
            "done_investigating": whole,
            "case_file": None,
        }

    def plan_node(self, state: GraphState) -> GraphState:
        self.progress.phase("plan")
        preview, digest = self.bootstrap_alert()
        if self.read_window:
            return self._read_window(preview, digest)
        if self.skip_plan:
            plan = (
                "1. Review the alert trigger and rule\n"
                "2. Expand the process tree for the trigger pid\n"
                "3. Search related events; look up Sigma/ATT&CK as needed\n"
                "4. Write the case file when evidence is sufficient"
            )
            self.trace.add_note("plan: skipped (skip_plan=True)")
        else:
            messages = [
                ChatMessage(role="system", content=PLAN_SYSTEM),
                ChatMessage(role="user", content=plan_user(preview)),
            ]
            resp = self._llm("plan", messages)
            plan = (resp.content or "").strip() or (
                "1. Review alert\n2. Inspect process tree\n3. Search related events"
            )
        if self.guidance:
            # Riding on the plan carries the hint into the investigate and write prompts.
            plan += analyst_guidance(self.guidance)
            self.trace.add_note("plan: analyst guidance applied")
        return {
            "plan": plan,
            "alert_preview": preview,
            "last_tool_summary": digest,
            "tool_digest_parts": [digest],
            "investigate_messages": [],
            "investigate_turns": 0,
            "done_investigating": False,
            "case_file": None,
        }

    def _seed_investigate_messages(self, state: GraphState) -> list[ChatMessage]:
        existing = list(state.get("investigate_messages") or [])
        if existing:
            return existing
        return [
            ChatMessage(role="system", content=INVESTIGATE_SYSTEM),
            ChatMessage(
                role="user",
                content=investigate_user(
                    plan=state.get("plan", ""),
                    ledger_digest=sorted(self.ctx.ledger.ids()),
                    last_tool_summary=state.get("last_tool_summary", ""),
                    remaining_tools=self.budget.remaining_tools(),
                ),
            ),
        ]

    def _should_stop_investigate(self, state: GraphState) -> bool:
        remaining_tools = self.budget.remaining_tools()
        if remaining_tools is not None and remaining_tools <= 0:
            self.budget.tool_exhausted = True
            return True
        if self.budget.check_timeout():
            return True
        if self.budget.should_reserve_for_write():
            return True
        remaining_llm = self.budget.remaining_llm()
        if remaining_llm is not None and remaining_llm <= 0:
            self.budget.llm_exhausted = True
            return True
        turns = int(state.get("investigate_turns") or 0)
        return self.max_investigate_turns > 0 and turns >= self.max_investigate_turns

    def investigate_node(self, state: GraphState) -> GraphState:
        self.progress.phase("investigate")
        if self._should_stop_investigate(state):
            if self.budget.should_reserve_for_write() and not self.budget.timed_out:
                self.trace.add_note("investigate: stop (reserve write budget/time)")
            else:
                self.trace.add_note("investigate: stop (budget/timeout/max turns)")
            return {"done_investigating": True}

        messages = self._seed_investigate_messages(state)
        resp = self._llm("investigate", messages, tools=self._tools, tool_choice="auto")

        turns = int(state.get("investigate_turns") or 0) + 1
        if resp.content == "BUDGET_EXHAUSTED" or not resp.tool_calls:
            return {
                "done_investigating": True,
                "investigate_messages": messages
                + [ChatMessage(role="assistant", content=resp.content or "ready to write")],
                "investigate_turns": turns,
            }

        # Deduplicate identical tool calls within the turn; cap fan-out for 7B.
        selected: list[ToolCallRequest] = []
        seen_this_turn: set[tuple[str, str]] = set()
        for tc in resp.tool_calls:
            fp = _tool_fingerprint(tc)
            if fp in seen_this_turn or fp in self._recent_tool_fps[-6:]:
                self.trace.add_note(f"investigate: skip duplicate tool {tc.name}")
                continue
            seen_this_turn.add(fp)
            selected.append(tc)
            if len(selected) >= self.max_tools_per_turn:
                break

        if not selected:
            # Model only repeated prior calls — stop rather than spin.
            self.trace.add_note("investigate: only duplicate tool calls; ending loop")
            return {
                "done_investigating": True,
                "investigate_messages": messages
                + [ChatMessage(role="assistant", content=resp.content, tool_calls=resp.tool_calls)],
                "investigate_turns": turns,
            }

        assistant = ChatMessage(role="assistant", content=resp.content, tool_calls=tuple(selected))
        new_messages = messages + [assistant]
        parts = list(state.get("tool_digest_parts", []))
        last = state.get("last_tool_summary", "")
        executed = 0

        for tc in selected:
            result = self._call_tool(tc.name, tc.arguments)
            if result is None:
                break
            summary = _summarize_tool(tc.name, result)
            parts.append(summary)
            last = summary
            executed += 1
            self._recent_tool_fps.append(_tool_fingerprint(tc))
            new_messages.append(
                ChatMessage(
                    role="tool",
                    content=summary,
                    tool_call_id=tc.id,
                    name=tc.name,
                )
            )

        done = executed == 0 or self._should_stop_investigate({**state, "investigate_turns": turns})
        if done and self.budget.should_reserve_for_write() and not self.budget.timed_out:
            self.trace.add_note("investigate: stop (reserve write budget/time)")
        return {
            "done_investigating": done,
            "last_tool_summary": last,
            "tool_digest_parts": parts,
            "investigate_messages": new_messages,
            "investigate_turns": turns,
        }

    def ground_node(self, state: GraphState) -> GraphState:
        """Look up the techniques a search over the fetched evidence proposes.

        The lookups go through the tool registry, so each one lands in the ledger,
        the trace and the progress stream like a call the model made itself.
        """
        if self.retriever is None or self.read_window:  # there, the process chain names the techniques
            return {}
        self.progress.phase("ground")
        ledger = self.ctx.ledger.ids()
        alert = self.ctx.store.get_alert(self.ctx.case_id)
        fetched = [e for e in self._boxed_events() if e.event_id in ledger]
        query = grounding_query(alert.rule_title, self.ctx.knowledge.rule(alert.rule_id), fetched)
        found: list[str] = []
        for technique_id in propose_techniques(self.retriever, self.ctx.knowledge, query, k=GROUND_K):
            if technique_evidence_id(technique_id) in ledger:
                continue
            result = self._call_tool("lookup_attack_technique", {"technique_id": technique_id})
            if result is None:
                break
            if result.ok and isinstance(result.data, dict):
                tactics = ", ".join(result.data.get("tactics") or [])
                found.append(f"{technique_id} {result.data.get('name', '')} ({tactics})")
        self.trace.add_note(f"ground: proposed {len(found)} technique(s)")
        if not found:
            return {}
        summary = (
            "ground: ATT&CK techniques matched by search over the fetched evidence "
            "(candidates, not findings): " + "; ".join(found)
        )
        return {"tool_digest_parts": [*state.get("tool_digest_parts", []), summary]}

    def _known_pids(self) -> list[int]:
        return known_pids_from_store(self.ctx.store, self.ctx.case_id, self.ctx.ledger.ids())

    def _hydrate_involved_pids(self, case_file: CaseFile) -> CaseFile:
        return hydrate_involved_pids(case_file, self._known_pids())

    def _without_known_pids(self, case_file: CaseFile) -> CaseFile:
        """Leave the verifier only the pids no evidence shows. The known ones are added back after the check:
        a parent seen without its process_create would fail it, and no repair can fix that."""
        known = set(self._known_pids())
        pids = [p for p in case_file.scope.involved_pids if p not in known]
        return case_file.model_copy(update={"scope": case_file.scope.model_copy(update={"involved_pids": pids})})

    def _boxed_events(self) -> list[Event]:
        return self.ctx.store.query_events(self.ctx.case_id, limit=1000)

    def _lever(self, lever_id: str, before: CaseFile, after: CaseFile) -> CaseFile:
        """Record one deterministic post-write control, fired or not.

        The trace only ever noted a lever that changed the verdict. The stream
        reports both outcomes, because "the LSASS ceiling looked at this and
        declined" is exactly what a reader wants to see on a benign case.
        """
        fired = after.verdict is not before.verdict
        if fired:
            self.trace.add_note(f"{lever_id}: {before.verdict.value} → {after.verdict.value}")
        self.progress.lever(
            lever_id,
            fired=fired,
            effect=f"{before.verdict.value} → {after.verdict.value}" if fired else None,
        )
        return after

    def _apply_levers(self, case_file: CaseFile) -> CaseFile:
        """The deterministic controls after verification, in order.

        Bookkeeping filter, then levers 1, 5 and 6 (verdict floor, thin-window
        abstain, LSASS FP ceiling), then the decoded-payload lift, which has the
        last word on the verdict. The summary is reconciled with the final
        verdict and the actions are rewritten from evidence on every path.
        """
        self.progress.phase("levers")
        events = self._boxed_events()
        written = case_file.verdict
        filtered, dropped = drop_bookkeeping_persistence(case_file, events, self.ctx.knowledge)
        if dropped:
            self.trace.add_note(f"bookkeeping_registry: dropped {dropped} persistence item(s)")
        self.progress.lever(
            "bookkeeping_registry",
            fired=bool(dropped),
            effect=f"dropped {dropped} persistence item(s) resting on BAM/UserAssist writes" if dropped else None,
        )
        reasons: list[str] = []
        # The floor corrects a writer that saw a few events of the case. One that read them all keeps its verdict.
        read_all = self.whole_window
        raised = filtered if read_all else apply_verdict_floor(filtered, self.ctx.knowledge)
        floored = self._lever("verdict_floor", filtered, reopen_unsure(raised))
        if floored.verdict is not filtered.verdict:
            unsure = floored.verdict is Verdict.SUSPICIOUS
            reasons.append(UNSURE_REASON if unsure else floor_reason(floored, self.ctx.knowledge))
        capped = self._lever(
            "thin_window", floored, apply_thin_window_ceiling(
                floored, events, trigger=self._trigger() if read_all else None
            )
        )
        if capped.verdict is not floored.verdict:
            reasons = ["only the start of the process was recorded, so there is no way to see what it did next"]
        alert = self.ctx.store.get_alert(self.ctx.case_id)
        lsass = apply_lsass_fp_ceiling(capped, events, alert)
        if self.read_window and not only_queried(self._trigger(), events):
            lsass = capped
        ceiled = self._lever("lsass_fp", capped, lsass)
        if ceiled.verdict is not capped.verdict:
            reasons = ["nothing read the memory of LSASS and no dump tool ran"]
        decoded = decoded_in_ledger(self.ctx.ledger.ids(), self.ctx.store, self.ctx.case_id)
        lifted, decoded_reason = apply_decoded_payload(ceiled, decoded)
        lifted = self._lever("decoded_payload", ceiled, lifted)
        if decoded_reason:
            reasons = [decoded_reason]
        if lifted.verdict is Verdict.LIKELY_BENIGN:
            lifted = close_as_benign(lifted, alert)
        if lifted.verdict is not written:
            self.trace.add_note(f"verdict: written {written.value}, final {VERDICT_LABEL[lifted.verdict]}")
        if self.read_window:
            if reasons:
                reason = f"{'; '.join(reasons)}."
                # Beside a decoded script the recorded trigger says more than the model did, and it cannot be wrong.
                rest = event_sentence(self._trigger()) if decoded_reason else facts_only(lifted.summary)
                parts = [reason[0].upper() + reason[1:], rest]
                if not decoded_reason:
                    parts.reverse()  # a rule that stepped back explains itself after the facts
                summary = clip_summary_sentences(" ".join(p for p in parts if p))
                lifted = lifted.model_copy(update={"summary": summary})
            return next_steps(lifted, alert, events, [d for _, d in decoded], citable=self.ctx.ledger.ids())
        reconciled = reconcile_summary(lifted, reasons, decoded=bool(decoded))
        by_id = {e.event_id: e for e in events}
        return rewrite_actions(reconciled, alert, by_id, [d for _, d in decoded])

    def _parse(self, raw: str, *, drop_bad_items: bool = False) -> CaseFile:
        if not self.read_window:
            return parse_case_file(raw, drop_bad_items=drop_bad_items)
        ledger = self.ctx.ledger.ids()
        techniques = {t: e for t, e in self._techniques().items() if technique_evidence_id(t) in ledger}
        events = self._boxed_events()  # the checks see what the model may not have fetched; it still cannot be cited
        case_file = parse_case_file(
            raw,
            drop_bad_items=drop_bad_items,
            expand=lambda answer: expand(answer, events, self._trigger(), techniques, ledger),
        )
        known = {t.technique_id: self.ctx.knowledge.technique(t.technique_id) for t in case_file.techniques}
        named = [
            t.model_copy(update={"note": f"{t.technique_id} {found.name}"})
            if (found := known[t.technique_id]) and not t.note
            else t
            for t in case_file.techniques
        ]
        return case_file.model_copy(update={"techniques": named})

    def _trigger(self) -> Event:
        trigger = self.ctx.store.get_event(self.ctx.case_id, self._alert_trigger_id())
        assert trigger is not None  # the store refuses a case whose alert names no event
        return trigger

    def _alert_trigger_id(self) -> str:
        return self.ctx.store.get_alert(self.ctx.case_id).trigger_event_id

    def _techniques(self) -> dict[str, str]:
        rule = self.ctx.knowledge.rule(self.ctx.store.get_alert(self.ctx.case_id).rule_id)
        return shown_techniques(self._trigger(), self._boxed_events(), rule.attack_technique_ids if rule else [])

    def _closed_by_rule(self) -> CaseFile | None:
        """An LSASS alert where nothing could read LSASS is benign whatever the model says, so it is not asked."""
        alert = self.ctx.store.get_alert(self.ctx.case_id)
        events = self._boxed_events()
        decoded = decoded_in_ledger(self.ctx.ledger.ids(), self.ctx.store, self.ctx.case_id)
        hidden = any(i.high_severity for _, d in decoded for i in d.indicators)
        if not self.whole_window or hidden or not is_lsass_fp_window(alert, events):
            return None
        trigger = self._trigger()
        if not only_queried(trigger, events):
            return None
        name = (trigger.image or "A program").rsplit("\\", 1)[-1]
        fact = f"{name} opened LSASS, the process that holds passwords, but without the right to read its memory."
        self.trace.add_note("write: closed by the LSASS rule, no model call")
        return CaseFile(
            verdict=Verdict.LIKELY_BENIGN,
            confidence="high",
            summary=f"{fact} No dump tool ran and no other program read it. Windows services do this all the time.",
            timeline=[TimelineEntry(ts=f"{trigger.ts:%Y-%m-%dT%H:%M:%S.%fZ}", text=fact, evidence=[trigger.event_id])],
        )

    def write_node(self, state: GraphState) -> GraphState:
        self.progress.phase("write")
        closed = self._closed_by_rule() if self.read_window else None
        if closed is not None:
            return {"case_file": closed, "pre_repair_case_file": closed, "done_investigating": True}
        ledger = sorted(self.ctx.ledger.ids())
        attack_candidates = technique_candidates_from_ledger(ledger, self.ctx.knowledge)
        digest = "\n\n".join(state.get("tool_digest_parts", [])[-_DIGEST_PARTS_FOR_WRITE:])
        if self.read_window:
            messages = [
                ChatMessage(role="system", content=WINDOW_SYSTEM),
                ChatMessage(
                    role="user",
                    content=window_user(
                        alert=state.get("alert_preview", {}),
                        rule=state.get("rule"),
                        events=state.get("window_events", "") + ("\n\n" + digest if digest else ""),
                        guidance=analyst_guidance(self.guidance) if self.guidance else "",
                    ),
                ),
            ]
        else:
            messages = [
                ChatMessage(role="system", content=WRITE_SYSTEM + "\n\n" + CASEFILE_JSON_SCHEMA_HINT),
                ChatMessage(
                    role="user",
                    content=write_user(
                        plan=state.get("plan", ""),
                        ledger_digest=ledger,
                        tool_digest=digest,
                        attack_technique_candidates=attack_candidates,
                    ),
                ),
            ]
        shape: bool | dict[str, Any] = False
        if self.read_window:
            shape = answer_schema([i for i in ledger if "ev-" in i])
        resp = self._llm("write", messages, json_object=shape)
        attempt_raw = resp.content or ""
        if self.read_window and not attempt_raw.strip():
            self.trace.add_note("write: empty answer, asked again")  # it spent the whole output limit thinking
            attempt_raw = self._llm("write", messages, json_object=shape).content or ""
        case_file: CaseFile | None = None
        first_exc: Exception | None = None
        for attempt in range(2):
            if attempt_raw.strip() in {"", "BUDGET_EXHAUSTED"}:
                if attempt == 0:
                    self.trace.add_note("write: skipped parse (budget exhausted or empty)")
                    case_file = _degraded_casefile("CaseFile write budget exhausted or empty", ledger)
                else:
                    self.trace.add_note(f"write: parse failed once then budget exhausted: {first_exc!r}")
                    case_file = _degraded_casefile(f"CaseFile parse failed: {first_exc}", ledger)
                break
            try:
                case_file = self._parse(attempt_raw, drop_bad_items=attempt == 1)
                break
            except Exception as exc:  # noqa: BLE001
                if attempt == 0:
                    first_exc = exc
                    self.trace.add_note(f"write: sent back, {str(exc)[:200]!r}")
                    retry_messages = messages + [
                        # Twice a long case file: a runaway answer must not fill the context of its own correction.
                        ChatMessage(role="assistant", content=attempt_raw[:10_000]),
                        ChatMessage(
                            role="user",
                            content=(
                                f"Previous output failed validation ({exc}). "
                                + (
                                    "Return only the JSON object described above."
                                    if self.read_window
                                    else "Return ONLY valid CaseFile JSON using ledger ids exclusively."
                                )
                            ),
                        ),
                    ]
                    resp2 = self._llm("write", retry_messages, json_object=shape)
                    attempt_raw = resp2.content or ""
                    continue
                self.trace.add_note(f"write: parse failed twice: {exc!r}")
                case_file = _degraded_casefile(f"CaseFile parse failed: {exc}", ledger)

        return {
            "case_file": case_file,
            "pre_repair_case_file": case_file,
            "done_investigating": True,
            "repairs_used": 0,
            "verify_done": False,
            "verification": None,
            "pre_repair_errors": [],
        }

    def verify_node(self, state: GraphState) -> GraphState:
        self.progress.phase("verify")
        case_file = state.get("case_file")
        if case_file is None:
            self.trace.add_note("verify: missing case_file")
            empty = _degraded_casefile("missing case_file", sorted(self.ctx.ledger.ids()))
            report = verify(empty, self.ctx.ledger, self.ctx.store, self.ctx.case_id, self.ctx.knowledge)
            return {"case_file": empty, "verification": report, "verify_done": True}

        case_file = self._without_known_pids(case_file)
        report = verify(case_file, self.ctx.ledger, self.ctx.store, self.ctx.case_id, self.ctx.knowledge)
        repairs_used = int(state.get("repairs_used") or 0)
        pre_errors = list(state.get("pre_repair_errors") or [])
        if not pre_errors and report.errors:
            pre_errors = [e.model_dump() for e in report.errors]

        if report.passed:
            status: VerificationStatus = "passed" if repairs_used == 0 else "repaired"
            prior = [VerificationError.model_validate(e) for e in pre_errors]
            return {
                "case_file": self._apply_levers(self._hydrate_involved_pids(case_file)),
                "verification": VerificationReport(
                    passed=True,
                    status=status,
                    errors=[],
                    pre_repair_errors=prior,
                    repairs_used=repairs_used,
                    stripped_claims=0,
                ),
                "verify_done": True,
                "pre_repair_errors": pre_errors,
            }

        if repairs_used < self.max_repairs:
            return {
                "verification": report,
                "verify_done": False,
                "pre_repair_errors": pre_errors,
            }

        # Out of repairs → deterministic degrade
        prior = [VerificationError.model_validate(e) for e in pre_errors]
        cleaned, final = degrade_casefile(
            case_file,
            self.ctx.ledger,
            store=self.ctx.store,
            case_id=self.ctx.case_id,
            knowledge=self.ctx.knowledge,
            prior_errors=prior,
            repairs_used=repairs_used,
        )
        self.trace.add_note(f"verify: degraded after {repairs_used} repair(s); stripped={final.stripped_claims}")
        # Restore grounded pids after strip so key_pid_recall sees trigger/ledger pids
        # (verifier/degrade formulas unchanged; they already ran on the hydrated file).
        cleaned = self._hydrate_involved_pids(cleaned)
        cleaned = self._apply_levers(cleaned)
        return {"case_file": cleaned, "verification": final, "verify_done": True, "pre_repair_errors": pre_errors}

    def repair_node(self, state: GraphState) -> GraphState:
        self.progress.phase("repair")
        case_file = state.get("case_file")
        report = state.get("verification")
        if case_file is None or report is None:
            return {"verify_done": True}

        ledger = sorted(self.ctx.ledger.ids())
        errors = [e.model_dump() for e in report.errors]
        messages = [
            ChatMessage(role="system", content=REPAIR_SYSTEM + "\n\n" + CASEFILE_JSON_SCHEMA_HINT),
            ChatMessage(
                role="user",
                content=repair_user(
                    case_file_json=case_file.model_dump_json(),
                    errors=errors,
                    ledger_digest=ledger,
                ),
            ),
        ]
        resp = self._llm("repair", messages, json_object=self.read_window)
        repairs_used = int(state.get("repairs_used") or 0) + 1
        try:
            repaired = parse_case_file(resp.content or "")
        except Exception as exc:  # noqa: BLE001
            self.trace.add_note(f"repair: parse failed ({exc!r}); keeping prior case file")
            repaired = case_file
        return {
            "case_file": repaired,
            "repairs_used": repairs_used,
            "verify_done": False,
        }

    def build(self) -> Any:
        graph = StateGraph(GraphState)
        graph.add_node("plan", self.plan_node)
        graph.add_node("investigate", self.investigate_node)
        graph.add_node("ground", self.ground_node)
        graph.add_node("write", self.write_node)
        graph.add_node("verify", self.verify_node)
        graph.add_node("repair", self.repair_node)
        graph.add_edge(START, "plan")

        def _route_investigate(state: GraphState) -> Literal["investigate", "ground"]:
            if state.get("done_investigating"):
                return "ground"
            return "investigate"

        def _route_verify(state: GraphState) -> Literal["repair", "__end__"]:
            if state.get("verify_done"):
                return "__end__"
            return "repair"

        for node in ("plan", "investigate"):
            graph.add_conditional_edges(
                node, _route_investigate, {"investigate": "investigate", "ground": "ground"}
            )
        graph.add_edge("ground", "write")
        graph.add_edge("write", "verify")
        graph.add_conditional_edges("verify", _route_verify, {"repair": "repair", "__end__": END})
        graph.add_edge("repair", "verify")
        return graph.compile()


def run_graph(graph: Any, *, recursion_limit: int = 40) -> GraphState:
    """Invoke with an explicit recursion ceiling (plan + investigate + write + repair)."""
    final = graph.invoke({}, config={"recursion_limit": recursion_limit})
    return cast(GraphState, final)
