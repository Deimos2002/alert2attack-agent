import { Panel } from "../components/ui";
import type { Phase } from "../lib/api";
import type { TraceState } from "../lib/useInvestigationStream";

const RAIL: { phase: Phase; label: string; hint: string }[] = [
  { phase: "plan", label: "Plan", hint: "Sketch hypotheses and first questions" },
  { phase: "investigate", label: "Investigate", hint: "Fetch telemetry through tools only" },
  { phase: "ground", label: "Ground", hint: "Search ATT&CK with the fetched evidence" },
  { phase: "write", label: "Write", hint: "Fill the case file from the evidence ledger" },
  { phase: "verify", label: "Verify", hint: "Check every citation, no model involved" },
  { phase: "repair", label: "Repair", hint: "Fix or strip claims that failed" },
  { phase: "levers", label: "Safety rules", hint: "Deterministic checks on the verdict" },
];

const STATUS_LABEL: Record<TraceState["status"], string> = {
  idle: "Idle",
  connecting: "Connecting",
  streaming: "Running",
  done: "Finished",
  error: "Failed",
};

function StepRail({ trace }: { trace: TraceState }) {
  return (
    <ol className="grid grid-cols-2 gap-x-1.5 gap-y-3 sm:grid-cols-7">
      {RAIL.map(({ phase, label, hint }) => {
        const active = trace.phase === phase && trace.status === "streaming";
        const seen = trace.phasesSeen.includes(phase);
        return (
          <li key={phase} title={hint} aria-current={active ? "step" : undefined}>
            <div className="h-[3px] overflow-hidden bg-raised">
              {active ? (
                <div className="sweep h-full w-2/5 bg-accent" />
              ) : (
                <div className={`h-full origin-left bg-accent transition-transform duration-500 ease-out ${seen ? "" : "scale-x-0"}`} />
              )}
            </div>
            <div className={`mt-2 text-sm transition-colors duration-300 ${active || seen ? "text-accent" : "text-dim"}`}>{label}</div>
          </li>
        );
      })}
    </ol>
  );
}

/**
 * The deterministic post-write controls.
 *
 * A lever that declined to fire is shown, not hidden. On a benign LSASS alert
 * the interesting fact is that the ceiling looked at it and acted — and on a
 * real attack, that it looked and let it through.
 */
function Levers({ trace }: { trace: TraceState }) {
  if (trace.levers.length === 0) return null;
  return (
    <div className="mt-4 flex flex-wrap items-baseline gap-x-6 gap-y-1.5">
      <div className="label">Safety rules applied</div>
      <ul className="contents">
        {trace.levers.map((lever, i) => (
          <li key={`${lever.lever_id}-${i}`} className="rise flex items-baseline gap-2 text-xs">
            <span className="mono text-accent">{lever.lever_id}</span>
            <span className={lever.fired ? "text-suspicious" : "text-dim"}>
              {lever.fired ? (lever.effect ?? "changed the verdict") : "checked, no change"}
            </span>
          </li>
        ))}
      </ul>
    </div>
  );
}

const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? "" : "s"}`;

export function TraceView({ trace }: { trace: TraceState }) {
  const llmMs = trace.llmCalls.reduce((sum, c) => sum + c.duration_ms, 0);
  const uniqueEvidence = new Set(trace.ledger.map((l) => l.evidence_id)).size;

  return (
    <Panel className="rise px-5 py-4">
      <div className="mb-4 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h2 className="text-[15px] font-semibold">
          Live run{" "}
          <span
            className={`font-sans text-[13px] font-normal ${trace.status === "error" ? "text-malicious" : "text-dim"}`}
            aria-live="polite"
          >
            {STATUS_LABEL[trace.status]}
          </span>
        </h2>
        <p className="mono text-xs text-dim">
          {count(trace.toolCalls.length, "tool call")}, {count(trace.llmCalls.length, "model call")},{" "}
          {count(uniqueEvidence, "record")} fetched, {(llmMs / 1000).toFixed(1)} s of model time
        </p>
      </div>

      <StepRail trace={trace} />

      <Levers trace={trace} />

      {trace.verification ? (
        <p className={`rise mt-4 text-sm ${trace.verification.status === "degraded" ? "text-suspicious" : "text-benign"}`}>
          Citations {trace.verification.status}
          {trace.verification.stripped_claims > 0 ? `, ${count(trace.verification.stripped_claims, "claim")} removed` : ""}
          {trace.verification.repairs_used > 0 ? `, ${count(trace.verification.repairs_used, "repair turn")}` : ""}
        </p>
      ) : null}

      {trace.error ? (
        <div role="alert" className="mt-4 rounded-md bg-malicious/10 px-4 py-3 text-sm text-malicious">
          {trace.error}
        </div>
      ) : null}

      {trace.toolCalls.length > 0 ? (
        <details className="mt-4">
          <summary className="w-fit cursor-pointer text-[13px] text-dim transition-colors hover:text-accent">Tool calls</summary>
          <ol className="mt-2 max-h-72 overflow-y-auto">
            {trace.toolCalls.map((call) => (
              <li key={call.seq} className="rise flex items-baseline gap-3 py-1 text-xs">
                <span className="mono w-5 shrink-0 text-right text-dim">{call.call_seq}</span>
                <span className="mono shrink-0 text-accent">{call.tool}</span>
                <span className="mono min-w-0 flex-1 truncate text-dim" title={call.args_digest}>
                  {call.args_digest}
                </span>
                {call.ok ? (
                  <span className="mono shrink-0 text-dim">{count(call.evidence_ids.length, "record")}</span>
                ) : (
                  // A failed tool is data the agent handled, not a crash.
                  <span className="shrink-0 text-suspicious" title={call.error ?? ""}>
                    no result
                  </span>
                )}
              </li>
            ))}
          </ol>
        </details>
      ) : null}
    </Panel>
  );
}
