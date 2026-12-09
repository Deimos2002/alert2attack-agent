import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useMemo, useState } from "react";
import { Link as RouterLink, useLocation, useParams, useSearchParams } from "react-router-dom";
import { EmptyState, ErrorBox, EvidenceChips, Section, Skeleton, VERDICT_LABEL, VERDICT_TONE, utc } from "../components/ui";
import { api, type AgentModel, type CaseFile, type InvestigationJob, type TelemetryEvent } from "../lib/api";
import { processGraph, type Link } from "../lib/processGraph";
import { useInvestigationStream } from "../lib/useInvestigationStream";
import { EventTimeline, kindLabel } from "./EventTimeline";
import { EvidencePanel } from "./EvidencePanel";
import { ActionDecision, ClaimDispute, useItemFeedback } from "./ItemFeedback";
import { ProcessGraphView } from "./ProcessGraphView";
import { ReviewForm } from "./ReviewForm";
import { TraceView } from "./TraceView";

// The API's page limit. Shipped windows hold 48 events at most.
const EVENT_LIMIT = 500;
const NO_EVENTS: TelemetryEvent[] = [];

// Which model the Run button asks for. A build sets VITE_AGENT_MODEL; the default
// needs no model at all.
const AGENT_MODEL = (import.meta.env.VITE_AGENT_MODEL ?? "replay") as AgentModel;

const MODEL_NOTE = `${
  AGENT_MODEL === "replay"
    ? "Replay mode: a scripted stand-in for the model, so it runs without a GPU."
    : "Runs on a live model, up to a daily limit. Past the limit, a scripted replay stands in and the case file says so."
} The tools, evidence ledger, citation verifier and safety rules around it are the real ones.`;

/** Every id the case file leans on. */
function citedIds(caseFile: CaseFile): Set<string> {
  return new Set([
    ...caseFile.timeline.flatMap((t) => t.evidence),
    ...caseFile.techniques.flatMap((t) => t.evidence),
    ...caseFile.next_actions.flatMap((a) => a.rationale.evidence),
    ...(caseFile.scope.root_process?.evidence ?? []),
    ...caseFile.scope.persistence.flatMap((p) => p.evidence),
  ]);
}

function actionName(action: string): string {
  const words = action.replace(/_/g, " ");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

function CaseFileView({
  caseFile,
  job,
  selected,
  onOpen,
}: {
  caseFile: CaseFile;
  job: InvestigationJob;
  selected: string;
  onOpen: (id: string) => void;
}) {
  const verification = job.result?.verification;
  const citations = citedIds(caseFile).size;
  const feedback = useItemFeedback(job.id);
  const decided = caseFile.next_actions.filter((_, i) => feedback.latest.has(`next_actions/${i}`)).length;
  const guidance = job.result?.analyst_guidance;
  const chips = (ids: string[]) => <EvidenceChips ids={ids} selected={selected} onOpen={onOpen} />;

  return (
    <div className="rise space-y-12">
      <div>
        <p className="max-w-[66ch] text-[17px] leading-relaxed">{caseFile.summary}</p>
        {verification && verification.status !== "passed" ? (
          <p className="mt-3 text-sm text-suspicious">
            {verification.stripped_claims > 0
              ? `The verifier removed ${verification.stripped_claims} claim${verification.stripped_claims === 1 ? "" : "s"} that had no fetched evidence behind ${verification.stripped_claims === 1 ? "it" : "them"}`
              : `Verification ${verification.status}`}
            {verification.repairs_used > 0
              ? `, after ${verification.repairs_used} repair turn${verification.repairs_used === 1 ? "" : "s"}.`
              : "."}
          </p>
        ) : null}
        <p className="mt-3 text-[13px] text-dim">
          Written by the agent (<span className="mono">{job.model}</span>, {job.created_at.slice(0, 10)}) with {citations}{" "}
          citation{citations === 1 ? "" : "s"}.{" "}
          {verification ? (verification.status === "passed" ? "Every citation was verified." : null) : "Not verified."}
        </p>
        {guidance ? (
          <p className="mt-4 max-w-[66ch] rounded-lg bg-panel px-4 py-3 text-sm">
            Guided re-run. The analyst's hint was given to the agent as guidance, not as evidence: <q>{guidance.text}</q>
          </p>
        ) : null}
      </div>

      {caseFile.next_actions.length > 0 ? (
        <Section title="Recommended actions" aside={`${decided} of ${caseFile.next_actions.length} decided. Nothing here is executed.`}>
          <ul className="space-y-7">
            {caseFile.next_actions.map((a, i) => (
              <li key={i} className="grid gap-x-6 gap-y-2 sm:grid-cols-[10rem_minmax(0,1fr)]">
                <h3 className="font-sans text-[15px] font-medium">{actionName(a.action)}</h3>
                <div>
                  <p className="mb-2 max-w-[60ch] text-[15px] leading-relaxed">{a.rationale.text}</p>
                  {chips(a.rationale.evidence)}
                  <ActionDecision target={`next_actions/${i}`} feedback={feedback} />
                </div>
              </li>
            ))}
          </ul>
        </Section>
      ) : null}

      {caseFile.timeline.length > 0 ? (
        <Section title="What happened, in the agent's words">
          <ol className="space-y-6">
            {caseFile.timeline.map((entry, i) => (
              <li key={i} className="grid gap-x-6 gap-y-1 sm:grid-cols-[10rem_minmax(0,1fr)]">
                <time className="mono pt-0.5 text-[13px] text-dim">
                  {entry.ts.startsWith("1970") ? "No time given" : entry.ts.slice(11, 23).replace("Z", "")}
                </time>
                <div>
                  <p className="mb-2 max-w-[60ch] text-[15px] leading-relaxed">{entry.text}</p>
                  {chips(entry.evidence)}
                  <ClaimDispute target={`timeline/${i}`} feedback={feedback} />
                </div>
              </li>
            ))}
          </ol>
        </Section>
      ) : null}

      {caseFile.techniques.length > 0 ? (
        <Section title="ATT&amp;CK techniques">
          <ul className="space-y-6">
            {caseFile.techniques.map((t, i) => (
              <li key={t.technique_id} className="grid gap-x-6 gap-y-1 sm:grid-cols-[10rem_minmax(0,1fr)]">
                <h3 className="text-[15px] font-medium">{t.technique_id}</h3>
                <div>
                  {t.note ? <p className="mb-2 max-w-[60ch] text-[15px] leading-relaxed">{t.note}</p> : null}
                  {chips(t.evidence)}
                  <ClaimDispute target={`techniques/${i}`} feedback={feedback} />
                </div>
              </li>
            ))}
          </ul>
        </Section>
      ) : null}

      {caseFile.scope.root_process || caseFile.scope.involved_pids.length > 0 || caseFile.scope.persistence.length > 0 ? (
        <Section title="Scope" aside={caseFile.scope.beyond_process ? "Reaches beyond one process" : undefined}>
          <dl className="space-y-5 text-[15px] leading-relaxed">
            {[
              ...(caseFile.scope.root_process ? [{ label: "Root process", ...caseFile.scope.root_process }] : []),
              ...caseFile.scope.persistence.map((p) => ({ label: "Persistence", ...p })),
            ].map((claim, i) => (
              <div key={i} className="grid gap-x-6 gap-y-1 sm:grid-cols-[10rem_minmax(0,1fr)]">
                <dt className="text-dim">{claim.label}</dt>
                <dd>
                  <p className="mb-2 max-w-[60ch]">{claim.text}</p>
                  {chips(claim.evidence)}
                </dd>
              </div>
            ))}
            {caseFile.scope.involved_pids.length > 0 ? (
              <div className="grid gap-x-6 gap-y-1 sm:grid-cols-[10rem_minmax(0,1fr)]">
                <dt className="text-dim">PIDs involved</dt>
                <dd className="mono text-[13px] leading-relaxed">{caseFile.scope.involved_pids.join(", ")}</dd>
              </div>
            ) : null}
          </dl>
        </Section>
      ) : null}

      {caseFile.open_questions.length > 0 ? (
        <Section title="Open questions">
          <ul className="max-w-[66ch] space-y-2 text-[15px] leading-relaxed">
            {caseFile.open_questions.map((q) => (
              <li key={q}>{q}</li>
            ))}
          </ul>
        </Section>
      ) : null}
    </div>
  );
}

function TelemetryTable({
  scenarioId,
  selected,
  onSelect,
}: {
  scenarioId: string;
  selected: string;
  onSelect: (id: string) => void;
}) {
  const [draft, setDraft] = useState("");
  const [q, setQ] = useState("");
  const { data, isPending, error } = useQuery({
    queryKey: ["events", scenarioId, q],
    queryFn: () => api.events(scenarioId, { limit: EVENT_LIMIT, q: q || undefined }),
    placeholderData: keepPreviousData,
  });

  return (
    <section>
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h2 className="text-[15px] font-semibold">Raw telemetry</h2>
          <p className="mt-1 text-[13px] text-dim">
            {data ? `${data.events.length}${data.next_cursor ? "+" : ""} events` : "Loading"} the agent could read,
            whether or not it did
          </p>
        </div>
        <form
          className="flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            setQ(draft.trim());
          }}
        >
          <input
            type="search"
            aria-label="Filter telemetry"
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder="Filter, e.g. powershell"
            className="field w-48"
          />
          <button type="submit" className="btn">
            Filter
          </button>
        </form>
      </div>

      {error ? (
        <ErrorBox error={error} />
      ) : isPending ? (
        <Skeleton rows={4} label="Loading telemetry" />
      ) : data.events.length === 0 ? (
        <EmptyState title="No events match that filter." />
      ) : (
        <div className="max-h-[26rem] overflow-auto rounded-lg bg-panel">
          <table className="w-full min-w-[40rem] text-xs">
            <thead className="sticky top-0 bg-panel">
              <tr className="text-left">
                <th className="label px-4 py-2.5 font-normal">Id</th>
                <th className="label px-3 py-2.5 font-normal">Time</th>
                <th className="label px-3 py-2.5 font-normal">Kind</th>
                <th className="label px-3 py-2.5 font-normal">PID</th>
                <th className="label px-3 py-2.5 font-normal">Detail</th>
              </tr>
            </thead>
            <tbody>
              {data.events.map((e) => (
                <tr
                  key={e.event_id}
                  className={`relative transition-colors duration-200 hover:bg-raised ${e.event_id === selected ? "bg-raised" : ""}`}
                >
                  <td className="px-4 py-1.5 whitespace-nowrap">
                    {/* The button covers its row, so any click on it selects the event. */}
                    <button type="button" className="mono text-accent after:absolute after:inset-0" onClick={() => onSelect(e.event_id)}>
                      {e.event_id}
                    </button>
                  </td>
                  <td className="mono px-3 py-1.5 text-dim">{e.ts.slice(11, 23)}</td>
                  <td className="px-3 py-1.5 whitespace-nowrap text-dim">{kindLabel(e.kind)}</td>
                  <td className="mono px-3 py-1.5 text-dim">{e.pid ?? "none"}</td>
                  <td className="mono max-w-md truncate px-3 py-1.5">
                    {e.command_line ?? e.target_path ?? e.target_image ?? e.query ?? e.dest_ip ?? e.details ?? e.image}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {data?.next_cursor ? (
        <p className="mt-2 text-[13px] text-dim">
          Showing the first {EVENT_LIMIT} events. Filter to narrow the window.
        </p>
      ) : null}
    </section>
  );
}

export function CasePage() {
  const { scenarioId = "" } = useParams();
  const [params, setParams] = useSearchParams();
  const queryClient = useQueryClient();
  const opened = params.get("ev");
  // The queue already knows the title, so the heading is there when the page turns.
  const { title } = (useLocation().state ?? {}) as { title?: string };

  // The job this page is streaming, if the user started one on this visit.
  const [liveJobId, setLiveJobId] = useState<string | null>(null);
  const [hovered, setHovered] = useState<Link | null>(null);
  const [guidance, setGuidance] = useState("");

  const alert = useQuery({ queryKey: ["scenario", scenarioId], queryFn: () => api.scenario(scenarioId) });
  const telemetry = useQuery({
    queryKey: ["events", scenarioId, ""],
    queryFn: () => api.events(scenarioId, { limit: EVENT_LIMIT }),
  });
  const { data: jobs } = useQuery({
    queryKey: ["investigations"],
    queryFn: () => api.investigations(50),
  });

  const trace = useInvestigationStream(liveJobId, () => {
    // `done` means "refetch over REST": the stream never carries a case file.
    void queryClient.invalidateQueries({ queryKey: ["investigations"] });
  });

  const start = useMutation({
    mutationFn: (guided?: { guidance: string; follows_job_id: string }) =>
      api.startInvestigation(scenarioId, AGENT_MODEL, guided),
    onSuccess: (job) => {
      setLiveJobId(job.id);
      window.scrollTo({ top: 0, behavior: "smooth" });
    },
  });

  // Prefer the run happening now; otherwise the latest finished one.
  const finished = jobs?.find((j) => j.scenario_id === scenarioId && j.status === "succeeded");
  const liveJob = jobs?.find((j) => j.id === liveJobId);
  const job = liveJob?.status === "succeeded" ? liveJob : finished;
  const caseFile = job?.result?.case_file;
  const running = trace.status === "connecting" || trace.status === "streaming";

  const triggerId = alert.data?.trigger_event_id ?? "";
  const events = telemetry.data?.events ?? NO_EVENTS;
  const graph = useMemo(() => processGraph(events, triggerId), [events, triggerId]);
  const cited = useMemo(() => (caseFile ? citedIds(caseFile) : new Set<string>()), [caseFile]);
  // While a run is going, marks light up as the agent fetches them.
  const lit = running ? new Set(trace.ledger.map((l) => l.evidence_id)) : cited;

  const selected = opened ?? triggerId;
  const activeLink = graph?.links.find((l) => l.events.some((e) => e.event_id === selected));
  const emphasis = hovered ?? activeLink;
  const tone = caseFile && !running ? VERDICT_TONE[caseFile.verdict].color : "var(--color-accent)";

  const select = useCallback(
    (id: string | null) =>
      setParams(
        (prev) => {
          const next = new URLSearchParams(prev);
          if (id) next.set("ev", id);
          else next.delete("ev");
          return next;
        },
        { replace: true, preventScrollReset: true },
      ),
    [setParams],
  );
  const close = useCallback(() => select(null), [select]);

  return (
    <div className={opened ? "max-lg:pb-[60dvh]" : ""}>
      <RouterLink to="/" viewTransition className="text-sm text-dim transition-colors hover:text-accent">
        All alerts
      </RouterLink>

      <header className="mt-2 flex flex-wrap items-end justify-between gap-x-8 gap-y-5">
        <div className="min-w-0">
          <h1 className="w-fit text-[1.75rem] leading-tight font-semibold tracking-tight" style={{ viewTransitionName: "case-title" }}>
            {alert.data?.rule_title ?? title ?? "Alert"}
          </h1>
          {alert.data ? (
            <p className="mono mt-2 text-[13px] wrap-anywhere text-dim">
              {alert.data.host}, {utc(alert.data.fired_at)} UTC, {alert.data.severity} severity
              <br />
              {scenarioId}
            </p>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center gap-x-6 gap-y-3">
          {caseFile && !running ? (
            <div className="rise">
              <p
                className={`mono w-fit text-[1.75rem] leading-tight font-semibold tracking-tight ${VERDICT_TONE[caseFile.verdict].text}`}
                style={{ viewTransitionName: "case-verdict" }}
              >
                <span className="sr-only">Verdict: </span>
                {VERDICT_LABEL[caseFile.verdict]}
              </p>
              <p className="mt-1 text-[13px] text-dim">
                {caseFile.confidence.charAt(0).toUpperCase() + caseFile.confidence.slice(1)} confidence
              </p>
            </div>
          ) : null}
          <button
            type="button"
            disabled={running || start.isPending}
            onClick={() => start.mutate(undefined)}
            className={`btn ${caseFile ? "" : "btn-primary"}`}
          >
            {running ? "Investigating" : caseFile ? "Run again" : "Run investigation"}
          </button>
        </div>
      </header>

      {start.error ? (
        <div className="mt-6">
          <ErrorBox error={start.error} />
        </div>
      ) : null}
      {liveJobId ? (
        <div className="mt-8">
          <TraceView trace={trace} />
        </div>
      ) : null}

      <div className="mt-9 grid gap-x-8 lg:grid-cols-[minmax(0,1fr)_23rem]">
        <div className="min-w-0 space-y-12">
          {alert.error || telemetry.error ? (
            <ErrorBox error={alert.error ?? telemetry.error} />
          ) : !alert.data || !telemetry.data ? (
            <Skeleton rows={5} label="Loading telemetry" />
          ) : (
            <div key={scenarioId} className="space-y-9">
              {graph ? (
                <ProcessGraphView
                  graph={graph}
                  triggerId={triggerId}
                  tone={tone}
                  selected={selected}
                  activeLink={activeLink}
                  onSelect={select}
                  onHover={setHovered}
                />
              ) : (
                <p className="text-sm text-dim">
                  The event that raised this alert is not among the first {EVENT_LIMIT}, so there is no graph.
                </p>
              )}
              <EventTimeline
                events={events}
                truncated={telemetry.data.next_cursor !== null}
                triggerId={triggerId}
                tone={tone}
                selected={selected}
                lit={lit}
                litLabel={running ? "Fetched by the agent so far" : caseFile ? "Cited by the agent" : null}
                focus={emphasis ? new Set(emphasis.events.map((e) => e.event_id)) : null}
                onSelect={select}
              />
            </div>
          )}

          {caseFile && job ? (
            <CaseFileView key={job.id} caseFile={caseFile} job={job} selected={selected} onOpen={select} />
          ) : running ? null : (
            <div>
              <h2 className="text-[15px] font-semibold">Not investigated yet</h2>
              <p className="mt-2 max-w-[60ch] text-[15px] leading-relaxed">
                Run the investigation to get a verdict, an account of what happened and recommended actions, each tied to
                evidence you can open. {MODEL_NOTE}
              </p>
            </div>
          )}

          <TelemetryTable scenarioId={scenarioId} selected={selected} onSelect={select} />

          {job?.result ? (
            <div className="grid gap-x-10 gap-y-12 xl:grid-cols-2">
              <ReviewForm jobId={job.id} scenarioId={scenarioId} />
              <Section title="Re-run with your guidance">
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (guidance.trim()) start.mutate({ guidance: guidance.trim(), follows_job_id: job.id });
                  }}
                >
                  <label htmlFor="guidance" className="text-sm leading-relaxed">
                    Tell the agent what you know that the telemetry does not show. It is weighed as a hint, never cited as
                    evidence, and the run is marked as guided.
                  </label>
                  <textarea
                    id="guidance"
                    value={guidance}
                    onChange={(e) => setGuidance(e.target.value)}
                    maxLength={1000}
                    rows={3}
                    placeholder="e.g. VBoxService is the hypervisor agent on this host; ignore its LSASS access"
                    className="field mt-3 w-full py-2"
                  />
                  <button type="submit" className="btn mt-2" disabled={running || start.isPending || !guidance.trim()}>
                    Re-run with guidance
                  </button>
                </form>
                <p className="mt-4 text-[13px] leading-relaxed text-dim">{MODEL_NOTE}</p>
              </Section>
            </div>
          ) : null}
        </div>

        {selected ? (
          <EvidencePanel
            jobId={job?.id}
            evidenceId={selected}
            event={events.find((e) => e.event_id === selected)}
            cited={cited.has(selected)}
            steps={activeLink?.events ?? events}
            stepsLabel={activeLink ? "on this link" : "events"}
            open={opened !== null}
            onSelect={select}
            onClose={close}
          />
        ) : null}
      </div>
    </div>
  );
}
