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
// needs no model at all. "none" is the saved examples page, which has no server to run anything.
const AGENT_MODEL = (import.meta.env.VITE_AGENT_MODEL ?? "replay") as AgentModel | "none";
const CAN_RUN = AGENT_MODEL !== "none";

const MODEL_NOTE = `${
  !CAN_RUN
    ? "Each answer on this page was given once and saved."
    : AGENT_MODEL === "replay"
    ? "New runs here use a scripted stand-in for the model, so they work without a GPU."
    : "New runs use a live model, up to a daily limit. After that a scripted stand-in answers, and says so."
}`;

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

/** The answer: the verdict and why, what to do, and the events that show it. */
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
  const removed = verification?.stripped_claims ?? 0;
  const feedback = useItemFeedback(job.id);
  const guidance = job.result?.analyst_guidance;
  const chips = (ids: string[]) => <EvidenceChips ids={ids} selected={selected} onOpen={onOpen} />;

  return (
    <div className="space-y-10">
      <div>
        <p className={`w-fit text-[1.75rem] leading-tight font-semibold ${VERDICT_TONE[caseFile.verdict].text}`}>
          <span className="sr-only">Verdict: </span>
          {VERDICT_LABEL[caseFile.verdict]}
        </p>
        <p className="mt-2 max-w-[66ch] text-[17px] leading-relaxed text-accent">{caseFile.summary}</p>
        <p className="mt-3 text-sm text-dim">
          {caseFile.confidence.charAt(0).toUpperCase() + caseFile.confidence.slice(1)} confidence.{" "}
          {verification?.passed
            ? `All ${citations} citations checked against the recording.`
            : verification
              ? "Some citations could not be matched to the recording."
              : "Citations not checked."}
          {removed > 0 ? ` ${removed} claim${removed === 1 ? " was" : "s were"} removed for lack of evidence.` : ""}
        </p>
        {guidance ? (
          <p className="mt-4 max-w-[66ch] rounded-lg bg-panel px-4 py-3 text-sm">
            This run was given a hint from an analyst: <q>{guidance.text}</q>
          </p>
        ) : null}
      </div>

      {caseFile.next_actions.length > 0 ? (
        <Section title="What to do" aside="Nothing runs from here. Approving records your decision.">
          <ol className="border-b border-edge">
            {caseFile.next_actions.map((a, i) => (
              <li key={i} className="grid gap-x-4 gap-y-2 border-t border-edge py-3 sm:grid-cols-[1.25rem_minmax(0,1fr)_auto]">
                <span aria-hidden className="hidden pt-1.5 text-dim tabular-nums sm:block">
                  {i + 1}
                </span>
                <div className="pt-1.5">
                  <p className="max-w-[62ch] text-[15px] leading-relaxed wrap-anywhere text-accent">{a.rationale.text}</p>
                  <div className="mt-1">{chips(a.rationale.evidence)}</div>
                </div>
                <ActionDecision target={`next_actions/${i}`} about={a.rationale.text} feedback={feedback} />
              </li>
            ))}
          </ol>
        </Section>
      ) : null}

      {caseFile.timeline.length > 0 ? (
        <Section title="What happened">
          <ol className="space-y-4">
            {caseFile.timeline.map((entry, i) => (
              <li key={i} className="grid gap-x-4 gap-y-1 sm:grid-cols-[5rem_minmax(0,1fr)]">
                <time className="pt-0.5 text-sm text-dim tabular-nums">
                  {entry.ts.startsWith("1970") ? "No time" : entry.ts.slice(11, 19)}
                </time>
                <div>
                  <p className="max-w-[62ch] text-[15px] leading-relaxed wrap-anywhere">{entry.text}</p>
                  <div className="mt-1 flex flex-wrap items-baseline gap-x-4">
                    {chips(entry.evidence)}
                    <ClaimDispute target={`timeline/${i}`} about={entry.text} feedback={feedback} />
                  </div>
                </div>
              </li>
            ))}
          </ol>
          {caseFile.scope.persistence.length > 0 ? (
            <div className="mt-6 text-[15px]">
              <p className="font-medium">Starts again by itself</p>
              {caseFile.scope.persistence.map((p) => (
                <div key={p.text} className="mt-1">
                  <p className="max-w-[62ch] wrap-anywhere">{p.text}</p>
                  {chips(p.evidence)}
                </div>
              ))}
            </div>
          ) : null}
          {caseFile.techniques.length > 0 ? (
            <ul className="mt-6 space-y-2 text-[15px]" aria-label="ATT&amp;CK techniques">
              {caseFile.techniques.map((t, i) => (
                <li key={t.technique_id} className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
                  <span>{t.note || "ATT&CK technique"}</span>
                  {chips(t.evidence)}
                  <ClaimDispute target={`techniques/${i}`} about={t.note} feedback={feedback} />
                </li>
              ))}
            </ul>
          ) : null}
        </Section>
      ) : null}

      {caseFile.open_questions.length > 0 ? (
        <Section title="What could change this verdict">
          <ul className="max-w-[66ch] list-disc space-y-1.5 pl-5 text-[15px] leading-relaxed">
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
    <details>
      <summary className="w-fit cursor-pointer text-[15px] text-link">Every recorded event as a table</summary>
      <div className="mt-3 mb-3">
        <form
          className="flex gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            setQ(draft.trim());
          }}
        >
          <input
            type="search"
            aria-label="Filter events"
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
                    <button type="button" className="mono text-link after:absolute after:inset-0" onClick={() => onSelect(e.event_id)}>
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
    </details>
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
  const { data: jobs, isPending: jobsPending, error: jobsError } = useQuery({
    queryKey: ["investigations"],
    queryFn: () => api.investigations(50),
  });

  const trace = useInvestigationStream(liveJobId, () => {
    // `done` means "refetch over REST": the stream never carries a case file.
    void queryClient.invalidateQueries({ queryKey: ["investigations"] });
  });

  const start = useMutation({
    mutationFn: (guided?: { guidance: string; follows_job_id: string }) =>
      api.startInvestigation(scenarioId, AGENT_MODEL as AgentModel, guided),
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
      <RouterLink to="/" viewTransition className="text-sm text-link">
        All alerts
      </RouterLink>

      <header className="mt-2 flex flex-wrap items-start justify-between gap-x-8 gap-y-4 border-b border-edge pb-5">
        <div className="min-w-0 flex-1 basis-80">
          <h1 className="w-fit text-xl leading-tight font-semibold" style={{ viewTransitionName: "case-title" }}>
            {alert.data?.rule_title ?? title ?? "Alert"}
          </h1>
          {alert.data ? (
            <>
              <p className="mono mt-2 line-clamp-3 text-[13px] leading-relaxed break-all">{alert.data.trigger}</p>
              <p className="mt-1.5 text-sm text-dim">
                {alert.data.host}, {utc(alert.data.fired_at)} UTC
              </p>
            </>
          ) : null}
        </div>
        {CAN_RUN ? (
          <button
            type="button"
            disabled={running || start.isPending}
            onClick={() => start.mutate(undefined)}
            className={`btn ${caseFile ? "" : "btn-primary"}`}
          >
            {running ? "Investigating" : caseFile ? "Run again" : "Run investigation"}
          </button>
        ) : null}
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

      <div className="mt-7 grid gap-x-10 lg:grid-cols-[minmax(0,1fr)_22rem]">
        <div className="min-w-0 space-y-10">
          {caseFile && job ? (
            <CaseFileView key={job.id} caseFile={caseFile} job={job} selected={opened ?? ""} onOpen={select} />
          ) : running ? null : jobsError ? (
            <ErrorBox error={jobsError} />
          ) : jobsPending ? (
            <Skeleton rows={5} label="Loading the answer" />
          ) : (
            <p className="max-w-[60ch] text-[15px] leading-relaxed">
              Nobody has looked at this alert yet. Run the investigation to get a verdict, what to do, and the events behind
              both. {MODEL_NOTE}
            </p>
          )}

          {alert.error || telemetry.error ? (
            <ErrorBox error={alert.error ?? telemetry.error} />
          ) : !alert.data || !telemetry.data ? (
            <Skeleton rows={5} label="Loading events" />
          ) : (
            <Section title="What the host recorded" aside="Select anything to see the record behind it.">
              <div key={scenarioId} className="space-y-8">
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
                  litLabel={running ? "Read by the agent so far" : caseFile ? "Cited in the answer" : null}
                  focus={emphasis ? new Set(emphasis.events.map((e) => e.event_id)) : null}
                  onSelect={select}
                />
              </div>
            </Section>
          )}

          <TelemetryTable scenarioId={scenarioId} selected={selected} onSelect={select} />

          {job?.result ? (
            <div className="grid gap-x-10 gap-y-12 xl:grid-cols-2">
              <ReviewForm jobId={job.id} scenarioId={scenarioId} />
              {CAN_RUN ? (
                <Section title="Know something the agent does not?">
                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      if (guidance.trim()) start.mutate({ guidance: guidance.trim(), follows_job_id: job.id });
                    }}
                  >
                    <label htmlFor="guidance" className="text-sm leading-relaxed">
                      Tell it and run again. It is treated as a hint, never as evidence.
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
                      Run again with this
                    </button>
                  </form>
                </Section>
              ) : null}
            </div>
          ) : null}
          {job?.result ? (
            <p className="text-[13px] leading-relaxed text-dim">
              Answered by {job.result.trace.model} on {job.created_at.slice(0, 10)}. Recording {scenarioId}. {MODEL_NOTE}
            </p>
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
