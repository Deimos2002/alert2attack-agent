import { useQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import { ErrorBox, Skeleton } from "../components/ui";
import { ApiError, api, type TelemetryEvent } from "../lib/api";
import { kindLabel, sentence } from "./EventTimeline";

function Field({ label, value }: { label: string; value: unknown }) {
  if (value === null || value === undefined || value === "") return null;
  return (
    <div className="grid grid-cols-[7.5rem_1fr] gap-3 py-1.5">
      <dt className="label">{label}</dt>
      <dd className="mono text-[13px] leading-relaxed wrap-anywhere text-accent">{String(value)}</dd>
    </div>
  );
}

function EventFields({ event }: { event: TelemetryEvent }) {
  return (
    <dl>
      <Field label="Kind" value={kindLabel(event.kind)} />
      <Field label="Time (UTC)" value={event.ts.replace("T", " ").replace("Z", "").slice(0, 23)} />
      <Field label="Host" value={event.host} />
      <Field label="User" value={event.user} />
      <Field label="PID" value={event.pid} />
      <Field label="Image" value={event.image} />
      <Field label="Command line" value={event.command_line} />
      <Field label="Parent PID" value={event.ppid} />
      <Field label="Parent image" value={event.parent_image} />
      <Field label="Parent command" value={event.parent_command_line} />
      <Field label="Target PID" value={event.target_pid} />
      <Field label="Target image" value={event.target_image} />
      <Field label="Target path" value={event.target_path} />
      <Field label="Destination" value={event.dest_ip ?? event.dest_host} />
      <Field label="Port" value={event.dest_port} />
      <Field label="Query" value={event.query} />
      <Field label="Details" value={event.details} />
      <Field label="SHA-256" value={event.sha256} />
    </dl>
  );
}

/**
 * The record behind whatever is selected: a graph box, a mark or a citation.
 *
 * Any event in the window can be opened. Whether the agent fetched it on this run
 * is a separate question, and the run's evidence ledger answers it. A citation the
 * ledger does not hold should have been stripped by the verifier, so that one is
 * rendered loudly: something upstream is wrong.
 */
export function EvidencePanel({
  jobId,
  evidenceId,
  event,
  cited,
  steps,
  stepsLabel,
  open,
  onSelect,
  onClose,
}: {
  jobId: string | undefined;
  evidenceId: string;
  /** The recorded event, when the id names one. Rules and techniques come from the ledger. */
  event: TelemetryEvent | undefined;
  cited: boolean;
  /** The events the arrows walk through. */
  steps: TelemetryEvent[];
  stepsLabel: string;
  /** Opened by the reader, rather than shown by default. Only matters on a phone. */
  open: boolean;
  onSelect: (id: string) => void;
  onClose: () => void;
}) {
  const { data, isPending, error } = useQuery({
    queryKey: ["evidence", jobId, evidenceId],
    queryFn: () => api.evidence(jobId!, evidenceId),
    enabled: jobId !== undefined,
    retry: false,
  });

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  const notFetched = error instanceof ApiError && error.status === 404;
  const unverifiable = notFetched && (cited || !event);
  const at = steps.findIndex((e) => e.event_id === evidenceId);
  const record = event ?? data?.event;

  return (
    <aside
      aria-label={`Evidence ${evidenceId}`}
      className={`${open ? "sheet" : "hidden"} fixed inset-x-0 bottom-0 z-20 max-h-[60dvh] overflow-y-auto overscroll-contain rounded-t-lg bg-panel px-5 pt-4 pb-6 shadow-[0_-16px_40px_rgb(0_0_0/0.5)] lg:sticky lg:inset-x-auto lg:top-18 lg:bottom-auto lg:block lg:max-h-[calc(100dvh-6rem)] lg:self-start lg:rounded-lg lg:shadow-none`}
    >
      <header className="flex min-h-9 items-center gap-1">
        <h2 className="mr-auto text-[15px] font-semibold">{evidenceId}</h2>
        {at >= 0 && steps.length > 1 ? (
          <>
            <span className="mr-1 text-xs text-dim tabular-nums">
              {at + 1} of {steps.length} {stepsLabel}
            </span>
            {([-1, 1] as const).map((d) => (
              <button
                key={d}
                type="button"
                aria-label={d < 0 ? "Previous event" : "Next event"}
                disabled={!steps[at + d]}
                onClick={() => onSelect(steps[at + d]!.event_id)}
                className="btn btn-quiet min-w-9 px-0"
              >
                <svg viewBox="0 0 16 16" className="size-4" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden>
                  <path d={d < 0 ? "M10 3 5 8l5 5" : "m6 3 5 5-5 5"} />
                </svg>
              </button>
            ))}
          </>
        ) : null}
        <button type="button" onClick={onClose} className="btn btn-quiet lg:hidden">
          Close
        </button>
      </header>

      <div key={evidenceId} className="rise mt-2 space-y-4">
        {record ? (
          <div>
            <p className="text-[15px] leading-snug wrap-anywhere text-accent">{sentence(record)}</p>
            {data || (notFetched && !unverifiable) ? (
              <p className="mt-1.5 text-[13px] text-dim">
                {!data
                  ? "Recorded, but the agent did not fetch it on this run"
                  : data.first_seen_tool_seq === null
                    ? "Fetched by the agent"
                    : `Fetched by the agent at tool call ${data.first_seen_tool_seq}`}
              </p>
            ) : null}
          </div>
        ) : jobId && isPending ? (
          <Skeleton rows={5} label="Resolving citation" />
        ) : null}

        {unverifiable ? (
          <div role="alert" className="rounded-lg bg-malicious/10 p-4 text-sm text-malicious">
            <p className="font-semibold">Unverifiable citation</p>
            <p className="mt-1">
              This run never fetched <span className="mono">{evidenceId}</span>. The verifier should have stripped the
              claim that cites it, so this points to a bug upstream, not a display problem.
            </p>
          </div>
        ) : error && !notFetched ? (
          <ErrorBox error={error} />
        ) : null}

        {data?.decoded ? (
          <div className="space-y-3">
            <h3 className="text-[15px] font-semibold">Decoded -EncodedCommand ({data.decoded.field.replace(/_/g, " ")})</h3>
            {data.decoded.indicators.length > 0 ? (
              <ul className="space-y-1 text-sm">
                {data.decoded.indicators.map((i) => (
                  <li key={i.kind} className={i.high_severity ? "text-malicious" : undefined}>
                    {i.label}
                    {i.value ? <span className="mono text-[13px]"> {i.value}</span> : null}
                  </li>
                ))}
              </ul>
            ) : null}
            <pre className="mono max-h-64 overflow-auto rounded bg-ink p-3 text-[12px] leading-relaxed whitespace-pre-wrap wrap-anywhere">
              {data.decoded.text}
            </pre>
          </div>
        ) : null}

        {record && !data?.decoded ? <EventFields event={record} /> : null}

        {data?.rule ? (
          <div className="space-y-3">
            <h3 className="text-[15px] font-semibold">{data.rule.title}</h3>
            <p className="text-sm leading-relaxed">{data.rule.description}</p>
            <dl>
              <Field label="Detection rule" value={data.rule.slug} />
              <Field label="Level" value={data.rule.level} />
              <Field label="Tags" value={(data.rule.tags ?? []).join(", ")} />
            </dl>
            {(data.rule.falsepositives ?? []).length > 0 ? (
              <div>
                <h4 className="label">Known false positives</h4>
                <ul className="mt-1.5 space-y-1 text-sm">
                  {(data.rule.falsepositives ?? []).map((fp) => (
                    <li key={fp}>{fp}</li>
                  ))}
                </ul>
              </div>
            ) : null}
          </div>
        ) : null}

        {data?.technique ? (
          <div className="space-y-3">
            <h3 className="text-[15px] font-semibold">
              {data.technique.technique_id} {data.technique.name}
            </h3>
            <dl>
              <Field label="Tactics" value={data.technique.tactics.join(", ")} />
            </dl>
            <p className="text-sm leading-relaxed">{data.technique.description}</p>
          </div>
        ) : null}
      </div>
    </aside>
  );
}
