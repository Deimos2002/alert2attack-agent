import type { ReactNode } from "react";
import type { Verdict } from "../lib/api";

export function Panel({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <section className={`rounded-lg bg-panel ${className}`}>{children}</section>;
}

/** One part of a case file: a heading over content, no box around it. */
export function Section({ title, aside, children }: { title: ReactNode; aside?: ReactNode; children: ReactNode }) {
  return (
    <section>
      <div className="mb-4 flex flex-wrap items-baseline justify-between gap-x-4 gap-y-1">
        <h2 className="text-[15px] font-semibold">{title}</h2>
        {aside ? <span className="text-[13px] text-dim">{aside}</span> : null}
      </div>
      {children}
    </section>
  );
}

export const VERDICT_LABEL: Record<Verdict, string> = {
  malicious: "Malicious",
  suspicious: "Suspicious",
  likely_benign: "Likely benign",
  not_enough_evidence: "Not enough evidence",
};

export const VERDICT_TONE: Record<Verdict, { text: string; color: string }> = {
  malicious: { text: "text-malicious", color: "var(--color-malicious)" },
  suspicious: { text: "text-suspicious", color: "var(--color-suspicious)" },
  likely_benign: { text: "text-benign", color: "var(--color-benign)" },
  not_enough_evidence: { text: "text-unknown", color: "var(--color-unknown)" },
};

/**
 * A citation. Clicking it is the point of the whole console: every claim the
 * agent makes points at something a human can open and check.
 */
export function EvidenceChips({
  ids,
  selected,
  onOpen,
}: {
  ids: string[];
  selected: string | null;
  onOpen: (id: string) => void;
}) {
  if (ids.length === 0) return null;
  return (
    <div className="flex flex-wrap gap-x-2 gap-y-1">
      {ids.map((id) => (
        <button
          key={id}
          type="button"
          onClick={() => onOpen(id)}
          aria-pressed={id === selected}
          title={`Open ${id}`}
          className="mono px-1 py-0.5 text-xs text-accent underline decoration-mark underline-offset-4 transition duration-200 ease-out hover:bg-raised aria-pressed:bg-accent aria-pressed:text-ink aria-pressed:no-underline"
        >
          {id}
        </button>
      ))}
    </div>
  );
}

/** Placeholder rows shaped like the content they stand in for. */
export function Skeleton({ rows = 3, label = "Loading" }: { rows?: number; label?: string }) {
  return (
    <div role="status" aria-label={label} className="space-y-3 p-5">
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="skeleton h-4" style={{ width: `${88 - i * 14}%` }} />
      ))}
    </div>
  );
}

export function Spinner({ label = "Loading" }: { label?: string }) {
  return <Skeleton rows={2} label={label} />;
}

export function ErrorBox({ error }: { error: unknown }) {
  const message = error instanceof Error ? error.message : String(error);
  return (
    <div role="alert" className="rounded-lg bg-malicious/10 px-4 py-3 text-sm text-malicious">
      {message}
    </div>
  );
}

export function EmptyState({ title, hint, action }: { title: string; hint?: string; action?: ReactNode }) {
  return (
    <div className="px-6 py-12 text-center">
      <p className="text-sm font-medium text-text">{title}</p>
      {hint ? <p className="mx-auto mt-1 max-w-sm text-sm text-dim">{hint}</p> : null}
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

/** "2023-07-19T19:20:10Z" as "2023-07-19 19:20:10" (UTC, as the telemetry records it). */
export function utc(ts: string): string {
  return ts.replace("T", " ").slice(0, 19);
}
