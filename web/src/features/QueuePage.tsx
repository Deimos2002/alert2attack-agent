import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Link, useSearchParams, useViewTransitionState } from "react-router-dom";
import { EmptyState, ErrorBox, Skeleton, VERDICT_LABEL, VERDICT_TONE, utc } from "../components/ui";
import { api, type ScenarioSummary, type Verdict } from "../lib/api";

// Attacks first: that is the order they need a person in.
const ORDER: Verdict[] = ["malicious", "suspicious", "not_enough_evidence", "likely_benign"];

function Row({ row, verdict }: { row: ScenarioSummary; verdict: Verdict | undefined }) {
  const to = `/cases/${row.scenario_id}`;
  // Only the row being opened (or returned to) travels; a name must be unique on the page.
  const moving = useViewTransitionState(to);
  return (
    <tr className="relative border-t border-edge hover:bg-panel">
      <td className="w-full max-w-0 py-3 pr-6 pl-3 align-top">
        {/* The link covers the whole row, so any click on it opens the case. */}
        <Link to={to} viewTransition state={{ title: row.rule_title }} className="block w-fit font-medium text-link after:absolute after:inset-0">
          <span className="block w-fit" style={moving ? { viewTransitionName: "case-title" } : undefined}>
            {row.rule_title}
          </span>
        </Link>
        <div className="mono mt-1 truncate text-[13px] text-dim">{row.trigger}</div>
        {verdict ? <div className={`mt-1 text-sm font-medium sm:hidden ${VERDICT_TONE[verdict].text}`}>{VERDICT_LABEL[verdict]}</div> : null}
      </td>
      {verdict ? (
        <td className={`hidden py-3 pr-10 align-top font-medium whitespace-nowrap sm:table-cell ${VERDICT_TONE[verdict].text}`}>
          {VERDICT_LABEL[verdict]}
        </td>
      ) : null}
      <td className="hidden py-3 pr-10 align-top text-sm text-dim md:table-cell">{row.host.split(".")[0]}</td>
      <td className="hidden py-3 pr-3 text-right align-top text-sm whitespace-nowrap text-dim tabular-nums md:table-cell">
        {utc(row.fired_at).slice(0, 16)}
      </td>
    </tr>
  );
}

function Group({ title, note, rows, verdicts }: { title: string; note: string; rows: ScenarioSummary[]; verdicts: Map<string, Verdict> }) {
  if (rows.length === 0) return null;
  return (
    <section className="mt-9">
      <h2 className="text-lg font-semibold">
        {title} <span className="font-normal text-dim">{rows.length}</span>
      </h2>
      <p className="mt-0.5 mb-3 text-sm text-dim">{note}</p>
      <table className="w-full border-b border-edge text-[15px]">
        <thead className="sr-only">
          <tr>
            <th>Alert</th>
            {verdicts.has(rows[0]!.scenario_id) ? <th>Verdict</th> : null}
            <th>Host</th>
            <th>Fired (UTC)</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <Row key={row.scenario_id} row={row} verdict={verdicts.get(row.scenario_id)} />
          ))}
        </tbody>
      </table>
    </section>
  );
}

/**
 * The alert queue. The search lives in the URL, so a filtered queue is a link someone can send.
 */
export function QueuePage() {
  const [params, setParams] = useSearchParams();
  const q = params.get("q") ?? "";

  const { data, isPending, error } = useQuery({
    queryKey: ["scenarios", q],
    queryFn: () => api.scenarios({ q }),
    // The list narrows in place instead of blinking to a skeleton on each keystroke.
    placeholderData: keepPreviousData,
  });

  // The latest finished run per case, so the queue shows what is already answered.
  const { data: jobs, isPending: jobsPending, error: jobsError } = useQuery({
    queryKey: ["investigations"],
    queryFn: () => api.investigations(50),
  });
  const verdicts = new Map<string, Verdict>();
  for (const job of jobs ?? []) {
    if (job.status === "succeeded" && job.result && !verdicts.has(job.scenario_id)) {
      verdicts.set(job.scenario_id, job.result.case_file.verdict);
    }
  }
  const rows = data ?? [];
  const answered = rows.filter((r) => verdicts.has(r.scenario_id)).toSorted(
    (a, b) => ORDER.indexOf(verdicts.get(a.scenario_id)!) - ORDER.indexOf(verdicts.get(b.scenario_id)!),
  );

  return (
    <div>
      <div className="flex flex-wrap items-end justify-between gap-x-10 gap-y-4">
        <div>
          <h1 className="text-[1.75rem] leading-tight font-semibold">Alerts</h1>
          <p className="mt-2 max-w-[62ch] text-[15px] leading-relaxed">
            Open an alert to see what happened, what to do about it, and the recorded events that prove it. The alerts come
            from public recordings of real attack tools and of ordinary Windows activity.
          </p>
        </div>
        <input
          type="search"
          aria-label="Search alerts"
          value={q}
          onChange={(e) => setParams(e.target.value ? { q: e.target.value } : {}, { replace: true })}
          placeholder="Search alerts, commands or hosts"
          className="field w-full sm:w-80"
        />
      </div>

      {error || jobsError ? (
        <div className="mt-8">
          <ErrorBox error={error ?? jobsError} />
        </div>
      ) : isPending || jobsPending ? (
        <Skeleton rows={6} label="Loading alerts" />
      ) : rows.length === 0 ? (
        <EmptyState title="No alerts match that search." />
      ) : (
        <>
          <Group title="Investigated" note="The agent has a verdict. A person approves or rejects each step." rows={answered} verdicts={verdicts} />
          <Group
            title="Waiting"
            note="Open one and run the investigation yourself."
            rows={rows.filter((r) => !verdicts.has(r.scenario_id))}
            verdicts={verdicts}
          />
        </>
      )}

      <p className="mt-10 text-sm text-dim">
        <a href="https://github.com/deimos2002/alert2attack-agent" className="text-link underline underline-offset-4" target="_blank" rel="noreferrer">
          Source code and measured results
        </a>
      </p>
    </div>
  );
}
