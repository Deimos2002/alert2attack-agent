import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import { Link, useSearchParams, useViewTransitionState } from "react-router-dom";
import { EmptyState, ErrorBox, Skeleton, VERDICT_LABEL, VERDICT_TONE, utc } from "../components/ui";
import { api, type QueueFilters, type ScenarioSummary, type Severity, type Split, type Verdict } from "../lib/api";

// The recorded case the intro points at: a real attack the agent called correctly.
const FEATURED_CASE = "otrf_cmd_mshta_vbscript_execute_psh";

// The rows arrive once per visit. Coming back from a case, the page transition is the motion.
let arrived = false;

function Row({ row, verdict, index }: { row: ScenarioSummary; verdict: Verdict | undefined; index: number }) {
  const to = `/cases/${row.scenario_id}`;
  // Only the row being opened (or returned to) travels; a name must be unique on the page.
  const moving = useViewTransitionState(to);
  return (
    <tr
      className={`${arrived ? "" : "rise"} relative transition-colors duration-200 odd:bg-panel hover:bg-raised`}
      style={{ "--delay": `${Math.min(index, 14) * 22}ms` } as React.CSSProperties}
    >
      <td className="w-px py-2.5 pr-3 pl-3 align-top text-[15px] whitespace-nowrap sm:pr-12">
        {verdict ? (
          <span
            className={`block w-fit ${VERDICT_TONE[verdict].text}`}
            style={moving ? { viewTransitionName: "case-verdict" } : undefined}
          >
            {VERDICT_LABEL[verdict]}
          </span>
        ) : (
          <span className="text-dim">Waiting</span>
        )}
      </td>
      <td className="py-2.5 pr-3 align-top">
        {/* The link covers the whole row, so any click on it opens the case. */}
        <Link
          to={to}
          viewTransition
          state={{ title: row.rule_title }}
          className="block w-fit text-[15px] font-medium text-accent after:absolute after:inset-0"
        >
          <span className="block w-fit" style={moving ? { viewTransitionName: "case-title" } : undefined}>
            {row.rule_title}
          </span>
        </Link>
        <div className="mono mt-0.5 text-xs wrap-anywhere text-dim">{row.scenario_id}</div>
      </td>
      <td className="mono hidden py-3 pr-6 align-top text-[13px] text-dim md:table-cell">{row.host}</td>
      <td className="mono hidden py-3 pr-6 align-top text-[13px] whitespace-nowrap text-dim md:table-cell">
        {utc(row.fired_at).slice(0, 16)}
      </td>
      <td className="hidden py-3 pr-3 text-right align-top text-[13px] text-dim capitalize lg:table-cell">{row.severity}</td>
    </tr>
  );
}

/**
 * The alert queue.
 *
 * Filters live in the URL rather than in component state, so a filtered queue
 * is a link someone can send. That also removes most of what a client store
 * would otherwise hold.
 */
export function QueuePage() {
  const [params, setParams] = useSearchParams();
  useEffect(
    () => () => {
      arrived = true;
    },
    [],
  );

  const filters: QueueFilters = {
    split: (params.get("split") as Split | null) ?? "",
    severity: (params.get("severity") as Severity | null) ?? "",
    q: params.get("q") ?? "",
  };
  const filtered = Boolean(filters.split || filters.severity || filters.q);

  const { data, isPending, error } = useQuery({
    queryKey: ["scenarios", filters],
    queryFn: () => api.scenarios(filters),
    // The list narrows in place instead of blinking to a skeleton on each keystroke.
    placeholderData: keepPreviousData,
  });

  // The latest finished run per case, so the queue shows what is already answered.
  const { data: jobs } = useQuery({
    queryKey: ["investigations"],
    queryFn: () => api.investigations(50),
  });
  const verdicts = new Map<string, Verdict>();
  for (const job of jobs ?? []) {
    if (job.status === "succeeded" && job.result && !verdicts.has(job.scenario_id)) {
      verdicts.set(job.scenario_id, job.result.case_file.verdict);
    }
  }

  function setFilter(key: string, value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
  }

  // Severity is the same for nearly every alert, so what is already answered comes first.
  const rows = (data ?? []).toSorted(
    (a, b) => Number(verdicts.has(b.scenario_id)) - Number(verdicts.has(a.scenario_id)),
  );
  const waiting = rows.filter((r) => !verdicts.has(r.scenario_id)).length;

  return (
    <div className="pt-6">
      <div className="grid gap-x-16 gap-y-6 lg:grid-cols-[minmax(0,1fr)_30rem]">
        <div>
          <h1 className="text-[2rem] leading-tight font-semibold tracking-tight">
            {data ? `${rows.length} ${filtered ? "matching " : ""}alert${rows.length === 1 ? "" : "s"}, ${waiting} waiting` : "Alerts"}
          </h1>
          <p className="mt-4 max-w-[58ch] text-[15px] leading-relaxed">
            An agent reads one EDR alert and a window of host telemetry, then writes a verdict, the ATT&amp;CK techniques
            and next steps. A verifier removes every claim it cannot tie to evidence the agent fetched. The agent
            recommends. A person decides.
          </p>
          <div className="mt-5 flex flex-wrap gap-2">
            {verdicts.has(FEATURED_CASE) ? (
              <Link to={`/cases/${FEATURED_CASE}`} viewTransition className="btn btn-primary">
                Open a recorded investigation
              </Link>
            ) : null}
            <a href="https://github.com/deimos2002/alert2attack-agent" className="btn" target="_blank" rel="noreferrer">
              Source and results
            </a>
          </div>
        </div>
        <p className="max-w-[58ch] self-end text-[13px] leading-relaxed text-dim">
          On 10 held-out cases a local 7B model reached the right verdict on 9 (one run, technique grounding on). This demo
          runs a hosted <span className="mono">gpt-5-mini</span>. Cases with a verdict below are recorded runs of it, and
          Run investigation makes a fresh one.
        </p>
      </div>

      <div className="mt-10 flex flex-wrap items-center gap-2">
        <input
          type="search"
          aria-label="Search"
          value={filters.q}
          onChange={(e) => setFilter("q", e.target.value)}
          placeholder="Search host, rule or case id"
          className="field min-w-0 flex-1 basis-60 sm:max-w-sm"
        />
        <select aria-label="Severity" value={filters.severity} onChange={(e) => setFilter("severity", e.target.value)} className="field">
          <option value="">Any severity</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>
        <select aria-label="Dataset split" value={filters.split} onChange={(e) => setFilter("split", e.target.value)} className="field">
          <option value="">Dev and test sets</option>
          <option value="dev">Dev set</option>
          <option value="test">Test set (frozen)</option>
        </select>
        {filtered ? (
          <button type="button" className="btn btn-quiet" onClick={() => setParams({}, { replace: true })}>
            Clear filters
          </button>
        ) : null}
      </div>

      <div className="mt-4">
        {error ? (
          <ErrorBox error={error} />
        ) : isPending ? (
          <Skeleton rows={6} label="Loading queue" />
        ) : rows.length === 0 ? (
          <EmptyState title="No alerts match those filters." hint="Loosen the search or clear the filters to see the whole queue." />
        ) : (
          <table className="w-full">
            <thead className="sr-only">
              <tr>
                <th>Verdict</th>
                <th>Alert</th>
                <th>Host</th>
                <th>Fired (UTC)</th>
                <th>Severity</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((row, i) => (
                <Row key={row.scenario_id} row={row} verdict={verdicts.get(row.scenario_id)} index={i} />
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
