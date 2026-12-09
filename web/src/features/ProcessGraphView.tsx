import { useState } from "react";
import type { Link, Proc, ProcessGraph } from "../lib/processGraph";
import { baseName } from "../lib/processGraph";

const ROWS = 7;
const delay = (ms: number) => ({ "--delay": `${ms}ms` }) as React.CSSProperties;

function ProcBox({
  proc,
  tone,
  step,
  selected,
  onSelect,
}: {
  proc: Proc;
  tone?: string;
  step: number;
  selected: boolean;
  onSelect: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onSelect}
      aria-pressed={selected}
      title={proc.image ?? undefined}
      style={{ ...delay(step * 140), background: tone }}
      className={`rise shrink-0 self-start rounded-lg @min-[46rem]:self-auto px-4 py-3 text-left transition duration-300 ease-out active:scale-[0.98] ${
        tone ? "text-ink hover:brightness-110" : "bg-raised hover:bg-[#343b3b]"
      } ${selected ? "ring-1 ring-accent ring-offset-2 ring-offset-ink" : ""}`}
    >
      <span className={`mono block text-[15px] font-semibold ${tone ? "" : "text-accent"}`}>
        {proc.image ? baseName(proc.image) : "Name not recorded"}
      </span>
      <span className={`mono mt-0.5 block text-xs ${tone ? "text-ink/80" : "text-dim"}`}>
        {proc.pid === null ? "PID not recorded" : `PID ${proc.pid}`}
      </span>
    </button>
  );
}

/**
 * What started the alert's process, and what it did. Every box and every line is
 * a recorded event, and opens it; what the window does not record is said in words.
 */
export function ProcessGraphView({
  graph,
  triggerId,
  tone,
  selected,
  activeLink,
  onSelect,
  onHover,
}: {
  graph: ProcessGraph;
  triggerId: string;
  tone: string;
  selected: string;
  activeLink: Link | undefined;
  onSelect: (eventId: string) => void;
  onHover: (link: Link | null) => void;
}) {
  const [all, setAll] = useState(false);
  const { subject, ancestors, links, withoutPid } = graph;
  const name = subject.image ? baseName(subject.image) : "this process";
  const shown = all ? links : links.slice(0, ROWS);
  const base = ancestors.length * 140;

  const missing = [
    ancestors.length === 0 ? `What started ${name} is not recorded in this window.` : null,
    subject.pid === null
      ? `The log gives no PID for ${name}, so no other event can be tied to it.`
      : links.length === 0
        ? `Nothing else ${name} did is recorded in this window.`
        : links.some((l) => l.verb === "started")
          ? null
          : `No process started by ${name} is recorded in this window.`,
    withoutPid > 0 && subject.pid !== null
      ? `${withoutPid} events name no PID and are left out of the graph.`
      : null,
  ].filter(Boolean);

  return (
    <section aria-label="Process graph" className="@container">
      <div className="flex flex-col @min-[46rem]:flex-row @min-[46rem]:items-center">
        {ancestors.map((a, i) => (
          <div key={a.via.event_id} className="contents">
            <ProcBox
              proc={a}
              step={i}
              selected={selected === a.via.event_id && a.via.event_id !== triggerId}
              onSelect={() => onSelect(a.via.event_id)}
            />
            <div className="relative flex shrink-0 items-center">
              <span aria-hidden className="wire" style={delay(i * 140 + 90)} />
              <span
                className="wire-label px-3 text-xs text-dim @min-[46rem]:absolute @min-[46rem]:inset-x-0 @min-[46rem]:bottom-1.5 @min-[46rem]:px-0 @min-[46rem]:text-center"
                style={delay(i * 140 + 90)}
              >
                started
              </span>
            </div>
          </div>
        ))}

        <ProcBox
          proc={subject}
          tone={tone}
          step={ancestors.length}
          selected={selected === triggerId}
          onSelect={() => onSelect(triggerId)}
        />

        {links.length > 0 ? (
          <>
            <span aria-hidden className="wire wire-fan" style={delay(base + 120)} />
            <ul className="fan min-w-0 flex-1 @min-[46rem]:max-w-[36rem]" onMouseLeave={() => onHover(null)}>
              {shown.map((link, i) => {
                const on = activeLink === link;
                return (
                  <li key={link.key} style={delay(base + 200 + i * 45)}>
                    <button
                      type="button"
                      aria-pressed={on}
                      onClick={() => onSelect(link.events[0]!.event_id)}
                      onMouseEnter={() => onHover(link)}
                      onFocus={() => onHover(link)}
                      onBlur={() => onHover(null)}
                      title={link.target}
                      style={delay(base + 260 + i * 45)}
                      className="rise flex w-full min-w-0 items-baseline gap-2 rounded-md px-2 py-1.5 text-left text-sm transition-colors duration-200 hover:bg-panel aria-pressed:bg-raised"
                    >
                      <span className="shrink-0 text-dim">{link.verb}</span>
                      {/* A path matters most at its end, so it is cut from the left. */}
                      <span className="mono min-w-0 truncate text-[13px] text-accent" dir="rtl">
                        <bdi dir="ltr">{link.target}</bdi>
                      </span>
                      {link.pid === null ? null : <span className="mono shrink-0 text-xs text-dim">{link.pid}</span>}
                      {link.events.length > 1 ? (
                        <span className="mono ml-auto shrink-0 text-xs text-dim">{link.events.length} events</span>
                      ) : null}
                    </button>
                  </li>
                );
              })}
            </ul>
          </>
        ) : null}
      </div>

      {links.length > ROWS ? (
        <button type="button" className="btn btn-quiet mt-3" aria-expanded={all} onClick={() => setAll(!all)}>
          {all ? "Show fewer" : `Show ${links.length - ROWS} more links`}
        </button>
      ) : null}
      {missing.length > 0 ? <p className="mt-4 text-[13px] text-dim">{missing.join(" ")}</p> : null}
    </section>
  );
}
