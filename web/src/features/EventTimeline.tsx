import { useMemo, useRef, useState } from "react";
import type { TelemetryEvent } from "../lib/api";
import { baseName, describe } from "../lib/processGraph";

const LANE = 100; // px; a taller stack gets thinner marks, not a taller lane
const TRIGGER = 12;
const STACK_WITHIN = 1.1; // % of the window; closer than this, marks would overlap

export function kindLabel(kind: string): string {
  const words = kind.replace(/_/g, " ").replace("dns", "DNS");
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export function sentence(e: TelemetryEvent): string {
  const { verb, target } = describe(e);
  const actor = e.kind === "process_create" ? e.parent_image : e.image;
  return `${actor && actor !== "-" ? baseName(actor) : "Unnamed process"} ${verb} ${target}`;
}

function span(ms: number): string {
  if (ms < 1000) return `${ms} ms`;
  if (ms < 120_000) return `${(ms / 1000).toFixed(1)} s`;
  return ms < 7_200_000 ? `${Math.round(ms / 60_000)} min` : `${Math.round(ms / 3_600_000)} h`;
}

/**
 * Every event in the window, placed by its recorded time in a lane for its kind.
 * Marks that would overlap are stacked at the time of the first.
 */
export function EventTimeline({
  events,
  truncated,
  triggerId,
  tone,
  selected,
  lit,
  litLabel,
  focus,
  onSelect,
}: {
  events: TelemetryEvent[];
  truncated: boolean;
  triggerId: string;
  tone: string;
  selected: string;
  /** Event ids the agent cited, or has fetched so far while a run is going. */
  lit: Set<string>;
  litLabel: string | null;
  /** Event ids to bring forward, or null for no emphasis. */
  focus: Set<string> | null;
  onSelect: (eventId: string) => void;
}) {
  const strip = useRef<HTMLDivElement>(null);
  const [hovered, setHovered] = useState<TelemetryEvent | null>(null);

  const { ordered, lanes, first, total, x } = useMemo(() => {
    const ordered = [...events].sort((a, b) => a.ts.localeCompare(b.ts) || a.event_id.localeCompare(b.event_id));
    const first = Date.parse(ordered[0]?.ts ?? "");
    const total = Date.parse(ordered.at(-1)?.ts ?? "") - first;
    const x = new Map(ordered.map((e) => [e.event_id, total ? ((Date.parse(e.ts) - first) / total) * 100 : 50]));
    const byKind = new Map<string, { e: TelemetryEvent; left: number; row: number; aboveTrigger: boolean }[]>();
    for (const e of ordered) {
      const lane = byKind.get(e.kind) ?? byKind.set(e.kind, []).get(e.kind)!;
      const prev = lane.at(-1);
      const at = x.get(e.event_id)!;
      const stacked = prev && at - prev.left < STACK_WITHIN;
      lane.push({
        e,
        left: stacked ? prev.left : at,
        row: stacked ? prev.row + 1 : 0,
        aboveTrigger: Boolean(stacked && (prev.aboveTrigger || prev.e.event_id === triggerId)),
      });
    }
    const lanes = [...byKind].map(([kind, marks]) => {
      const rows = Math.max(...marks.map((m) => m.row)) + 1;
      const pitch = Math.min(7, Math.max(3, LANE / rows));
      const hasTrigger = marks.some((m) => m.e.event_id === triggerId);
      return { kind, marks, pitch, height: Math.max(rows * pitch + (hasTrigger ? TRIGGER : 0), 14) };
    });
    return { ordered, lanes, first, total, x };
  }, [events, triggerId]);

  if (ordered.length === 0) return null;
  const tabStop = x.has(selected) ? selected : ordered[0]!.event_id;

  function onKeyDown(e: React.KeyboardEvent) {
    const step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
    const next = step && ordered[ordered.findIndex((o) => o.event_id === tabStop) + step];
    if (!next) return;
    e.preventDefault();
    onSelect(next.event_id);
    strip.current?.querySelector<HTMLElement>(`[data-id="${next.event_id}"]`)?.focus();
  }

  return (
    <section aria-label="Event timeline" className="@container rounded-lg bg-panel px-4 pt-5 pb-4 sm:px-5">
      <div
        ref={strip}
        className="strip relative"
        data-focus={focus ? "" : undefined}
        onKeyDown={onKeyDown}
        onMouseLeave={() => setHovered(null)}
      >
        {/* Lines up with the tracks, not with the lane names. */}
        <div aria-hidden className="pointer-events-none absolute inset-y-0 right-2 left-2 overflow-x-clip @min-[40rem]:left-36">
          {x.has(selected) ? <div className="playhead" style={{ transform: `translateX(${x.get(selected)}%)` }} /> : null}
        </div>
        {lanes.map(({ kind, marks, pitch, height }) => (
          <div key={kind} className="relative mb-3 @min-[40rem]:flex @min-[40rem]:items-end">
            <div className="text-[13px] leading-5 text-dim @min-[40rem]:w-34 @min-[40rem]:shrink-0">{kindLabel(kind)}</div>
            <div
              className="relative mx-2 flex-1 @min-[40rem]:mr-2 @min-[40rem]:ml-2"
              style={{ height }}
            >
              {marks.map(({ e, left, row, aboveTrigger }) => {
                const id = e.event_id;
                return (
                  <button
                    key={id}
                    type="button"
                    data-id={id}
                    data-on={focus?.has(id) || id === selected ? "" : undefined}
                    data-lit={lit.has(id) ? "" : undefined}
                    tabIndex={id === tabStop ? 0 : -1}
                    aria-pressed={id === selected}
                    aria-label={`${id}, ${e.ts.slice(11, 23)}, ${sentence(e)}`}
                    onClick={() => onSelect(id)}
                    onMouseEnter={() => setHovered(e)}
                    className="mark"
                    style={
                      {
                        left: `${left}%`,
                        bottom: row * pitch + (aboveTrigger ? TRIGGER + 2 - pitch : 0),
                        height: id === triggerId ? TRIGGER : pitch > 5 ? 5 : pitch - 1,
                        background: id === triggerId ? tone : undefined,
                        // They arrive in the order they were recorded.
                        "--delay": `${Math.round(300 + left * 6 + row * 12)}ms`,
                      } as React.CSSProperties
                    }
                  />
                );
              })}
            </div>
          </div>
        ))}
      </div>

      <div className="mono mt-1 flex flex-wrap justify-between gap-x-4 gap-y-1 @min-[40rem]:flex-nowrap text-xs text-dim @min-[40rem]:pl-36">
        <span>{ordered[0]!.ts.slice(11, 23)}</span>
        <span className="min-w-0 truncate @max-[40rem]:order-last @max-[40rem]:basis-full @min-[40rem]:text-center" aria-hidden={hovered ? true : undefined}>
          {hovered ? (
            <span className="text-accent">
              +{span(Date.parse(hovered.ts) - first)} {sentence(hovered)}
            </span>
          ) : ordered.length === 1 ? (
            "1 event recorded"
          ) : (
            `${truncated ? "First " : ""}${ordered.length} events in ${span(total)}`
          )}
        </span>
        <span>{ordered.length > 1 ? ordered.at(-1)!.ts.slice(11, 23) : ""}</span>
      </div>

      <ul className="mt-4 flex flex-wrap gap-x-5 gap-y-1 text-xs text-dim">
        <li className="flex items-center gap-2">
          <span aria-hidden className="h-3 w-2" style={{ background: tone }} /> Raised the alert
        </li>
        {litLabel ? (
          <li className="flex items-center gap-2">
            <span aria-hidden className="h-1.5 w-3 bg-accent" /> {litLabel}
          </li>
        ) : null}
        <li className="flex items-center gap-2">
          <span aria-hidden className="h-1.5 w-3 bg-mark" /> Recorded
        </li>
      </ul>
    </section>
  );
}
