/**
 * The process graph of one alert, read straight out of its telemetry window.
 *
 * Nothing here is inferred. A link exists only when a recorded event names both
 * of its ends, and it carries those events so a reader can open them. A parent
 * the log does not name stays unnamed, and an event without a PID is tied to no
 * process, even when its image matches.
 */
import type { TelemetryEvent } from "./api";

export interface Proc {
  pid: number | null;
  /** Full image path, or null when the log leaves it blank. */
  image: string | null;
}

export interface Link {
  key: string;
  verb: string;
  target: string;
  pid: number | null;
  events: TelemetryEvent[];
}

export interface ProcessGraph {
  subject: Proc;
  /** Oldest first. `via` is the event that records it starting the next process. */
  ancestors: (Proc & { via: TelemetryEvent })[];
  /** What the alert's process did, then what was done to it. */
  links: Link[];
  /** Events in the window that name no PID, so they cannot be placed. */
  withoutPid: number;
}

/** "C:\Windows\System32\cmd.exe" as "cmd.exe". */
export function baseName(path: string): string {
  return path.split("\\").pop() || path;
}

// Some sensors write "-" where they could not resolve the image.
const image = (path: string | null | undefined) => (path && path !== "-" ? path : null);
const sameImage = (a: string | null | undefined, b: string | null | undefined) =>
  Boolean(image(a) && image(b)) && a!.toLowerCase() === b!.toLowerCase();

/** The event that records this process starting, at or before `until`. */
function creationOf(proc: Proc, events: TelemetryEvent[], until: string): TelemetryEvent | undefined {
  if (proc.pid === null) return undefined;
  return events
    .filter((e) => e.kind === "process_create" && e.pid === proc.pid && sameImage(e.image, proc.image) && e.ts <= until)
    .at(-1);
}

export function describe(e: TelemetryEvent): { verb: string; target: string; pid: number | null } {
  switch (e.kind) {
    case "process_create":
      return { verb: "started", target: baseName(e.image ?? "unnamed process"), pid: e.pid ?? null };
    case "process_access":
      return { verb: "accessed", target: baseName(e.target_image ?? "unnamed process"), pid: e.target_pid ?? null };
    case "image_load":
      return { verb: "loaded", target: baseName(e.target_path ?? "unnamed module"), pid: null };
    case "network_connect":
      return { verb: "connected to", target: `${e.dest_host ?? e.dest_ip}:${e.dest_port}`, pid: null };
    case "dns_query":
      return { verb: "looked up", target: e.query ?? "unnamed host", pid: null };
    case "file_create":
      return { verb: "wrote", target: e.target_path ?? "unnamed file", pid: null };
    case "registry_set":
      return { verb: "set", target: e.target_path ?? "unnamed key", pid: null };
    default:
      return { verb: e.kind.replace(/_/g, " "), target: e.target_path ?? e.details ?? "no detail", pid: null };
  }
}

// Sysmon stamps some events a few milliseconds before the process_create they follow
// (at most 10 ms across the shipped cases). Same PID, same path, same process.
const CLOCK_SLACK_MS = 50;

// A child process or a connection says more than another module load.
const RANK = ["process_create", "network_connect", "dns_query", "file_create", "scheduled_task", "service_install", "registry_set"];
function rank(link: Link): number {
  if (link.verb === "accessed by") return 99;
  const kind = link.events[0]!.kind;
  if (kind === "image_load") return 98;
  return RANK.includes(kind) ? RANK.indexOf(kind) : 50;
}

/** `unordered` is every event in the window; `triggerId` is the one that raised the alert. */
export function processGraph(unordered: TelemetryEvent[], triggerId: string): ProcessGraph | null {
  const events = [...unordered].sort((a, b) => a.ts.localeCompare(b.ts) || a.event_id.localeCompare(b.event_id));
  const trigger = events.find((e) => e.event_id === triggerId);
  if (!trigger) return null;

  const subject: Proc = { pid: trigger.pid ?? null, image: image(trigger.image) };
  const born = trigger.kind === "process_create" ? trigger : creationOf(subject, events, trigger.ts);

  const ancestors: ProcessGraph["ancestors"] = [];
  let step = born;
  while (step) {
    const parent: Proc = { pid: step.ppid ?? null, image: image(step.parent_image) };
    ancestors.unshift({ ...parent, via: step });
    const earlier = creationOf(parent, events, step.ts);
    step = ancestors.some((a) => a.via === earlier) ? undefined : earlier;
  }

  // Windows hands a PID out again once its process ends, so the same number
  // after a later process_create is a different process.
  const reused = events.find(
    (e) => e.kind === "process_create" && e.pid === subject.pid && e !== born && e.ts > trigger.ts,
  );
  const start = born ? Date.parse(born.ts) - CLOCK_SLACK_MS : -Infinity;
  const links = new Map<string, Link>();
  const add = (verb: string, target: string, pid: number | null, e: TelemetryEvent) => {
    const key = `${verb}|${target.toLowerCase()}|${pid ?? ""}`;
    const link = links.get(key);
    if (link) link.events.push(e);
    else links.set(key, { key, verb, target, pid, events: [e] });
  };

  if (subject.pid !== null) {
    for (const e of events) {
      if (e === born || Date.parse(e.ts) < start || (reused && e.ts >= reused.ts)) continue;
      const own =
        e.kind === "process_create"
          ? e.ppid === subject.pid && sameImage(e.parent_image, subject.image)
          : e.pid === subject.pid && sameImage(e.image, subject.image);
      if (own) {
        const { verb, target, pid } = describe(e);
        // Dozens of DLL loads are one link; each is still its own mark on the timeline.
        add(verb, e.kind === "image_load" ? "modules" : target, pid, e);
      } else if (e.kind === "process_access" && e.target_pid === subject.pid && sameImage(e.target_image, subject.image)) {
        add("accessed by", baseName(e.image ?? "unnamed process"), e.pid ?? null, e);
      }
    }
  }

  const alerted = (link: Link) => Number(link.events.includes(trigger));
  return {
    subject,
    ancestors,
    links: [...links.values()].sort((a, b) => alerted(b) - alerted(a) || rank(a) - rank(b)),
    withoutPid: events.filter((e) => e.pid == null).length,
  };
}
