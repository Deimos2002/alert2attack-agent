import { expect, test } from "@playwright/test";
import type { EventPage, ScenarioDetail, ScenarioSummary, TelemetryEvent } from "../src/lib/api";
import { baseName, processGraph } from "../src/lib/processGraph";

const event = (over: Partial<TelemetryEvent>): TelemetryEvent =>
  ({ event_id: "ev-0001", kind: "process_create", ts: "2020-01-01T00:00:01Z", host: "H", source: "sysmon", ...over }) as TelemetryEvent;

// Every case that ships with the console, checked against the raw events the API returns.
test("every link in every case is backed by events that name both ends", async ({ request }) => {
  const cases = (await (await request.get("/scenarios")).json()) as ScenarioSummary[];
  expect(cases).toHaveLength(33);

  for (const { scenario_id } of cases) {
    const detail = (await (await request.get(`/scenarios/${scenario_id}`)).json()) as ScenarioDetail;
    const page = (await (await request.get(`/scenarios/${scenario_id}/events?limit=500`)).json()) as EventPage;
    expect(page.next_cursor, scenario_id).toBeNull();
    const graph = processGraph(page.events, detail.trigger_event_id);
    expect(graph, scenario_id).not.toBeNull();
    const { subject, ancestors, links } = graph!;

    [...ancestors, subject].slice(1).forEach((child, i) => {
      const parent = ancestors[i]!;
      expect(parent.via.kind).toBe("process_create");
      expect([parent.via.ppid ?? null, parent.via.pid ?? null]).toEqual([parent.pid, child.pid]);
      expect(parent.via.image?.toLowerCase()).toBe(child.image?.toLowerCase());
      if (parent.image) expect(parent.via.parent_image).toBe(parent.image);
    });

    for (const link of links) {
      for (const e of link.events) {
        const actor = e.kind === "process_create" ? e.ppid : link.verb === "accessed by" ? e.target_pid : e.pid;
        expect(actor, `${scenario_id} ${e.event_id}`).toBe(subject.pid);
        if (link.verb === "started") expect([baseName(e.image!), e.pid ?? null]).toEqual([link.target, link.pid]);
        if (link.verb === "accessed") expect([baseName(e.target_image!), e.target_pid]).toEqual([link.target, link.pid]);
        if (link.verb === "accessed by") expect([baseName(e.image!), e.pid]).toEqual([link.target, link.pid]);
      }
    }
  }
});

test("a reused PID, a blank parent and a missing PID create no link", () => {
  const dns = (id: string, second: number, query: string, pid?: number) =>
    event({ event_id: id, ts: `2020-01-01T00:00:0${second}Z`, kind: "dns_query", pid, image: "C:\\a.exe", query });
  const trigger = event({ event_id: "ev-0002", pid: 10, ppid: 5, image: "C:\\a.exe", parent_image: "-" });
  const reborn = event({ event_id: "ev-0005", ts: "2020-01-01T00:00:03Z", pid: 10, ppid: 6, image: "C:\\a.exe" });

  const graph = processGraph(
    [dns("ev-0006", 4, "later process", 10), reborn, dns("ev-0004", 2, "no pid"), dns("ev-0003", 2, "own", 10), dns("ev-0001", 0, "earlier process", 10), trigger],
    "ev-0002",
  )!;
  expect(graph.ancestors.map((a) => [a.pid, a.image])).toEqual([[5, null]]);
  expect(graph.links.map((l) => l.target)).toEqual(["own"]);
  expect(graph.withoutPid).toBe(1);

  const noPid = event({ ppid: 5, image: "C:\\a.exe", parent_image: "C:\\b.exe" });
  expect(processGraph([noPid, dns("ev-0004", 2, "no pid")], "ev-0001")!.links).toEqual([]);
});
