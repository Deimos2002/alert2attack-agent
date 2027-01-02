// Runs before the app on the examples page: its own requests are answered from saved files. No server is behind it.
// window.SAVED = { base, home: where to get the app, api: paths to answer (RegExp), search(path, body, hit) }
(() => {
  const C = window.SAVED, real = window.fetch.bind(window);
  const answer = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  const name = (text) => text.replace(/[^\w./-]/g, "_");

  // What a visitor decides stays in their own browser, newest first. Without storage it lasts until the page closes.
  let decided = [];
  try { decided = JSON.parse(localStorage.getItem(C.base)) ?? []; } catch { /* storage is off */ }
  const decide = (row) => {
    decided = [row, ...decided];
    try { localStorage.setItem(C.base, JSON.stringify(decided)); } catch { /* storage is off */ }
    return row;
  };

  window.fetch = async (input, init = {}) => {
    const url = new URL(typeof input === "string" ? input : input.url ?? input, document.baseURI);
    const path = decodeURIComponent(url.pathname.startsWith(C.base) ? url.pathname.slice(C.base.length) : url.pathname.slice(1));
    if (url.origin !== location.origin || !C.api.test(path)) return real(input, init);
    const reading = (init.method ?? "GET") === "GET";
    const [, job, kind] = path.match(/^investigations\/([^/]+)\/(feedback|review)$/) ?? [];
    if (kind && !reading) {
      const scenario = location.pathname.split("/cases/")[1]?.replace(/\/$/, "");
      const row = { ...JSON.parse(init.body), kind, job_id: job, scenario_id: scenario, reviewer: "you", created_at: new Date().toISOString() };
      return answer(decide({ id: String(decided.length + 1), ...row }), 201);
    }
    if (kind) return answer(decided.filter((d) => d.kind === "feedback" && d.job_id === job));
    if (path === "reviews") return answer(decided.filter((d) => d.kind === "review" && d.scenario_id === url.searchParams.get("scenario_id")));

    const q = url.searchParams.get("q")?.toLowerCase();
    url.searchParams.delete("q");
    const found = reading && await real(`${C.base}saved/${name(path + (url.search ? `~${url.search.slice(1)}` : ""))}.json`);
    if (!found || !found.ok) return answer({ detail: "This page only shows saved examples. To do this, run the app on your computer." }, 503);
    const body = await found.json();
    return answer(q ? C.search(path, body, (texts) => texts.some((t) => t?.toLowerCase().includes(q))) : body);
  };

  document.addEventListener("DOMContentLoaded", () => {
    const bar = document.createElement("aside");
    bar.id = "saved-bar";
    bar.setAttribute("aria-label", "Saved examples");
    bar.innerHTML = `<p><b>Saved examples</b><span>The model answered each alert once. What you click stays in this browser.</span></p><a href="${C.home}">Run it yourself</a>`;
    document.body.prepend(bar);
  });
})();
