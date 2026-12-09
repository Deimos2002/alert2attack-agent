import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { EmptyState, ErrorBox, Spinner } from "../components/ui";
import { api, type SearchHit, type SearchMode } from "../lib/api";

const MODE_HELP: Record<SearchMode, string> = {
  lexical: "shared words (BM25)",
  dense: "meaning (embeddings in Qdrant)",
  hybrid: "both, fused by rank",
};

/** Which channels ranked a hit, and where. Shows whether it came from meaning,
 * from shared words, or from both. */
function ChannelBadges({ hit }: { hit: SearchHit }) {
  const ranks = hit.channel_ranks ?? {};
  return (
    <span className="flex flex-wrap gap-x-3">
      {Object.entries(ranks).map(([channel, rank]) => (
        <span
          key={channel}
          className="mono text-xs text-dim"
        >
          {channel} #{rank}
        </span>
      ))}
    </span>
  );
}

/**
 * Search over ATT&CK techniques.
 *
 * The query and mode live in the URL, so a search is a link. It submits on Enter
 * rather than on every keystroke: with a dense channel each search embeds the
 * query, and there is no reason to do that per character.
 */
export function SearchPage() {
  const [params, setParams] = useSearchParams();
  const q = params.get("q") ?? "";
  const mode = (params.get("mode") as SearchMode | null) ?? undefined;
  const [draft, setDraft] = useState(q);

  const { data, isFetching, error } = useQuery({
    queryKey: ["search", q, mode],
    queryFn: () => api.searchTechniques(q, mode),
    enabled: q.trim().length >= 2,
  });

  function submit(next: { q?: string; mode?: SearchMode | "" }) {
    const merged = new URLSearchParams(params);
    const nq = next.q ?? q;
    if (nq) merged.set("q", nq);
    else merged.delete("q");
    const nm = next.mode === undefined ? mode : next.mode;
    if (nm) merged.set("mode", nm);
    else merged.delete("mode");
    setParams(merged, { replace: true });
  }

  const vendored = data?.corpus_source === "vendored";

  return (
    <div className="max-w-4xl pt-6">
      <h1 className="text-[2rem] leading-tight font-semibold tracking-tight">Search ATT&amp;CK techniques</h1>
      <p className="mt-4 max-w-[58ch] text-[15px] leading-relaxed">
        Describe a behavior in plain words. Hits are candidates, not evidence: an agent still has to look a technique up
        before it can cite it.
      </p>

      <form
        className="mt-8 flex flex-wrap gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          submit({ q: draft });
        }}
      >
        <input
          type="search"
          aria-label="Behavior"
          value={draft}
          onChange={(e) => setDraft(e.target.value)}
          placeholder="e.g. a script host runs code downloaded from a URL"
          className="field min-w-0 flex-1 basis-72"
        />
        <select
          aria-label="Search mode"
          value={mode ?? ""}
          onChange={(e) => submit({ mode: e.target.value as SearchMode | "" })}
          className="field max-w-full"
        >
          <option value="">Default mode</option>
          {(data?.available_modes ?? ["lexical"]).map((m) => (
            <option key={m} value={m}>
              {m}: {MODE_HELP[m]}
            </option>
          ))}
        </select>
        <button
          type="submit"
          className="btn btn-primary"
        >
          Search
        </button>
      </form>

      {vendored ? (
        <div className="mt-4 max-w-[70ch] text-sm leading-relaxed text-suspicious">
          Searching the {data?.n_techniques} techniques vendored with the agent, not the full
          ATT&amp;CK catalog. Put the catalog at <span className="mono">datasets/raw/attack_catalog.json</span>{" "}
          for real results.
        </div>
      ) : null}

      <div className="mt-8">
        {error ? <ErrorBox error={error} /> : null}
        {isFetching ? <Spinner label="Searching" /> : null}

        {data && !isFetching ? (
          <div>
            <p className="mb-3 text-[13px] text-dim">
              {data.hits.length} results from {data.n_techniques} techniques, {data.mode} search
              {data.embedder ? `, ${data.embedder}` : ""}
              {data.catalog_revision ? `, ${data.catalog_revision}` : ""}
            </p>
            {data.hits.length === 0 ? (
              <EmptyState
                title="Nothing matched."
                hint="Lexical search needs shared words. A dense channel matches on meaning when one is configured."
              />
            ) : (
              <ol>
                {data.hits.map((hit, i) => (
                  <li
                    key={hit.doc_id}
                    className="rise flex flex-wrap items-baseline gap-x-4 gap-y-1 px-3 py-2.5 odd:bg-panel"
                    style={{ "--delay": `${i * 25}ms` } as React.CSSProperties}
                  >
                    <span className="mono w-6 text-right text-xs text-dim">{hit.rank}</span>
                    <span className="mono w-24 text-sm text-accent">
                      {hit.doc_id.replace("attack-", "")}
                    </span>
                    <span className="flex-1 text-[15px] text-accent">{hit.title}</span>
                    <ChannelBadges hit={hit} />
                  </li>
                ))}
              </ol>
            )}
          </div>
        ) : null}
      </div>
    </div>
  );
}
