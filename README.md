# Alert2Attack

[![CI](https://github.com/Deimos2002/alert2attack-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/Deimos2002/alert2attack-agent/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![Azure Container Apps](https://img.shields.io/badge/deployed%20on-Azure%20Container%20Apps-0078D4)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Alert2Attack helps security analysts investigate Windows endpoint alerts. Open a case to see
what ran, why the agent flagged it and what to check next. Select a citation to inspect the recorded event.

[See the saved examples](https://deimos2002.github.io/alert2attack-agent/) ·
[Open the live demo](https://alert2attack-demo.ashyisland-fb3eded8.italynorth.azurecontainerapps.io/) ·
[Follow an investigation](#investigation-walkthrough) ·
[Run locally](#getting-started) ·
[Explore the API](#api)

![Dark mode alert queue showing Windows alerts and their triggering commands.](docs/img/queue-dark.png)

[View the queue in light mode](docs/img/queue-light.png)

The saved examples open at once. The live demo sleeps when nobody uses it, so its first page can take up to a minute.

## Features

- **Alert queue.** Search 34 recorded scenarios by program or command. Four have completed investigations to explore.
- **Evidence.** Select a process link or timeline event to see the underlying Windows record.
- **Analyst review.** Dispute a claim, approve or reject a recommendation, or add context and rerun the case.
  Approval records a decision. The app cannot isolate a host or stop a process.
- **Live investigations.** The demo uses Azure OpenAI `gpt-5-mini` for up to 20 live runs per day,
  then falls back to a scripted replay. The four saved examples come from a local 7B model.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/case-dark.png">
  <img src="docs/img/case-light.png" alt="Case view with a malicious verdict, proposed actions and evidence for the mshta alert.">
</picture>

## Investigation walkthrough

1. Open the [recorded mshta case](https://deimos2002.github.io/alert2attack-agent/cases/otrf_cmd_mshta_vbscript_execute_psh).
2. In the process graph, select the link from `cmd.exe` to `mshta.exe`. The evidence panel shows the process access.
3. Move one event forward in the timeline. Event `ev-0008` shows `cmd.exe` starting `mshta.exe`.
   Compare the command line with the agent's explanation.
4. Open the `T1218.005` citation for the ATT&CK description. Decide whether the recorded activity supports the recommendation.

## Architecture

```mermaid
flowchart LR
  UI[React console] --> API[FastAPI]
  API --> Graph[LangGraph investigation]
  Graph --> Tools[Event store and Sigma rules]
  Tools --> Model[Azure OpenAI or Ollama]
  Model --> Check[Evidence and verdict checks]
  Check --> Case[Case file]
  Case --> UI
```

### How the app checks an answer

In the demo, the model reads the event window and cites the events behind its interpretation.
An attempted attack needs the trigger and a second distinct event. Code checks citations, applies
verdict rules and derives the next steps. An analyst can inspect the evidence behind each decision.
Valid citations alone cannot establish that an interpretation is correct.

## Design choices

| Choice | Reason |
|---|---|
| Separate evidence from labels | The investigator receives a public scenario. Only the evaluator needs the answer key. |
| Read a small window in one call | The model sees related events together. Larger windows fall back to the tool loop. |
| Give the model Windows reference facts | [RunOnce](https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys) can finish setup. [Sysmon event 10](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) records access permissions without proving a memory dump. |
| Keep uncertainty visible | The agent can return suspicious or insufficient evidence when it cannot justify a firm verdict. |

## Results

### Azure development scorecard, 31 December 2026

Both versions used Azure `gpt-5-mini` on the same 61 attack and 39 benign alerts.
The updated agent matched **87 of 100** labels. These cases guided development, so the score
does not estimate accuracy on unseen alerts.

| Measure | Previous | Updated |
|---|---:|---:|
| Exact verdicts | 69/100 | 87/100 |
| Attacks classified as malicious | 55/61 | 59/61 |
| Attacks classified as benign | 0 | 0 |
| Benign alerts cleared | 14/39 | 28/39 |
| Benign alerts classified as malicious | 12 | 2 |
| Cases with a prohibited recommendation | 12 | 2 |
| Mean time per case | 4.08 s | 12.39 s |

The other 11 misses were seven suspicious verdicts and four insufficient-evidence verdicts.
The updated run used medium reasoning effort. Replaying earlier answers with revised rules gave
90/100; the table uses fresh responses for every case.

[Per-case scorecard](docs/experiments/azure-triage-100.json) · [Evaluation method](#evaluation)

### Evidence checks, 1 January 2027

Rules now compare the model's answer with the recorded processes. Both columns replay the same `gpt-5-mini` answers
on 531 alerts. The rules were written from these cases, so the score does not estimate accuracy on unseen alerts.

| Measure | Before | After |
|---|---:|---:|
| Exact verdicts | 426/531 | 446/531 |
| Attacks classified as malicious | 213/240 | 232/240 |
| Attacks classified as benign | 0 | 0 |
| Benign alerts classified as malicious | 43/291 | 10/291 |
| Benign alerts with a disruptive recommendation | 43 | 0 |

Earlier revisions detected no more attacks than the previous version on new recordings, most recently 31 of 35 each.
This revision has not had a blind test and is not in the live demo.
[EXP-020](docs/experiments/EXP-020-windows-evidence.md) has the method and limits.

### Earlier test sets

[EXP-008](docs/experiments/EXP-008-one-call-read.md) compares one read with a tool loop.
[EXP-009](docs/experiments/EXP-009-short-answer.md) measures shorter model outputs.
[EXP-010](docs/experiments/EXP-010-fresh-sources.md) introduces the first 68 cases in this scorecard.
The [previous technical overview](https://github.com/Deimos2002/alert2attack-agent/blob/737751f99cb9d241e141b66194af3c39c5420c6d/README.md)
preserves the earlier design rationale and benchmark tables.

## Tech stack

Python 3.12, LangGraph, FastAPI, SQLite, React, TypeScript, Vite, Docker and Azure Container Apps.

## Getting started

Install [uv](https://docs.astral.sh/uv/) and Node.js 22. Start the API:

```bash
uv sync --frozen
uv run alert2attack serve --host 127.0.0.1 --port 8000
```

In a second terminal:

```bash
npm --prefix web ci
npm --prefix web run dev
```

Open [localhost:5173](http://localhost:5173). The default development console uses scripted replay
and needs no key. See the [CLI guide](docs/RUN.md) for other ways to run an investigation.

## API

```bash
curl http://127.0.0.1:8000/scenarios
curl -H 'Content-Type: application/json' -d '{"scenario_id":"otrf_empire_launcher_vbs","model":"replay"}' \
  http://127.0.0.1:8000/investigations
```

### Reading a response

Use the returned `id` with `GET /investigations/{id}`. Once the job succeeds, read
`result.case_file.verdict`, `summary` and `next_actions`. Resolve a citation with
`GET /investigations/{id}/evidence/{evidence_id}`. [Local API schema](http://127.0.0.1:8000/openapi.json).

## Configuration

| Variable | Purpose |
|---|---|
| `ALERT2ATTACK_READ_WINDOW`, `ALERT2ATTACK_GROUND_TECHNIQUES` | Set both to `1` for the evaluated workflow. Both default to off. |
| `ALERT2ATTACK_TEACHER_BASE_URL`, `ALERT2ATTACK_TEACHER_MODEL` | Azure endpoint ending in `/openai/v1` and model deployment name. |
| `OPENAI_API_KEY` | For Azure, supply the Azure resource key through a secret. |
| `ALERT2ATTACK_DAILY_LIVE_RUNS` | Daily live request cap. In-memory counters reset on restart. |
| `ALERT2ATTACK_JOBS_DB` | SQLite path for persistent jobs and reviews. |
| `CONSOLE_USER`, `CONSOLE_PASSWORD_HASH` | Optional single-operator sign-in. |

## Deployment

[CI](.github/workflows/ci.yml) runs browser tests against the Docker image before publishing
to GitHub Container Registry from `main`. The Azure deployment job requires OIDC configuration.
For a manual release, set `RELEASE_SHA` to a tested commit with a published image:

```bash
az containerapp update -n alert2attack-demo -g rg-copilot \
  --image "ghcr.io/deimos2002/alert2attack-agent:${RELEASE_SHA}" --output none
```

## Evaluation

Use the sources in [build_holdout4.py](scripts/build_holdout4.py) and the two
[Nextron v0.8.5](https://github.com/NextronSystems/evtx-baseline/releases/tag/v0.8.5) archives
`win10-client.tgz` and `win2022-ad.tgz`. The fifth set takes the first match per host, rule
and program in each log. Labels come from recording provenance. The raw recordings stay local.

<details>
<summary>Build both sets and score them on Azure (billable)</summary>

The fourth builder replaces its output directory and uses a `tar` build with ZIP encryption support.
Configure Azure as above, leave `EXPLABS_API_KEY` unset and run in Bash:

```bash
uv run --with evtx python scripts/build_holdout4.py "$UNPACKED_SOURCES"
uv run --with evtx python scripts/build_holdout5.py "$ARCHIVES" datasets/raw/holdout5
export ALERT2ATTACK_READ_WINDOW=1 ALERT2ATTACK_GROUND_TECHNIQUES=1
for n in 4 5; do
  uv run python scripts/bench_agent.py --model teacher --split test \
    --root "datasets/raw/holdout$n" --out "reports/bench/azure$n.json"
done
uv run python scripts/check_triage_run.py reports/bench/azure4.json reports/bench/azure5.json
```

</details>

## Security and privacy

Keep unauthenticated development servers on loopback. Hosted investigations send event data
to the configured provider. Use only the bundled examples on the public demo and keep sensitive
details out of feedback. Treat recorded commands as untrusted data and never execute them.

## Testing

```bash
uv sync --frozen --group retrieval
uv run ruff check .
uv run mypy
uv run pytest
npm --prefix web run typecheck
npm --prefix web run build
```

## Project structure

| Path | Contents |
|---|---|
| [src/alert2attack](src/alert2attack) | Agent, evidence tools, verifier, API and evaluation metrics |
| [web](web) | Console and Playwright tests |
| [datasets](datasets) | Scenarios, manifests and recorded demo runs |
| [scripts](scripts) | Dataset builders and benchmarks |
| [docs/experiments](docs/experiments) | Experiment reports and scorecards |

## Limitations and roadmap

Each case covers one host and one alert. The 32 additional benign alerts come from just two recordings,
and several share surrounding events. The next evaluation needs independently reviewed alerts from new hosts,
especially for legitimate LSASS access. The current agent also takes about three times as long per case.

## Contributing

Run the [checks](#testing) before opening a pull request. For verdict changes, include regression
tests and report false alarms and missed attacks separately. Keep the scoring metrics frozen.

## License and data

- Code: [MIT](LICENSE).
- Rules and techniques: [Sigma and ATT&CK attribution](src/alert2attack/knowledge/data/ATTRIBUTION.md).
- Recordings: [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets),
  [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES),
  [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack)
  and [Nextron evtx-baseline](https://github.com/NextronSystems/evtx-baseline). Each source retains its own terms.
