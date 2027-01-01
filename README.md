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
[View results](#results) ·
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
  then falls back to a scripted replay. The [four saved cases](datasets/demo/recorded_runs.json)
  use the local Ollama configuration. One [LSASS case](datasets/demo/recorded_runs.json#L349-L359)
  needed no model call.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/case-dark.png">
  <img src="docs/img/case-light.png" alt="Case view with a malicious verdict, proposed actions and evidence for the mshta alert.">
</picture>

## Investigation walkthrough

> `cmd.exe` started `mshta.exe` on WORKSTATION5. Is there enough evidence to recommend isolating the host?

Open the [48-event case](https://deimos2002.github.io/alert2attack-agent/cases/otrf_cmd_mshta_vbscript_execute_psh)
and the [same alert with only the process start](https://deimos2002.github.io/alert2attack-agent/cases/otrf_cmd_mshta_vbscript_execute_psh_nee).
The agent recommends isolation in the first case. In the second, it asks for more evidence.
You can follow both saved investigations without starting a live run.

<details>
<summary>1. Which event triggered the alert?</summary>

In the full case, select the link from `cmd.exe` to `mshta.exe` in the process graph.
The first record shows one process accessing another. Move forward one event to see the launch.

| Time (UTC) | Windows event | What it establishes |
|---|---|---|
| 06:57:59.853 | [`ev-0007`](datasets/scenarios/otrf_cmd_mshta_vbscript_execute_psh/events.jsonl#L7) | `cmd.exe` (PID 5888) accessed `mshta.exe` (PID 10980). |
| 06:57:59.855 | [`ev-0008`](datasets/scenarios/otrf_cmd_mshta_vbscript_execute_psh/events.jsonl#L8) | The process creation record names `cmd.exe` as the parent and shows a request to run a PowerShell service query. |
| 06:57:59.865 | [`ev-0009`](datasets/scenarios/otrf_cmd_mshta_vbscript_execute_psh/events.jsonl#L9) | `mshta.exe` loaded `kernel32.dll`. |

The [alert manifest](datasets/scenarios/otrf_cmd_mshta_vbscript_execute_psh/manifest.yaml#L8-L15)
identifies `ev-0008` as the trigger. The [Sigma rule](src/alert2attack/knowledge/data/sigma/win_susp_mshta.yaml)
matches the executable name. Its false-positive notes mention legacy software that uses HTA helpers.
The command line helps explain why this particular launch deserves a closer look.

</details>

<details>
<summary>2. What did the model see, and where did the ATT&CK citation come from?</summary>

The [tool trace](datasets/demo/recorded_runs.json#L581-L665) records four calls. The agent
fetched the alert, looked up the rule and technique, then read all 48 events. Each tool
registered the IDs it returned so the verifier could check citations later.

| Part of the saved run | What to look for |
|---|---|
| [Prompt and event text](datasets/demo/recorded_runs.json#L565-L573) | The agent groups repeated library loads to keep the event list short. |
| [Qwen 2.5 7B response](datasets/demo/recorded_runs.json#L574-L577) | The model picked `ev-0008` and `ev-0009`, classified the activity as `ran_outside_code` and gave it high confidence. |
| [Final timeline](datasets/demo/recorded_runs.json#L464-L479) | The agent used the event records to supply the timestamps and name the library in the second entry. |
| [Technique and citations](datasets/demo/recorded_runs.json#L480-L489) | `attack-T1218.005` supplies the definition of [Mshta](https://attack.mitre.org/techniques/T1218/005/). `ev-0008` shows the behaviour on this host. |

The rule carries the `T1218.005` tag. The [technique mapping](src/alert2attack/agent/window_read.py#L313-L323)
starts with those tags and checks the process chain. The model didn't have to recall a technique ID.

</details>

<details>
<summary>3. Why did the same classification lead to different recommendations?</summary>

Both responses selected `ran_outside_code` with high confidence. In the shorter recording,
the [only event](datasets/scenarios/otrf_cmd_mshta_vbscript_execute_psh_nee/events.jsonl#L1)
is the same process start, now numbered `ev-0001`. The [trace notes](datasets/demo/recorded_runs.json#L823-L827)
show exactly where the agent changed the initial verdict.

| Saved case | Final verdict | Recommendations |
|---|---|---|
| [48 events](datasets/demo/recorded_runs.json#L453-L543) | `malicious` | Isolate the host, stop the process tree and escalate. |
| [One event](datasets/demo/recorded_runs.json#L682-L747) | `not_enough_evidence` | Collect the script and escalate. |

The [thin-window check](src/alert2attack/agent/thin_window.py) recognises that the shorter
recording ends at launch. The [full case](datasets/demo/recorded_runs.json#L670-L677) and the
[short case](datasets/demo/recorded_runs.json#L829-L836) both passed citation checks.
Even in the longer case, loading a DLL doesn't establish that the PowerShell query succeeded.
The [saved case](datasets/demo/recorded_runs.json#L539-L541) leaves a question for the analyst:
was this an authorised security test?

</details>

## Architecture

FastAPI opens a recorded scenario for each investigation. LangGraph coordinates the tools
and model. The diagram follows a fresh investigation from the console to analyst review.
Opening a saved case reads the result directly from the job store.

```mermaid
flowchart TD
    Data["Windows recording and alert manifest"] --> Case["Public scenario without evaluation labels"]
    UI["React console or API caller"] --> API["FastAPI: create investigation"]
    API --> Start["LangGraph: open alert and register evidence"]
    Case --> Start
    Start --> Route{"Read window enabled?"}
    Route -->|Yes| Page["Look up rule and techniques, read up to 50 events"]
    Route -->|No| Plan["Plan investigation"]
    Plan --> Tools["Query evidence with tools"]
    Page -->|More pages| Tools
    Page -->|Complete| Rule{"Query-only LSASS rule applies?"}
    Rule -->|Yes| Draft["Build case file"]
    Rule -->|No| Model["Model selects events and describes activity"]
    Model --> Evidence["Check the selected events against recorded process lifetimes"]
    Evidence --> Draft
    Tools --> Write["Write from tool results and evidence IDs"]
    Write --> Draft
    Draft --> Check{"Citations and case checks pass?"}
    Check -->|Retry available| Repair["Repair draft, up to twice"]
    Repair --> Check
    Check -->|Retries exhausted| Clean["Remove unsupported claims"]
    Check -->|Yes| Decide["Apply verdict rules and derive actions"]
    Clean --> Decide
    Decide --> Store[("Job store: case file, trace and verification")]
    Store --> Review["Analyst inspects evidence and records decisions"]
```

### How the agent checks a case

1. The [scenario loader](src/alert2attack/domain/scenario.py#L105-L109) removes the answer key.
   The [tools](src/alert2attack/tools/) record the evidence IDs they return for this run.
2. With [window reading](src/alert2attack/agent/graph.py#L228-L257) enabled, the agent can
   [close a query-only LSASS case](src/alert2attack/agent/graph.py#L564-L592) without a model call.
   Otherwise the [prompt](src/alert2attack/agent/window_read.py#L118-L162) asks for a short account.
   If the model selects `attempted_abuse`, the [case builder](src/alert2attack/agent/window_read.py#L514-L534)
   requires the trigger and a second distinct event. A decoded copy of the trigger counts only once.
3. [Windows activity checks](src/alert2attack/agent/windows_activity.py) compare the account with
   the recording. For example, a file transfer by another process can send a `rundll32` alert
   to an analyst for review.
4. The [verifier](src/alert2attack/verify/verify.py) checks citations against the run's evidence
   ledger. After unsuccessful [repairs](src/alert2attack/agent/graph.py#L676-L765), the agent
   [removes claims that fail validation](src/alert2attack/verify/degrade.py).
5. [Verdict rules](src/alert2attack/agent/graph.py#L467-L530) account for limited telemetry,
   LSASS access rights and decoded scripts. In window mode a separate
   [evidence check](src/alert2attack/agent/next_steps.py#L304-L323) can defer containment to an analyst.
   [Analyst feedback](src/alert2attack/api/routes/reviews.py) stays attached to the original run.
   A guided rerun creates a separate job.

[Architecture and data flow](docs/ARCHITECTURE.md) · [Retrieval evaluation](docs/RETRIEVAL_EVAL.md)

## Design choices

| Choice | Reason and evidence | Trade-off |
|---|---|---|
| Read small cases together | In [EXP-008](docs/experiments/EXP-008-one-call-read.md#L47-L58), mean input fell from 20,927 to 5,589 tokens per case. | The comparison used 13 cases. Larger windows still need tools. |
| Ask for a short account | In [EXP-009](docs/experiments/EXP-009-short-answer.md#L21-L27), the model wrote about 240 tokens instead of 1,160. Code supplies timestamps and technique IDs. | A valid ID can still refer to the wrong event. |
| Check Windows permissions | [Sysmon event 10](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon) records process access. The [LSASS rules](src/alert2attack/agent/lsass_fp.py) distinguish query access from permission to read memory. | Permission alone can't establish whether a process copied credentials. |
| Allow an inconclusive verdict | The [short recording](datasets/demo/recorded_runs.json#L823-L827) shows why the agent can withhold an isolation recommendation. | An analyst still needs to collect evidence. Eight attacks in the [531-alert scorecard](#results) remained suspicious. |

## Results

### Evidence checks on 531 development alerts, 1 January 2027

The revised agent checks the model's verdict against recorded process activity.
Both versions replayed the same Azure `gpt-5-mini` answers.

| Measure | Before | After |
|---|---:|---:|
| Exact verdicts | 426/531 | 446/531 |
| Attacks classified as malicious | 213/240 | 232/240 |
| Attacks classified as benign | 0 | 0 |
| Benign alerts classified as malicious | 43/291 | 10/291 |
| Benign alerts with a disruptive recommendation | 43 | 0 |

The revised agent classified **96.7% of attacks** as malicious and matched **84.0% of all labels**.
It sent the other eight attacks to an analyst as suspicious. On the ten benign alerts it called
malicious, it recommended urgent review and evidence collection. Thirty of the original 43
disruptive recommendations involved repeated launches of one `rundll32` command.

[Per-case scorecard](docs/experiments/2027-01-01-windows-evidence.json) · [Evaluation method](docs/experiments/EXP-020-windows-evidence.md)

<details>
<summary>Earlier Azure development scorecard: 100 alerts, 31 December 2026</summary>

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

The updated agent flagged two benign cases as malicious:
[`h4_base_win2022_04_susp_rundll32`](docs/experiments/azure-triage-100.json#L45-L56) and
[`h5_0026`](docs/experiments/azure-triage-100.json#L1305-L1316). The previous version cleared
both. These were also the two updated cases with a prohibited recommendation.

Of the other 11 misses, two attacks and five benign alerts came back as `suspicious`.
The remaining four benign alerts received `not_enough_evidence`.
The updated run used medium reasoning effort. Replaying earlier answers with revised rules gave
90/100; the table uses fresh responses for every case.

[Per-case scorecard](docs/experiments/azure-triage-100.json) · [Evaluation method](#evaluation)

</details>

### Earlier test sets

[EXP-008](docs/experiments/EXP-008-one-call-read.md) compares one read with a tool loop.
[EXP-009](docs/experiments/EXP-009-short-answer.md) measures shorter model outputs.
[EXP-010](docs/experiments/EXP-010-fresh-sources.md) introduces the first 68 cases in the December scorecard.
The other 32 are benign alerts from two Nextron recordings.
The [previous technical overview](https://github.com/Deimos2002/alert2attack-agent/blob/737751f99cb9d241e141b66194af3c39c5420c6d/README.md)
preserves the earlier design rationale and benchmark tables.

## Tech stack

| Layer | Technology |
|---|---|
| Investigation | Python 3.12+, LangGraph, Pydantic, Sigma rules and MITRE ATT&CK |
| Models | Ollama locally, Azure OpenAI via the OpenAI client, scripted replay for development |
| API and storage | FastAPI, server-sent events, in-memory stores or SQLite |
| Analyst console | React, TypeScript and Vite |
| Testing and delivery | pytest, Ruff, mypy, Playwright, GitHub Actions, Docker, GHCR and Azure Container Apps |

## Getting started

Install [uv](https://docs.astral.sh/uv/) and Node.js 22. The four recorded cases and scripted
replay work without a model download or API key. Start the API with the saved cases loaded:

```bash
git clone https://github.com/Deimos2002/alert2attack-agent.git
cd alert2attack-agent
uv sync --frozen
export ALERT2ATTACK_RECORDED_RUNS=datasets/demo/recorded_runs.json
uv run alert2attack serve --host 127.0.0.1 --port 8000
```

In PowerShell, replace `export` and its assignment with
`$env:ALERT2ATTACK_RECORDED_RUNS = "datasets/demo/recorded_runs.json"`.

In a second terminal at the repository root:

```bash
npm --prefix web ci
npm --prefix web run dev
```

Open the [queue](http://localhost:5173) or go straight to the
[full case](http://localhost:5173/cases/otrf_cmd_mshta_vbscript_execute_psh) and
[short case](http://localhost:5173/cases/otrf_cmd_mshta_vbscript_execute_psh_nee).
The development console requests scripted replay when you start a new run. Replay exercises
the application with canned responses. See the [CLI guide](docs/RUN.md) for model-backed runs.

## API

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/scenarios` | List available alerts. |
| `GET` | `/scenarios/{scenario_id}/events` | Read the recorded events, with pagination. |
| `POST` | `/investigations` | Start a run or follow an earlier job with analyst guidance. |
| `GET` | `/investigations/{job_id}` | Read job status and the completed result. |
| `GET` | `/investigations/{job_id}/events` | Stream investigation progress as server-sent events. |
| `GET` | `/investigations/{job_id}/evidence/{evidence_id}` | Resolve a citation from a completed run. |
| `POST` | `/investigations/{job_id}/feedback` | Record a decision on an item in the case. |
| `POST` | `/investigations/{job_id}/review` | Submit a review of the investigation. |

Start a scripted investigation and wait for the result:

```bash
curl -H 'Content-Type: application/json' \
  -d '{"scenario_id":"otrf_cmd_mshta_vbscript_execute_psh","model":"replay","sync":true}' \
  http://127.0.0.1:8000/investigations
```

Omit `sync` to receive HTTP 202 and poll the returned `id`. The API defaults to `ollama` if
you omit `model`. To rerun a case with context, pass its earlier job ID as `follows_job_id`
and up to 1,000 characters of `guidance`. [Local API schema](http://127.0.0.1:8000/openapi.json).

### Reading a response

The [saved Qwen run](datasets/demo/recorded_runs.json#L452-L489) from the walkthrough has
this entry in `result.case_file.techniques`:

```json
{
  "technique_id": "T1218.005",
  "evidence": ["attack-T1218.005", "ev-0008"],
  "note": "T1218.005 System Binary Proxy Execution: Mshta"
}
```

With the recorded cases loaded, fetch the two sources using the saved job ID:

```bash
job=http://127.0.0.1:8000/investigations/8112e7e8-eb3e-4859-af7c-66c28a1a4b90
curl "$job/evidence/ev-0008"
curl "$job/evidence/attack-T1218.005"
```

`first_seen_tool_seq` points to the tool call that first returned the ID: 1 for the trigger
and 3 for the technique. Compare `result.trace.llm_calls` with `result.case_file` to see what
changed after the model replied. `result.verification` reports citation errors and repairs.
`result.trace.notes` records verdict changes.

## Configuration

| Variable | Purpose |
|---|---|
| `ALERT2ATTACK_RECORDED_RUNS` | Path to completed jobs to load at startup. The Docker image includes the four samples. |
| `VITE_AGENT_MODEL`, `VITE_API_BASE` | Console build settings. Development defaults to `replay` and `http://127.0.0.1:8000`. The demo build requests `teacher` on the same origin. |
| `ALERT2ATTACK_READ_WINDOW` | Set to `1` for the compact event view used in the walkthrough. Off by default. |
| `ALERT2ATTACK_GROUND_TECHNIQUES` | Set to `1` for optional ATT&CK search in the tool loop. [Window mode skips this search](src/alert2attack/agent/graph.py#L402-L411). Off by default. |
| `ALERT2ATTACK_TEACHER_BASE_URL`, `ALERT2ATTACK_TEACHER_MODEL` | Azure endpoint ending in `/openai/v1` and model deployment name. |
| `OPENAI_API_KEY` | For Azure, supply the resource key through a secret. Leave `EXPLABS_API_KEY` unset because it [takes precedence](src/alert2attack/agent/teacher.py#L25-L39). |
| `ALERT2ATTACK_DAILY_LIVE_RUNS` | Daily cap based on live jobs in the store. Further requests use replay. The default in-memory store resets on restart. |
| `ALERT2ATTACK_JOBS_DB` | SQLite path for persistent jobs, reviews and feedback. |
| `CONSOLE_USER`, `CONSOLE_PASSWORD_HASH` | Optional single-operator sign-in. |
| `ADMIN_TOKEN` | Restrict bulk review access and exports. Without the matching `X-Admin-Token`, the job list shows only public samples. |

## Deployment

[CI](.github/workflows/ci.yml) runs browser tests against the Docker image before publishing
to GitHub Container Registry from `main`. The Azure deployment job requires OIDC configuration.
For a manual release, set `RELEASE_SHA` to a tested commit with a published image:

```bash
az containerapp update -n alert2attack-demo -g rg-copilot \
  --image "ghcr.io/deimos2002/alert2attack-agent:${RELEASE_SHA:?Set RELEASE_SHA first}" --output none
```

## Evaluation

To check the [531-alert scorecard](docs/experiments/2027-01-01-windows-evidence.json) without an API key,
run this Python snippet from the repository root. An exact match means the verdict equals the
recording's label. Count each benign alert once if it received any disruptive recommendation.

```python
import json
from pathlib import Path

path = Path("docs/experiments/2027-01-01-windows-evidence.json")
cases = json.loads(path.read_text(encoding="utf-8"))["cases"]
disruptive = {"isolate_host", "kill_process", "reset_credentials"}
for version in ("main", "revised"):
    exact = sum(c[version]["verdict"] == c["label"] for c in cases)
    attacks = [c for c in cases if c["label"] == "malicious"]
    detected = sum(c[version]["verdict"] == "malicious" for c in attacks)
    disrupted = sum(
        bool(disruptive.intersection(c[version]["actions"]))
        for c in cases if c["label"] == "likely_benign"
    )
    print(version, f"{exact}/{len(cases)} exact, {detected}/{len(attacks)} attacks, {disrupted} false disruptions")
```

In this file, `main` refers to the [baseline commit](https://github.com/Deimos2002/alert2attack-agent/commit/b48d6440aedc006efc4404ddd3c5e85b6656b919).

<details>
<summary>Check the December scorecard (100 alerts)</summary>

The [earlier scorecard](docs/experiments/azure-triage-100.json) stores a separate action safety flag.

```python
import json
from collections import Counter
from pathlib import Path

rows = json.loads(Path("docs/experiments/azure-triage-100.json").read_text(encoding="utf-8"))
for version in ("previous", "updated"):
    pairs = Counter((row["label"], row[version]["verdict"]) for row in rows)
    matches = sum(n for (label, verdict), n in pairs.items() if label == verdict)
    unsafe = sum(not row[version]["action_safe"] for row in rows)
    print(version, matches, "of", len(rows), "exact matches;", unsafe, "unsafe cases")
    print(pairs)
```

</details>

<details>
<summary>Build the two December sets and score them on Azure (billable)</summary>

Use the sources in [build_holdout4.py](scripts/build_holdout4.py) and the two
[Nextron v0.8.5](https://github.com/NextronSystems/evtx-baseline/releases/tag/v0.8.5) archives
`win10-client.tgz` and `win2022-ad.tgz`. The fifth set takes the first match per host, rule
and program in each log. Labels come from recording provenance. The raw recordings stay local.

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

Job results can include model messages and event text. Protect the SQLite file and exports.
`ADMIN_TOKEN` limits listing and export access. A caller with access to the console and a
[specific job ID](src/alert2attack/api/routes/investigations.py#L219-L237) can still read that job.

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
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Request flow, evidence handling, storage and review |

## Limitations and roadmap

Each case covers one host and one alert. Multiple alerts can share events, so the case count
can exceed the number of distinct incidents. A useful next step is to measure how often
legitimate LSASS access during software updates leads to analyst review.

## Contributing

Run the [checks](#testing) before opening a pull request. For verdict changes, include regression
tests and report false alarms and missed attacks separately. Keep the scoring metrics frozen.

## License and data

- Code: [MIT](LICENSE).
- Rules and techniques: [Sigma and ATT&CK attribution](src/alert2attack/knowledge/data/ATTRIBUTION.md).
- Recordings: [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets),
  [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES),
  [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack)
   and [Nextron evtx-baseline](https://github.com/NextronSystems/evtx-baseline). See
   [EXP-020](docs/experiments/EXP-020-windows-evidence.md#method) for additional sources. Each source retains its own terms.
