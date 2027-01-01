# Alert2Attack architecture

[Investigation walkthrough](../README.md#investigation-walkthrough) ·
[Investigation graph](../README.md#architecture) ·
[API examples](../README.md#api) ·
[Configuration](../README.md#configuration)

The console shows a recorded Windows alert and the investigations associated with it.
A **scenario ID** identifies the recording. A **job ID** identifies one investigation.
Two analysts can investigate the same scenario and compare their results without changing
the source events.

## Architecture

The README follows the decisions inside LangGraph. This diagram shows how the console
opens an existing result, starts a new job and saves an analyst's review.

```mermaid
flowchart TD
    Web["React console or API caller"] --> API["FastAPI: check access and route request"]
    API --> Open{"Start a new investigation?"}
    Open -->|Yes| Create["Choose model, apply daily limit and create job"]
    Create --> Run["Run investigation in the API process"]
    Files["Scenario manifest and Windows events"] --> Public["Remove evaluation labels"]
    Public --> Run
    Run --> Graph["LangGraph: collect evidence, write and verify case"]
    Graph --> Hub["In-memory progress buffer"]
    Hub --> Stream["Server-sent events for this job"]
    Graph --> Save["Save completed result or failure"]
    Save --> Jobs[("Jobs in memory or SQLite")]
    Samples["Recorded samples at startup"] --> Jobs
    Open -->|No| Fetch["Request job by ID"]
    Stream -->|Done| Fetch
    Jobs --> Fetch
    Fetch --> View["Show case file, trace and verification"]
    View --> Evidence["Resolve a citation for this job"]
    View --> Decision["Review case or give feedback on an item"]
    Decision --> Reviews[("Reviews and feedback in memory or SQLite")]
    View -->|New guidance| Create
```

### How the console gets a case

1. The [case page](../web/src/features/CasePage.tsx) loads the scenario and its events.
   The [API startup code](../src/alert2attack/api/app.py#L94-L104) can also load
   [completed investigations](../datasets/demo/recorded_runs.json). The samples retain
   their original IDs and timestamps. Opening one makes no model request.
2. For a new run, [the API](../src/alert2attack/api/routes/investigations.py#L181-L216)
   checks the scenario, selects the model and creates a job. A configured daily limit can
   replace a live model with replay. The job's `model` field tells the client which option ran.
3. By default the API responds with HTTP 202 and runs the investigation in a background task.
   With `sync: true`, the request waits for the result. Both paths call the same
   [investigation service](../src/alert2attack/api/service.py#L65-L89).
4. The [progress stream](../src/alert2attack/api/routes/investigations.py#L239-L272)
   accepts `Last-Event-ID` on reconnect. After `done`, the console fetches the job over HTTP.
   If the buffer has expired, the stream returns 409. The client can still retrieve a stored result.

## Evidence and model input

The [investigator](../src/alert2attack/agent/investigator.py#L65-L97) creates a case store
and an empty evidence ledger for each job. Tools register the IDs they return. The trace
records which tool first supplied each citation.

| Mode | What reaches the model | Where technique IDs come from |
|---|---|---|
| Default tool loop | The alert, plan and results of bounded tool calls | Tool lookups and, when enabled, [search over retrieved evidence](../src/alert2attack/agent/technique_grounding.py) |
| `ALERT2ATTACK_READ_WINDOW=1` | The alert, rule and [compact event lines](../src/alert2attack/agent/window_read.py#L243-L275). A truncated first page leads to further investigation. | [Rule tags and process chain](../src/alert2attack/agent/window_read.py#L313-L323) |

The [first page](../src/alert2attack/tools/telemetry.py#L16) holds up to 50 events.
The [grounding step](../src/alert2attack/agent/graph.py#L402-L411) skips technique search
whenever window reading is enabled, including when a larger case needs more tool calls.

### How to audit a verdict

For the [short mshta case](../datasets/demo/recorded_runs.json#L682-L838), read the following
fields under `result`. They explain how a high-confidence model response led to an inconclusive case.

| Field | What the recording shows |
|---|---|
| [`trace.tool_calls`](../datasets/demo/recorded_runs.json#L785-L822) | The event search returned just `ev-0001`. |
| [`trace.llm_calls`](../datasets/demo/recorded_runs.json#L760-L784) | The model chose `ran_outside_code` with high confidence. |
| [`verification`](../datasets/demo/recorded_runs.json#L829-L836) | The draft passed validation without a repair. |
| [`trace.notes`](../datasets/demo/recorded_runs.json#L823-L827) | The thin-window rule changed `malicious` to `not_enough_evidence`. |
| [`case_file.next_actions`](../datasets/demo/recorded_runs.json#L726-L745) | The agent recommended collecting the script and escalating. |

The [verifier](../src/alert2attack/verify/verify.py) checks evidence membership, known
techniques, process IDs, timeline order and summary length. A passing report can coexist
with a mistaken interpretation. The [verdict rules](../src/alert2attack/agent/graph.py#L472-L550)
run after verification and can change the conclusion. Read `case_file.verdict` for the final decision.

### How window mode checks containment

The [process chain](../src/alert2attack/agent/next_steps.py#L46-L112) resolves each parent
at the time its child started. The lookup checks the host, process ID and image. If a later
process takes the same ID, the agent excludes that ID from termination recommendations.
The original start can still identify a parent.

The [recommendation](../src/alert2attack/agent/next_steps.py#L323-L345) asks the analyst to
verify the start time before ending a process. If the recording contains no start for the
alerting process ID, the agent can instead ask the analyst to confirm that the ID still belongs
to the observed program. A child naming its parent alone cannot justify stopping that parent.

The [containment check](../src/alert2attack/agent/next_steps.py#L191-L263) looks for signs of
software setup or a service launching a Windows DLL. When the evidence warrants review,
the agent can recommend escalation and evidence collection while keeping a malicious verdict.
See [EXP-020](experiments/EXP-020-windows-evidence.md) for the effect on recorded alerts.

## Storage and analyst review

| Data | Lifetime and access |
|---|---|
| [Scenarios](../datasets/scenarios/) | Files on disk. A rerun reads the same recording. |
| [Jobs](../src/alert2attack/api/jobs.py) | In memory by default. `ALERT2ATTACK_JOBS_DB` persists job results and traces in SQLite. |
| [Progress](../src/alert2attack/api/progress_hub.py) | Buffered in the API process. A restart loses the stream even when SQLite retains the job. |
| [Reviews](../src/alert2attack/api/reviews.py) and [item feedback](../src/alert2attack/api/feedback.py) | Separate records linked to the job. They use the same storage setting as jobs. |

An analyst can [dispute a claim or approve or reject a recommendation](../src/alert2attack/api/routes/reviews.py#L95-L128).
The console shows the latest decision for each item. Approval records the decision without
executing an endpoint action. A guided rerun supplies `guidance` and `follows_job_id` to a new
request for the same scenario.

Keep the development server on loopback. Before sharing an instance, review the
[authentication settings](../src/alert2attack/api/auth.py) and [job access rules](../README.md#security-and-privacy).
Model prompts, event text and analyst guidance can appear in stored traces.
