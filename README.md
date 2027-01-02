# Alert2Attack

A first look at Windows security alerts. Open an alert and see on one page what happened on the computer, whether
it looks like an attack, and what to do next. An AI model reads the recorded events; code checks every event it
points to, sets the verdict and writes the next steps. A person approves or rejects each step, and the app never
touches a computer itself.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/case-dark.png">
  <img src="docs/img/case-light.png" alt="A case page: the verdict Malicious, a short explanation, steps with Approve and Reject buttons, and the recorded event behind the first step">
</picture>

*A saved case. PowerShell ran a hidden script, then opened `lsass.exe`, the Windows program that holds passwords.
Each blue link opens the recorded event behind the line.*

**[Open the saved examples](https://deimos2002.github.io/alert2attack-agent/)** in your browser: 34 finished cases,
no account needed. A small model on a laptop answered each alert once, and 27 of its 34 verdicts are right. Nothing
runs on that page, and what you click stays in your browser. To run an investigation yourself,
[start the app on your computer](#run-it-locally).
Every alert comes from a public lab recording, never from a real company.

## What it does

### See what happened

- Each case opens with a verdict and a few plain sentences.
- A drawing shows which program started which, and what it opened, loaded or connected to. A timeline places every
  recorded event.
- Hidden PowerShell commands are decoded, so you can read what the script did.
- Attack methods carry their number from [MITRE ATT&CK](https://attack.mitre.org), the public catalogue of how
  attackers work.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/img/record-dark.png">
  <img src="docs/img/record-light.png" width="620" alt="The drawing and timeline of the same case: powershell.exe opened lsass.exe, started whoami.exe and connected to one address">
</picture>

### Check it yourself

- Every line of the story, every technique and every step links to a recorded event, with its time, user, program
  and full command.
- There are four verdicts: malicious, suspicious, likely benign, and not enough evidence. The app can say it does
  not know.
- When an answer from you could change the verdict, the case asks, for example "Did an administrator run this on
  purpose?"

### Know what to do next

- The steps come in order: cut the computer off from the network, save its memory, end a program, reset passwords,
  open an incident.
- Approve or reject each one. That records your decision and runs nothing.
- It never tells you to end a core Windows program. If the start of a program was not recorded, it asks you to
  confirm the process number first.

### Correct it

- Dispute a single line, or say whether you agree with the verdict.
- Tell it something it cannot know, such as "this is our backup tool", and run the case again. Your note is a hint,
  never evidence.
- A disagreement can be exported as a new test case, for a person to review.

### Run it your way

- 34 recorded alerts are included, with a search by program, command or computer.
- The answer can come from `gpt-5-mini` on Azure, a model on your own computer, or a scripted stand-in that costs
  nothing.
- Use the web page, the command line or the HTTP API. The web page shows each step while it runs.
- Search attack methods in your own words.

## Does it work?

| What was measured | Result |
|---|---|
| New attacks called malicious, in four blind tests of earlier versions | 150 of 174 (86%) |
| Right verdict on known alerts, current version | 446 of 531 (84%). Always giving each rule's usual answer gets 377 (71%) |
| Known attacks called malicious | 232 of 240. The other 8 went to a person; none was closed as harmless |
| Known harmless alerts | 214 of 291 closed, 67 left to a person, 10 wrongly called malicious |
| The same alerts with the rule on unsure answers, added later | Not measured on the 531. On [67 alerts](docs/evidence.md#when-the-model-is-unsure) it sent one more harmless alert to a person |
| Time per alert, in the last live run | 12 s on average, over 100 alerts |

The 531 known alerts were used to write the rules, so that score says little about new ones. In all four blind
tests, the version with extra rules caught exactly as many attacks as the one without them. The current version has
not had a blind test. The right answers come from how each recording was made; no
analyst has reviewed them. How it compares with other tools, including where they are better, is in
[docs/evidence.md](docs/evidence.md).

## Run it locally

You need Python 3.12+ with [uv](https://docs.astral.sh/uv/), and Node 22. No account, no key, no paid call:

```bash
uv sync --frozen
export ALERT2ATTACK_RECORDED_RUNS=datasets/demo/recorded_runs.json    # the 34 saved answers
uv run alert2attack serve
```

On Windows PowerShell, the second line is `$env:ALERT2ATTACK_RECORDED_RUNS = "datasets/demo/recorded_runs.json"`.
Then, in a second terminal:

```bash
npm --prefix web ci
npm --prefix web run dev
```

Open [localhost:5173](http://localhost:5173). Here the **Run again** button uses the scripted stand-in: the tools, the
checks and the screens are real, but the answer is written in advance, so it says nothing about quality.

For a real answer on your own computer, install [Ollama](https://ollama.com) and run one alert:

```bash
ollama pull qwen2.5:7b-instruct
export ALERT2ATTACK_READ_WINDOW=1    # the way of working that was measured; off by default
uv run alert2attack investigate otrf_empire_launcher_vbs --model ollama
```

Azure, Docker, the HTTP API and every setting are in [docs/RUN.md](docs/RUN.md).

## Limits

- It reads recordings. It does not connect to a live security tool, and it sees one computer and at most 48 events
  around one alert.
- It does not detect attacks. Detection rules raise the alerts, and an attack that raises none is never seen.
- The check proves that a cited event exists, not that the sentence about it is right. The summary at the top has
  no links of its own.
- It closes an alert as harmless only when the model calls it routine work and is not in doubt, or when the records
  prove it. A model can be sure and wrong: in an earlier test two models each closed one real attack. Those two
  patterns are fixed, others may remain, so have a person look at "likely benign" too.
- Attackers write some of the text in these logs. No test yet tries to mislead the model that way.
- Nearly half of the test alerts are attacks. In real work most alerts are harmless, so a larger share of
  "malicious" verdicts would be wrong.
- The saved examples show one answer per alert. Another run, or another model, can answer differently.

## More to read

| Page | What is in it |
|---|---|
| [docs/evidence.md](docs/evidence.md) | What was measured, and the comparison with other tools |
| [docs/RUN.md](docs/RUN.md) | Every way to run it: models, settings, API, Docker, tests, release |
| [docs/experiments/EXP-020](docs/experiments/EXP-020-windows-evidence.md) | The current rules, their results and the blind tests |
| [docs/experiments/TRACKER.md](docs/experiments/TRACKER.md) | The early experiments, including the ones that failed |
| [datasets/AUTHORING.md](datasets/AUTHORING.md) | How a recording becomes a test case |
| [docs/RETRIEVAL_EVAL.md](docs/RETRIEVAL_EVAL.md) | How well the search for attack methods works |
| [web/README.md](web/README.md) | The web page and sign-in |

## Architecture

FastAPI, LangGraph, SQLite, a React web app, Azure OpenAI or Ollama, and Azure Container Apps. Two rules explain
most of the design:

1. **No record, no claim.** The agent can cite only what it fetched during this run, and code checks each citation.
2. **The model reads, code decides.** The model says what was done and which events show it. Code works out the
   verdict, the times, the attack methods and the next steps.

```mermaid
flowchart LR
    P["Browser<br/>React web app"] --> A["API<br/>FastAPI"]
    C["Command line"] --> G
    A --> G["Investigation<br/>LangGraph"]
    G --> T["Tools"]
    T --> E[("Recorded events<br/>34 cases")]
    T --> K[("Knowledge<br/>18 Sigma rules,<br/>33 ATT&CK techniques")]
    G -->|"one alert and its events"| M["Model<br/>gpt-5-mini or local"]
    G --> V["Checks<br/>citations and verdict"]
    V --> S[("Case files<br/>and reviews")]
    A --> S
```

[Sigma](https://github.com/SigmaHQ/sigma) is a public format for detection rules. The events come from
[Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), Microsoft's free activity recorder for
Windows.

### Where the code lives

```
src/alert2attack/
  api/          HTTP routes, background jobs, reviews, sign-in
  agent/        the investigation: prompts, model clients, verdict rules, next steps
  tools/        what the agent can look up: alert, events, processes, rules, techniques
  verify/       the citation check
  domain/       the shapes: event, alert, case file, scenario
  knowledge/    Sigma rules, ATT&CK techniques, PowerShell decoder
  retrieval/    search over ATT&CK techniques
  store/        recorded events in SQLite
  dataset/      turns public recordings into cases
  eval/         scoring against the answer key
  train/        an earlier fine-tuning experiment, not used by the app
web/src/        React 19 + TypeScript: features/, components/, lib/
datasets/       the 34 cases, two held-out sets and the four saved answers
scripts/        dataset builders and benchmarks
```

### The recorded cases

Each folder in [`datasets/scenarios/`](datasets/scenarios) is one alert on one computer, with at most 48 events
around it. The recordings come from [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets), where
people ran known attack tools in a lab and published the logs.

- **The answer stays hidden.** The right verdict is removed before the agent or the browser receives a case. A
  [test](tests/api/test_gold_boundary.py) searches the API's responses for it.
- **Every alert is real for its rule.** A [test](tests/knowledge/test_sigma_match.py) checks that each alert's own
  rule matches the event that raised it.

### The evidence ledger

Each time a tool returns something, its id goes on a list for that run, the ledger
([`tools/context.py`](src/alert2attack/tools/context.py)). The case file may cite only ids on that list:

| Id | What it points to |
|---|---|
| `ev-0019` | A recorded event |
| `dec-ev-0006` | The hidden PowerShell script decoded from event `ev-0006` |
| `rule-win_susp_mshta` | The detection rule that raised the alert |
| `attack-T1003.001` | An ATT&CK technique |

[`verify/verify.py`](src/alert2attack/verify/verify.py) refuses an id that is not on the list, a technique that
does not exist, a process number with no recorded start, or a timeline out of order.

### The investigation

```mermaid
sequenceDiagram
    participant App
    participant Code as Code (rules)
    participant Model as Model (gpt-5-mini or local)
    App->>Code: Investigate this alert
    Code->>Code: fetch the alert, its rule, the techniques and the events
    Note over Code: if the program had no right to read the password<br/>memory, the alert is closed here with no model call
    Code->>Model: the alert, its rule and one line per event
    Model-->>Code: 1 to 4 event ids, what was done, confidence, 1 or 2 sentences
    Code->>Code: compare with the recorded processes, set the verdict
    Code->>Code: check every citation
    opt a check fails
        Code->>Model: up to two repairs, with the errors
        Model-->>Code: corrected case file
        Note over Code: a claim that still fails is removed
    end
    Code->>Code: apply the last verdict rules, write the next steps
    Code-->>App: the case file
```

- **Fetching** ([`agent/graph.py`](src/alert2attack/agent/graph.py)). Code opens the alert and its events, so the
  model cannot forget to look.
- **Reading** ([`agent/window_read.py`](src/alert2attack/agent/window_read.py)). The model picks what was done from
  ten options, such as "copied passwords", "ran outside code" or "normal work". Each option leads to one verdict.
- **Deciding** ([`agent/windows_activity.py`](src/alert2attack/agent/windows_activity.py)). Code can overrule the
  model. "Normal work" is refused when the model is unsure, or when a shell or a script started the program. A
  download counts only if the records tie it to that program.
- **Advising** ([`agent/next_steps.py`](src/alert2attack/agent/next_steps.py)). The steps follow from the verdict
  and the events, never from text the model wrote.

This is the way of working that was measured. Turn it on with `ALERT2ATTACK_READ_WINDOW=1`. Without it you get the
older one, where the model chooses its own searches turn by turn and writes the whole case file. In
[a test on 13 cases](docs/experiments/EXP-008-one-call-read.md), one read was as accurate (92%) with about a quarter
of the input text.

### Keeping it safe

- **No hands.** There is no code that isolates a computer or ends a program.
- **Logs are not trusted.** A recorded command is never run. Line breaks in it are escaped, so it cannot fake a
  second event in the model's view.
- **Sign-in.** Off by default, so keep the app on your own computer. You can switch on a single account, and an
  admin token closes the review exports and the metrics.
- **Spending.** The server counts the live runs of the day and switches to the scripted stand-in at the limit.
- **Real malware text.** Six logs hold a real attack script. They ship in password-protected archives that the app
  reads in memory. Do not extract them.

### Deployment

- The saved examples are plain files on GitHub Pages: no server, no key and no cost.
- One Docker image holds the API and the web page. It can run on Azure Container Apps.
- On every pull request, CI runs the Python tests, type checks, linting, an image build and browser tests against
  that image.
- Each commit on `main` publishes the image under its commit id, so going back means naming an earlier one. The
  Azure step runs only when a sign-in without stored secrets is configured.

### Trade-offs

| Choice | What it gives | What it costs |
|---|---|---|
| Code sets the verdict | The same facts always give the same verdict, and the rules can be tested | Rules written by hand, tuned on known cases |
| One read of the whole case | Few model calls, and no event is missed | Works only while a case fits on one page of 50 events |
| Only fetched records can be cited | Every line can be opened and checked | A real record can still be misread |
| "Suspicious" and "not enough evidence" are allowed | Doubt reaches a person | 67 of 291 harmless alerts still need one |
| Public lab recordings | Anyone can check, and no private data | Easier than real work, with far more attacks |
| Approving runs nothing | A wrong answer cannot break a computer | Someone must act in another tool |

## License

The code is under the [MIT License](LICENSE). The detection rules are adapted from Sigma, under the Detection Rule
License 1.1, and the technique names come from MITRE ATT&CK: see
[ATTRIBUTION.md](src/alert2attack/knowledge/data/ATTRIBUTION.md). The recordings keep their own terms.
