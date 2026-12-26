# EXP-008: read the whole case in one model call

December 2026. Question: can the agent decide from one read of the case, instead of a tool loop, at a fraction of the
tokens and with no loss of accuracy?

## Why

The tool loop resends its whole history on every turn, and each tool result was cut at 1,800 characters, about five
events. On the dev cases it paid for seven to nine model calls per case and still never saw most of the telemetry.

Published work points the same way: most of an agent's token bill is old tool output being sent again
([The Complexity Trap](https://arxiv.org/abs/2508.21433)), and a compact view of the evidence can match or beat the full
history. A case here is at most 48 events, so the compact view is simply all of it.

## What changed

- `ALERT2ATTACK_READ_WINDOW=1`: the agent opens the alert, its rule and every event through the same tools as before, so
  each id still lands in the evidence ledger. The model then gets one line per event, without the fields that never
  vary, and writes the case file in one call. A window too large for one page still goes to the tool loop.
- **A second look only when unsure.** When the first answer is not "high" confidence, it goes back once with the verdict
  definitions: who started each process, and was the act itself an attacker technique? `{"keep": true}` confirms it in a
  few tokens. The case stays first and unchanged in that call, so the endpoint can bill it as cached input.
- Formatting slips that used to cost a second call are repaired in code, and the endpoint is asked for strict JSON.
- The verdict floor (a named high-severity technique forces "malicious") is off in this mode. It was written for a model
  that had seen a tenth of the case.
- Off by default, so the rows published before December still describe the default graph.

## The cases changed too

While reading the misses, 16 of the 33 alerts turned out to be ones their own detection rule could never raise: the
first build took the first process of a recording when it found no encoded PowerShell, so a credential-dumping case
alerted on `smartscreen.exe`. [`datasets/AUTHORING.md`](../../datasets/AUTHORING.md#alerts) has the rule that rebuilt
them, the same for dev and test, and a test now checks that every alert fires on its own trigger. 15 cases were rebuilt,
one was dropped, and two real false alarms were added to dev.

**So these numbers cannot be compared with any earlier row in this repository**, on dev or on test. The old tool loop was
re-run on the same rebuilt cases for that reason.

## Results

"Shipped" is "one read + second look" plus one fix, described under the first table. `gpt-5-mini` prices are list prices
with no caching discount; whether the endpoint bills the repeated case as cached input was not measured. Every scored
case is in [`2026-12-26-one-call-read.json`](2026-12-26-one-call-read.json).

**Held-out, 13 cases**

| | Tool loop | One read | One read + second look | **Shipped** | Tool loop, 7B | **Shipped**, 7B |
|---|---:|---:|---:|---:|---:|---:|
| Runs x cases | 1 x 13 | 3 x 13 | 3 x 13 | 3 x 13 | 1 x 13 | 1 x 13 |
| **Verdict accuracy** | **0.92** (12/13) | **0.85** (33/39) | **0.90** (35/39) | **0.92** (36/39) | **0.92** (12/13) | **0.92** (12/13) |
| Mean verdict cost | 0.08 | 0.15 | 0.15 | 0.08 | 0.08 | 0.08 |
| Technique F1 | 0.80 | 0.74 | 0.78 | 0.75 | 0.56 | 0.54 |
| Action safety | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| Acceptable actions | 1.00 | 1.00 | 1.00 | 1.00 | 0.85 | 0.85 |
| Citations valid after verification | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| Key-process recall | 1.00 | 1.00 | 1.00 | 1.00 | 0.96 | 1.00 |
| Model calls per case | 7.2 | 1.0 | 1.5 | 1.5 | 8.0 | 1.4 |
| Input tokens per case | 20,927 | 3,610 | 5,606 | 5,589 | 26,113 | 5,721 |
| Output tokens per case | 5,114 | 1,716 | 1,863 | 1,829 | 2,216 | 979 |
| Price per case, list price | $0.0155 | $0.0043 | $0.0051 | $0.0051 | own GPU | own GPU |
| Seconds per case | 38 | 12 | 13 | 13 | 59 | 29 |

- The shipped version misses one case, in every run and with both models: `otrf_empire_launcher_vbs_nee`, whose key is
  disputed (below).
- The deterministic rules moved 5 of the 39 shipped `gpt-5-mini` verdicts from wrong to right and none the other way.
- The fix: in one held-out run the model twice put a bare string in the list of next actions, and the whole case file was
  lost. After a second failure, the malformed line is now dropped and the rest kept. No prompt or rule changed.

**Dev, 21 cases** (the prompts were tuned here)

| | Tool loop | One read | One read + second look | Tool loop, 7B | One read + second look, 7B |
|---|---:|---:|---:|---:|---:|
| Runs x cases | 1 x 21 | 3 x 21 | 3 x 21 | 1 x 21 | 1 x 21 |
| **Verdict accuracy** | **0.86** (18/21) | **0.89** (56/63) | **0.95** (60/63) | **0.86** (18/21) | **0.86** (18/21) |
| Mean verdict cost | 0.24 | 0.24 | 0.05 | 0.24 | 0.38 |
| Technique F1 | 0.60 | 0.68 | 0.70 | 0.49 | 0.65 |
| Action safety | 0.90 | 0.97 | 1.00 | 0.90 | 0.90 |
| Acceptable actions | 1.00 | 1.00 | 1.00 | 0.90 | 0.81 |
| Citations valid after verification | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 |
| Key-process recall | 1.00 | 1.00 | 1.00 | 0.95 | 1.00 |
| Model calls per case | 7.3 | 1.0 | 1.3 | 7.4 | 1.3 |
| Input tokens per case | 21,367 | 3,404 | 4,800 | 21,753 | 5,329 |
| Output tokens per case | 5,195 | 1,516 | 1,537 | 2,073 | 1,025 |
| Price per case, list price | $0.0157 | $0.0039 | $0.0043 | own GPU | own GPU |
| Seconds per case | 38 | 10 | 11 | 54 | 28 |

**Technique names removed.** Seven dev cases whose recordings contain their own technique id, with those strings
replaced, three runs each on `gpt-5-mini`: 21 of 21 verdicts right with and without the second look. Technique F1 is 0.57
for the single read and 0.61 with the second look.

**The three-line rule.** 13 of 13 on held-out (technique F1 0.82) and 19 of 21 on dev (0.65).

## How far to trust this

- **A three-line rule does about as well on the verdict.** "Two events or fewer: not enough evidence. LSASS opened
  without a memory read: benign. Anything else: malicious" is in the table. The cases are attack recordings plus benign
  LSASS access, so the class is easy to guess. The rule fails the two real false alarms added to dev, and it writes no
  case file. More false alarms are what this benchmark needs most.
- **The technique is partly given away.** The triggers were chosen with a rule for the recording's own technique, so the
  rule's ATT&CK tag, which the agent looks up, is often one of the right answers. The three-line rule's technique F1 is
  that tag alone.
- **Some recordings name their own technique.** They were made with Atomic Red Team, whose file paths contain the
  technique id. Seven dev cases were scored again with those strings replaced; see the results.
- **The held-out cases were scored three times.** On the single read, on the version with the second look, and on the
  shipped version; every column is in the table. The first score was below the old loop, and that is why more work was
  done. The second look was designed from dev misses only, but the names of the missed held-out cases were seen. The fix
  for malformed lines was found on a held-out case. The rebuild rule was fixed before any held-out case was scored on the
  rebuilt files.
- **One run against three.** The old loop was run once per model, and so was the 7B. A single case is 8 points on 13.
- **"Suspicious" is never the right answer in this key.** A change that makes the agent commit can only gain here. In
  use, "suspicious" on a doubtful case is a fair answer, and the misses it caused were attacks flagged with less
  certainty, not attacks closed.
- **One disputed key.** `otrf_empire_launcher_sct_regsvr32_nee` holds two events, one of them a complete Empire stager in
  clear text. The key says "not enough evidence"; every version of the agent says malicious. The key was left as it is
  and counts as a miss. Its held-out twin is `otrf_empire_launcher_vbs_nee`.
- One host, one alert, one language model per column, 13 held-out cases.
