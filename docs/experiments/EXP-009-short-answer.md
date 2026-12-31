# EXP-009: a short answer the code can check

December 2026. Question: can the agent answer in fewer tokens and less time, in words an analyst can use, without closing
more attacks?

## Answer

On the local 7B it uses about a third of the input tokens, a fifth of the output tokens and a fifth of the time. On 54
cases it closed no attack (the old version closed 5) and called no false alarm an attack (the old one, 3). The price is
that it hands 13 of the 54 cases to a person as "suspicious", where the old version never did. **Counted as exact
matches with the answer key, it is not better: 40 of 54 against 45.**

[EXP-010](EXP-010-fresh-sources.md) later scored this version on 68 cases from other sources, where it did close an attack
and call false alarms attacks. The rules changed again after that; the numbers here are from before.

## What changed

Only the one-call mode (`ALERT2ATTACK_READ_WINDOW=1`) changed how it decides. The default tool loop keeps its verdict
rules; some of the reasons it prints were reworded.

| Part | Before | Now |
|---|---|---|
| What the model writes | The whole case file, about 1,160 tokens | The events that matter, what was done, a confidence and a summary, about 240 |
| Verdict | The model picks one | The model names the act ("copied passwords", "ran outside code"); the verdict follows from it |
| Check of the verdict | A second model call when unsure | Code compares the act with the recorded events |
| Times, techniques, timeline wording, next steps | Written by the model | Read from the events |
| LSASS opened with query-only rights | Model call, then a rule overrides it | The rule answers, no model call |

## Method

- `qwen2.5:7b-instruct` (845dbda0ea48) on an RTX 4060 laptop GPU, 8,192-token context, one run per case, same machine for
  both versions. 8k is the old version's better setting: at Ollama's stock 4k its prompt is cut off without a warning.
- Prompts were tuned on the 21 dev cases only. The 13 older test cases had been scored three times, so two new sets were
  built from unused OTRF recordings: 25 cases (`datasets/holdout2`), then the 8 alerts left over (`datasets/holdout3`).
- Each new set was scored once with the code frozen. **The rules changed after each of those scores**, so the
  "after" columns are not blind. Both are shown.
- `scripts/bench_agent.py` also counts faults a reader would notice, such as filler, internal ids, or an action that says
  not to do it. The list was written for this work, from the old version's reports, so it favours the new one.

## Results

| | Dev, 21 | | Held-out 2, 25 | | | Held-out 3, 8 | | |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| | Old | New | Old | New, blind | New, after | Old | New, blind | New, after |
| Verdict matches the key | 18 | 17 | 19 | 20 | 20 | 8 | 5 | 3 |
| Attacks closed | 1 | 0 | 4 | 0 | 0 | 0 | 0 | 0 |
| False alarms called attacks | 1 | 0 | 2 | 4 | 0 | 0 | 0 | 0 |
| Handed over as "suspicious" | 0 | 3 | 0 | 1 | 5 | 0 | 3 | 5 |
| Mean verdict cost | 0.38 | 0.19 | 0.96 | 0.36 | 0.20 | 0.00 | 0.38 | 0.63 |
| Technique F1 | 0.64 | 0.69 | 0.36 | 0.48 | 0.52 | 0.74 | 0.38 | 0.13 |
| No forbidden action | 19 | 21 | 19 | 21 | 25 | 8 | 8 | 8 |
| Input tokens per case | 5,797 | 1,519 | 6,104 | 2,531 | 2,531 | 6,647 | 3,043 | 3,043 |
| Output tokens per case | 1,313 | 202 | 1,051 | 270 | 268 | 1,120 | 263 | 263 |
| Seconds per case | 32.5 | 4.8 | 27.0 | 7.4 | 6.6 | 28.6 | 7.5 | 7.5 |

Paired differences over all 54 cases, new minus old, with 95% bootstrap intervals:

| | Old | New | Difference |
|---|---:|---:|---:|
| Input tokens | 6,065 | 2,213 | -4,529 to -3,184 |
| Output tokens | 1,163 | 242 | -1,262 to -650 |
| Seconds | 29.4 | 6.0 | -31.7 to -16.7 |
| Attacks closed | 5 | 0 | -17 to -2 points |
| Cases with a forbidden action | 8 | 0 | -24 to -6 points |
| Verdict matches the key | 45 | 40 | -22 to +4 points |
| Mean verdict cost | 0.59 | 0.26 | -0.76 to +0.04 |
| Technique F1 | 0.53 | 0.53 | -0.15 to +0.16 |

Tokens, time, attacks closed and forbidden actions moved for certain on these cases. Accuracy, cost and technique F1 did
not.

## What each part is worth

One part removed at a time, on dev, before the fixes described below.

| Removed | Verdicts | Input tokens | Seconds | Kept? |
|---|---:|---:|---:|---|
| Nothing | 19 | 1,564 | 5.0 | |
| The act: ask for a verdict instead | 12 | 1,424 | 5.0 | Yes |
| The answer schema | 18, one crash | 1,794 | 14.6 | Yes |
| The checks of the act | 17 | 1,564 | 5.5 | Yes |
| The LSASS shortcut | 19 | 1,919 | 5.7 | Yes, for the tokens |
| The compact event format | 20 | 2,576 | 5.2 | Yes, for the tokens; it may cost a case |
| The line saying what started the program | 19 | 1,519 | 5.3 | No, removed |

The second look was dropped as well: on the 7B it repeated the first answer word for word.

## What the blind scores and the review changed

1. **Held-out 2** showed four false alarms, all harmless programs that may read LSASS, being called password theft. Opening LSASS now
   counts as theft only with a script, a dump tool or a dump file behind it. The new rule also moved one real attack, a
   Task Manager dump whose file was not in the window, from "malicious" to "suspicious".
2. **Held-out 3** was scored with that rule. No false alarm was called an attack.
3. **An independent review** then found that the checks could close real attacks, for example a DLL run from
   `C:\Users\Public`. No benchmark had shown it. Code now closes an alert in two cases only: LSASS opened with rights
   that cannot touch it, or by the Windows program that had just started it. Anything else unproven goes to a person.
   That costs seven exact matches on these sets. Each case the review reproduced is now a test.

## Limits

- **`gpt-5-mini`, the model behind the live demo, was not measured.** No key was available. Its published numbers
  describe the previous version. [EXP-010](EXP-010-fresh-sources.md) measured it later.
- One run per case, one host per case, one attack lab. The two new sets hold 10 false alarms, 6 of them from one program.
- On held-out 3 the old version is right 8 times out of 8. A site that wants an answer on every alert more than it fears
  a wrong one may prefer it.
- No analyst has compared the two reports. That the new ones are shorter and free of the listed faults is measured. That
  they are more useful is not.

Per-case results: [`2026-12-30-short-answer.json`](2026-12-30-short-answer.json).
