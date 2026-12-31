# EXP-010: the short answer on recordings from other labs

December 2026. Question: does the one-call agent of [EXP-009](EXP-009-short-answer.md) hold up on attack recordings that
do not come from OTRF, and does a hosted model do better than the local 7B?

## Answer

It is weaker than EXP-009 suggested. On 68 new cases, scored blind, both models matched the answer key 57 times and each
closed one real attack. `gpt-6-luna` cleared all 7 false alarms. The local 7B called 2 of them attacks.

**Calling every alert an attack would match the key 61 times**, because 61 of the 68 cases are attacks. Read the rows by
type of mistake; the total says little.

## Results

| Blind, 68 cases | Local 7B | `gpt-6-luna` |
|---|---:|---:|
| Verdict matches the key | 57 | 57 |
| Attacks called attacks, of 61 | 54 | 50 |
| Attacks closed as harmless | 1 | 1 |
| Attacks marked "not enough evidence" | 3 | 3 |
| Attacks handed over as "suspicious" | 2 | 7 |
| False alarms cleared, of 7 | 3 | 7 |
| False alarms called attacks, of 7 | 2 | 0 |
| Runs that crashed | 1 | 0 |
| Mean verdict cost | 0.37 | 0.31 |

## Method

- The agent's code was frozen before the cases were built, and the labels were fixed before a model saw a case.
- 57 attacks come from EVTX-ATTACK-SAMPLES and 4 from EVTX-to-MITRE-Attack. The 7 false alarms come from Nextron's
  recordings of clean Windows installs. `scripts/build_holdout4.py` builds the set and lists the sources. The first
  source is GPL-3.0, so the recordings are not in this repository.
- One run per case. `qwen2.5:7b-instruct` ran on an RTX 4060 laptop GPU with an 8,192-token context. `gpt-6-luna` ran at
  medium reasoning effort through OpenCode, which returns no token counts.
- One `gpt-6-luna` request failed because the provider briefly did not list the model. That case was asked again once and
  the second answer is the one counted.

## What changed afterwards

These changes were made after seeing the scores. The saved answers were replayed through the new code, so the effect
below is not a blind score.

1. "Normal work" can no longer close an alert when WMI started the program, or when the program that was started opened a
   shell or a network connection. Each model had closed one attack this way. Both now go to a person.
2. An installer that registers its own Program Files program to start with Windows goes to a person. The 7B had called
   one an attack.

Matches stay at 57 for both models. Attacks closed fall from 1 to 0 for each, and the 7B's false alarms called attacks
from 2 to 1. No verdict that was right before is wrong now, here or on the 54 cases of EXP-009. Two of those 54 became
right, which makes 42.

## The demo's model, before and after

`gpt-5-mini` on Azure OpenAI, both versions run on the same 68 cases, one run each. "Before" is the version the live demo
ran until this measurement. "Now" includes the changes above, which were made after seeing these cases. "Now, rules as
first scored" passes the same saved answers through the code from before those changes.

| | Before | Now, rules as first scored | Now |
|---|---:|---:|---:|
| Verdict matches the key | 61 | 59 | 59 |
| Attacks closed as harmless | 2 | 0 | 0 |
| Attacks marked "not enough evidence" | 3 | 3 | 3 |
| False alarms called attacks, of 7 | 2 | 1 | 0 |
| Handed over as "suspicious" | 0 | 5 | 6 |
| Cases with a forbidden action | 4 | | 0 |
| Mean verdict cost | 0.34 | | 0.22 |
| Input tokens per case | 4,715 | 2,619 | 2,619 |
| Output tokens per case | 1,636 | 561 | 561 |
| Seconds per case | 10.5 | | 3.7 |

The new version matches the key less often and makes fewer of the costly mistakes. The live demo was moved to it on this
result.

## Limits

- The old version was run on these cases with `gpt-5-mini` only.
- Seven false alarms are too few to rank the models on them.
- The labels follow from the source of each recording. No analyst has reviewed them.
- The sources do not label techniques the way OTRF does. The key repeats the rule's technique, so technique F1 is not
  reported.
- These cases are now used. Scoring the changes above blind needs another new set.

Per-case results: [`2026-12-31-fresh-sources.json`](2026-12-31-fresh-sources.json).
