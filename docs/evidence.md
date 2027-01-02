# Is it better than what exists?

Checked on 2 January 2027. Short answer:

- **Ahead, going by the other projects' public pages:** publishing the result of every test case, including the
  failures.
- **Not better:** everything around the verdict. It connects to nothing, sees one computer at a time and has no case
  management.
- **Not proven:** that it is right often enough on new alerts, or that it saves an analyst time.

"Better than the tools on the market" is therefore not a claim this page makes.

## Where it is ahead

| Question | This project | The others |
|---|---|---|
| Can you see how often it is wrong? | Every case of the [531-alert test](experiments/2027-01-01-windows-evidence.json) is listed with its label, verdict and advice | [AiSOC](https://github.com/beenuar/AiSOC) says its benchmark numbers are not live agent accuracy. No accuracy figure was found in the README of [Vigil](https://github.com/Vigil-SOC/vigil), [Agentic SOC Platform](https://github.com/FunnyWolf/agentic-soc-platform) or [Allama](https://github.com/digitranslab/allama) |
| Are failures published? | Yes: [EXP-020](experiments/EXP-020-windows-evidence.md) reports four blind tests with no gain | Not found in those READMEs |
| What does it take to try? | Four saved cases in the browser, or two small programs on your computer and no key | AiSOC's core set-up is 16 services; Vigil needs Docker with PostgreSQL and Redis. They also do far more |

## Where others are ahead

| What | Who | How far |
|---|---|---|
| Live data | [AiSOC](https://github.com/beenuar/AiSOC), [Vigil](https://github.com/Vigil-SOC/vigil), [Allama](https://github.com/digitranslab/allama) | They connect to security tools; Allama lists over 80. This project reads bundled recordings |
| Looking beyond one computer | AiSOC | Groups alerts into incidents and searches across all its data. Here a case is one alert and 48 events |
| Checking sources too | AiSOC | Its README describes the same kind of check: a verdict that cites something the evidence never held goes to a person |
| Closing alerts safely | [Elastic's own team](https://www.elastic.co/security-labs/blog/ai-alert-triage-auto-close-soc-cases) | The AI closes an alert only if five conditions hold, among them 90% confidence and a history of analysts closing the same rule. This project asks the model to be sure, and looks at no history |
| Accuracy on real work | [CrowdStrike](https://www.crowdstrike.com/en-us/blog/agentic-ai-innovation-in-cybersecurity-charlotte-ai-detection-triage/), Elastic | CrowdStrike reports over 98% agreement with its own analysts, Elastic 92%. Both are the companies' own figures on their own alerts |
| Proof that it helps people | [Microsoft](https://arxiv.org/abs/2511.13860) | A controlled trial, by a Microsoft author: analysts with its email agent found up to 6.5 times more real threats per minute |
| Accounts, permissions, audit trail | AiSOC | One optional account here |

## What was measured here

| What | Before | Now | Where |
|---|---|---|---|
| Right verdict, 531 known alerts | 426 | 446 (84.0%) | [per case](experiments/2027-01-01-windows-evidence.json) |
| Known attacks called malicious, of 240 | 213 | 232 | same |
| Known attacks closed as harmless | 0 | 0 | same |
| Harmless alerts called malicious, of 291 | 43 | 10 | same |
| Harmless alerts told to isolate, end a program or reset passwords | 43 | 0 | same |
| Right verdict, 100 alerts answered live by `gpt-5-mini` | 69 | 87 | [per case](experiments/azure-triage-100.json) |
| Seconds per alert in that run | 4.1 | 12.4 | same |
| New attacks called malicious, four blind tests | 150 of 174 | 150 of 174 | [EXP-020](experiments/EXP-020-windows-evidence.md) |

The 100 alerts are part of the 531. In the blind tests, "now" is the version frozen before each test, not the
current one.

## Against a rule of thumb

The simplest rival is no AI at all: for each detection rule, always give its most common answer.

| | Alerts | Rule of thumb | This project |
|---|---:|---:|---:|
| All known alerts | 531 | 377 (71%) | 446 (84%) |
| Only the 5 rules that fire on both attacks and harmless activity | 447 | 293 (66%) | 366 (82%) |

The rule of thumb knows the answers in advance, which flatters it. It would also close 151 of the 240 attacks, where
this project closes none. Ten of the 15 rules in the set have no harmless example at all, so on those the test
cannot show a false alarm.

Run it again from the repository root:

```bash
uv run python - <<'PY'
import json
from collections import Counter, defaultdict
cases = json.load(open("docs/experiments/2027-01-01-windows-evidence.json", encoding="utf-8"))["cases"]
by_rule = defaultdict(list)
for c in cases:
    by_rule[c["rule"]].append(c)
mixed = [c for group in by_rule.values() if len({c["label"] for c in group}) > 1 for c in group]
for name, chosen in (("all", cases), ("mixed rules", mixed)):
    labels = defaultdict(Counter)
    for c in chosen:
        labels[c["rule"]][c["label"]] += 1
    usual = sum(max(count.values()) for count in labels.values())
    agent = sum(c["revised"]["verdict"] == c["label"] for c in chosen)
    print(name, len(chosen), "rule of thumb", usual, "agent", agent)
PY
```

## When the model is unsure

Since 2 January 2027, "normal work" closes an alert only when the model also calls it routine and its confidence is
not low. To see the cost, `qwen2.5:7b-instruct` answered 67 alerts once, and the same answers went through the code
before and after the change ([per case](experiments/2027-01-02-unsure-answers.json)).

| 67 known alerts | Before | After |
|---|---:|---:|
| Right verdict | 53 | 52 |
| Attacks closed as harmless, of 44 | 0 | 0 |
| Harmless alerts closed, of 18 | 13 | 12 |

The change cost one harmless alert, which now goes to a person. It caught no attack here, because this model is rarely
in doubt: it called 6 real attacks routine work with high confidence. An older rule stopped those: "normal work" is
refused when a shell, a script or a new network connection is involved. The effect with `gpt-5-mini` has not been
measured, so its scores above may be a little lower now on harmless alerts. Its scores on attacks cannot fall, because
the change only turns "likely benign" into "suspicious".

## Weak points of this evidence

- The known alerts were used to write the rules. Only the blind tests speak about new alerts, and they showed no gain.
- The blind tests hold 174 attacks. The range that fits 150 of 174 is 80% to 91%, and related alerts make it wider.
- 97 of the 291 harmless alerts are one command recorded many times. Without them the score is 380 of 434 (88%).
- 45% of the known alerts are attacks. In a [four-year study of a real team](https://www.usenix.org/conference/usenixsecurity24/presentation/yang-limin)
  it was 0.01%. If 1 alert in 100 were an attack and the error rates stayed the same, about 22% of "malicious"
  verdicts would be right.
- The events are picked around the alert before the agent starts. Finding them is a large part of the real work.
- Labels come from how each recording was made. "Suspicious" is never the right answer in the key, so sending an
  alert to a person always counts as a miss.
- A model that is sure and wrong can still close an attack. No known attack is closed today, but
  [an earlier test](experiments/EXP-010-fresh-sources.md) had two.
- No test tries to mislead the model with text planted in a log. In
  [a preprint on a small model](https://arxiv.org/abs/2605.24421), the best defence still let about 12% of such attempts
  through.
- The recordings and the stored answers are not in this repository, so the 531 verdicts can be counted again but not
  produced again.
- Other tools were judged from their public pages, not by running them on the same alerts.

One outside result supports the design. In [Alert-Bench](https://neurips.cc/virtual/2026/loc/sydney/168137), 24,960
investigations showed that more computing did not mean better verdicts, and that a second look usually overturned a
right answer. There the agents had to find their own evidence, so the case here is easier.

## What would settle it

1. **New alerts:** freeze the current version, then test it once on harmless activity from computers it has never seen.
   Count missed attacks and wrongly closed ones first.
2. **Closing safely:** run the 531 known alerts again with `gpt-5-mini`, and count the harmless alerts that an unsure
   answer no longer closes.
3. **Planted text:** hide instructions for the model in recorded commands and count the verdicts that change.
4. **An outside test:** run [ExCyTIn-Bench](https://github.com/microsoft/SecRL), Microsoft's public test, where the
   agent has to search the logs of 8 attacks itself.
5. **People:** give two analysts the same 30 alerts with and without the app, and compare time and errors.

If 1 shows more than one attack closed as harmless, the app should stop closing alerts, whatever the tables above say.
