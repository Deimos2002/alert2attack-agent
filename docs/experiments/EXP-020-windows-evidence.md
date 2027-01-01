# EXP-020: check the model's answer against the recorded processes

January 2027. Question: can rules that read the recorded events catch the attacks `gpt-5-mini` talks itself out of, and
stop the agent from recommending isolation for harmless alerts?

## Answer

On 531 known cases, yes. Attacks called malicious went from 213 to 232 of 240, and harmless alerts with a disruptive
recommendation went from 43 to 0 of 291.

These cases guided the rules, so the table does not estimate accuracy on unseen alerts. In four earlier rounds on new
recordings, the version frozen before each round detected exactly as many attacks as `main`. This version has not had a
round of its own.

## Results on known cases

Both columns use the same stored model answers, so the differences come from the code.

| 531 cases, 240 attacks and 291 harmless alerts | `main` (b48d644) | This version |
|---|---:|---:|
| Verdict matches the label | 426 | 446 |
| Attacks called malicious | 213 | 232 |
| Attacks handed over as suspicious | 27 | 8 |
| Attacks closed as harmless | 0 | 0 |
| Harmless alerts cleared | 213 | 214 |
| Harmless alerts handed over as suspicious | 30 | 62 |
| Harmless alerts called malicious | 43 | 10 |
| Harmless alerts marked "not enough evidence" | 5 | 5 |
| Harmless alerts told to isolate, end a process or reset passwords | 43 | 0 |

Thirty of those 43 are one rundll32 command recorded many times. Most of the harmless alerts that stopped being called
malicious now go to a person; only one more is cleared. The 10 still called malicious get an urgent review without
containment.

No attack lost its detection or its isolation step. Three lost the step that ends a process:

- `w19_0025` and `w19_0032`: a Splunk agent later received the same process ID, so the old advice named the wrong
  program.
- `w15_0097`: the registry write is stamped 3 ms before the start of `reg.exe`, so the ID cannot be matched safely.

Every case is in [2027-01-01-windows-evidence.json](2027-01-01-windows-evidence.json), by ID, rule, label, verdict and
recommended actions.

## Results on new recordings

Each round froze the code first, then compared it with `main` on recordings neither had seen. Misses from one round
became development cases for the next.

| Round | New attacks | `main` | Frozen version |
|---|---:|---:|---:|
| EXP-015 | 101 | 87 | 87 |
| EXP-016 | 16 | 13 | 13 |
| EXP-018 | 22 | 19 | 19 |
| EXP-019 | 35 | 31 | 31 |

EXP-019 missed the 95% goal at 88.6%. Its 35 alerts fall into 14 groups that share no events, so they carry less
information than 35 separate attacks. EXP-016 also had 97 harmless launches of one command; 30 received disruptive
advice from both versions. The fix for that came afterwards, in EXP-017.

## What the rules check

- A download counts against a program only if the records tie it to that program.
- InstallUtil, rundll32, WMIC, Run keys and scheduled tasks are judged with the process that started them.
- A file named after the LSASS process ID, written by a program that could read LSASS, counts as a dump.
- Script text passed straight to mshta or rundll32, followed by a shell, counts as outside code.
- An installed program that opens LSASS and at least five other processes within a second goes to a person.
- A process is named for termination only if its ID was not reused. If its start was not recorded, the analyst is told to
  confirm the ID first.

Administrative scripts can resemble some of these sequences. Every action is a recommendation for an analyst.

## Method

- `gpt-5-mini` 2025-08-07 on Azure OpenAI at medium reasoning effort. Each answer was stored once and replayed through
  both versions.
- The recordings are public: [Splunk attack_data](https://github.com/splunk/attack_data),
  [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets),
  [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES),
  [EVTX-to-MITRE-Attack](https://github.com/mdecrevoisier/EVTX-to-MITRE-Attack),
  [AAU MalData](https://github.com/rasmim/malwareDatasets),
  [Nextron evtx-baseline](https://github.com/NextronSystems/evtx-baseline),
  [AInception](https://zenodo.org/records/17659656) and smaller sets. The logs and stored answers are not in this
  repository, so the scorecard cannot be rebuilt from it alone.
- 955 tests passed and 2 optional retrieval tests were skipped. The tests caught all 27 deliberate faults put into the
  newest rules.

## Open

- A blind round for this version, with harmless activity from a host that has not been used before.
- Eight attacks are still handed over as suspicious: two WMIC, two encoded PowerShell, and one each of LSASS access,
  firewall rule, rundll32 and scheduled task. Both encoded commands only print an identifier.
- The live demo still runs `main`.
