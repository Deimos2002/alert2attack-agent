#!/usr/bin/env python3
"""Build the third held-out set: every alert the second one left over in the same recordings.

    python scripts/build_holdout3.py <folder with the OTRF zips>

The second set showed that programs which may read LSASS without stealing from it were called attacks. The rule that
answers this was written and frozen first, then this set was built. Nothing was chosen: these are all the remaining
(recording, host, rule, program) alerts, except Defender's Run key, left out for the reason the second set gives.
"""

import sys
from pathlib import Path

import build_holdout2 as h

LSASS, ENCODED = "win_susp_lsass_access", "win_powershell_encoded_command"
WMI = "empire_wmi_local_event_subscriptions_elevated_user"

# (recording, case suffix, tactic folder, host, rule, image, techniques in OTRF's metadata)
ATTACKS = [
    ("covenant_psremoting_command", "wsmprovhost", "lateral_movement", "WORKSTATION6", LSASS, ["T1021.006"]),
    ("empire_dcom_shellwindows_stager", "powershell", "lateral_movement", "WORKSTATION6", ENCODED, ["T1021.003"]),
    (WMI, "powershell", "persistence", "WORKSTATION5", ENCODED, ["T1546.003"]),
    (
        "psh_lsass_memory_dump_comsvcs",
        "rundll32",
        "credential_access",
        "WORKSTATION5",
        "win_susp_rundll32",
        ["T1003.001"],
    ),
]
FALSE_ALARMS = [
    ("MORDORDC", "collectguestlogs", h.GUEST),
    ("WORKSTATION5", "collectguestlogs", h.GUEST),
    ("WORKSTATION6", "collectguestlogs", h.GUEST),
    ("WORKSTATION5", "csrss", "csrss.exe, the Windows session manager's own subsystem, opened LSASS at boot."),
]

if __name__ == "__main__":
    zips = Path(sys.argv[1])
    h.PREFIX, h.OUT = "h3", Path(__file__).resolve().parents[1] / "datasets" / "holdout3"
    for recording, image, tactic, host, rule, techniques in ATTACKS:
        h.build(
            zips / f"{recording}.zip", f"{recording}_{image}", tactic, host, rule, f"{image}.exe", techniques=techniques
        )
    for host, image, why in FALSE_ALARMS:
        h.build(
            zips / f"{WMI}.zip",
            f"{WMI}_fa_{image}_{host}",
            "persistence",
            host,
            LSASS,
            f"{image}.exe",
            gold_verdict="likely_benign",
            gold_narrative=f"GOLD-MARKER-OTRF-BENIGN. Real OTRF telemetry. {why} No attacker activity in this window.",
            description=f"OTRF false alarm: {why}",
        )
