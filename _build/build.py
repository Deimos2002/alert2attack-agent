"""Builds the examples page: the app's own interface, with its answers saved as files. No model is called.

From a checkout of the app, with this branch checked out at <out>:

    cd web && VITE_API_BASE= VITE_AGENT_MODEL=none npx vite build --base /alert2attack-agent/ && cd ..
    uv run --with httpx python <out>/_build/build.py web/dist <out>

In Git Bash on Windows, put MSYS_NO_PATHCONV=1 before npx, or it rewrites the base address.
The answers come from datasets/demo/recorded_runs.json.
"""
import json
import os
import re
import shutil
import sys
from pathlib import Path

RUNS = Path("datasets/demo/recorded_runs.json")
os.environ["ALERT2ATTACK_RECORDED_RUNS"] = str(RUNS)

from alert2attack.api.app import create_app  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

HERE, interface, out = Path(__file__).resolve().parent, Path(sys.argv[1]), Path(sys.argv[2])
BASE = "/alert2attack-agent/"
SETUP = (
    f'window.SAVED = {{ base: "{BASE}", home: "https://github.com/Deimos2002/alert2attack-agent#run-it-locally", '
    r"api: /^(health|me|scenarios|investigations|reviews|search\/)/, "
    'search: (path, x, hit) => path === "scenarios" ? x.filter((r) => hit([r.scenario_id, r.rule_title, r.host])) '
    r': { ...x, events: x.events.filter((e) => hit([JSON.stringify(e).replaceAll("\\\\", "\\")])) } };'
)
http = TestClient(create_app())


def save(name: str, body: object) -> None:
    path = out / "saved" / (re.sub(r"[^\w./-]", "_", name, flags=re.ASCII) + ".json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(body, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")


def get(path: str) -> object:
    r = http.get(path)
    r.raise_for_status()
    return r.json()


html = (interface / "index.html").read_text("utf-8")
assert f'src="{BASE}assets/' in html, f"build the interface with --base {BASE}"
for old in ("saved", "cases", "assets"):
    shutil.rmtree(out / old, ignore_errors=True)
shutil.copytree(interface, out, dirs_exist_ok=True)

save("health", get("health"))
save("me", get("me"))
listed = get("scenarios")
save("scenarios", listed)
limit = re.search(r"EVENT_LIMIT = (\d+)", Path("web/src/features/CasePage.tsx").read_text("utf-8"))[1]
for s in listed:
    i = s["scenario_id"]
    save(f"scenarios/{i}", get(f"scenarios/{i}"))
    save(f"scenarios/{i}/events~limit={limit}", get(f"scenarios/{i}/events?limit={limit}"))
runs = get("investigations?limit=50")
assert {r["scenario_id"] for r in runs} == {s["scenario_id"] for s in listed}, "every alert needs one saved answer"
save("investigations~limit=50", runs)
for r in runs:
    for e in set(re.findall(r'"([a-z]+[-_:][^"\s]*|T\d{4}(?:\.\d{3})?)"', json.dumps(r["result"]))):
        found = http.get(f"investigations/{r['id']}/evidence/{e}")
        if found.status_code == 200 and "json" in found.headers["content-type"]:
            save(f"investigations/{r['id']}/evidence/{e}", found.json())

head = f'<script>{SETUP}</script><script src="{BASE}saved.js"></script><link rel="stylesheet" href="{BASE}saved.css">'
html, changed = re.subn(r'(<head>\s*<meta charset="UTF-8" />)', lambda m: m[1] + head, html, count=1)
assert changed
for page in ["index.html", "404.html", *(f"cases/{s['scenario_id']}/index.html" for s in listed)]:  # so links can be shared
    (out / page).parent.mkdir(parents=True, exist_ok=True)
    (out / page).write_text(html, encoding="utf-8", newline="\n")
shutil.copy(HERE / "saved.js", out)
# A search of the techniques needs the server.
(out / "saved.css").write_text(
    (HERE / "saved.css").read_text("utf-8") + 'a[href$="/search"] { display: none; }\n', encoding="utf-8", newline="\n"
)
files = [f for f in out.rglob("*") if f.is_file() and ".git" not in f.parts]
print(len(runs), "answers,", len(files), "files,", round(sum(f.stat().st_size for f in files) / 1e6, 1), "MB")
