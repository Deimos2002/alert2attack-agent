"""What a public demo needs from the API: a cap on live runs, and the console served alongside."""

import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from alert2attack.agent.replay import ReplayChat
from alert2attack.api.app import create_app
from alert2attack.api.jobs import (
    MAX_FINISHED_REPLAYS,
    InMemoryJobStore,
    InvestigationJob,
    has_mojibake,
    load_recorded_runs,
)
from alert2attack.api.routes.investigations import DAILY_LIVE_RUNS_ENV, capped_model
from alert2attack.domain.scenario import SCENARIOS_ROOT


def test_live_runs_fall_back_to_replay_once_the_daily_cap_is_reached(monkeypatch: pytest.MonkeyPatch) -> None:
    store = InMemoryJobStore()
    monkeypatch.setenv(DAILY_LIVE_RUNS_ENV, "2")

    assert capped_model("teacher", store) == "teacher"
    store.create(scenario_id="s", model="teacher")
    store.create(scenario_id="s", model="replay")  # replay runs cost nothing and do not count
    assert capped_model("teacher", store) == "teacher"
    store.create(scenario_id="s", model="ollama")
    assert capped_model("teacher", store) == "replay"
    assert capped_model("replay", store) == "replay"


def test_without_a_cap_the_requested_model_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    store = InMemoryJobStore()
    monkeypatch.delenv(DAILY_LIVE_RUNS_ENV, raising=False)
    for _ in range(5):
        store.create(scenario_id="s", model="teacher")
    assert capped_model("teacher", store) == "teacher"


def test_yesterdays_runs_do_not_count(monkeypatch: pytest.MonkeyPatch) -> None:
    store = InMemoryJobStore()
    monkeypatch.setenv(DAILY_LIVE_RUNS_ENV, "1")
    job = store.create(scenario_id="s", model="teacher")
    job.created_at = "2001-01-01T00:00:00+00:00"
    assert capped_model("teacher", store) == "teacher"


def test_many_free_runs_do_not_push_live_runs_out_of_the_count(monkeypatch: pytest.MonkeyPatch) -> None:
    store = InMemoryJobStore()
    monkeypatch.setenv(DAILY_LIVE_RUNS_ENV, "1")
    store.create(scenario_id="s", model="teacher")
    for _ in range(250):
        store.create(scenario_id="s", model="replay")
    assert capped_model("teacher", store) == "replay"


def test_finished_replays_do_not_fill_the_memory_and_live_runs_stay() -> None:
    store = InMemoryJobStore()
    live = store.create(scenario_id="s", model="teacher")
    running = store.create(scenario_id="s", model="replay")
    for _ in range(MAX_FINISHED_REPLAYS + 50):
        job = store.create(scenario_id="s", model="replay")
        job.status = "succeeded"
        store.update(job)
    kept = store.list(limit=10_000)
    assert len(kept) == MAX_FINISHED_REPLAYS + 2
    assert store.get(live.id) and store.get(running.id) and store.get(job.id)


def test_an_unknown_case_is_refused_and_uses_no_live_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(DAILY_LIVE_RUNS_ENV, "1")
    store = InMemoryJobStore()
    client = TestClient(create_app(chat_factory=lambda _model: ReplayChat(), job_store=store))
    for bad in ("no_such_case", "../demo", "x" * 5000):
        response = client.post("/investigations", json={"scenario_id": bad, "model": "teacher"})
        assert response.status_code in (404, 422)
        assert "datasets" not in response.text  # no server path in the answer
    assert store.list() == []
    assert capped_model("teacher", store) == "teacher"


def test_two_simultaneous_requests_cannot_both_take_the_last_live_run(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(DAILY_LIVE_RUNS_ENV, "1")

    class SlowStore(InMemoryJobStore):
        def create(self, *, scenario_id: str, model: str) -> InvestigationJob:
            time.sleep(0.05)  # widen the gap between counting and recording
            return super().create(scenario_id=scenario_id, model=model)

    store = SlowStore()
    client = TestClient(create_app(chat_factory=lambda _model: ReplayChat(), job_store=store))
    case = next(p.parent.name for p in sorted(SCENARIOS_ROOT.glob("*/events.jsonl")))
    body = {"scenario_id": case, "model": "teacher"}
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(lambda _: client.post("/investigations", json=body), range(4)))
    assert sorted(j.model for j in store.list()) == ["replay", "replay", "replay", "teacher"]


def test_console_is_served_beside_the_api(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text("<title>console</title>", encoding="utf-8")
    (tmp_path / "assets" / "app.js").write_text("console.log(1)", encoding="utf-8")
    (tmp_path.parent / "secret.txt").write_text("outside the console folder", encoding="utf-8")
    monkeypatch.setenv("ALERT2ATTACK_WEB_DIST", str(tmp_path))
    client = TestClient(create_app())

    assert "<title>console</title>" in client.get("/").text
    assert "<title>console</title>" in client.get("/cases/some-case").text  # client-side route
    assert client.get("/assets/app.js").text == "console.log(1)"
    assert client.get("/health").json() == {"status": "ok"}  # API paths still win
    assert "outside" not in client.get("/%2e%2e/secret.txt").text


def test_without_a_built_console_the_api_keeps_its_banner(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ALERT2ATTACK_WEB_DIST", raising=False)
    client = TestClient(create_app())
    assert client.get("/").text.startswith("alert2attack api")
    assert client.get("/cases/some-case").status_code == 404


RECORDED = Path(__file__).resolve().parents[2] / "datasets" / "demo" / "recorded_runs.json"


def test_recorded_runs_ship_as_finished_cases_whose_citations_resolve(monkeypatch: pytest.MonkeyPatch) -> None:
    if not RECORDED.exists():
        pytest.skip("recorded runs not on disk (antivirus quarantine on Windows); CI runs this")
    monkeypatch.setenv("ALERT2ATTACK_RECORDED_RUNS", str(RECORDED))
    client = TestClient(create_app())

    jobs = client.get("/investigations").json()
    assert jobs and all(j["status"] == "succeeded" for j in jobs)
    for job in jobs:
        case_file = job["result"]["case_file"]
        cited = {e for item in case_file["timeline"] + case_file["techniques"] for e in item["evidence"]}
        cited |= {e for a in case_file["next_actions"] for e in a["rationale"]["evidence"]}
        assert cited, f"{job['scenario_id']} cites nothing"
        for evidence_id in cited:
            assert client.get(f"/investigations/{job['id']}/evidence/{evidence_id}").status_code == 200


def test_a_recorded_run_that_did_not_finish_is_refused(tmp_path: Path) -> None:
    bad = tmp_path / "runs.json"
    bad.write_text(
        '[{"id": "x", "scenario_id": "otrf_empire_launcher_vbs", "model": "teacher", "status": "failed"}]',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="not a finished case file"):
        load_recorded_runs(InMemoryJobStore(), bad)


def test_recorded_runs_are_clean_utf8_end_to_end(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """The review saw "high" + U+00E2 U+20AC U+2018 + "access" where the recording held U+2011."""
    if not RECORDED.exists():
        pytest.skip("recorded runs not on disk (antivirus quarantine on Windows); CI runs this")
    text = RECORDED.read_text(encoding="utf-8")
    assert not has_mojibake(text)
    runs = json.loads(text)
    runs[0]["result"]["case_file"]["summary"] += " high\u2011access \u2192 \u2026"  # the shipped runs are plain ASCII
    text = json.dumps(runs, ensure_ascii=False)
    recording = tmp_path / "runs.json"
    recording.write_text(text, encoding="utf-8")
    monkeypatch.setenv("ALERT2ATTACK_RECORDED_RUNS", str(recording))
    resp = TestClient(create_app()).get("/investigations")
    body = resp.content.decode("utf-8")
    assert not has_mojibake(body)
    # Not tied to any wording: every non-ASCII character recorded (dashes, arrows, an ellipsis) arrives intact.
    special = {ch for ch in text if ord(ch) > 127}
    assert special
    assert special <= set(body)


def test_a_double_encoded_recording_is_refused(tmp_path: Path) -> None:
    bad = tmp_path / "runs.json"
    bad.write_text('[{"summary": "a high' + "".join(map(chr, (0xE2, 0x20AC, 0x2018))) + 'access"}]', encoding="utf-8")
    with pytest.raises(ValueError, match="double-encoded"):
        load_recorded_runs(InMemoryJobStore(), bad)
