import json

import pytest
from pydantic import ValidationError

from alert2attack.agent.jsonutil import normalize_casefile_dict, parse_case_file
from alert2attack.domain.casefile import CaseFile, Verdict

_MINIMAL_CASEFILE = {
    "verdict": "suspicious",
    "confidence": "medium",
    "summary": "Host ran encoded PowerShell.",
    "timeline": [],
    "techniques": [],
    "scope": {},
    "next_actions": [],
    "open_questions": [],
}


def test_normalize_strips_case_id_and_name_and_defaults_confidence() -> None:
    payload = {
        "case_id": "case-001",
        "case_name": "Potential PowerShell",
        "verdict": "not_enough_evidence",
        "summary": "Ambiguous window.",
        "timeline": [],
        "techniques": [],
        "scope": {},
        "next_actions": [],
        "open_questions": [],
    }
    normalized = normalize_casefile_dict(payload)
    assert "case_id" not in normalized
    assert "case_name" not in normalized
    assert normalized["confidence"] == "low"
    cf = CaseFile.model_validate(normalized)
    assert cf.verdict.value == "not_enough_evidence"
    assert cf.techniques == []


def test_normalize_does_not_invent_verdict_or_techniques() -> None:
    payload = {"summary": "no verdict yet", "case_id": "x"}
    normalized = normalize_casefile_dict(payload)
    assert "verdict" not in normalized
    assert "techniques" not in normalized or normalized.get("techniques") in (None, [])


def test_normalize_description_alias_to_summary() -> None:
    payload = {
        "verdict": "suspicious",
        "confidence": "medium",
        "description": "Host ran encoded PowerShell.",
        "timeline": [],
        "techniques": [],
        "scope": {},
        "next_actions": [],
        "open_questions": [],
    }
    normalized = normalize_casefile_dict(payload)
    assert normalized["summary"] == "Host ran encoded PowerShell."
    assert "description" not in normalized


def test_parse_case_file_accepts_fenced_json_and_strips_extras() -> None:
    raw = "```json\n" + json.dumps({**_MINIMAL_CASEFILE, "case_id": "drop-me"}) + "\n```"
    cf = parse_case_file(raw)
    assert cf.verdict is Verdict.SUSPICIOUS
    assert cf.summary == "Host ran encoded PowerShell."
    assert cf.confidence == "medium"


def test_a_technique_written_as_its_evidence_id_is_read_not_sent_back() -> None:
    """The model copies `attack-T1059.001` from the candidate list. Rejecting it cost a second full call per case."""
    technique = {"technique_id": "attack-T1059.001", "evidence": ["ev-0001"], "note": ""}
    normalized = normalize_casefile_dict({"verdict": "malicious", "techniques": [technique, "junk"]})
    assert normalized["techniques"] == [{**technique, "technique_id": "T1059.001"}, "junk"]


def test_the_timeline_is_put_in_order_without_asking_the_model() -> None:
    """The verifier rejects an unsorted timeline, and each rejection was a whole model call."""
    entries = [{"ts": f"2024-01-01T00:0{n}:00Z", "text": f"t{n}", "evidence": ["ev-0001"]} for n in (3, 1, 2)]
    raw = json.dumps({"verdict": "malicious", "confidence": "high", "summary": "s", "timeline": entries,
                      "techniques": [], "scope": {}, "next_actions": [], "open_questions": []})
    assert [e.text for e in parse_case_file(raw).timeline] == ["t1", "t2", "t3"]


def test_a_question_written_as_a_claim_keeps_its_text() -> None:
    questions = [{"text": "Who ran it?", "evidence": ["ev-0001"]}, "What was dumped?"]
    normalized = normalize_casefile_dict({"open_questions": questions})
    assert normalized["open_questions"] == ["Who ran it?", "What was dumped?"]


def test_a_windows_path_with_single_backslashes_is_read() -> None:
    raw = r'{"verdict": "malicious", "summary": "wmic ran C:\\Windows\System32\wbem\WMIC.exe", "timeline": []}'
    assert parse_case_file(raw).summary == r"wmic ran C:\Windows\System32\wbem\WMIC.exe"


def test_parse_case_file_raises_on_empty_or_invalid() -> None:
    with pytest.raises(ValueError, match="no JSON object"):
        parse_case_file("")
    with pytest.raises(ValueError, match="no JSON object"):
        parse_case_file("not json at all")


def test_parse_case_file_raises_on_schema_invalid() -> None:
    with pytest.raises(ValidationError):
        parse_case_file("{}")


def test_parse_case_file_accepts_teacher_mshta_retry_summary() -> None:
    summary = (
        "mshta.exe executed inline JavaScript that retrieved and invoked a remote "
        "scriptlet, matching T1218.005 proxy execution. The activity occurred on "
        "WORKSTATION5 under WORKSTATION5\\wardog and used the referenced Atomic "
        "Red Team payload."
    )
    payload = {
        **_MINIMAL_CASEFILE,
        "verdict": "malicious",
        "confidence": "high",
        "summary": summary,
        "techniques": [
            {"technique_id": "T1218.005", "evidence": ["attack-T1218.005"], "note": "mshta"}
        ],
    }
    cf = parse_case_file(json.dumps(payload))
    assert cf.verdict is Verdict.MALICIOUS
    assert cf.summary == summary
    assert cf.techniques[0].technique_id == "T1218.005"


def test_normalize_clips_four_real_sentences_without_inventing_claims() -> None:
    payload = {
        **_MINIMAL_CASEFILE,
        "verdict": "malicious",
        "confidence": "high",
        "summary": "One claim. Two claim. Three claim. Four claim.",
        "techniques": [
            {"technique_id": "T1218.005", "evidence": ["attack-T1218.005"], "note": "kept"}
        ],
    }
    normalized = normalize_casefile_dict(payload)
    assert normalized["summary"] == "One claim. Two claim. Three claim."
    assert normalized["verdict"] == "malicious"
    assert normalized["techniques"] == payload["techniques"]
    cf = parse_case_file(json.dumps(payload))
    assert cf.summary == "One claim. Two claim. Three claim."
    assert cf.verdict is Verdict.MALICIOUS
    assert cf.techniques[0].technique_id == "T1218.005"


def test_a_field_the_schema_does_not_have_is_dropped_not_sent_back() -> None:
    action = {"action": "monitor", "rationale": {"text": "watch", "evidence": ["ev-0001"]}, "note": "if possible"}
    raw = {"verdict": "suspicious", "confidence": "low", "summary": "s", "next_actions": [action]}
    [parsed] = parse_case_file(json.dumps(raw)).next_actions
    assert parsed.rationale.text == "watch"
    with pytest.raises(ValidationError):  # anything else still goes back to the model
        parse_case_file(json.dumps(raw | {"next_actions": [{"action": "reboot", "rationale": action["rationale"]}]}))


def test_an_uncited_line_is_dropped_not_the_whole_answer() -> None:
    cited = {"ts": "2022-08-04T15:20:00Z", "text": "sc.exe ran", "evidence": ["ev-0001"]}
    raw = {"verdict": "malicious", "confidence": "high", "summary": "s"}
    raw["timeline"] = [cited, {"ts": "2022-08-04T15:21:00Z", "text": "no source"}, cited | {"evidence": []}]
    raw["techniques"] = [{"technique_id": "T1059.001"}, {"technique_id": "T1218.005", "evidence": ["ev-0001"]}]
    parsed = parse_case_file(json.dumps(raw))
    assert [entry.text for entry in parsed.timeline] == ["sc.exe ran"]
    assert [t.technique_id for t in parsed.techniques] == ["T1218.005"]
