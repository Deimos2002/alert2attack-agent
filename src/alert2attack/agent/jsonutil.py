"""Shared JSON helpers for LLM structured outputs."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from typing import Any

from pydantic import ValidationError

from alert2attack.domain.casefile import CaseFile, clip_summary_sentences

_JSON_RE = re.compile(r"\{.*\}", re.DOTALL)
# A valid JSON escape, or a lone backslash: models copy Windows paths without doubling them.
_ESCAPE_RE = re.compile(r'\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4})|\\')
_CASEFILE_FIELDS = frozenset(CaseFile.model_fields)
_LIST_FIELDS = frozenset({"timeline", "techniques", "next_actions", "open_questions"})


def extract_json_object(text: str) -> dict[str, Any]:
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    try:
        data = json.loads(text)
        if isinstance(data, dict):
            return data
    except json.JSONDecodeError:
        pass
    m = _JSON_RE.search(text)
    if not m:
        raise ValueError("no JSON object in model output")
    try:
        data = json.loads(m.group(0))
    except json.JSONDecodeError:
        data = json.loads(_ESCAPE_RE.sub(lambda e: e.group(0) if len(e.group(0)) > 1 else r"\\", m.group(0)))
    if not isinstance(data, dict):
        raise ValueError("JSON root must be an object")
    return data


def normalize_casefile_dict(payload: dict[str, Any]) -> dict[str, Any]:
    """Tolerate common 7B CaseFile JSON drift without inventing claims.

    - Drop unknown top-level keys (e.g. case_id / case_name).
    - Alias description → summary only when summary is absent.
    - Default missing confidence to low when a verdict is present.
    - Drop a timeline line or a technique that cites nothing.
    - Read a technique id written as its evidence id (attack-T1059.001).
    - Keep the text of an open question written as a claim.
    - Clip summary to 3 real sentences (not raw `.exe` / `T1218.005` / hostname periods).
    Never invents verdict, techniques, timeline, or evidence ids.
    """
    data = dict(payload)
    if "summary" not in data and isinstance(data.get("description"), str):
        data["summary"] = data.pop("description")
    else:
        data.pop("description", None)
    normalized = {key: value for key, value in data.items() if key in _CASEFILE_FIELDS}
    if "verdict" in normalized and "confidence" not in normalized:
        normalized["confidence"] = "low"
    for field in ("timeline", "techniques"):  # a line that cites nothing goes, as in the verifier; the rest stays
        if isinstance(normalized.get(field), list):
            normalized[field] = [x for x in normalized[field] if not isinstance(x, dict) or x.get("evidence")]
    if isinstance(normalized.get("techniques"), list):
        normalized["techniques"] = [
            {**t, "technique_id": t["technique_id"].removeprefix("attack-")}
            if isinstance(t, dict) and isinstance(t.get("technique_id"), str)
            else t
            for t in normalized["techniques"]
        ]
    if isinstance(normalized.get("open_questions"), list):
        normalized["open_questions"] = [
            q["text"] if isinstance(q, dict) and isinstance(q.get("text"), str) else q
            for q in normalized["open_questions"]
        ]
    summary = normalized.get("summary")
    if isinstance(summary, str) and summary.strip():
        normalized["summary"] = clip_summary_sentences(summary)
    return normalized


def parse_case_file(
    raw: str,
    *,
    drop_bad_items: bool = False,
    expand: Callable[[dict[str, Any]], dict[str, Any]] = lambda answer: answer,
) -> CaseFile:
    """Extract, normalize, and validate CaseFile JSON, timeline in time order. Raises on failure.

    drop_bad_items: a malformed entry of a list goes on its own, for an answer that will not be asked for again.
    expand: turns the model's own answer format into a CaseFile dict.
    """
    data = normalize_casefile_dict(expand(extract_json_object(raw)))
    try:
        case_file = CaseFile.model_validate(data)
    except ValidationError as exc:
        errors = exc.errors()
        bad = {error["loc"][:2] for error in errors if drop_bad_items and error["loc"][0] in _LIST_FIELDS}
        extra = [e["loc"] for e in errors if e["type"] == "extra_forbidden" and e["loc"][:2] not in bad]
        if not extra and not bad:
            raise
        for *path, field in extra:  # a field the schema does not have: drop it rather than ask again
            node: Any = data
            for step in path:
                node = node[step]
            node.pop(field)
        for name, index in sorted(bad, reverse=True):
            del data[str(name)][int(index)]
        case_file = CaseFile.model_validate(data)
    return case_file.model_copy(update={"timeline": sorted(case_file.timeline, key=lambda entry: entry.ts)})
