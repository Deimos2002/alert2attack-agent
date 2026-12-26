"""Teacher provider resolution (ExpLabs / OpenAI)."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from alert2attack.agent.llm import ChatMessage, OpenAICompatibleChat
from alert2attack.agent.teacher import teacher_chat, teacher_configured


def test_teacher_prefers_explabs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXPLABS_API_KEY", "explabs-test-key")
    monkeypatch.setenv("OPENAI_API_KEY", "openai-should-not-win")
    monkeypatch.delenv("ALERT2ATTACK_TEACHER_MODEL", raising=False)
    monkeypatch.delenv("ALERT2ATTACK_TEACHER_BASE_URL", raising=False)
    chat = teacher_chat()
    assert chat.model_name == "gpt-5.6-luna"
    assert "experientiallabs.ai" in str(chat._client.base_url)


def test_teacher_deepseek_model(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EXPLABS_API_KEY", "explabs-test-key")
    monkeypatch.setenv("ALERT2ATTACK_TEACHER_MODEL", "deepseek-v4-flash")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    chat = teacher_chat()
    assert chat.model_name == "deepseek-v4-flash"


def test_teacher_falls_back_to_openai(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("EXPLABS_API_KEY", raising=False)
    monkeypatch.setenv("OPENAI_API_KEY", "openai-test-key")
    monkeypatch.delenv("ALERT2ATTACK_TEACHER_MODEL", raising=False)
    chat = teacher_chat()
    assert chat.model_name == "gpt-4o-mini"
    assert "openai.com" in str(chat._client.base_url)


def test_teacher_requires_key(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("EXPLABS_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    assert teacher_configured() is False
    with pytest.raises(RuntimeError, match="EXPLABS_API_KEY"):
        teacher_chat()


def test_json_is_enforced_only_when_asked_for(monkeypatch: pytest.MonkeyPatch) -> None:
    """One call in twenty came back with a bracket missing and was paid for twice."""
    chat = OpenAICompatibleChat(model="gpt-5-mini", base_url="http://localhost:1/v1")
    sent: list[dict[str, Any]] = []
    message = SimpleNamespace(content="{}", tool_calls=None)
    reply = SimpleNamespace(choices=[SimpleNamespace(message=message)], model_dump=dict)
    create = lambda **kwargs: sent.append(kwargs) or reply  # noqa: E731
    fake = SimpleNamespace(chat=SimpleNamespace(completions=SimpleNamespace(create=create)))
    monkeypatch.setattr(chat, "_client", fake)
    chat.complete([ChatMessage(role="user", content="plan")])
    chat.complete([ChatMessage(role="user", content="write JSON")], json_object=True)
    assert "response_format" not in sent[0]
    assert sent[1]["response_format"] == {"type": "json_object"}
    # The local 7B once repeated itself inside a string for 7,000 tokens and would not have stopped.
    assert sent[1]["max_completion_tokens"] == 6000 and "max_completion_tokens" not in sent[0]
