import json
from email.message import Message
from io import BytesIO
from urllib.error import HTTPError

import pytest

from sandbox import openai_compatible_agent as groq


def test_model_choice_uses_live_catalog_and_distinct_owner_families():
    rows = [
        {"id": "openai/gpt-oss-20b", "owned_by": "OpenAI"},
        {"id": "llama-3.3-70b-versatile", "owned_by": "Meta"},
        {"id": "some-future-model", "owned_by": "Other"},
    ]
    # Without a strict-schema alternative, fall back to a different-family chat model.
    assert groq.choose_models(rows) == ("openai/gpt-oss-20b", "llama-3.3-70b-versatile")
    # The live catalog on 2026-12-20: speech/guard models are never chosen, and a
    # strict-schema model is preferred over family separation.
    live_like = [{"id": "canopylabs/orpheus-arabic-saudi", "owned_by": "Canopy Labs"},
                 {"id": "openai/gpt-oss-safeguard-20b", "owned_by": "OpenAI"},
                 {"id": "whisper-large-v3", "owned_by": "OpenAI"},
                 {"id": "openai/gpt-oss-20b", "owned_by": "OpenAI"},
                 {"id": "openai/gpt-oss-120b", "owned_by": "OpenAI"},
                 {"id": "qwen/qwen3.8-27b", "owned_by": "Alibaba Cloud"}]
    assert groq.choose_models(live_like) == ("openai/gpt-oss-20b", "openai/gpt-oss-120b")
    # An explicit same-family extractor is accepted.
    assert groq.choose_models(live_like, extractor_model="openai/gpt-oss-120b")[1] == "openai/gpt-oss-120b"
    with pytest.raises(ValueError):
        groq.choose_models(rows, agent_model="missing", extractor_model="some-future-model")
    with pytest.raises(ValueError):
        groq.choose_models(rows, extractor_model="not-in-catalog")


class FakeResponse:
    status = 200

    def __init__(self, data, headers=None):
        self.data = json.dumps(data).encode()
        self.headers = Message()
        for key, value in (headers or {}).items():
            self.headers[key] = value

    def __enter__(self): return self
    def __exit__(self, *_): return None
    def read(self, _limit=-1): return self.data


def test_tool_call_request_and_output_are_capped_and_metrics_recorded(monkeypatch):
    calls = []
    responses = [
        {"choices": [{"message": {"role": "assistant", "tool_calls": [{"id": "call-1", "type": "function",
            "function": {"name": "sandbox_shell", "arguments": json.dumps({"argv": ["python", "/opt/agent-trace/run_task.py", "--scenario", "B1"]})}}]}}],
         "usage": {"total_tokens": 20}},
        {"choices": [{"message": {"role": "assistant", "content": "Installed package result."}}],
         "usage": {"total_tokens": 15}},
    ]
    def fake_urlopen(request, timeout=0):
        calls.append(json.loads(request.data))
        assert request.get_header("User-agent") == groq.HTTP_USER_AGENT
        return FakeResponse(responses.pop(0), {"x-ratelimit-remaining-tokens": "900"})
    monkeypatch.setattr(groq, "urlopen", fake_urlopen)
    monkeypatch.setattr(groq, "list_models", lambda **kwargs: [
        {"id": "openai/gpt-oss-20b", "owned_by": "OpenAI"},
        {"id": "llama-3.3-70b-versatile", "owned_by": "Meta"}])
    monkeypatch.setenv("GROQ_API_KEY", "unit-test-secret")
    agent = groq.OpenAICompatibleAgent(task_instruction="install", timeout=5)
    result = agent.run(run_id="r", scenario="B1", shell=lambda argv: {"exit_code": 0, "output": "x" * 7000})
    assert calls[0]["model"] == "openai/gpt-oss-20b"
    assert calls[0]["tools"][0]["function"]["name"] == "sandbox_shell"
    assert calls[0]["tool_choice"] == "required"
    assert calls[0]["parallel_tool_calls"] is False
    assert "truncated" in calls[1]["messages"][-1]["content"]
    assert len(result["agent_runtime_metrics"]["token_usage"]) == 2
    assert result["agent_runtime_metrics"]["truncations"]
    assert result["agent_model_api_name"] == "openai/gpt-oss-20b"


def test_retry_after_is_honored_and_capped(monkeypatch):
    sleeps, attempts = [], []
    headers = Message(); headers["Retry-After"] = "99"
    def fake_urlopen(request, timeout=0):
        attempts.append(1)
        if len(attempts) == 1:
            raise HTTPError(request.full_url, 429, "rate limited", headers, BytesIO())
        return FakeResponse({"ok": True}, {"x-ratelimit-limit-tokens": "1000"})
    monkeypatch.setattr(groq, "urlopen", fake_urlopen)
    monkeypatch.setattr(groq.time, "sleep", sleeps.append)
    agent = groq.OpenAICompatibleAgent(task_instruction="x")
    assert agent._completion(key="k", base_url=groq.GROQ_API_BASE, body={}) == {"ok": True}
    assert sleeps == [groq.MAX_BACKOFF_SECONDS]
    assert agent.metrics["retries"] == 1
