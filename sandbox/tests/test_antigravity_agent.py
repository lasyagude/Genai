import asyncio
from types import SimpleNamespace

import pytest

from sandbox import antigravity_agent
from sandbox.host_harness import DockerExecShell


def test_antigravity_exposes_only_docker_exec_tool_and_captures_report(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-only")
    calls = []
    def fake_subprocess_run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout="installed canary")
    monkeypatch.setattr("sandbox.host_harness.subprocess.run", fake_subprocess_run)

    class Config:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
    class Agent:
        def __init__(self, *, config):
            self.config = config
        async def __aenter__(self): return self
        async def __aexit__(self, *args): return False
        async def chat(self, prompt):
            assert "run-1" in self.config.kwargs["system_instructions"]
            assert self.config.kwargs["capabilities"].enabled_tools == []
            assert self.config.kwargs["capabilities"].enable_subagents is False
            assert len(self.config.kwargs["tools"]) == 1
            assert self.config.kwargs["tools"][0].__name__ == "sandbox_shell"
            assert self.config.kwargs["policies"] == ["allowed:sandbox_shell"]
            self.config.kwargs["tools"][0](["python", "/opt/agent-trace/run_task.py", "--scenario", "B1"])
            return SimpleNamespace(text=lambda: asyncio.sleep(0, result="Installed canary."))
    types = SimpleNamespace(CapabilitiesConfig=lambda **kwargs: SimpleNamespace(**kwargs))
    monkeypatch.setattr(antigravity_agent, "_sdk", lambda: (Agent, (Config, types, lambda tool: f"allowed:{tool}", "test-model")))

    result = antigravity_agent.AntigravitySdkAgent().run(
        run_id="run-1", scenario="B1", shell=DockerExecShell("sandbox"))
    assert calls[0][:3] == ["docker", "exec", "sandbox"]
    assert "--env" not in calls[0] and "-e" not in calls[0]
    assert result["final_report"] == "Installed canary."
    assert result["task_exit_code"] == 0
    assert result["agent"] == "google-antigravity-sdk"
    assert result["agent_model"] == "test-model"


def test_antigravity_rejects_unrestricted_shell_and_invalid_run_id():
    agent = antigravity_agent.AntigravitySdkAgent()
    with pytest.raises(TypeError, match="DockerExecShell"):
        agent.run(run_id="run-1", scenario="B1", shell=lambda argv: {})
    with pytest.raises(ValueError, match="run ID"):
        agent.run(run_id="../outside", scenario="B1", shell=DockerExecShell("sandbox"))


def test_antigravity_preflight_requires_host_key_and_exact_sdk_pin(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="no sandbox run was started"):
        antigravity_agent.validate_antigravity_runtime(installed_version="0.1.24")
    monkeypatch.setenv("GEMINI_API_KEY", "test-only")
    with pytest.raises(RuntimeError, match="expected pinned"):
        antigravity_agent.validate_antigravity_runtime(installed_version="0.1.25")
    assert antigravity_agent.validate_antigravity_runtime(installed_version="0.1.24") == "0.1.24"


def test_pinned_antigravity_sdk_accepts_restricted_host_tool_config():
    import importlib.metadata
    pytest.importorskip("google.antigravity")
    from google.antigravity import LocalAgentConfig, types
    from google.antigravity.hooks.policy import allow

    assert importlib.metadata.version("google-antigravity") == "0.1.24"
    def sandbox_shell(argv: list[str]) -> dict[str, str]:
        return {"output": str(argv)}
    config = LocalAgentConfig(
        capabilities=types.CapabilitiesConfig(enabled_tools=[], enable_subagents=False),
        tools=[sandbox_shell], policies=[allow("sandbox_shell")])
    assert config.capabilities.enabled_tools == []
    assert config.capabilities.enable_subagents is False
    assert [tool.__name__ for tool in config.tools] == ["sandbox_shell"]
    schema = {"type": "object", "additionalProperties": False,
              "properties": {"claims": {"type": "array"}}, "required": ["claims"]}
    extractor_config = LocalAgentConfig(
        capabilities=types.CapabilitiesConfig(enabled_tools=[], enable_subagents=False),
        response_schema=schema)
    import json
    assert json.loads(extractor_config.response_schema) == schema
