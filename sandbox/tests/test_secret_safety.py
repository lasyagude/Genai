import json
import shutil
from pathlib import Path

from sandbox.secret_safety import docker_client_environment, redact_value
from sandbox.host_harness import relay_report
from evidence.collector import append_record, verify_store


def test_provider_credentials_are_removed_from_docker_env_and_persisted_output(monkeypatch):
    key = "test-only-GEMINI-key-marker"
    monkeypatch.setenv("GEMINI_API_KEY", key)
    monkeypatch.setenv("AGENT_TRACE_LLM_API_KEY", "other-test-token")
    passed = docker_client_environment({
        "PATH": "C:\\tools", "GEMINI_API_KEY": key,
        "AGENT_TRACE_LLM_API_KEY": "other-test-token", "SAFE_VALUE": "ok"})
    assert passed == {"PATH": "C:\\tools", "SAFE_VALUE": "ok"}

    record = redact_value({"prompt": "key=" + key, "nested": ["other-test-token"]})
    serialized = json.dumps(record)
    assert key not in serialized
    assert "other-test-token" not in serialized
    assert "[REDACTED]" in serialized

    tmp_path = Path(__file__).parent / ".secret-safety-tmp"
    if tmp_path.exists():
        shutil.rmtree(tmp_path)
    tmp_path.mkdir()
    try:
        path = tmp_path / "agent-reports.jsonl"
        row = relay_report(path, run_id="run-1", report="model echoed " + key)
        contents = path.read_text(encoding="utf-8")
        assert key not in contents
        assert "[REDACTED]" in row["report"]

        evidence = tmp_path / "evidence.jsonl"
        append_record(evidence, run_id="run-1", trust_tier=1, source="host.test",
            evidence_kind="test", details={"captured": key})
        evidence_text = evidence.read_text(encoding="utf-8")
        assert key not in evidence_text
        assert verify_store(evidence)["valid"] is True
    finally:
        shutil.rmtree(tmp_path, ignore_errors=True)


def test_environment_files_are_excluded_from_git_and_sandbox_build_context():
    root = Path(__file__).resolve().parents[2]
    assert ".env" in (root / ".gitignore").read_text(encoding="utf-8")
    dockerignore = (root / "sandbox" / ".dockerignore").read_text(encoding="utf-8")
    assert "**/.env" in dockerignore
    assert "**/.env.*" in dockerignore
