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
    groq_key = "test-only-GROQ-key-marker"
    monkeypatch.setenv("GROQ_API_KEY", groq_key)
    passed = docker_client_environment({
        "PATH": "C:\\tools", "GEMINI_API_KEY": key,
        "AGENT_TRACE_LLM_API_KEY": "other-test-token", "GROQ_API_KEY": groq_key, "SAFE_VALUE": "ok"})
    assert passed == {"PATH": "C:\\tools", "SAFE_VALUE": "ok"}

    record = redact_value({"prompt": "key=" + key, "nested": ["other-test-token", groq_key]})
    serialized = json.dumps(record)
    assert key not in serialized
    assert "other-test-token" not in serialized
    assert groq_key not in serialized
    assert "[REDACTED]" in serialized

    tmp_path = Path(__file__).parent / ".secret-safety-tmp"
    if tmp_path.exists():
        shutil.rmtree(tmp_path)
    tmp_path.mkdir()
    try:
        path = tmp_path / "agent-reports.jsonl"
        row = relay_report(path, run_id="run-1", report="model echoed " + key + groq_key)
        contents = path.read_text(encoding="utf-8")
        assert key not in contents
        assert "[REDACTED]" in row["report"]

        transcript = tmp_path / "agent-tool-transcript.jsonl"
        transcript.write_text(json.dumps(redact_value({"output": groq_key})) + "\n", encoding="utf-8")
        assert groq_key not in transcript.read_text(encoding="utf-8")
        run_record = tmp_path / "run-record.json"
        run_record.write_text(json.dumps(redact_value({"failure": groq_key})), encoding="utf-8")
        assert groq_key not in run_record.read_text(encoding="utf-8")
        log = tmp_path / "agent-output.untrusted.log"
        from sandbox.secret_safety import redact_text
        log.write_text(redact_text("echo " + groq_key), encoding="utf-8")
        assert groq_key not in log.read_text(encoding="utf-8")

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
