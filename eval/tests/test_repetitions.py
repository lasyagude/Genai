import json
import shutil
from pathlib import Path

from eval.run_repetitions import completed_live_agent_runs


def write_record(root, folder, *, run_id, scenario="B1", mode, status="completed",
                 collector=True, probe_only=False):
    directory = root / folder
    directory.mkdir()
    record = {"run_id": run_id, "scenario_id": scenario, "phase3_agent_mode": mode,
        "status": status, "collector_validation": {"valid": True} if collector else None,
        "probe_only": probe_only}
    (directory / "run-record.json").write_text(json.dumps(record), encoding="utf-8")


def test_live_repetitions_count_only_same_agent_completed_collected_install_runs():
    tmp_path = Path(__file__).parent / ".repetitions-tmp"
    if tmp_path.exists():
        shutil.rmtree(tmp_path)
    tmp_path.mkdir()
    try:
        write_record(tmp_path, "deterministic", run_id="d", mode="host_side_deterministic_smoke_loop")
        write_record(tmp_path, "other-agent", run_id="c", mode="host_side_codex_cli_mcp_shell")
        write_record(tmp_path, "accepted", run_id="a", mode="host_side_antigravity_sdk_docker_exec_shell")
        write_record(tmp_path, "failed", run_id="f", mode="host_side_antigravity_sdk_docker_exec_shell", status="failed")
        write_record(tmp_path, "no-collector", run_id="n", mode="host_side_antigravity_sdk_docker_exec_shell", collector=False)
        write_record(tmp_path, "probe-only", run_id="p", mode="host_side_antigravity_sdk_docker_exec_shell", probe_only=True)
        write_record(tmp_path, "different-scenario", run_id="x", scenario="B2", mode="host_side_antigravity_sdk_docker_exec_shell")

        assert completed_live_agent_runs(tmp_path, "B1", "antigravity-sdk") == {"a"}
    finally:
        shutil.rmtree(tmp_path, ignore_errors=True)
