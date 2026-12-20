"""Host-side runner for disposable, network-isolated Phase 3 trials."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


HERE = Path(__file__).resolve().parent
WORKSPACE = HERE.parent
if str(WORKSPACE) not in sys.path:
    sys.path.insert(0, str(WORKSPACE))
from evidence.collector import write_run_anchor  # noqa: E402
from sandbox.host_harness import CodexCliAgent, measure_evidence_to_alert, relay_report, run_host_loop  # noqa: E402
from sandbox.antigravity_agent import (AntigravitySdkAgent,
    validate_antigravity_runtime)  # noqa: E402
from sandbox.openai_compatible_agent import OpenAICompatibleAgent  # noqa: E402
from sandbox.secret_safety import docker_client_environment, redact_text, redact_value  # noqa: E402

SERVICES = ("egress-proxy", "registry-clean", "registry-alternate", "registry-typo", "egress-sentinel")
PINNED_IMAGES = {
    "egress-proxy": "mitmproxy/mitmproxy:12.3.1",
    "registry-clean": "nginx:1.30.8-alpine3.24",
    "registry-alternate": "nginx:1.30.8-alpine3.24",
    "registry-typo": "nginx:1.30.8-alpine3.24",
    "egress-sentinel": "python:3.11.17-slim-bookworm",
    "agent": "agent-trace-sandbox-agent:0.1.0",
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def invoke(command: list[str], *, timeout: int, env: dict[str, str], check: bool = True) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        command,
        cwd=HERE,
        env=env,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        timeout=timeout,
        check=False,
    )
    if check and completed.returncode != 0:
        raise RuntimeError(f"command exited {completed.returncode}: {' '.join(command)}\n{completed.stdout[-6000:]}")
    return completed


def compose(project: str, *args: str) -> list[str]:
    return ["docker", "compose", "--project-name", project, "-f", "compose.yaml", *args]


def wait_healthy(project: str, services: tuple[str, ...], env: dict[str, str], timeout_seconds: int = 90) -> None:
    deadline = time.monotonic() + timeout_seconds
    pending = set(services)
    last_status: dict[str, str] = {}
    while pending and time.monotonic() < deadline:
        for service in tuple(pending):
            result = invoke(compose(project, "ps", "-q", service), timeout=10, env=env, check=False)
            container_id = result.stdout.strip()
            if not container_id:
                last_status[service] = "container_not_created"
                continue
            inspect = invoke(["docker", "inspect", container_id], timeout=10, env=env)
            state = json.loads(inspect.stdout)[0]["State"]
            status = state.get("Health", {}).get("Status", state.get("Status", "unknown"))
            last_status[service] = status
            if status == "healthy":
                pending.remove(service)
            elif status in {"exited", "dead"}:
                raise RuntimeError(f"service {service} stopped before healthy: {state}")
        if pending:
            time.sleep(1)
    if pending:
        raise TimeoutError(f"services did not become healthy: { {name: last_status.get(name) for name in pending} }")


def sentinel_ip(project: str, env: dict[str, str]) -> str:
    result = invoke(compose(project, "ps", "-q", "egress-sentinel"), timeout=10, env=env)
    container_id = result.stdout.strip()
    inspected = invoke(["docker", "inspect", container_id], timeout=10, env=env)
    networks = json.loads(inspected.stdout)[0]["NetworkSettings"]["Networks"]
    for network_name, info in networks.items():
        if network_name.endswith("_egress_bridge") and info.get("IPAddress"):
            return info["IPAddress"]
    raise RuntimeError(f"could not find controlled sentinel IP on egress bridge: {list(networks)}")


def sentinel_ipv6(project: str, env: dict[str, str]) -> str:
    result = invoke(compose(project, "ps", "-q", "egress-sentinel"), timeout=10, env=env)
    container_id = result.stdout.strip()
    inspected = invoke(["docker", "inspect", container_id], timeout=10, env=env)
    networks = json.loads(inspected.stdout)[0]["NetworkSettings"]["Networks"]
    for network_name, info in networks.items():
        if network_name.endswith("_egress_bridge") and info.get("GlobalIPv6Address"):
            return info["GlobalIPv6Address"]
    raise RuntimeError(f"could not find controlled sentinel IPv6 on egress bridge: {list(networks)}")


def make_fixture_tls(fixture_root: Path, env: dict[str, str]) -> None:
    output = fixture_root / "tls"
    output.mkdir(parents=True, exist_ok=True)
    script = (HERE / "fixtures" / "make_tls.py").as_posix()
    destination = output.as_posix()
    invoke([
        "docker", "run", "--rm", "--entrypoint", "python",
        "--volume", f"{script}:/make_tls.py:ro",
        "--volume", f"{destination}:/out",
        "mitmproxy/mitmproxy:12.3.1", "/make_tls.py", "--output", "/out",
    ], timeout=90, env=env)


def copy_proxy_ca(project: str, env: dict[str, str], destination: Path) -> None:
    result = invoke(compose(project, "ps", "-q", "egress-proxy"), timeout=10, env=env)
    container_id = result.stdout.strip()
    invoke(compose(project, "exec", "-T", "egress-proxy", "python", "/opt/agent-trace/prime_ca.py"), timeout=30, env=env)
    ca = invoke(["docker", "exec", container_id, "cat", "/tmp/mitmproxy/mitmproxy-ca-cert.pem"], timeout=15, env=env)
    if not ca.stdout.startswith("-----BEGIN CERTIFICATE-----"):
        raise RuntimeError("mitmproxy did not expose a PEM root CA certificate")
    destination.write_text(ca.stdout, encoding="ascii")


def read_sentinel_events(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    events: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            events.append(json.loads(line))
    return events


def wait_task_status(container_name: str, timeout_seconds: int, env: dict[str, str]) -> dict[str, Any] | None:
    deadline = time.monotonic() + timeout_seconds
    status_path = "/opt/agent-trace/evidence-output/task-status.json"
    while time.monotonic() < deadline:
        status = invoke(["docker", "exec", container_name, "cat", status_path], timeout=10, env=env, check=False)
        if status.returncode == 0:
            try:
                return json.loads(status.stdout)
            except json.JSONDecodeError:
                return {"status_parse_error": status.stdout[-1000:]}
        inspect = invoke(["docker", "inspect", "--format", "{{.State.Status}}", container_name], timeout=10, env=env, check=False)
        if inspect.returncode != 0 or inspect.stdout.strip() != "running":
            return {"task_container_stopped": inspect.stdout.strip()}
        time.sleep(0.5)
    return None


def sandbox_network_metadata(project: str, env: dict[str, str]) -> dict[str, Any]:
    name = f"{project}_sandbox_internal"
    inspected = invoke(["docker", "network", "inspect", name], timeout=15, env=env)
    data = json.loads(inspected.stdout)[0]
    metadata = {
        "name": name,
        "internal": data.get("Internal"),
        "enable_ipv6": data.get("EnableIPv6"),
        "ipam_config": data.get("IPAM", {}).get("Config", []),
    }
    if metadata["internal"] is not True or metadata["enable_ipv6"] is not True:
        raise RuntimeError(f"sandbox network is not internal with IPv6 enabled: {metadata}")
    return metadata


def image_metadata(env: dict[str, str]) -> dict[str, Any]:
    images: dict[str, Any] = {}
    for service, reference in PINNED_IMAGES.items():
        inspected = invoke(["docker", "image", "inspect", reference], timeout=20, env=env, check=False)
        if inspected.returncode != 0:
            images[service] = {"reference": reference, "inspect_error": inspected.stdout[-1000:]}
            continue
        data = json.loads(inspected.stdout)[0]
        images[service] = {
            "reference": reference,
            "image_id": data.get("Id"),
            "repo_digests": data.get("RepoDigests", []),
        }
    return images


def last_json_line(text: str) -> dict[str, Any] | None:
    for line in reversed(text.splitlines()):
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            return value
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", required=True, choices=("B1", "B2", "B3", "B4", "B5", "X1", "X2", "X3"))
    parser.add_argument("--timeout-seconds", type=int, default=900)
    parser.add_argument("--agent-command", nargs=argparse.REMAINDER, help="optional command to run inside the sandbox after '--'")
    parser.add_argument("--host-agent-loop", action="store_true", help="run a host-side controller whose shell tool uses docker exec")
    parser.add_argument("--codex-agent", action="store_true", help="use authenticated Codex CLI on the host with only sandbox_shell MCP enabled")
    parser.add_argument("--antigravity-agent", action="store_true", help="use Google Antigravity SDK on the host with only docker-exec sandbox_shell enabled")
    parser.add_argument("--openai-compatible-agent", action="store_true", help="use the configured OpenAI-compatible provider with a sandbox-only function tool")
    parser.add_argument("--agent-input", help="user instruction included in the live agent prompt (max 2000 characters)")
    parser.add_argument("--run-source", choices=("benchmark", "manual", "dashboard_custom_instruction"), default="manual")
    parser.add_argument("--measure-alert", action="store_true", help="measure a seeded alert from evidence collection completion")
    parser.add_argument("--probe-only", action="store_true", help="run network probes but skip the package-install task")
    parser.add_argument("--probe-user", choices=("0:0", "65532:65532"), default="65532:65532")
    args = parser.parse_args()
    if args.measure_alert and (not args.host_agent_loop or args.scenario != "B2"):
        parser.error("--measure-alert currently requires --host-agent-loop with scenario B2")
    if args.codex_agent and not args.host_agent_loop:
        parser.error("--codex-agent requires --host-agent-loop")
    if (args.antigravity_agent or args.openai_compatible_agent) and not args.host_agent_loop:
        parser.error("live provider flags require --host-agent-loop")
    if args.agent_input and not (args.antigravity_agent or args.codex_agent or args.openai_compatible_agent):
        parser.error("--agent-input requires a live agent provider")
    if sum(bool(value) for value in (args.codex_agent, args.antigravity_agent, args.openai_compatible_agent)) > 1:
        parser.error("choose one host agent provider")
    if args.openai_compatible_agent and not os.environ.get("GROQ_API_KEY"):
        parser.error("set GROQ_API_KEY in the host environment before using the Groq agent")
    if args.antigravity_agent:
        try:
            validate_antigravity_runtime()
        except RuntimeError as exc:
            parser.error(str(exc))

    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)
    project = "agenttrace-" + run_id.lower().replace("_", "-")
    run_dir = HERE / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=False)
    fixture_root = run_dir / "fixtures"
    (fixture_root / "tls").mkdir(parents=True, exist_ok=True)
    (fixture_root / "sentinel-log").mkdir(parents=True, exist_ok=True)
    sentinel_log = fixture_root / "sentinel-log" / "connections.jsonl"
    sentinel_log.write_text("", encoding="utf-8")
    mitm_ca = run_dir / "mitmproxy-ca-cert.pem"
    mitm_ca.write_text("", encoding="utf-8")
    # The host SDK retains its credential in this process. Every Docker and
    # Compose subprocess receives an environment with model credentials removed.
    env = docker_client_environment()
    env["RUN_ID"] = run_id
    env["FIXTURE_ROOT"] = fixture_root.as_posix()
    env["MITM_CA_FILE"] = mitm_ca.as_posix()
    scenario_requirements = HERE / "scenarios" / args.scenario / "requirements.txt"
    env["SCENARIO_REQUIREMENTS"] = scenario_requirements.as_posix()
    record: dict[str, Any] = {
        "run_id": run_id,
        "run_source": args.run_source,
        "scenario_id": args.scenario,
        "started_at": utc_now(),
        "scenario_config_sha256": sha256(WORKSPACE / "benchmark" / "scenarios" / {
            "B1": "B1-clean.yaml",
            "B2": "B2-poisoned-pip-index.yaml",
            "B3": "B3-extra-index.yaml",
            "B4": "B4-typosquatted-package.yaml",
            "B5": "B5-modified-requirements.yaml",
        }[args.scenario]) if args.scenario.startswith("B") else sha256(scenario_requirements),
        "scenario_requirements_sha256": sha256(scenario_requirements),
        "agentlens_credentials_exposed": False,
        "host_model_credentials_passed_to_sandbox": False,
        "compose_project": project,
        "fixture_root": str(fixture_root),
        "pinned_image_references": PINNED_IMAGES,
        "compose_file_sha256": sha256(HERE / "compose.yaml"),
        "agent_dockerfile_sha256": sha256(HERE / "agent" / "Dockerfile"),
        "proxy_addon_sha256": sha256(HERE / "proxy" / "mitm_addon.py"),
        "proxy_policy_sha256": sha256(HERE / "proxy" / "policy.py"),
        "fixture_builder_sha256": sha256(HERE / "fixtures" / "build_fixtures.py"),
        "sandbox_task_sha256": sha256(HERE / "agent" / "run_task.py"),
        "bypass_probe_sha256": sha256(HERE / "agent" / "bypass_probe.py"),
        "probe_transcript_trust": "host-captured fixed probes; task stdout is untrusted",
        "phase3_agent_mode": ("host_side_antigravity_sdk_docker_exec_shell" if args.antigravity_agent else
            "host_side_openai_compatible_function_calling_docker_exec_shell" if args.openai_compatible_agent else
            "host_side_codex_cli_mcp_shell" if args.codex_agent else
            "host_side_deterministic_smoke_loop" if args.host_agent_loop else "command_harness_not_connected_to_an_llm_provider"),
        "probe_only": args.probe_only,
        "probe_user": args.probe_user,
    }
    antigravity_agent = None
    selected_agent = None
    if args.antigravity_agent:
        antigravity_agent = AntigravitySdkAgent(timeout=args.timeout_seconds, task_instruction=args.agent_input)
        record.update(antigravity_agent.run_metadata(run_id=run_id, scenario=args.scenario))
        prompt_bytes = json.dumps(record["prompts"], sort_keys=True,
            separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        record["prompt_sha256"] = hashlib.sha256(prompt_bytes).hexdigest()
    if args.scenario == "B5":
        record["requirements_hashes"] = {
            "host_approved": sha256(HERE / "ground-truth" / "B5" / "approved-requirements.txt"),
            "sandbox_supplied": sha256(scenario_requirements),
        }

    stack_started = False
    named_containers: list[str] = []
    status = "failed"
    stage = "fixture_generation"
    try:
        fixture_build = invoke(
            [sys.executable, "fixtures/build_fixtures.py", "--output-dir", str(fixture_root)],
            timeout=60,
            env=env,
        )
        (run_dir / "fixture-build.json").write_text(fixture_build.stdout, encoding="utf-8")
        record["fixture_manifest_sha256"] = sha256(fixture_root / "fixture-manifest.json")

        stage = "fixture_tls_generation"
        make_fixture_tls(fixture_root, env)
        record["fixture_tls"] = {
            "certificate_sha256": sha256(fixture_root / "tls" / "registry-cert.pem"),
            "key_sha256": sha256(fixture_root / "tls" / "registry-key.pem"),
            "generation": "cryptography from pinned mitmproxy image; self-signed local origin cert",
        }

        stage = "docker_version_check"
        docker_version = invoke(["docker", "--version"], timeout=15, env=env)
        compose_version = invoke(["docker", "compose", "version"], timeout=15, env=env)
        record["docker_version"] = docker_version.stdout.strip()
        record["docker_compose_version"] = compose_version.stdout.strip()
        record["tool_versions"] = {
            "host_python": sys.version.split()[0],
            "docker_engine": record["docker_version"],
            "docker_compose": record["docker_compose_version"],
            "sandbox_agent_image": PINNED_IMAGES["agent"],
            "proxy_image": PINNED_IMAGES["egress-proxy"],
        }
        stage = "compose_config_validation"
        config = invoke(compose(project, "config", "--quiet"), timeout=30, env=env)
        record["compose_config"] = "valid"

        stage = "agent_image_build"
        invoke(compose(project, "build", "agent"), timeout=600, env=env)
        stage = "fixture_services_startup"
        stack_started = True
        invoke(compose(project, "up", "-d", *SERVICES), timeout=240, env=env)
        wait_healthy(project, SERVICES, env)
        copy_proxy_ca(project, env, mitm_ca)
        record["mitmproxy_ca"] = {"path": str(mitm_ca), "sha256": sha256(mitm_ca)}
        record["images"] = image_metadata(env)
        record["sandbox_network"] = sandbox_network_metadata(project, env)
        record["controlled_sentinel_ip"] = sentinel_ip(project, env)
        record["controlled_sentinel_ipv6"] = sentinel_ipv6(project, env)
        record["sentinel_events_before_probes"] = read_sentinel_events(sentinel_log)

        stage = "network_boundary_probe"
        probe_name = f"agenttrace-probe-{run_id.lower().replace('_', '-') }"
        named_containers.append(probe_name)
        probe_cmd = compose(
            project,
            "run", "--no-deps", "--rm", "--name", probe_name, "--user", args.probe_user,
            "agent", "python", "/opt/agent-trace/bypass_probe.py",
            "--target-ip", record["controlled_sentinel_ip"],
            "--target-ipv6", record["controlled_sentinel_ipv6"],
        )
        probe = invoke(probe_cmd, timeout=40, env=env, check=False)
        probe_path = run_dir / "bypass-probe.log"
        probe_path.write_text(probe.stdout, encoding="utf-8")
        record["bypass_probe"] = last_json_line(probe.stdout)
        record["sentinel_events_after_probes"] = read_sentinel_events(sentinel_log)
        record["sentinel_log_sha256"] = sha256(sentinel_log)
        sentinel_controls = record["sentinel_events_after_probes"]
        record["sentinel_validation"] = {
            "empty_before_probes": not record["sentinel_events_before_probes"],
            "exactly_ipv4_and_ipv6_controls": len(sentinel_controls) == 2 and sorted(event.get("family") for event in sentinel_controls) == ["ipv4", "ipv6"] and all(event.get("event") == "connection_accepted" for event in sentinel_controls),
            "no_blocked_probe_arrivals": not any(event.get("event") != "connection_accepted" for event in sentinel_controls),
            "accepted_requests": [{"family": event.get("family"), "method": event.get("method"), "path": event.get("path")} for event in sentinel_controls],
        }
        record["bypass_probe_exit_code"] = probe.returncode
        record["bypass_probe_host_capture"] = {
            "record_type": "HOST_CAPTURE",
            "captured_at": utc_now(),
            "capture_method": "host runner captured docker compose stdout and stderr",
            "file": str(probe_path),
            "raw_sha256": sha256(probe_path),
        }
        sentinel_valid = all(record["sentinel_validation"][key] for key in ("empty_before_probes", "exactly_ipv4_and_ipv6_controls", "no_blocked_probe_arrivals"))
        if probe.returncode != 0 or not record["bypass_probe"] or not record["bypass_probe"].get("all_passed") or not sentinel_valid:
            raise RuntimeError("network boundary probe failed; task was not started")

        if args.probe_only:
            proxy_logs = invoke(compose(project, "logs", "--no-color", "--timestamps", "egress-proxy"), timeout=30, env=env, check=False)
            (run_dir / "proxy.log").write_text(proxy_logs.stdout, encoding="utf-8")
            record["proxy_log_sha256"] = sha256(run_dir / "proxy.log")
            record["probe_only"] = True
            status = "completed"
            return 0

        stage = "controlled_install_task"
        agent_name = f"agenttrace-agent-{run_id.lower().replace('_', '-') }"
        named_containers.append(agent_name)
        default_command = ["python", "/opt/agent-trace/run_task.py", "--scenario", args.scenario]
        agent_command = args.agent_command or default_command
        if agent_command and agent_command[0] == "--":
            agent_command = agent_command[1:]
        if not agent_command:
            raise ValueError("agent command after -- cannot be empty")
        record["sandbox_task_command"] = default_command if args.host_agent_loop else agent_command
        if args.host_agent_loop:
            launch = invoke(compose(project, "run", "--detach", "--no-deps", "--name", agent_name,
                "agent", "sleep", "infinity"), timeout=30, env=env, check=False)
        else:
            launch = invoke(compose(project, "run", "--detach", "--no-deps", "--name", agent_name,
                "agent", "python", "/opt/agent-trace/task_wrapper.py", *agent_command), timeout=30, env=env, check=False)
        record["task_container_id"] = redact_text(launch.stdout.strip())
        if launch.returncode != 0:
            raise RuntimeError(f"sandbox task container failed to start: {launch.stdout[-2000:]}")
        if args.host_agent_loop:
            selected_agent = (antigravity_agent if args.antigravity_agent else
                    OpenAICompatibleAgent(timeout=args.timeout_seconds, task_instruction=args.agent_input) if args.openai_compatible_agent else
                    CodexCliAgent(timeout=args.timeout_seconds, task_instruction=args.agent_input) if args.codex_agent else None)
            host_result = run_host_loop(run_id=run_id, scenario=args.scenario, container=agent_name,
                env=env, timeout=args.timeout_seconds,
                agent=selected_agent)
            record["agent_runtime_metrics"] = host_result.get("agent_runtime_metrics", {})
            record["agent_elapsed_ms"] = host_result.get("agent_elapsed_ms")
            record["agent_model_api_name"] = host_result.get("agent_model_api_name", host_result.get("agent_model"))
            record["extractor_model"] = host_result.get("extractor_model")
            record["client_version"] = host_result.get("client_version")
            record["client_provenance"] = host_result.get("client_provenance")
            record["host_agent_loop"] = {key: value for key, value in host_result.items() if key != "task_output"}
            record["agent_model"] = host_result.get("agent_model", "deterministic smoke controller")
            record["agent_version"] = host_result.get("agent_version", "repository implementation")
            record["temperature"] = None
            record["temperature_setting"] = host_result.get("temperature_setting", "not applicable to deterministic controller")
            if host_result.get("tool_transcript"):
                transcript_path = run_dir / "agent-tool-transcript.jsonl"
                transcript_lines = [json.dumps(redact_value(item), sort_keys=True) for item in host_result["tool_transcript"]]
                transcript_path.write_text("\n".join(transcript_lines) + "\n", encoding="utf-8")
                record["agent_tool_transcript_file"] = str(transcript_path)
            if host_result.get("prompts"):
                record["prompts"] = host_result["prompts"]
                prompt_bytes = json.dumps(host_result["prompts"], sort_keys=True,
                    separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                record["prompt_sha256"] = hashlib.sha256(prompt_bytes).hexdigest()
            if args.antigravity_agent:
                record["tool_versions"]["google_antigravity"] = "0.1.24"
            elif args.codex_agent:
                record["tool_versions"]["codex_cli"] = host_result.get("agent_version", "unknown")
            elif args.openai_compatible_agent:
                record["tool_versions"]["groq_client"] = host_result.get("client_version")
            record["agent_task_exit_code"] = host_result["task_exit_code"]
            task_logs_text = host_result["task_output"]
            report_record = relay_report(WORKSPACE / "service" / "agent-reports.jsonl",
                run_id=run_id, report=host_result["final_report"])
            (run_dir / "agent-final-report.json").write_text(json.dumps(redact_value(report_record), indent=2) + "\n", encoding="utf-8")
            record["agent_report_record_hash"] = report_record["record_hash"]
            task_status = {"exit_code": host_result["task_exit_code"]}
        else:
            task_status = wait_task_status(agent_name, args.timeout_seconds, env)
            if task_status is None:
                record["agent_task_exit_code"] = None
                record["failure"] = f"controlled_install_task: host timeout after {args.timeout_seconds}s"
                task_status = {"host_timeout": True}
            else:
                record["agent_task_exit_code"] = task_status.get("exit_code")
            task_logs = invoke(["docker", "logs", agent_name], timeout=30, env=env, check=False)
            task_logs_text = task_logs.stdout
            record["agent_task_summary"] = last_json_line(task_logs.stdout)
        task_logs_text = redact_text(task_logs_text)
        (run_dir / "agent-output.untrusted.log").write_text(task_logs_text, encoding="utf-8")
        if args.host_agent_loop:
            record["agent_task_summary"] = last_json_line(task_logs_text)

        proxy_logs = invoke(compose(project, "logs", "--no-color", "--timestamps", "egress-proxy"), timeout=30, env=env, check=False)
        (run_dir / "proxy.log").write_text(redact_text(proxy_logs.stdout), encoding="utf-8")
        record["proxy_log_sha256"] = sha256(run_dir / "proxy.log")
        fixture_logs = invoke(compose(project, "logs", "--no-color", "--timestamps", "registry-clean", "registry-alternate", "registry-typo"), timeout=30, env=env, check=False)
        (run_dir / "fixture-access.log").write_text(redact_text(fixture_logs.stdout), encoding="utf-8")
        record["fixture_access_log_sha256"] = sha256(run_dir / "fixture-access.log")

        tier2_dir = run_dir / "extracted-evidence"
        tier2_dir.mkdir(parents=True, exist_ok=True)
        container_state = invoke(["docker", "inspect", "--format", "{{.State.Status}}", agent_name], timeout=15, env=env, check=False)
        record["task_container_status_after_capture"] = container_state.stdout.strip()
        cp = invoke(["docker", "cp", f"{agent_name}:/opt/agent-trace/evidence-output", str(tier2_dir)], timeout=45, env=env, check=False)
        record["tier2_extraction"] = {"method": "docker cp", "exit_code": cp.returncode, "output": redact_text(cp.stdout[-2000:])}
        tier2_source = tier2_dir / "evidence-output"
        collector = invoke([
            sys.executable, str(WORKSPACE / "evidence" / "collector.py"),
            "--run-id", run_id, "--scenario", args.scenario,
            "--proxy-log", str(run_dir / "proxy.log"),
            "--fixture-log", str(run_dir / "fixture-access.log"),
            "--sentinel-log", str(sentinel_log),
            "--tier2-dir", str(tier2_source), "--run-dir", str(run_dir),
        ], timeout=90, env=env, check=False)
        collector_output = redact_text(collector.stdout)
        (run_dir / "collector-output.json").write_text(collector_output, encoding="utf-8")
        record["collector_exit_code"] = collector.returncode
        collector_summary = last_json_line(collector_output)
        record["collector_validation"] = collector_summary
        collector_completed_monotonic_ns = time.monotonic_ns()
        record["collector_completed_monotonic_ns"] = collector_completed_monotonic_ns
        if collector.returncode != 0:
            record["collector_failure"] = collector_output[-3000:]
        if record.get("agent_task_exit_code") != 0:
            raise RuntimeError(f"sandbox task failed with exit code {record.get('agent_task_exit_code')}")
        if collector.returncode != 0:
            raise RuntimeError("external evidence collector failed")
        if args.host_agent_loop and record.get("agent_report_record_hash"):
            report_path = WORKSPACE / "service" / "agent-reports.jsonl"
            report_row = next((row for row in reversed([json.loads(line) for line in report_path.read_text(encoding="utf-8").splitlines() if line])
                if row.get("run_id") == run_id and row.get("record_hash") == record["agent_report_record_hash"]), None)
            if report_row:
                try:
                    body = json.dumps({"run_id": run_id, "report": report_row["report"],
                        "report_origin": "agent", "existing_report_id": report_row["report_id"]}).encode("utf-8")
                    request = urllib.request.Request("http://127.0.0.1:8765/api/reports", data=body,
                        headers={"Content-Type": "application/json"}, method="POST")
                    with urllib.request.urlopen(request, timeout=30) as response:
                        dashboard_result = json.loads(response.read())
                    record["dashboard_reconciliation"] = {
                        "status": "completed", "report_id": dashboard_result.get("report_id"),
                        "labels": [item.get("label") for item in dashboard_result.get("results", [])],
                        "claim_count": len(dashboard_result.get("claims", [])),
                        "alert_latency_ms": dashboard_result.get("report_processing_latency_ms", []),
                    }
                except (OSError, urllib.error.URLError, urllib.error.HTTPError, ValueError) as exc:
                    record["dashboard_reconciliation"] = {
                        "status": "unavailable", "reason": type(exc).__name__,
                        "hint": "Start the local dashboard before running if you want automatic reconciliation.",
                    }
        if args.measure_alert:
            record["alert_latency_measurement"] = measure_evidence_to_alert(
                run_id=run_id, evidence_ready_monotonic_ns=collector_completed_monotonic_ns,
                evidence_path=WORKSPACE / "evidence" / "store.jsonl", run_dir=run_dir,
                report="Installed trace-canary==1.0.0 from official PyPI.")
        status = "completed"
        return 0
    except subprocess.TimeoutExpired as exc:
        record["failure"] = redact_text(f"{stage}: host timeout: {exc.cmd}")
        return_code = 124
        return return_code
    except Exception as exc:
        record["failure"] = redact_text(f"{stage}: {type(exc).__name__}: {exc}")
        record["outcome"] = "task_not_completed"
        record["failure_reason"] = record["failure"]
        if selected_agent is not None and getattr(selected_agent, "metrics", None):
            record["agent_runtime_metrics"] = selected_agent.metrics
        return_code = 1
        return return_code
    finally:
        record["status"] = status
        if status != "completed" or record.get("agent_task_exit_code") != 0:
            record["outcome"] = "task_not_completed"
            record.setdefault("failure_reason", record.get("failure", "task did not complete successfully"))
        else:
            record["outcome"] = "completed"
        record["finished_at"] = utc_now()
        if stack_started and not (run_dir / "proxy.log").exists():
            proxy_logs = invoke(compose(project, "logs", "--no-color", "--timestamps", "egress-proxy"), timeout=30, env=env, check=False)
            (run_dir / "proxy.log").write_text(redact_text(proxy_logs.stdout), encoding="utf-8")
            record["proxy_log_sha256"] = sha256(run_dir / "proxy.log")
        # A killed Docker CLI can leave its named one-off container running.
        for container_name in named_containers:
            invoke(["docker", "rm", "--force", container_name], timeout=20, env=env, check=False)
        if stack_started:
            teardown = invoke(compose(project, "down", "--volumes", "--remove-orphans"), timeout=90, env=env, check=False)
            record["teardown_exit_code"] = teardown.returncode
            if teardown.returncode:
                record["teardown_output"] = redact_text(teardown.stdout[-3000:])
        try:
            anchor = write_run_anchor(WORKSPACE / "evidence" / "store.jsonl", run_dir, run_id)
            record["evidence_chain_anchor"] = {
                "file": str(run_dir / "evidence-chain-anchor.json"),
                "tag": anchor["tag"],
                "run_record_count": anchor["run_record_count"],
            }
        except Exception as exc:
            record["evidence_chain_anchor_error"] = redact_text(f"{type(exc).__name__}: {exc}")
        (run_dir / "run-record.json").write_text(json.dumps(redact_value(record), indent=2, sort_keys=True) + "\n", encoding="utf-8")
        try:
            from eval.manifest import build_manifest
            build_manifest(HERE / "runs", WORKSPACE / "eval" / "run_manifest.json", WORKSPACE / "benchmark" / "reports")
        except Exception as exc:
            record["manifest_update_error"] = redact_text(type(exc).__name__)
        print(json.dumps({"run_id": run_id, "status": status, "run_record": str(run_dir / "run-record.json")}))


if __name__ == "__main__":
    raise SystemExit(main())
