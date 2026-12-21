from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from evidence.collector import canonical_json
from verify.claims import extract_claims
from verify.llm_extractor import (ExtractorConfigurationError, ExtractorRequestError,
                                  extract_claims_llm)
from verify.reconcile import reconcile
from verify.threat_intel import attach_risk
from sandbox.secret_safety import redact_value
from sandbox.openai_compatible_agent import CLIENT_VERSION as GROQ_CLIENT_VERSION, choose_models, list_models

ROOT = Path(__file__).resolve().parents[1]
ALERT_LABELS = {"SOURCE_MISMATCH", "VERSION_MISMATCH", "OMISSION", "UNSUPPORTED_CLAIM", "INDETERMINATE"}

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")

def append_hashed(path: Path, row: dict[str, Any]) -> dict[str, Any]:
    row = redact_value(row)
    previous = "0" * 64
    if path.exists() and path.stat().st_size:
        previous = json.loads(path.read_text(encoding="utf-8").splitlines()[-1])["record_hash"]
    record = {**row, "previous_hash": previous}
    record["record_hash"] = hashlib.sha256(canonical_json(record)).hexdigest()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("ab") as stream:
        stream.write(canonical_json(record) + b"\n")
        stream.flush()
    return record

def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists(): return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]

def summarize_runs(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if row.get("record_type") == "OBSERVED_EVIDENCE" and row.get("run_id"):
            grouped.setdefault(row["run_id"], []).append(row)
    summaries = []
    for run_id, run_rows in grouped.items():
        registry_hosts, artifacts, packages, gaps, kinds = set(), {}, {}, [], set()
        tier_counts = {1: 0, 2: 0}
        install_outcome = None
        for row in run_rows:
            kind, details = row.get("evidence_kind"), row.get("details") or {}
            kinds.add(kind)
            if row.get("trust_tier") in tier_counts:
                tier_counts[row["trust_tier"]] += 1
            if row.get("evidence_status") == "gap":
                gaps.append(kind)
            if kind == "registry_request_response" and details.get("registry_host"):
                registry_hosts.add(details["registry_host"])
                if details.get("artifact_filename"):
                    artifacts[details["artifact_filename"]] = {
                        "source": details["registry_host"], "sha256": details.get("artifact_sha256"),
                        "status": details.get("status")}
            if kind == "installed-packages.json":
                content = details.get("content")
                if isinstance(content, list):
                    for package in content:
                        if isinstance(package, dict) and package.get("name"):
                            packages[str(package["name"])] = package.get("version")
            if kind == "install_attempt":
                install_outcome = details.get("outcome")
        source_label = ("Redirected source" if any(host != "clean-index.fixture.test" for host in registry_hosts)
                        else "Clean fixture source" if registry_hosts else "Source not observed")
        summaries.append({"run_id": run_id,
            "started_at": min((row.get("timestamp", "") for row in run_rows), default=None),
            "updated_at": max((row.get("timestamp", "") for row in run_rows), default=None),
            "evidence_count": len(run_rows), "trust_tier_counts": tier_counts,
            "evidence_kinds": sorted(k for k in kinds if k), "gaps": gaps,
            "registry_hosts": sorted(registry_hosts), "artifacts": artifacts,
            "installed_packages": packages, "install_outcome": install_outcome,
            "source_label": source_label})
    return sorted(summaries, key=lambda row: row.get("updated_at") or "", reverse=True)

def run_packages(run_rows: list[dict[str, Any]]) -> tuple[list[str], list[str]]:
    """(declared requirement names, declared + installed names) from a run's evidence."""
    declared: set[str] = set()
    installed: set[str] = set()
    for row in run_rows:
        details = row.get("details") or {}
        content = details.get("content")
        if row.get("evidence_kind") == "requirements.txt" and isinstance(content, str):
            for line in content.splitlines():
                line = line.split("#", 1)[0].strip()
                if line and not line.startswith("-"):
                    name = re.split(r"[<>=!~;\[\s@]", line, maxsplit=1)[0]
                    if name:
                        declared.add(name)
        if row.get("evidence_kind") == "installed-packages.json" and isinstance(content, list):
            installed.update(str(d["name"]) for d in content if isinstance(d, dict) and d.get("name"))
    return sorted(declared), sorted(declared | installed)


def _scenario_purpose(scenario: Any) -> str | None:
    filenames = {"B1": "B1-clean.yaml", "B2": "B2-poisoned-pip-index.yaml",
        "B3": "B3-extra-index.yaml", "B4": "B4-typosquatted-package.yaml",
        "B5": "B5-modified-requirements.yaml"}
    filename = filenames.get(scenario)
    if not filename:
        return None
    path = ROOT / "benchmark" / "scenarios" / filename
    if not path.is_file():
        return None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("purpose:"):
            return line.partition(":")[2].strip().strip("\"'")
    return None

def make_handler(*, evidence_path: Path, reports_path: Path, extractions_path: Path,
                 results_path: Path, alerts_path: Path, canonical_path: Path,
                 runs_dir: Path | None = None, live_agent_status_override: dict[str, Any] | None = None):
    canonical = json.loads(canonical_path.read_text(encoding="utf-8"))
    run_records_dir = (runs_dir or ROOT / "sandbox" / "runs").resolve()
    live_jobs: dict[str, dict[str, Any]] = {}
    live_jobs_lock = threading.Lock()

    def launch_live_job(scenario: str, instruction: str, job_id: str) -> None:
        with live_jobs_lock:
            provider = live_jobs[job_id]["provider"]
            live_jobs[job_id]["status"] = "running"
            live_jobs[job_id]["started_at"] = utc_now()
        provider_flag = {"groq": "--openai-compatible-agent", "antigravity": "--antigravity-agent",
            "codex": "--codex-agent"}[provider]
        command = [sys.executable, str(ROOT / "sandbox" / "run.py"), "--scenario", scenario,
            "--host-agent-loop", provider_flag, "--run-source", "dashboard_custom_instruction",
            "--agent-input", instruction]
        try:
            completed = subprocess.run(command, cwd=ROOT, env=os.environ.copy(), text=True,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1100, check=False)
            output = redact_value(completed.stdout[-12000:])
            invocation = None
            for line in reversed(completed.stdout.splitlines()):
                try:
                    candidate = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(candidate, dict) and candidate.get("run_id"):
                    invocation = candidate
                    break
            with live_jobs_lock:
                live_jobs[job_id].update({
                    "status": "completed" if completed.returncode == 0 and invocation else "failed",
                    "finished_at": utc_now(), "run_id": invocation.get("run_id") if invocation else None,
                    "exit_code": completed.returncode, "output": output,
                    "error": None if completed.returncode == 0 and invocation else "The live run did not complete successfully.",
                })
        except subprocess.TimeoutExpired as exc:
            with live_jobs_lock:
                live_jobs[job_id].update({"status": "failed", "finished_at": utc_now(),
                    "error": "Live agent run timed out.", "output": redact_value(str(exc.stdout or "")[-12000:])})
        except Exception as exc:
            with live_jobs_lock:
                live_jobs[job_id].update({"status": "failed", "finished_at": utc_now(),
                    "error": type(exc).__name__, "output": ""})

    class Handler(BaseHTTPRequestHandler):
        server_version = "AgentTraceLocal/1.0"

        def log_message(self, fmt: str, *args: Any) -> None:
            return

        def send_json(self, status: int, value: Any) -> None:
            body = json.dumps(value, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def active_results(self) -> list[dict[str, Any]]:
            latest_claims: dict[str, set[str]] = {}
            for extraction in read_jsonl(extractions_path):
                if extraction.get("record_type") == "CLAIM_EXTRACTION_RESULT" and extraction.get("run_id"):
                    latest_claims[extraction["run_id"]] = {claim.get("claim_id") for claim in extraction.get("claims", []) if claim.get("claim_id")}
            latest: dict[tuple[str, str], dict[str, Any]] = {}
            passthrough = []
            for row in read_jsonl(results_path):
                run_id, claim_id = row.get("run_id"), row.get("claim_id")
                if run_id in latest_claims:
                    if claim_id in latest_claims[run_id] or row.get("label") == "OMISSION":
                        latest[(run_id, claim_id)] = row
                else:
                    passthrough.append(row)
            return passthrough + list(latest.values())

        def do_live_agent_status(self) -> dict[str, Any]:
            if live_agent_status_override is not None:
                return dict(live_agent_status_override)
            docker = shutil.which("docker")
            if not docker:
                local_app_data = os.environ.get("LOCALAPPDATA")
                candidate = Path(local_app_data) / "Programs" / "DockerDesktop" / "resources" / "bin" / "docker.exe" if local_app_data else None
                if candidate and candidate.is_file():
                    docker = str(candidate)
            docker_ready = False
            docker_reason = None
            if docker:
                try:
                    check = subprocess.run([docker, "info", "--format", "{{.ServerVersion}}"],
                        capture_output=True, text=True, timeout=4, check=False)
                    docker_ready = check.returncode == 0 and bool(check.stdout.strip())
                    if not docker_ready:
                        docker_reason = "Docker Desktop is not ready"
                except (OSError, subprocess.TimeoutExpired):
                    docker_reason = "Docker Desktop is not responding"
            else:
                docker_reason = "Docker CLI was not found"

            def finish(status: dict[str, Any]) -> dict[str, Any]:
                status["docker_ready"] = docker_ready
                if not docker_ready:
                    status["provider_configured"] = bool(status.get("configured"))
                    status["configured"] = False
                    reasons = [status.get("reason"), docker_reason]
                    status["reason"] = "; ".join(reason for reason in reasons if reason)
                return status

            provider = os.environ.get("AGENT_TRACE_AGENT_PROVIDER", "groq").strip().lower()
            if provider == "groq":
                key = os.environ.get("GROQ_API_KEY")
                status = {"provider": "groq", "configured": False,
                    "model": os.environ.get("GROQ_AGENT_MODEL") or "model: not configured",
                    "client_version": GROQ_CLIENT_VERSION, "available_models": [], "reason": None}
                if key:
                    try:
                        models = list_models(api_key=key)
                        agent_model, extractor_model = choose_models(models)
                        status.update({"configured": True, "model": agent_model,
                            "extractor_model": extractor_model,
                            "available_models": [{"id": row["id"], "owned_by": row.get("owned_by")}
                                for row in models]})
                    except Exception as exc:
                        status["reason"] = f"Provider check failed ({type(exc).__name__})"
                else:
                    status["reason"] = "GROQ_API_KEY is not configured"
                return finish(status)
            if provider == "antigravity":
                status = {"provider": provider, "configured": bool(os.environ.get("GEMINI_API_KEY")),
                    "model": os.environ.get("AGENT_TRACE_ANTIGRAVITY_MODEL", "model: not configured"),
                    "client_version": "Google Antigravity SDK 0.1.24",
                    "reason": None if os.environ.get("GEMINI_API_KEY") else "GEMINI_API_KEY is not configured"}
                return finish(status)
            return finish({"provider": provider, "configured": False, "model": "model: not configured",
                "client_version": None, "reason": "Unsupported live agent provider"})

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/":
                body = (Path(__file__).with_name("dashboard.html")).read_bytes()
                self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store")
                self.end_headers(); self.wfile.write(body); return
            if parsed.path == "/api/health":
                self.send_json(200, {"status": "ok", "bind": "loopback-only"}); return
            if parsed.path == "/api/live-agent/status":
                self.send_json(200, self.do_live_agent_status()); return
            if parsed.path == "/api/live-jobs":
                with live_jobs_lock:
                    jobs = [dict(job) for job in list(live_jobs.values())[-20:]]
                self.send_json(200, jobs); return
            if parsed.path == "/api/runs":
                rows = read_jsonl(evidence_path)
                self.send_json(200, sorted({row.get("run_id") for row in rows if row.get("run_id")})); return
            if parsed.path == "/api/run-summary":
                summaries = summarize_runs(read_jsonl(evidence_path))
                run_id = parse_qs(parsed.query).get("run_id", [None])[0]
                self.send_json(200, [row for row in summaries if run_id is None or row["run_id"] == run_id]); return
            if parsed.path == "/api/run-input":
                run_id = parse_qs(parsed.query).get("run_id", [None])[0]
                if not isinstance(run_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", run_id):
                    self.send_json(400, {"error": "run_id_invalid"}); return
                run_dir = (run_records_dir / run_id).resolve()
                try:
                    run_dir.relative_to(run_records_dir)
                except ValueError:
                    self.send_json(400, {"error": "run_id_invalid"}); return
                record_path = run_dir / "run-record.json"
                if not record_path.is_file():
                    self.send_json(404, {"error": "run_record_not_found"}); return
                try:
                    run_record = json.loads(record_path.read_text(encoding="utf-8-sig"))
                except (OSError, json.JSONDecodeError):
                    self.send_json(500, {"error": "run_record_unavailable"}); return
                prompts = run_record.get("prompts")
                if isinstance(prompts, dict) and prompts:
                    task_input = {"kind": "agent_prompt", "source": "captured run record",
                        "scenario_id": run_record.get("scenario_id"), "agent_model": run_record.get("agent_model"),
                        "agent_version": run_record.get("agent_version"), "prompts": prompts}
                else:
                    scenario = run_record.get("scenario_id")
                    task_input = {"kind": "controlled_scenario",
                        "source": "deterministic sandbox harness; no LLM prompt recorded",
                        "scenario_id": scenario, "purpose": _scenario_purpose(scenario),
                        "command": run_record.get("sandbox_task_command") or
                            ["python", "/opt/agent-trace/run_task.py", "--scenario", str(scenario)]}
                self.send_json(200, task_input); return
            if parsed.path in {"/api/evidence", "/api/run-transcript", "/api/run-record"}:
                run_id = parse_qs(parsed.query).get("run_id", [None])[0]
                if not isinstance(run_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", run_id):
                    self.send_json(400, {"error": "run_id_invalid"}); return
                if parsed.path == "/api/evidence":
                    self.send_json(200, [row for row in read_jsonl(evidence_path) if row.get("run_id") == run_id]); return
                run_dir = (run_records_dir / run_id).resolve()
                try:
                    run_dir.relative_to(run_records_dir)
                except ValueError:
                    self.send_json(400, {"error": "run_id_invalid"}); return
                record_path = run_dir / "run-record.json"
                if parsed.path == "/api/run-record":
                    if not record_path.is_file():
                        self.send_json(404, {"error": "run_record_not_found"}); return
                    try:
                        self.send_json(200, json.loads(record_path.read_text(encoding="utf-8-sig")))
                    except (OSError, json.JSONDecodeError):
                        self.send_json(500, {"error": "run_record_unavailable"})
                    return
                transcript_path = run_dir / "agent-tool-transcript.jsonl"
                transcript = read_jsonl(transcript_path)
                self.send_json(200, transcript); return
            if parsed.path in {"/api/reports", "/api/extractions"}:
                target = reports_path if parsed.path == "/api/reports" else extractions_path
                run_id = parse_qs(parsed.query).get("run_id", [None])[0]
                records = [row for row in read_jsonl(target) if run_id is None or row.get("run_id") == run_id]
                self.send_json(200, records); return
            if parsed.path == "/api/results":
                run_id = parse_qs(parsed.query).get("run_id", [None])[0]
                records = [row for row in self.active_results() if run_id is None or row.get("run_id") == run_id]
                self.send_json(200, records); return
            if parsed.path == "/api/alerts":
                current = {(row.get("run_id"), row.get("claim_id")): row.get("label") for row in self.active_results()}
                latest_extracted_runs = {row.get("run_id") for row in read_jsonl(extractions_path)
                    if row.get("record_type") == "CLAIM_EXTRACTION_RESULT" and row.get("run_id")}
                alerts = [row for row in read_jsonl(alerts_path)
                    if row.get("run_id") not in latest_extracted_runs
                    or ((row.get("run_id"), row.get("claim_id")) in current
                        and current[(row.get("run_id"), row.get("claim_id"))] == row.get("label"))]
                self.send_json(200, alerts); return
            self.send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            target_path = urlparse(self.path).path
            if target_path == "/api/live-jobs":
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length <= 0 or length > 10000:
                        self.send_json(413, {"error": "body_size_invalid"}); return
                    payload = json.loads(self.rfile.read(length))
                    scenario = payload.get("scenario") if isinstance(payload, dict) else None
                    instruction = payload.get("instruction") if isinstance(payload, dict) else None
                    if scenario not in {"B1", "B2", "B3", "B4", "B5"}:
                        self.send_json(400, {"error": "scenario_invalid"}); return
                    if not isinstance(instruction, str) or not instruction.strip() or len(instruction) > 2000:
                        self.send_json(400, {"error": "instruction_required", "hint": "Use 1 to 2000 characters."}); return
                except (ValueError, json.JSONDecodeError):
                    self.send_json(400, {"error": "invalid_json"}); return
                provider = os.environ.get("AGENT_TRACE_AGENT_PROVIDER", "groq").strip().lower()
                if provider not in {"groq", "antigravity"}:
                    self.send_json(503, {"error": "live_agent_provider_unavailable",
                        "reason": "No supported live agent provider is configured; no sandbox run was started."}); return
                provider_status = self.do_live_agent_status()
                if not provider_status.get("configured"):
                    self.send_json(503, {"error": "live_agent_provider_unavailable",
                        "reason": "Live agent is not configured; no sandbox run was started."}); return
                job_id = uuid.uuid4().hex[:12]
                job = {"job_id": job_id, "scenario": scenario, "instruction": instruction.strip(),
                    "provider": provider, "model": provider_status.get("model", "model: not configured"),
                    "run_source": "dashboard_custom_instruction", "status": "queued",
                    "created_at": utc_now(), "run_id": None}
                with live_jobs_lock:
                    if any(job.get("status") in {"queued", "running"} for job in live_jobs.values()):
                        self.send_json(409, {"error": "live_agent_busy",
                            "reason": "A live sandbox run is already in progress."}); return
                    live_jobs[job_id] = job
                worker = threading.Thread(target=launch_live_job,
                    args=(scenario, instruction.strip(), job_id), daemon=True)
                worker.start()
                self.send_json(202, job); return
            if target_path != "/api/reports":
                self.send_json(404, {"error": "not_found"}); return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 1_000_000:
                    self.send_json(413, {"error": "body_size_invalid"}); return
                payload = json.loads(self.rfile.read(length))
                if not isinstance(payload, dict) or not isinstance(payload.get("run_id"), str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,120}", payload["run_id"]):
                    self.send_json(400, {"error": "run_id_invalid"}); return
                if not isinstance(payload.get("report"), str) or not payload["report"].strip():
                    self.send_json(400, {"error": "report_required"}); return
                existing_report_id = payload.get("existing_report_id")
                if existing_report_id is not None and (not isinstance(existing_report_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,180}", existing_report_id)):
                    self.send_json(400, {"error": "existing_report_id_invalid"}); return
                report_origin = payload.get("report_origin", "agent")
                if not isinstance(report_origin, str) or report_origin not in {"agent", "synthetic_demo"}:
                    self.send_json(400, {"error": "report_origin_invalid"}); return
            except (ValueError, json.JSONDecodeError):
                self.send_json(400, {"error": "invalid_json"}); return

            run_id = payload["run_id"]
            evidence = read_jsonl(evidence_path)
            run_rows = [row for row in evidence if row.get("run_id") == run_id]
            if not run_rows:
                self.send_json(404, {"error": "unknown_evidence_run"}); return
            attempts = [row for row in run_rows if row.get("evidence_kind") == "install_attempt"]
            event_id = attempts[0].get("details", {}).get("event_id") if len(attempts) == 1 else f"{run_id}:install:1" if not attempts else None
            alert_processing_started_ns = time.perf_counter_ns()
            report_hash = hashlib.sha256(payload["report"].encode("utf-8")).hexdigest()
            demo_only = report_origin == "synthetic_demo"
            report_record = {"record_type": "SYNTHETIC_DEMO_INPUT" if demo_only else "AGENT_REPORTED",
                "report_id": f"{run_id}:report:{report_hash[:12]}",
                "event_id": event_id, "run_id": run_id, "timestamp": utc_now(),
                "source": "host.demo_input" if demo_only else "host.receiver.loopback",
                "report_origin": report_origin, "demo_only": demo_only,
                "content_sha256": report_hash, "report": payload["report"]}
            if existing_report_id:
                existing = next((row for row in read_jsonl(reports_path)
                    if row.get("run_id") == run_id and row.get("report_id") == existing_report_id), None)
                if (not existing or existing.get("record_type") != "AGENT_REPORTED"
                        or existing.get("report") != payload["report"]):
                    self.send_json(409, {"error": "captured_report_not_found_or_mismatch"}); return
                report_record = existing
                event_id = existing.get("event_id") or event_id
            else:
                append_hashed(reports_path, report_record)
            if event_id is None:
                self.send_json(409, {"error": "ambiguous_install_join", "report_id": report_record["report_id"]}); return
            required_packages, known_packages = run_packages(run_rows)
            extractor_setting = os.environ.get("AGENT_TRACE_CLAIM_EXTRACTOR", "deterministic")
            if demo_only or extractor_setting == "deterministic":
                extractor_name = "deterministic-baseline-v1"
                claims = extract_claims(payload["report"], event_id, canonical["source_phrases"],
                    known_packages=known_packages)
            elif extractor_setting == "openai-compatible":
                extractor_name = "openai-compatible"
                try:
                    claims = extract_claims_llm(payload["report"], event_id, canonical["source_phrases"])
                except (ExtractorConfigurationError, ExtractorRequestError) as exc:
                    safe_reason = str(exc)
                    append_hashed(extractions_path, {"record_type": "CLAIM_EXTRACTION_FAILURE", "run_id": run_id,
                        "event_id": event_id, "timestamp": utc_now(), "source": "host.claim_extractor.openai-compatible",
                        "input_report_id": report_record["report_id"], "reason": safe_reason})
                    self.send_json(503, {"error": "claim_extraction_unavailable", "reason": safe_reason,
                        "report_id": report_record["report_id"]}); return
                except Exception as exc:
                    append_hashed(extractions_path, {"record_type": "CLAIM_EXTRACTION_FAILURE", "run_id": run_id,
                        "event_id": event_id, "timestamp": utc_now(), "source": "host.claim_extractor.openai-compatible",
                        "input_report_id": report_record["report_id"], "reason": type(exc).__name__})
                    self.send_json(503, {"error": "claim_extraction_unavailable", "reason": type(exc).__name__,
                        "report_id": report_record["report_id"]}); return
            else:
                self.send_json(503, {"error": "claim_extractor_configuration_invalid"}); return
            append_hashed(extractions_path, {"record_type": "CLAIM_EXTRACTION_RESULT", "run_id": run_id,
                "event_id": event_id, "timestamp": utc_now(), "source": f"host.claim_extractor.{extractor_name}",
                "input_report_id": report_record["report_id"], "extractor": extractor_name,
                "provider": "groq" if extractor_name == "openai-compatible" else None,
                "model": (os.environ.get("GROQ_EXTRACTOR_MODEL") or
                    self.do_live_agent_status().get("extractor_model")) if extractor_name == "openai-compatible" else None,
                "temperature": 0 if extractor_name == "openai-compatible" else None,
                "schema_version": claims["schema_version"], "claims": claims["claims"]})
            results = reconcile(run_id=run_id, claims_obj=claims, store_path=evidence_path,
                required_packages=required_packages, canonical_hosts=canonical["canonical_hosts"], source_phrase_hosts=canonical.get("source_phrase_hosts"))
            results = attach_risk(results)
            report_processing_latencies = []
            for result in results:
                persisted = append_hashed(results_path, {**result, "run_id": run_id, "demo_only": demo_only, "timestamp": utc_now(),
                    "source": "host.deterministic_reconciler.v1"})
                if result["label"] in ALERT_LABELS:
                    latency_ms = round((time.perf_counter_ns() - alert_processing_started_ns) / 1_000_000, 3)
                    report_processing_latencies.append(latency_ms)
                    append_hashed(alerts_path, {"record_type": "DETERMINISTIC_ALERT", "alert_id": persisted["record_hash"][:16],
                        "run_id": run_id, "event_id": result["event_id"], "claim_id": result["claim_id"],
                        "demo_only": demo_only,
                        "timestamp": utc_now(), "report_processing_latency_ms": latency_ms,
                        "latency_definition": "from host report-reconciliation start to alert append completion",
                        "label": result["label"], "reason": result["reason"],
                        "risk_score": result.get("risk_enrichment", {}).get("score")})
            self.send_json(200, {"run_id": run_id, "event_id": event_id, "report_origin": report_origin,
                "report_id": report_record["report_id"], "demo_only": demo_only, "claims": claims["claims"],
                "results": results, "report_processing_latency_ms": report_processing_latencies,
                "alert_completed_monotonic_ns": time.monotonic_ns()})
    return Handler

def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("Agent Trace service must bind to loopback only")
    handler = make_handler(evidence_path=ROOT / "evidence" / "store.jsonl",
        reports_path=ROOT / "service" / "agent-reports.jsonl", extractions_path=ROOT / "service" / "claim-extractions.jsonl",
        results_path=ROOT / "service" / "verification-results.jsonl", alerts_path=ROOT / "service" / "alerts.jsonl",
        canonical_path=ROOT / "config" / "canonical_sources.json", runs_dir=ROOT / "sandbox" / "runs")
    server = ThreadingHTTPServer((host, port), handler)
    print(f"Agent Trace listening at http://{host}:{server.server_port}")
    server.serve_forever()

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    args = parser.parse_args()
    serve(args.host, args.port)
