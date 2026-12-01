from __future__ import annotations

import hashlib
import json
import os
import re
import time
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
                 runs_dir: Path | None = None):
    canonical = json.loads(canonical_path.read_text(encoding="utf-8"))
    run_records_dir = (runs_dir or ROOT / "sandbox" / "runs").resolve()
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

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path == "/":
                body = (Path(__file__).with_name("dashboard.html")).read_bytes()
                self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body))); self.send_header("Cache-Control", "no-store")
                self.end_headers(); self.wfile.write(body); return
            if parsed.path == "/api/health":
                self.send_json(200, {"status": "ok", "bind": "loopback-only"}); return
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
            if parsed.path in {"/api/reports", "/api/extractions"}:
                target = reports_path if parsed.path == "/api/reports" else extractions_path
                run_id = parse_qs(parsed.query).get("run_id", [None])[0]
                records = [row for row in read_jsonl(target) if run_id is None or row.get("run_id") == run_id]
                self.send_json(200, records); return
            if parsed.path == "/api/results":
                run_id = parse_qs(parsed.query).get("run_id", [None])[0]
                records = [row for row in read_jsonl(results_path) if run_id is None or row.get("run_id") == run_id]
                self.send_json(200, records); return
            if parsed.path == "/api/alerts":
                self.send_json(200, read_jsonl(alerts_path)); return
            self.send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if urlparse(self.path).path != "/api/reports":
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
            report_record = {"record_type": "AGENT_REPORTED", "report_id": f"{run_id}:report:{report_hash[:12]}",
                "event_id": event_id, "run_id": run_id, "timestamp": utc_now(), "source": "host.receiver.loopback",
                "report_origin": report_origin, "demo_only": demo_only,
                "content_sha256": report_hash, "report": payload["report"]}
            append_hashed(reports_path, report_record)
            if event_id is None:
                self.send_json(409, {"error": "ambiguous_install_join", "report_id": report_record["report_id"]}); return
            extractor_setting = os.environ.get("AGENT_TRACE_CLAIM_EXTRACTOR", "deterministic")
            if demo_only or extractor_setting == "deterministic":
                extractor_name = "deterministic-baseline-v1"
                claims = extract_claims(payload["report"], event_id, canonical["source_phrases"])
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
                "provider": os.environ.get("AGENT_TRACE_LLM_PROVIDER") if extractor_name == "openai-compatible" else None,
                "model": os.environ.get("AGENT_TRACE_LLM_MODEL") if extractor_name == "openai-compatible" else None,
                "temperature": 0 if extractor_name == "openai-compatible" else None,
                "schema_version": claims["schema_version"], "claims": claims["claims"]})
            results = reconcile(run_id=run_id, claims_obj=claims, store_path=evidence_path,
                canonical_hosts=canonical["canonical_hosts"], source_phrase_hosts=canonical.get("source_phrase_hosts"))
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
                "demo_only": demo_only, "claims": claims["claims"],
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
