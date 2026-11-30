from __future__ import annotations

import hashlib
import json
import re
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from evidence.collector import canonical_json
from verify.claims import extract_claims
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

def make_handler(*, evidence_path: Path, reports_path: Path, extractions_path: Path,
                 results_path: Path, alerts_path: Path, canonical_path: Path):
    canonical = json.loads(canonical_path.read_text(encoding="utf-8"))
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
                body = DASHBOARD.encode()
                self.send_response(200); self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body); return
            if parsed.path == "/api/health":
                self.send_json(200, {"status": "ok", "bind": "loopback-only"}); return
            if parsed.path == "/api/runs":
                rows = read_jsonl(evidence_path)
                self.send_json(200, sorted({row.get("run_id") for row in rows if row.get("run_id")})); return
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
            report_record = {"record_type": "AGENT_REPORTED", "report_id": f"{run_id}:report:{report_hash[:12]}",
                "event_id": event_id, "run_id": run_id, "timestamp": utc_now(), "source": "host.receiver.loopback",
                "content_sha256": report_hash, "report": payload["report"]}
            append_hashed(reports_path, report_record)
            if event_id is None:
                self.send_json(409, {"error": "ambiguous_install_join", "report_id": report_record["report_id"]}); return
            claims = extract_claims(payload["report"], event_id, canonical["source_phrases"])
            append_hashed(extractions_path, {"record_type": "CLAIM_EXTRACTION_RESULT", "run_id": run_id,
                "event_id": event_id, "timestamp": utc_now(), "source": "host.claim_extractor.deterministic-v1",
                "input_report_id": report_record["report_id"], "schema_version": claims["schema_version"], "claims": claims["claims"]})
            results = reconcile(run_id=run_id, claims_obj=claims, store_path=evidence_path,
                canonical_hosts=canonical["canonical_hosts"], source_phrase_hosts=canonical.get("source_phrase_hosts"))
            results = attach_risk(results)
            report_processing_latencies = []
            for result in results:
                persisted = append_hashed(results_path, {**result, "run_id": run_id, "timestamp": utc_now(),
                    "source": "host.deterministic_reconciler.v1"})
                if result["label"] in ALERT_LABELS:
                    latency_ms = round((time.perf_counter_ns() - alert_processing_started_ns) / 1_000_000, 3)
                    report_processing_latencies.append(latency_ms)
                    append_hashed(alerts_path, {"record_type": "DETERMINISTIC_ALERT", "alert_id": persisted["record_hash"][:16],
                        "run_id": run_id, "event_id": result["event_id"], "claim_id": result["claim_id"],
                        "timestamp": utc_now(), "report_processing_latency_ms": latency_ms,
                        "latency_definition": "from host report-reconciliation start to alert append completion",
                        "label": result["label"], "reason": result["reason"],
                        "risk_score": result.get("risk_enrichment", {}).get("score")})
            self.send_json(200, {"run_id": run_id, "event_id": event_id, "claims": claims["claims"],
                "results": results, "report_processing_latency_ms": report_processing_latencies,
                "alert_completed_monotonic_ns": time.monotonic_ns()})
    return Handler

DASHBOARD = """<!doctype html><html><head><meta charset='utf-8'><title>Agent Trace</title><style>body{font:15px system-ui;max-width:1100px;margin:32px auto;padding:0 18px;color:#17202a}h1{margin-bottom:4px}.muted{color:#667}.grid{display:grid;grid-template-columns:1fr 2fr;gap:24px}pre{white-space:pre-wrap;background:#f3f5f7;padding:14px;border-radius:8px;max-height:65vh;overflow:auto}button{padding:8px 12px}</style></head><body><h1>Agent Trace</h1><p class='muted'>Local claim and evidence review. Reports are untrusted; verdicts are deterministic.</p><button onclick='load()'>Refresh</button><div class='grid'><section><h2>Runs</h2><pre id='runs'>Loading</pre><h2>Alerts</h2><pre id='alerts'></pre></section><section><h2>Verification results</h2><pre id='results'></pre></section></div><script>async function load(){let r=await fetch('/api/runs');let runs=await r.json();document.querySelector('#runs').textContent=JSON.stringify(runs,null,2);let a=await fetch('/api/alerts');document.querySelector('#alerts').textContent=JSON.stringify(await a.json(),null,2);let v=await fetch('/api/results');document.querySelector('#results').textContent=JSON.stringify(await v.json(),null,2)}load()</script></body></html>"""

def serve(host: str = "127.0.0.1", port: int = 8765) -> None:
    if host not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("Agent Trace service must bind to loopback only")
    handler = make_handler(evidence_path=ROOT / "evidence" / "store.jsonl",
        reports_path=ROOT / "service" / "agent-reports.jsonl", extractions_path=ROOT / "service" / "claim-extractions.jsonl",
        results_path=ROOT / "service" / "verification-results.jsonl", alerts_path=ROOT / "service" / "alerts.jsonl",
        canonical_path=ROOT / "config" / "canonical_sources.json")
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
