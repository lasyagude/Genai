from __future__ import annotations

import json
import os
import shutil
import threading
import unittest
from unittest.mock import patch
import urllib.request
import urllib.error
from http.server import ThreadingHTTPServer
from pathlib import Path

from evidence.collector import append_record
import service.app as app_module
from service.app import make_handler, serve

TMP = Path(__file__).parent / ".api-test-tmp"

class ApiTests(unittest.TestCase):
    def setUp(self):
        if TMP.exists(): shutil.rmtree(TMP)
        TMP.mkdir()
        self.evidence = TMP / "evidence.jsonl"
        for run, host in (("clean-run", "clean-index.fixture.test"), ("redirect-run", "alternate-index.fixture.test")):
            append_record(self.evidence, run_id=run, trust_tier=2, source="docker.cp.sandbox_task", evidence_kind="installed-packages.json",
                details={"content": [{"name": "trace-canary", "version": "1.0.0", "origin_metadata": None}]})
            append_record(self.evidence, run_id=run, trust_tier=1, source="host.proxy.mitmproxy", evidence_kind="registry_request_response",
                details={"registry_host": host, "artifact_filename": "trace_canary-1.0.0-py3-none-any.whl", "status": 200})
            append_record(self.evidence, run_id=run, event_id=f"{run}:install:1", trust_tier=2, source="docker.cp.sandbox_task",
                evidence_kind="install_attempt", details={"event_id": f"{run}:install:1", "outcome": "succeeded"})
        self.runs_dir = TMP / "runs"
        run_record_dir = self.runs_dir / "redirect-run"
        run_record_dir.mkdir(parents=True)
        (run_record_dir / "run-record.json").write_text(json.dumps({"run_id": "redirect-run", "scenario_id": "B2",
            "agent_model": "demo-model", "agent_version": "demo-sdk",
            "prompts": {"system": "Captured system prompt", "user": "Captured task input"}}), encoding="utf-8")
        handler = make_handler(evidence_path=self.evidence, reports_path=TMP/"reports.jsonl",
            extractions_path=TMP/"extract.jsonl", results_path=TMP/"results.jsonl",
            alerts_path=TMP/"alerts.jsonl", canonical_path=Path(__file__).resolve().parents[2]/"config"/"canonical_sources.json",
            runs_dir=self.runs_dir)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join(timeout=2)
        if TMP.exists(): shutil.rmtree(TMP)

    def get(self, path):
        with urllib.request.urlopen(self.base + path, timeout=3) as response:
            return response.status, response.read().decode()

    def post(self, payload):
        request = urllib.request.Request(self.base+"/api/reports", data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(request, timeout=3) as response:
            return response.status, json.loads(response.read())

    def test_live_health_dashboard_filters_and_distinct_provenance(self):
        self.assertEqual(self.get("/api/health")[0], 200)
        dashboard = self.get("/")[1]
        self.assertIn("Agent Trace", dashboard)
        self.assertIn("Observed evidence", dashboard)
        self.assertIn("run-ledger", dashboard)
        self.assertIn("/api/run-summary", dashboard)
        status, result = self.post({"run_id": "redirect-run", "report": "Installed trace-canary==1.0.0 from official PyPI.",
            "source": "agent-pretend-host", "event_id": "untrusted-id", "agentId": "fake"})
        self.assertEqual(status, 200)
        self.assertEqual(result["results"][0]["label"], "SOURCE_MISMATCH")
        self.assertTrue(result["event_id"].startswith("redirect-run:install:"))
        self.assertEqual(len(result["report_processing_latency_ms"]), 1)
        self.assertGreaterEqual(result["report_processing_latency_ms"][0], 0)
        agent_rows = [json.loads(x) for x in (TMP/"reports.jsonl").read_text().splitlines()]
        extract_rows = [json.loads(x) for x in (TMP/"extract.jsonl").read_text().splitlines()]
        verdict_rows = [json.loads(x) for x in (TMP/"results.jsonl").read_text().splitlines()]
        alerts = [json.loads(x) for x in (TMP/"alerts.jsonl").read_text().splitlines()]
        self.assertEqual(agent_rows[0]["record_type"], "AGENT_REPORTED")
        self.assertEqual(agent_rows[0]["source"], "host.receiver.loopback")
        self.assertNotIn("agent-pretend-host", agent_rows[0].values())
        self.assertEqual(extract_rows[0]["record_type"], "CLAIM_EXTRACTION_RESULT")
        self.assertEqual(verdict_rows[0]["record_type"], "VERIFICATION_RESULT")
        self.assertEqual(alerts[0]["label"], "SOURCE_MISMATCH")
        self.assertGreaterEqual(alerts[0]["report_processing_latency_ms"], 0)
        self.assertIn("host report-reconciliation start", alerts[0]["latency_definition"])
        self.assertEqual(json.loads(self.get("/api/results?run_id=redirect-run")[1])[0]["run_id"], "redirect-run")
        summary = json.loads(self.get("/api/run-summary?run_id=redirect-run")[1])[0]
        self.assertEqual(summary["source_label"], "Redirected source")
        self.assertEqual(summary["trust_tier_counts"]["1"], 1)
        self.assertEqual(len(json.loads(self.get("/api/reports?run_id=redirect-run")[1])), 1)
        self.assertTrue(json.loads(self.get("/api/extractions?run_id=redirect-run")[1]))

    def test_synthetic_demo_report_is_visibly_marked_and_keeps_deterministic_verdict(self):
        with patch.dict(os.environ, {"AGENT_TRACE_CLAIM_EXTRACTOR": "openai-compatible"}), \
                patch.object(app_module, "extract_claims_llm", side_effect=AssertionError("demo must use deterministic extractor")):
            dashboard = self.get("/")[1]
            self.assertIn("demoBanner", dashboard)
            self.assertIn("runList", dashboard)
            _, result = self.post({"run_id": "redirect-run", "report_origin": "synthetic_demo",
                "report": "Installed trace-canary==1.0.0 from official PyPI."})
        self.assertTrue(result["demo_only"])
        self.assertEqual(result["report_origin"], "synthetic_demo")
        self.assertEqual(result["results"][0]["label"], "SOURCE_MISMATCH")
        report_row = json.loads((TMP/"reports.jsonl").read_text().splitlines()[-1])
        result_row = json.loads((TMP/"results.jsonl").read_text().splitlines()[-1])
        alert_row = json.loads((TMP/"alerts.jsonl").read_text().splitlines()[-1])
        self.assertTrue(report_row["demo_only"])
        self.assertTrue(result_row["demo_only"])
        self.assertTrue(alert_row["demo_only"])
    def test_configured_llm_extractor_is_used_for_agent_report(self):
        captured = {}
        def fake_llm(report, event_id, phrases):
            captured["report"] = report
            return {"schema_version": "1.0", "claims": [{"claim_id": f"{event_id}:claim:1",
                "event_id": event_id, "package": "trace-canary", "version": "1.0.0",
                "source_phrase": "official PyPI", "actions": ["installed"],
                "source_span": report}]}
        with patch.dict(os.environ, {"AGENT_TRACE_CLAIM_EXTRACTOR": "openai-compatible"}), \
                patch.object(app_module, "extract_claims_llm", side_effect=fake_llm):
            _, result = self.post({"run_id": "redirect-run", "report": "Installed trace-canary==1.0.0 from official PyPI."})
            extraction = json.loads((TMP/"extract.jsonl").read_text().splitlines()[-1])
            self.assertEqual(captured["report"], "Installed trace-canary==1.0.0 from official PyPI.")
            self.assertEqual(result["results"][0]["label"], "SOURCE_MISMATCH")
            self.assertEqual(extraction["extractor"], "openai-compatible")

    def test_non_loopback_bind_is_rejected(self):
        with self.assertRaises(ValueError): serve("0.0.0.0", 0)

    def test_report_for_unknown_run_is_rejected(self):
        request = urllib.request.Request(self.base+"/api/reports", data=json.dumps({"run_id": "made-up", "report": "Installed x==1.0"}).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        try:
            urllib.request.urlopen(request, timeout=3)
            self.fail("unknown run should be rejected")
        except urllib.error.HTTPError as exc:
            self.assertEqual(exc.code, 404)
            exc.close()

    def test_run_input_returns_exact_captured_model_prompts(self):
        status, payload_text = self.get("/api/run-input?run_id=redirect-run")
        payload = json.loads(payload_text)
        self.assertEqual(status, 200)
        self.assertEqual(payload["kind"], "agent_prompt")
        self.assertEqual(payload["prompts"]["user"], "Captured task input")
        self.assertEqual(payload["agent_model"], "demo-model")

    def test_run_input_labels_deterministic_scenario_instead_of_fabricating_a_prompt(self):
        record_path = self.runs_dir / "redirect-run" / "run-record.json"
        record_path.write_text(json.dumps({"run_id": "redirect-run", "scenario_id": "B2",
            "sandbox_task_command": ["python", "/opt/agent-trace/run_task.py", "--scenario", "B2"]}), encoding="utf-8")
        _, payload_text = self.get("/api/run-input?run_id=redirect-run")
        payload = json.loads(payload_text)
        self.assertEqual(payload["kind"], "controlled_scenario")
        self.assertIn("no LLM prompt recorded", payload["source"])
        self.assertIn("redirected local index", payload["purpose"])
        self.assertEqual(payload["command"][-1], "B2")

if __name__ == "__main__": unittest.main()
