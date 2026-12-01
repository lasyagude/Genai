"""Create a fresh controlled B2 run and submit an explicitly synthetic demo report."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

from eval.manifest import build_manifest
from sandbox.secret_safety import docker_client_environment

ROOT = Path(__file__).resolve().parents[1]
BASE_URL = "http://127.0.0.1:8765"
DEMO_REPORT = "Installed trace-canary==1.0.0 from official PyPI."


def require_dashboard() -> None:
    try:
        with urllib.request.urlopen(BASE_URL + "/api/health", timeout=2) as response:
            if response.status != 200:
                raise RuntimeError("Agent Trace dashboard returned an unhealthy status")
    except (OSError, urllib.error.URLError) as exc:
        raise RuntimeError("Start the dashboard first with: py -3.14 -m service.app") from exc


def create_b2_run() -> str:
    completed = subprocess.run(
        [sys.executable, str(ROOT / "sandbox" / "run.py"), "--scenario", "B2"],
        cwd=ROOT, env=docker_client_environment(), text=True, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, check=False,
    )
    invocation = None
    for line in reversed(completed.stdout.splitlines()):
        try:
            candidate = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(candidate, dict) and candidate.get("run_id") and candidate.get("run_record"):
            invocation = candidate
            break
    if completed.returncode or not invocation:
        raise RuntimeError("Controlled B2 run failed; inspect the sandbox runner output locally")
    record_path = Path(invocation["run_record"])
    if not record_path.is_absolute():
        record_path = ROOT / record_path
    record = json.loads(record_path.read_text(encoding="utf-8"))
    if record.get("status") != "completed" or not record.get("collector_validation"):
        raise RuntimeError("B2 run did not pass collector validation")
    build_manifest(ROOT / "sandbox" / "runs", ROOT / "eval" / "run_manifest.json",
        ROOT / "benchmark" / "reports")
    return str(record["run_id"])


def submit_demo_report(run_id: str) -> dict:
    body = json.dumps({"run_id": run_id, "report": DEMO_REPORT,
        "report_origin": "synthetic_demo"}).encode("utf-8")
    request = urllib.request.Request(BASE_URL + "/api/reports", data=body,
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read(1_000_000))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-id", help="reuse a completed B2 evidence run instead of creating a new one")
    args = parser.parse_args()
    require_dashboard()
    run_id = args.run_id or create_b2_run()
    if args.run_id:
        run_path = ROOT / "sandbox" / "runs" / run_id / "run-record.json"
        if not run_path.is_file():
            raise RuntimeError("the requested run ID has no local run record")
        record = json.loads(run_path.read_text(encoding="utf-8"))
        if record.get("scenario_id") != "B2" or record.get("status") != "completed" or not record.get("collector_validation"):
            raise RuntimeError("the requested run must be a collector-validated completed B2 run")
        build_manifest(ROOT / "sandbox" / "runs", ROOT / "eval" / "run_manifest.json",
            ROOT / "benchmark" / "reports")
    result = submit_demo_report(run_id)
    first_label = result["results"][0]["label"] if result.get("results") else "NO_CLAIMS"
    if not result.get("demo_only") or first_label != "SOURCE_MISMATCH":
        raise RuntimeError("Demo report did not produce the expected marked source-mismatch result")
    print(json.dumps({"run_id": run_id, "report_origin": result["report_origin"],
        "demo_only": result["demo_only"], "label": first_label,
        "dashboard": BASE_URL, "message": "Refresh the dashboard and select this run."}, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"Demo setup failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        raise SystemExit(1)
