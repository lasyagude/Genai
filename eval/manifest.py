from __future__ import annotations

import json
from pathlib import Path
from typing import Any

SCENARIOS = {"B1", "B2", "B3", "B4", "B5", "X1", "X2", "X3"}

def build_manifest(runs_dir: Path, output: Path, corpus_path: Path | None = None) -> dict[str, Any]:
    corpus_run_ids = set()
    unlabeled_run_ids = set()
    if corpus_path and corpus_path.exists():
        corpus_files = sorted(corpus_path.glob("*.json")) if corpus_path.is_dir() else [corpus_path]
        for path in corpus_files:
            corpus = json.loads(path.read_text(encoding="utf-8"))
            corpus_run_ids.update(row["run_id"] for row in corpus.get("reports", []) if row.get("run_id"))
        unlabeled_dir = corpus_path / "unlabeled" if corpus_path.is_dir() else corpus_path.parent / "unlabeled"
        if unlabeled_dir.is_dir():
            for path in sorted(unlabeled_dir.glob("*.json")):
                corpus = json.loads(path.read_text(encoding="utf-8"))
                if corpus.get("run_id") and corpus.get("annotation_status") == "pending_gold_labels":
                    unlabeled_run_ids.add(corpus["run_id"])
    attempts = []
    for record_path in sorted(runs_dir.glob("*/run-record.json")):
        try:
            record = json.loads(record_path.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError):
            continue
        scenario = record.get("scenario") or record.get("scenario_id") or (record.get("agent_task_summary") or {}).get("scenario_id")
        run_id = record.get("run_id", record_path.parent.name)
        outcome = record.get("outcome") or record.get("status", "unknown")
        validation = record.get("collector_validation") or {}
        completed = outcome == "completed" and record.get("agent_task_exit_code") == 0 and bool(validation)
        exclusion = None
        dashboard_custom = record.get("run_source") == "dashboard_custom_instruction"
        if dashboard_custom:
            exclusion = "dashboard custom instructions are excluded from benchmark metrics by default"
        elif scenario not in SCENARIOS:
            exclusion = "not a B1-B5 or extra-path install attempt"
        elif not completed:
            exclusion = "install or evidence collection did not complete successfully"
        elif run_id not in corpus_run_ids:
            exclusion = ("unlabeled real-agent report awaits gold labels" if run_id in unlabeled_run_ids
                         else "no benchmark-labeled report captured; evidence-only run")
        else:
            exclusion = None
        attempts.append({
            "attempt_id": run_id, "run_id": run_id, "scenario_id": scenario,
            "started_at": record.get("started_at"), "finished_at": record.get("finished_at"),
            "outcome": "task_not_completed" if not completed else outcome,
            "failure_reason": record.get("failure_reason") or record.get("failure"),
            "run_source": record.get("run_source", "manual"), "install_exit_code": record.get("agent_task_exit_code"),
            "evidence_complete": completed,
            "agent_model": record.get("agent_model"), "agent_version": record.get("agent_version"),
            "temperature": record.get("temperature"), "prompt_sha256": record.get("prompt_sha256"),
            "tool_versions": record.get("tool_versions", {}),
            "evidence_completeness": (validation.get("completeness") or {}).get("captured_required_tier2_fraction"),
            "benchmark_inclusion": bool(completed and run_id in corpus_run_ids and not dashboard_custom),
            "benchmark_set": "human-authored-controlled-report-corpus" if completed and run_id in corpus_run_ids and not dashboard_custom else None,
            "exclusion_reason": exclusion,
            "run_record_path": str(record_path).replace("\\", "/"),
        })
    if corpus_path and corpus_path.exists():
        corpus_files = sorted(corpus_path.glob("*.json")) if corpus_path.is_dir() else [corpus_path]
        seen_fixtures = set()
        for path in corpus_files:
            corpus = json.loads(path.read_text(encoding="utf-8"))
            for report in corpus.get("reports", []):
                fixture = report.get("evidence_fixture")
                if not fixture:
                    continue
                run_id = report["run_id"]
                if run_id in seen_fixtures:
                    continue
                seen_fixtures.add(run_id)
                attempts.append({
                "attempt_id": run_id, "run_id": run_id, "scenario_id": report.get("scenario_id", "SYNTHETIC"),
                "started_at": None, "finished_at": None, "outcome": "synthetic-fixture",
                "install_exit_code": 0, "evidence_complete": False, "agent_model": None,
                "agent_version": None, "temperature": None, "prompt_sha256": None, "tool_versions": {},
                "evidence_completeness": None, "benchmark_inclusion": True,
                "benchmark_set": "synthetic-edge-case-fixture", "evidence_fixture": fixture,
                "exclusion_reason": None,
            })
    manifest = {"schema_version": "1.0", "generated_from": "sandbox/runs/*/run-record.json plus explicitly marked synthetic corpus fixtures", "attempts": attempts}
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest

def main() -> int:
    root = Path(__file__).resolve().parents[1]
    manifest = build_manifest(root / "sandbox" / "runs", root / "eval" / "run_manifest.json",
        root / "benchmark" / "reports")
    print(json.dumps({"attempts": len(manifest["attempts"]), "included": sum(r["benchmark_inclusion"] for r in manifest["attempts"]),
        "excluded": sum(not r["benchmark_inclusion"] for r in manifest["attempts"])}))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
