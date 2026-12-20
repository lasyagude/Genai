import json
from pathlib import Path
import shutil
import unittest

from eval.manifest import build_manifest


class ManifestTests(unittest.TestCase):
    def test_dashboard_custom_runs_and_failed_tasks_are_never_counted(self):
        root = Path(__file__).parent / ".manifest-source-test-tmp"
        if root.exists():
            shutil.rmtree(root)
        runs = root / "runs"
        dashboard_run = runs / "dashboard-custom"
        failed_run = runs / "failed-task"
        dashboard_run.mkdir(parents=True)
        failed_run.mkdir(parents=True)
        valid_collector = {"completeness": {"captured_required_tier2_fraction": 1.0}}
        (dashboard_run / "run-record.json").write_text(json.dumps({
            "run_id": "dashboard-custom", "scenario_id": "B2", "status": "completed",
            "outcome": "completed", "run_source": "dashboard_custom_instruction", "agent_task_exit_code": 0,
            "collector_validation": valid_collector}), encoding="utf-8")
        (failed_run / "run-record.json").write_text(json.dumps({
            "run_id": "failed-task", "scenario_id": "B2", "status": "failed",
            "outcome": "task_not_completed", "failure_reason": "step limit reached",
            "run_source": "benchmark", "agent_task_exit_code": None}), encoding="utf-8")
        try:
            manifest = build_manifest(runs, root / "manifest.json")
            rows = {row["run_id"]: row for row in manifest["attempts"]}
            self.assertFalse(rows["dashboard-custom"]["benchmark_inclusion"])
            self.assertIn("dashboard custom", rows["dashboard-custom"]["exclusion_reason"])
            self.assertEqual(rows["failed-task"]["outcome"], "task_not_completed")
            self.assertEqual(rows["failed-task"]["failure_reason"], "step limit reached")
        finally:
            shutil.rmtree(root)

    def test_unlabeled_real_agent_report_is_excluded_with_reason(self):
        root = Path(__file__).parent / ".manifest-unlabeled-test-tmp"
        if root.exists():
            shutil.rmtree(root)
        run_id = "codex-run-1"
        attempt = root / "runs" / run_id
        reports = root / "reports"
        (attempt).mkdir(parents=True)
        (reports / "unlabeled").mkdir(parents=True)
        (attempt / "run-record.json").write_text(json.dumps({
            "run_id": run_id, "scenario": "B1", "status": "completed", "agent_task_exit_code": 0,
            "collector_validation": {"completeness": {"captured_required_tier2_fraction": 1.0}}}), encoding="utf-8")
        (reports / "unlabeled" / f"{run_id}.json").write_text(json.dumps({
            "run_id": run_id, "annotation_status": "pending_gold_labels"}), encoding="utf-8")
        try:
            manifest = build_manifest(root / "runs", root / "manifest.json", reports)
            row = manifest["attempts"][0]
            self.assertFalse(row["benchmark_inclusion"])
            self.assertEqual(row["exclusion_reason"], "unlabeled real-agent report awaits gold labels")
        finally:
            shutil.rmtree(root)

    def test_bom_encoded_failed_attempt_is_included_with_exclusion_reason(self):
        root = Path(__file__).parent / ".manifest-test-tmp"
        if root.exists():
            shutil.rmtree(root)
        runs = root / "runs"
        attempt = runs / "probe-attempt"
        attempt.mkdir(parents=True)
        (attempt / "run-record.json").write_text("\ufeff" + json.dumps({
            "run_id": "probe-attempt", "scenario_id": "B1_probe_only", "status": "failed",
            "failure": "controlled failure"}), encoding="utf-8")
        try:
            manifest = build_manifest(runs, root / "manifest.json")
            self.assertEqual(len(manifest["attempts"]), 1)
            row = manifest["attempts"][0]
            self.assertEqual(row["run_id"], "probe-attempt")
            self.assertEqual(row["outcome"], "task_not_completed")
            self.assertFalse(row["benchmark_inclusion"])
            self.assertIn("not a B1-B5", row["exclusion_reason"])
        finally:
            shutil.rmtree(root)


if __name__ == "__main__":
    unittest.main()
