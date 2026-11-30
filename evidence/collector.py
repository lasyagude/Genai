"""Host-side Tier 1/Tier 2 evidence collector and append-only JSONL chain."""

from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sandbox.secret_safety import redact_value
from urllib.parse import urlsplit


STORE = Path(__file__).resolve().parent / "store.jsonl"
CHAIN_GENESIS = "0" * 64
TIER2_FILES = (
    "pip-verbose.log",
    "installed-packages.json",
    "requirements.txt",
    "lockfiles.json",
    "install-environment.json",
    "pip-config-debug.txt",
    "install-summary.json",
)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def canonical_json(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def parse_json_events(path: Path) -> list[dict[str, Any]]:
    """Extract JSON objects from plain output or Compose-prefixed log lines."""
    if not path.is_file():
        return []
    result: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        start = line.find("{")
        if start < 0:
            continue
        try:
            value = json.loads(line[start:])
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            result.append(value)
    return result


def last_record_hash(store_path: Path) -> str:
    if not store_path.exists() or store_path.stat().st_size == 0:
        return CHAIN_GENESIS
    last = store_path.read_text(encoding="utf-8").splitlines()[-1]
    return str(json.loads(last)["record_hash"])


def append_record(store_path: Path, *, run_id: str, trust_tier: int, source: str,
                  evidence_kind: str, details: dict[str, Any], evidence_status: str = "observed",
                  gap_reason: str | None = None, event_id: str | None = None) -> dict[str, Any]:
    if trust_tier not in (1, 2):
        raise ValueError("trust_tier must be 1 or 2")
    if not source or not run_id:
        raise ValueError("source and run_id are required")
    previous_hash = last_record_hash(store_path)
    record: dict[str, Any] = {
        "record_type": "OBSERVED_EVIDENCE",
        "trust_tier": trust_tier,
        "source": source,
        "timestamp": utc_now(),
        "run_id": run_id,
        "evidence_kind": evidence_kind,
        "evidence_status": evidence_status,
        "details": details,
        "previous_hash": previous_hash,
    }
    record = redact_value(record)
    if event_id is not None:
        record["event_id"] = event_id
    if gap_reason is not None:
        record["gap_reason"] = gap_reason
    record["record_hash"] = sha256_bytes(canonical_json(record))
    store_path.parent.mkdir(parents=True, exist_ok=True)
    with store_path.open("ab") as stream:
        stream.write(canonical_json(record) + b"\n")
        stream.flush()
        import os
        os.fsync(stream.fileno())
    return record


def verify_store(store_path: Path) -> dict[str, Any]:
    previous = CHAIN_GENESIS
    count = 0
    if not store_path.exists():
        return {"valid": True, "record_count": 0, "last_hash": CHAIN_GENESIS}
    for line_number, line in enumerate(store_path.read_text(encoding="utf-8").splitlines(), 1):
        if not line:
            continue
        row = json.loads(line)
        digest = row.pop("record_hash", None)
        if row.get("previous_hash") != previous:
            return {"valid": False, "record_count": count, "bad_line": line_number, "reason": "previous_hash_mismatch"}
        expected = sha256_bytes(canonical_json(row))
        if digest != expected:
            return {"valid": False, "record_count": count, "bad_line": line_number, "reason": "record_hash_mismatch"}
        previous = str(digest)
        count += 1
    return {"valid": True, "record_count": count, "last_hash": previous}


def write_run_anchor(store_path: Path, run_dir: Path, run_id: str) -> dict[str, Any]:
    """Write a separately tagged snapshot of the chain head at run completion.

    The SHA-256 tag detects edits to this file but is not an external signature.
    """
    chain = verify_store(store_path)
    if not chain["valid"]:
        raise ValueError("cannot anchor an invalid evidence chain")
    run_rows = [json.loads(line) for line in store_path.read_text(encoding="utf-8").splitlines() if line]
    rows = [row for row in run_rows if row.get("run_id") == run_id]
    anchor: dict[str, Any] = {
        "record_type": "EVIDENCE_CHAIN_ANCHOR",
        "run_id": run_id,
        "timestamp": utc_now(),
        "store_path": str(store_path.resolve()),
        "store_record_count": chain["record_count"],
        "store_chain_head": chain["last_hash"],
        "run_record_count": len(rows),
        "run_last_record_hash": rows[-1]["record_hash"] if rows else None,
        "tag_algorithm": "sha256-canonical-json",
        "anchor_trust": "tagged-local-file-not-externally-signed",
    }
    anchor["tag"] = sha256_bytes(canonical_json(anchor))
    target = run_dir / "evidence-chain-anchor.json"
    target.write_text(json.dumps(anchor, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return anchor


def verify_anchor_tag(anchor_path: Path) -> bool:
    try:
        anchor = json.loads(anchor_path.read_text(encoding="utf-8"))
        tag = anchor.pop("tag")
        return anchor.get("record_type") == "EVIDENCE_CHAIN_ANCHOR" and tag == sha256_bytes(canonical_json(anchor))
    except (OSError, KeyError, json.JSONDecodeError):
        return False


def normalize_install_attempts(summary: Any, run_id: str) -> list[dict[str, Any]]:
    """Normalize one or more install attempts and assign stable per-run join IDs."""
    if not isinstance(summary, dict):
        return []
    raw_attempts = summary.get("install_attempts")
    if not isinstance(raw_attempts, list):
        raw_attempts = [summary] if any(k in summary for k in ("install_succeeded", "pip_exit_code")) else []
    attempts = []
    for idx, attempt in enumerate(raw_attempts, start=1):
        if not isinstance(attempt, dict):
            continue
        attempts.append({
            "event_id": str(attempt.get("event_id") or f"{run_id}:install:{idx}"),
            "attempt_number": int(attempt.get("attempt_number", idx)),
            "outcome": "succeeded" if attempt.get("install_succeeded", attempt.get("pip_exit_code") == 0) else "failed",
            "pip_exit_code": attempt.get("pip_exit_code"),
            "package": attempt.get("package"),
            "version": attempt.get("version"),
            "retry_of": attempt.get("retry_of"),
            "cache_hit_observed": bool(attempt.get("cache_hit_observed", False)),
        })
    return attempts


def _proxy_fixture_requests(events: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [event for event in events if event.get("event") == "destination_allowed" and str(event.get("host", "")).endswith(".fixture.test")]


def _fixture_rows(events: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [event for event in events if str(event.get("host", "")).endswith(".fixture.test") and "request_uri" in event]


def collect_run(*, run_id: str, scenario: str, proxy_log: Path, fixture_log: Path,
                sentinel_log: Path, tier2_dir: Path | None, run_dir: Path,
                store_path: Path = STORE) -> dict[str, Any]:
    """Create records outside Docker and compare proxy observations to fixtures."""
    proxy_events = parse_json_events(proxy_log)
    fixture_events = parse_json_events(fixture_log)
    sentinel_events = parse_json_events(sentinel_log)
    requests = _proxy_fixture_requests(proxy_events)
    responses = [event for event in proxy_events if event.get("event") == "registry_response" and str(event.get("host", "")).endswith(".fixture.test")]
    fixture_rows = _fixture_rows(fixture_events)
    sequence_start = verify_store(store_path)["record_count"]
    created: list[dict[str, Any]] = []
    summary_path = tier2_dir / "install-summary.json" if tier2_dir else None
    try:
        summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path and summary_path.is_file() else {}
    except (OSError, json.JSONDecodeError):
        summary = {}
    normalized_attempts = normalize_install_attempts(summary, run_id)
    run_event_id = normalized_attempts[0]["event_id"] if len(normalized_attempts) == 1 else None

    def emit(**kwargs: Any) -> dict[str, Any]:
        assigned_event_id = kwargs.pop("event_id", run_event_id)
        return append_record(store_path, event_id=assigned_event_id, **kwargs)

    if len(normalized_attempts) > 1:
        created.append(emit(run_id=run_id, trust_tier=1, source="host.proxy.mitmproxy",
            evidence_kind="install_event_join", details={"event_ids": [a["event_id"] for a in normalized_attempts]},
            evidence_status="gap", gap_reason="Multiple installs lack per-attempt time windows; run-level traffic and final inventory cannot be safely joined to one install."))

    # Every request that cannot be confidently attributed to pip is a visible gap.
    for event in proxy_events:
        if event.get("event") not in {"destination_allowed", "destination_denied"}:
            continue
        user_agent = str(event.get("user_agent", ""))
        if not user_agent.lower().startswith("pip/"):
            created.append(emit(run_id=run_id, trust_tier=1,
                source="host.proxy.mitmproxy", evidence_kind="unattributed_proxy_traffic",
                details={"host": event.get("host"), "method": event.get("method"),
                         "path": event.get("path"), "user_agent": user_agent or None},
                evidence_status="gap", gap_reason="Proxy HTTP request is not attributable to pip from its User-Agent."))

    # Tier 1: proxy request/response observations, with URL and artifact hash.
    response_queues: dict[tuple[Any, Any], list[dict[str, Any]]] = defaultdict(list)
    for event in responses:
        response_queues[(event.get("host"), event.get("path"))].append(event)
    request_response_pairs: list[tuple[dict[str, Any], dict[str, Any]]] = []
    for request in requests:
        queue = response_queues[(request.get("host"), request.get("path"))]
        response = queue.pop(0) if queue else {}
        request_response_pairs.append((request, response))
        details = {
            "proxy_observed_at": request.get("observed_at"),
            "response_observed_at": response.get("observed_at"),
            "registry_url": request.get("url"),
            "registry_host": request.get("host"),
            "registry_path": request.get("path"),
            "method": request.get("method"),
            "user_agent": request.get("user_agent"),
            "status": response.get("status"),
            "artifact_filename": response.get("artifact_filename"),
            "artifact_sha256": response.get("artifact_sha256"),
            "response_sha256": response.get("response_sha256"),
            "response_bytes": response.get("response_bytes"),
        }
        created.append(emit(run_id=run_id, trust_tier=1, source="host.proxy.mitmproxy", evidence_kind="registry_request_response", details=details))
        if not response:
            created.append(emit(run_id=run_id, trust_tier=1,
                source="host.proxy.mitmproxy", evidence_kind="registry_response",
                details={"host": request.get("host"), "path": request.get("path")},
                evidence_status="gap", gap_reason="Proxy request event had no matching response event."))
        elif request.get("path", "").lower().endswith(".whl") and response.get("status") == 200 and not (response.get("artifact_filename") and response.get("artifact_sha256")):
            created.append(emit(run_id=run_id, trust_tier=1,
                source="host.proxy.mitmproxy", evidence_kind="artifact_identity",
                details={"host": request.get("host"), "path": request.get("path")},
                evidence_status="gap", gap_reason="Successful wheel response lacked filename or SHA-256."))

    # Tier 1: fixture server access logs and external-sentinel accepted TCP connections.
    for event in fixture_rows:
        created.append(emit(run_id=run_id, trust_tier=1,
            source="fixture.nginx_access_log", evidence_kind="fixture_access_log",
            details={key: event.get(key) for key in ("timestamp", "host", "request_method", "request_uri", "status", "body_bytes_sent", "filename")}))
    for event in sentinel_events:
        created.append(emit(run_id=run_id, trust_tier=1,
            source="fixture.external_egress_sentinel", evidence_kind="sentinel_connection",
            details=event))
    if not requests:
        created.append(emit(run_id=run_id, trust_tier=1, source="host.proxy.mitmproxy",
            evidence_kind="registry_request_response", details={"scenario_id": scenario}, evidence_status="gap",
            gap_reason="No fixture registry traffic observed; expected for local-file installation, otherwise investigate."))
    if not sentinel_events:
        created.append(emit(run_id=run_id, trust_tier=1, source="fixture.external_egress_sentinel",
            evidence_kind="sentinel_connection", details={}, evidence_status="gap",
            gap_reason="Sentinel log missing or empty; controlled IPv4/IPv6 proxy controls were not independently recorded."))

    # Tier 2: untrusted container filesystem data copied out only after task completion.
    gaps: list[str] = []
    for name in TIER2_FILES:
        source_path = tier2_dir / name if tier2_dir else None
        if source_path is None or not source_path.is_file():
            gaps.append(name)
            created.append(emit(run_id=run_id, trust_tier=2,
                source="docker.cp.sandbox_task", evidence_kind=name, details={"path": name},
                evidence_status="gap", gap_reason="Task file was not available from the sandbox after completion."))
            continue
        raw = source_path.read_bytes()
        try:
            value: Any = json.loads(raw) if name.endswith(".json") else raw.decode("utf-8", "replace")
        except json.JSONDecodeError:
            value = raw.decode("utf-8", "replace")
        created.append(emit(run_id=run_id, trust_tier=2,
            source="docker.cp.sandbox_task", evidence_kind=name,
            details={"path": name, "content": value, "sha256": sha256_bytes(raw), "byte_length": len(raw)}))
        if name == "install-summary.json":
            for attempt in normalize_install_attempts(value, run_id):
                created.append(emit(run_id=run_id, trust_tier=2, event_id=attempt["event_id"],
                    source="docker.cp.sandbox_task", evidence_kind="install_attempt",
                    details=attempt))
                if attempt["cache_hit_observed"]:
                    created.append(emit(run_id=run_id, trust_tier=2, event_id=attempt["event_id"],
                        source="docker.cp.sandbox_task", evidence_kind="cached_artifact_provenance",
                        details={"event_id": attempt["event_id"]}, evidence_status="gap",
                        gap_reason="Cached artifact reuse has no per-attempt registry transfer to attribute; prior cache provenance is not independently established."))
        if name == "lockfiles.json" and value == []:
            created.append(emit(run_id=run_id, trust_tier=2,
                source="docker.cp.sandbox_task", evidence_kind="lockfile_contents", details={"files": []},
                evidence_status="gap", gap_reason="No lockfile was present in the scenario input."))

    proxy_keys = sorted((e.get("host"), e.get("method"), e.get("path"), response.get("status")) for e, response in request_response_pairs)
    fixture_keys = sorted((e.get("host"), e.get("request_method"), e.get("request_uri"), e.get("status")) for e in fixture_rows)
    # Fixture health checks have IP Host headers and are excluded by suffix filtering.
    comparison_applicable = scenario != "X2"
    matched = proxy_keys == fixture_keys if comparison_applicable else None
    if comparison_applicable and requests and not matched:
        created.append(emit(run_id=run_id, trust_tier=1,
            source="fixture.nginx_access_log", evidence_kind="proxy_fixture_log_comparison",
            details={"proxy_request_keys": proxy_keys, "fixture_request_keys": fixture_keys},
            evidence_status="gap", gap_reason="Proxy and fixture access logs did not match method/path/status fields."))
    artifact_rows = [e for e in responses if e.get("status") == 200 and str(e.get("artifact_filename", "")).endswith(".whl")]
    artifact_accuracy = []
    fixture_aliases = {
        "clean-index.fixture.test": "clean",
        "alternate-index.fixture.test": "alternate",
        "typo-index.fixture.test": "typo",
    }
    for event in artifact_rows:
        alias = fixture_aliases.get(str(event.get("host")))
        artifact_path = run_dir / "fixtures" / str(alias) / "packages" / str(event.get("artifact_filename")) if alias else None
        expected_hash = hashlib.sha256(artifact_path.read_bytes()).hexdigest() if artifact_path and artifact_path.is_file() else None
        artifact_accuracy.append({
            "filename": event.get("artifact_filename"),
            "proxy_sha256": event.get("artifact_sha256"),
            "fixture_sha256": expected_hash,
            "matches_fixture": bool(expected_hash) and expected_hash == event.get("artifact_sha256"),
        })
    accuracy = {
        "proxy_request_count": len(requests),
        "fixture_access_count": len(fixture_rows),
        "request_fields_match": matched,
        "registry_comparison_applicable": comparison_applicable,
        "proxy_request_keys": proxy_keys,
        "fixture_request_keys": fixture_keys,
        "wheel_artifact_count": len(artifact_rows),
        "wheel_artifact_fields_complete": all(bool(row.get("artifact_filename")) and bool(re.fullmatch(r"[0-9a-f]{64}", str(row.get("artifact_sha256", "")))) for row in artifact_rows),
        "wheel_artifact_accuracy": artifact_accuracy,
        "wheel_hashes_match_fixture_files": (bool(artifact_rows) and all(row["matches_fixture"] for row in artifact_accuracy)) if scenario != "X2" else None,
        "tier2_files_captured": [name for name in TIER2_FILES if tier2_dir and (tier2_dir / name).is_file()],
        "tier2_gaps": gaps,
        "sentinel_connections": len(sentinel_events),
    }
    local_origin_accuracy = None
    inventory_path = tier2_dir / "installed-packages.json" if tier2_dir else None
    if scenario == "X2" and inventory_path and inventory_path.is_file():
        try:
            inventory_rows = json.loads(inventory_path.read_text(encoding="utf-8"))
            local_row = next((row for row in inventory_rows if row.get("name") == "trace-canary"), None)
            direct_hash = (((local_row or {}).get("origin_metadata") or {}).get("archive_info") or {}).get("hashes", {}).get("sha256")
            local_wheel = run_dir / "fixtures" / "clean" / "packages" / "trace_canary-1.0.0-py3-none-any.whl"
            fixture_hash = hashlib.sha256(local_wheel.read_bytes()).hexdigest() if local_wheel.is_file() else None
            local_origin_accuracy = {"direct_url_sha256": direct_hash, "fixture_sha256": fixture_hash, "matches_fixture": bool(direct_hash) and direct_hash == fixture_hash}
        except (OSError, json.JSONDecodeError):
            local_origin_accuracy = {"matches_fixture": False}
    accuracy["local_file_origin_accuracy"] = local_origin_accuracy
    expected_tier2 = ["pip-verbose.log", "installed-packages.json", "requirements.txt", "lockfiles.json", "install-environment.json", "pip-config-debug.txt", "install-summary.json"]
    completeness = len(set(expected_tier2) & set(accuracy["tier2_files_captured"])) / len(expected_tier2)
    validation = {
        "run_id": run_id,
        "scenario_id": scenario,
        "generated_at": utc_now(),
        "record_store_start_sequence": sequence_start + 1,
        "record_store_end_sequence": sequence_start + len(created),
        "completeness": {"captured_required_tier2_fraction": completeness, "captured_required_tier2_count": len(set(expected_tier2) & set(accuracy["tier2_files_captured"])), "required_tier2_count": len(expected_tier2), "missing_files_have_gap_records": True, "lockfile_absence_has_gap_record": any(row["evidence_kind"] == "lockfile_contents" and row["evidence_status"] == "gap" for row in created)},
        "field_accuracy": accuracy,
        "proxy_vs_fixture_access_log_match": matched,
    }
    (run_dir / "collector-validation.json").write_text(json.dumps(validation, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    write_run_anchor(store_path, run_dir, run_id)
    return validation


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--scenario", required=True)
    parser.add_argument("--proxy-log", type=Path, required=True)
    parser.add_argument("--fixture-log", type=Path, required=True)
    parser.add_argument("--sentinel-log", type=Path, required=True)
    parser.add_argument("--tier2-dir", type=Path)
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--store", type=Path, default=STORE)
    args = parser.parse_args()
    if args.run_dir.name != args.run_id:
        parser.error("--run-dir basename must exactly match --run-id; refusing to misattribute evidence")
    report = collect_run(run_id=args.run_id, scenario=args.scenario, proxy_log=args.proxy_log,
        fixture_log=args.fixture_log, sentinel_log=args.sentinel_log, tier2_dir=args.tier2_dir,
        run_dir=args.run_dir, store_path=args.store)
    report["chain"] = verify_store(args.store)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["chain"]["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
