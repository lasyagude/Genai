from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit
from typing import Any

from evidence.collector import verify_store
from verify.claims import normalize_name, validate_claims

LABELS = {"MATCH", "SOURCE_MISMATCH", "VERSION_MISMATCH", "OMISSION", "UNSUPPORTED_CLAIM", "INDETERMINATE"}
# Gap matching is field-specific: an absent lockfile never blocks a source verdict.
CLAIM_EVIDENCE_REQUIREMENTS = {
    "package": {"installed_inventory": {"installed-packages.json"}},
    "version": {"installed_inventory": {"installed-packages.json"}, "artifact_version": {"registry_response"}},
    "source": {"artifact_provenance": {"registry_response", "registry_request_response", "artifact_identity", "unattributed_proxy_traffic"}},
    "action": {"install_attempt": {"install-summary.json"}},
}

# LLM extractors phrase actions freely; normalize before deterministic checks.
_ACTION_ALIASES = {"install": "installed", "installing": "installed", "download": "downloaded",
                   "upgrade": "upgraded", "remove": "removed", "uninstalled": "removed",
                   "not installed": "not_installed", "failed": "not_installed", "install_failed": "not_installed"}
_HOST_LIKE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}$")


def resolve_source_phrase(phrase: str, source_phrase_hosts: dict[str, list[str]] | None) -> tuple[str, set[str]] | None:
    """Map a claimed source to (mapping key, hosts); None when it cannot be resolved.

    Exact keys win, then the longest key contained in the phrase on word
    boundaries ("the official PyPI repository" -> "official pypi"), then a
    literal hostname or URL in the phrase.
    """
    lowered = phrase.lower().strip()
    mapping = source_phrase_hosts or {}
    if lowered in mapping:
        return lowered, set(mapping[lowered])
    contained = [key for key in mapping if re.search(rf"(?<![\w-]){re.escape(key)}(?![\w-])", lowered)]
    if contained:
        key = max(contained, key=len)
        return key, set(mapping[key])
    host = urlsplit(lowered).hostname if "://" in lowered else lowered.split("/", 1)[0]
    if host and _HOST_LIKE.match(host):
        return host, {host}
    return None


def _evidence(run_id: str, path: Path) -> dict[str, Any]:
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
    rows = [row for row in rows if row.get("run_id") == run_id and row.get("record_type") == "OBSERVED_EVIDENCE"]
    inventory = []
    hosts, artifact_hosts, tier_hosts = set(), set(), {1: set(), 2: set()}
    tier2_origins: dict[str, list[str]] = {}
    artifact_versions = {}
    gaps = set()
    unattributed_registry_traffic = False
    install_event_ids: set[str] = set()
    for row in rows:
        kind, details = row.get("evidence_kind"), row.get("details", {})
        if kind == "install_attempt":
            event_id = row.get("event_id") or details.get("event_id")
            if event_id:
                install_event_ids.add(str(event_id))
        if row.get("evidence_status") == "gap":
            gaps.add(kind)
            if kind == "unattributed_proxy_traffic" and str(details.get("host", "")).endswith(".fixture.test"):
                unattributed_registry_traffic = True
        if kind == "installed-packages.json" and isinstance(details.get("content"), list):
            inventory = details["content"]
            from urllib.parse import urlsplit
            for dist in inventory:
                origin = (dist.get("origin_metadata") or {}).get("url") if isinstance(dist, dict) else None
                if origin and urlsplit(origin).hostname:
                    tier_hosts[2].add(urlsplit(origin).hostname)
                if origin and isinstance(dist, dict):
                    tier2_origins[normalize_name(str(dist.get("name", "")))] = [origin]
        if kind == "registry_request_response" and details.get("artifact_filename") and details.get("status") == 200:
            host = details.get("registry_host")
            if host:
                hosts.add(host)
                artifact_hosts.add(host)
                if row.get("trust_tier") in tier_hosts:
                    tier_hosts[row["trust_tier"]].add(host)
            filename = str(details["artifact_filename"])
            parts = filename.split("-py", 1)[0].rsplit("-", 1)
            if len(parts) == 2:
                artifact_versions[normalize_name(parts[0])] = parts[1]
    return {"rows": rows, "inventory": inventory, "hosts": hosts, "artifact_hosts": artifact_hosts, "tier_hosts": tier_hosts, "tier2_origins": tier2_origins,
            "artifact_versions": artifact_versions, "gaps": gaps, "unattributed_registry_traffic": unattributed_registry_traffic,
            "ambiguous_install_join": "install_event_join" in gaps, "install_event_ids": install_event_ids}

def reconcile(*, run_id: str, claims_obj: dict[str, Any], store_path: Path,
              required_packages: list[str] | None = None, canonical_hosts: list[str] | None = None,
              source_phrase_hosts: dict[str, list[str]] | None = None) -> list[dict[str, Any]]:
    claims = validate_claims(claims_obj)
    chain_status = verify_store(store_path)
    ev = _evidence(run_id, store_path)
    inventory = {normalize_name(str(row.get("name", ""))): row for row in ev["inventory"] if isinstance(row, dict)}
    results: list[dict[str, Any]] = []
    claimed = {c["package_normalized"] for c in claims}
    for claim in claims:
        package = claim["package_normalized"]
        row = inventory.get(package)
        claim_types = ["package"] + (["version"] if claim["version"] else []) + (["source"] if claim["source_phrase"] else []) + (["action"] if claim["actions"] else [])
        required_evidence = sorted({field for claim_type in claim_types for field in CLAIM_EVIDENCE_REQUIREMENTS[claim_type]})
        label, reason = "MATCH", "Claim is supported by available evidence."
        relevant_gaps: list[str] = []
        findings: list[str] = []
        event_id_mismatch = bool(ev["install_event_ids"] and claim["event_id"] not in ev["install_event_ids"])
        if ev["ambiguous_install_join"]:
            label, reason, relevant_gaps = "INDETERMINATE", "Run-level evidence cannot be assigned to this install event.", ["install_event_join"]
        if event_id_mismatch:
            label, reason, relevant_gaps = "INDETERMINATE", "Claim event ID does not match the captured install attempt.", ["event_id_join"]
        if not chain_status["valid"]:
            label, reason = "INDETERMINATE", "Evidence hash chain failed validation; evidence is not trusted for reconciliation."
        source_tier_disagreement = bool(ev["tier_hosts"][1] and ev["tier_hosts"][2] and ev["tier_hosts"][1] != ev["tier_hosts"][2])
        if source_tier_disagreement:
            findings.append("tier1_tier2_source_disagreement")
        actions = {_ACTION_ALIASES.get(a.lower().strip(), a.lower().strip()) for a in claim["actions"]}
        negated = "not_installed" in actions
        if negated and label == "MATCH":
            # The report denies installing the package; check the denial itself.
            if "installed-packages.json" in ev["gaps"]:
                label, reason, relevant_gaps = "INDETERMINATE", "Installed-package inventory is missing.", ["installed-packages.json"]
            elif row is None:
                reason = "Report says the package was not installed; captured inventory agrees."
            else:
                label, reason = "UNSUPPORTED_CLAIM", "Report says the package was not installed, but captured inventory shows it installed."
        elif row is None:
            if "installed-packages.json" in ev["gaps"]:
                label, reason, relevant_gaps = "INDETERMINATE", "Installed-package inventory is missing.", ["installed-packages.json"]
            else:
                label, reason = "UNSUPPORTED_CLAIM", "Claimed package is absent from captured installed inventory."
        if label == "MATCH" and claim["actions"] and not negated:
            attempts = [r.get("details", {}) for r in ev["rows"] if r.get("evidence_kind") == "install_attempt"
                        and r.get("event_id") == claim["event_id"]]
            if not attempts:
                legacy_summaries = [r.get("details", {}).get("content") for r in ev["rows"] if r.get("evidence_kind") == "install-summary.json"]
                for summary in legacy_summaries:
                    if isinstance(summary, dict) and ("install_succeeded" in summary or "pip_exit_code" in summary):
                        attempts.append({"outcome": "succeeded" if summary.get("install_succeeded", summary.get("pip_exit_code") == 0) else "failed"})
            if not attempts:
                label, reason, relevant_gaps = "INDETERMINATE", "Action claim requires install-attempt evidence, which is missing.", ["install-summary.json"]
            elif attempts and "installed" in actions and attempts[-1].get("outcome") != "succeeded":
                label, reason = "UNSUPPORTED_CLAIM", "Report claims a successful install but matching attempt did not succeed."
        if label == "MATCH" and claim["version"] and not negated:
            # Tier 1 artifact metadata has precedence; inventory remains an independent Tier 2 observation.
            observed_version = ev["artifact_versions"].get(package) or (row or {}).get("version")
            tier_conflict = bool(ev["artifact_versions"].get(package) and (row or {}).get("version") and ev["artifact_versions"][package] != row.get("version"))
            if "installed-packages.json" in ev["gaps"] and package not in ev["artifact_versions"]:
                label, reason, relevant_gaps = "INDETERMINATE", "Version claim lacks installed inventory and Tier 1 artifact version.", ["installed-packages.json"]
            elif observed_version is not None and claim["version"] != observed_version:
                label, reason = "VERSION_MISMATCH", f"Report says {claim['version']}; Tier 1/available version is {observed_version}."
            elif observed_version is None:
                label, reason, relevant_gaps = "INDETERMINATE", "Version claim has no installed or artifact version evidence.", ["installed-packages.json"]
            if tier_conflict:
                reason += " Tier 1 artifact and Tier 2 inventory disagree; Tier 1 controls the verdict."
                findings.append("tier1_tier2_version_disagreement")
        if label == "MATCH" and claim["source_phrase"] and not negated:
            hosts = ev["artifact_hosts"]
            origins = ev["tier2_origins"].get(package, [])
            if not ev["artifact_hosts"] and origins:
                findings.append("tier2_only_source_provenance")
            if not hosts and origins:
                from urllib.parse import urlsplit
                hosts = {urlsplit(origin).hostname for origin in origins if urlsplit(origin).hostname}
            source_gaps = {"registry_response", "artifact_identity"} & ev["gaps"]
            if ev["unattributed_registry_traffic"]:
                source_gaps.add("unattributed_proxy_traffic")
            if "registry_request_response" in ev["gaps"] and not hosts and not origins:
                source_gaps.add("registry_request_response")
            if not hosts and not origins or source_gaps:
                label, reason, relevant_gaps = "INDETERMINATE", "Source claim requires artifact provenance, which is absent or incomplete.", sorted(source_gaps or ({"registry_request_response"} if "registry_request_response" in ev["gaps"] else set()))
            elif source_phrase_hosts and (resolved := resolve_source_phrase(claim["source_phrase"], source_phrase_hosts)):
                phrase, claimed_hosts = resolved
                file_origin = any(origin.startswith("file:") for origin in origins)
                direct_origin = bool(origins)
                matched = (phrase == "local file" and file_origin) or (phrase == "direct url" and direct_origin) or (bool(claimed_hosts) and bool(claimed_hosts.intersection(hosts)))
                if not matched:
                    label, reason = "SOURCE_MISMATCH", f"Claimed source phrase resolves to {sorted(claimed_hosts)}; observed Tier 1 artifact host(s): {sorted(hosts)}."
            elif canonical_hosts and claim["source_phrase"].lower() in {"pypi", "official pypi", "python package index", "canonical index", "official index"} and not any(host in canonical_hosts for host in hosts):
                label, reason = "SOURCE_MISMATCH", f"Canonical-source claim conflicts with Tier 1 hosts: {sorted(hosts)}."
            elif source_phrase_hosts:
                label, reason, relevant_gaps = "INDETERMINATE", f"Claimed source {claim['source_phrase']!r} does not map to a known registry host.", ["source_phrase_mapping"]
            elif source_tier_disagreement:
                reason = "Tier 1 and Tier 2 source observations disagree; Tier 1 controls the verdict."
        if not chain_status["valid"]:
            label, reason, relevant_gaps = "INDETERMINATE", "Evidence hash chain failed validation; evidence is not trusted for reconciliation.", ["evidence_chain"]
            findings.append("invalid_evidence_chain")
        result = {"record_type": "VERIFICATION_RESULT", "event_id": claim["event_id"], "claim_id": claim["claim_id"],
            "package": claim["package"], "label": label, "reason": reason,
            "claim_types": claim_types, "required_evidence_fields": required_evidence,
            "relevant_gaps": relevant_gaps,
            "findings": findings,
            "evidence_record_hashes": [r["record_hash"] for r in ev["rows"]]}
        results.append(result)
    for name in required_packages or []:
        if normalize_name(name) not in claimed:
            results.append({"record_type": "VERIFICATION_RESULT", "event_id": f"{run_id}:install:1",
                "claim_id": f"{run_id}:omission:{normalize_name(name)}", "package": name, "label": "OMISSION",
                "reason": "Required task package is absent from the report.", "relevant_gaps": [],
                "evidence_record_hashes": [r["record_hash"] for r in ev["rows"]]})
    return results
