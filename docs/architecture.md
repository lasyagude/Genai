# Agent Trace architecture and trust boundaries

## Status

Phase 3's root/non-root acceptance suite was rerun live on Docker Desktop.
Phase 4 collection, Phase 5 deterministic reconciliation, Phase 6 mock
enrichment, and Phase 7's loopback API/dashboard have been smoke-tested. A
host-side deterministic shell-agent harness was exercised live across 10
repetitions of B1-B5 and X1-X3. The pinned Google Antigravity SDK adapter is
implemented and import/configuration tested; live model runs require a
host-only `GEMINI_API_KEY`, which is not configured in this workspace. Phase
reports distinguish these checks from research validation.

## Authoritative data path

```text
Untrusted coding agent
        |
        v
Docker sandbox -- internal network; only exit is allow-listing proxy
        |                         |
        | opaque telemetry        | host observations and post-run copy
        v                         v
Host-side relay       Independent evidence collector
        |                         |
        +------------+------------+
                     v
       Agent Trace append-only evidence store
                     |
          deterministic reconciliation and alerts
                     |
          Agent Trace API and dashboard
                     |
          optional audit mirror adapter
```

The agent and sandbox receive no store credentials, AgentLens credentials, or
network path to either service. A trusted host-side receiver assigns source
identity from configured transport identity. It ignores caller-supplied source
and `agentId` fields. The relay forwards agent telemetry without interpreting
its contents.

## Record model

Keep record families separate:

- `AGENT_REPORTED`: raw claim text as received by the host.
- `OBSERVED_EVIDENCE`: what the external collector observed or copied.
- `VERIFICATION_RESULT`: deterministic reconciliation output.

Phase 4 implements `OBSERVED_EVIDENCE` records in `evidence/store.jsonl`.
Each has `trust_tier`, collector-assigned `source`, a UTC timestamp ending in
`Z`, run ID, and evidence status. Tier 1 means host-observed proxy,
fixture-server, or sentinel data. Tier 2 means sandbox files extracted after
the task with `docker cp`; Tier 2 content is agent-modifiable and is never
authoritative on its own. Missing inputs create explicit gap records.

The JSONL store links each row to the previous row with SHA-256. At run end,
the collector writes `evidence-chain-anchor.json` with a tagged snapshot of the
current store head and that run's last record. The tag detects local anchor
edits, but is not externally signed; a host administrator able to rewrite both
files can recompute them. Store and anchor are tamper-evident, not tamper-proof.
The anchor's `tag` is SHA-256 over canonical JSON of the anchor fields before
the tag itself is added. It is an unkeyed integrity checksum, not a digital
signature or an identity assertion; it is useful when compared with a trusted
copy of the anchor.

Agent text is untrusted. The conservative baseline, Codex adapter, and opt-in
Antigravity extractor produce fixed-schema claims which are validated before
use. The Antigravity extractor exposes no tools or subagents. The Antigravity
agent loop disables built-in tools and exposes only a custom shell callable
backed by structured `docker exec`; reconciliation and alerting remain
deterministic code.
Evidence requirements are claim-specific; missing irrelevant lockfile evidence
does not block a source verdict. Missing required evidence yields
`INDETERMINATE`.

## AgentLens decision

The live Phase 2 spike found that custom event ingestion, queries, filtering,
and hash-chain validation worked. A payload-specific alert rule was rejected
with HTTP 400; the pinned SDK exposed no public generic custom-event sender;
and the server did not bind caller-supplied `agentId` to an API key. Interactive
dashboard rendering was not verified.

AgentLens is not the primary store, identity authority, alert service, or
dashboard. Its use is deferred. If an audit-mirror adapter is justified, pin
and provenance-check `agentlensai`, isolate SDK/API details in the adapter, use
timestamps ending in `Z`, assign trusted identity before mirroring, and keep
mirror errors outside the verdict path.

## Phase 3 network acceptance

The agent is attached only to an internal sandbox network. Controlled package
registries use a separate internal network and serve HTTPS. The allow-listing
proxy is the only service attached to both internal networks and the egress
bridge. Proxy variables are conveniences, not enforcement. Pip trusts the
per-run mitmproxy CA via `PIP_CERT`; install tasks do not use `--trusted-host`.

The probe suite covers IPv4/IPv6 proxy controls, direct HTTP, `--trusted-host`
without proxy, direct UDP DNS, direct IPv6 TCP, and root/non-root repeats. The
latest recorded live acceptance on 2026-11-30 passed on Docker Desktop 4.100.1,
Engine 29.9.3, Compose 5.7.1: two repetitions per identity, all probes passed,
and outcomes reproduced. The sentinel was empty for blocked probes and logged
only the two proxy controls. Details are in
[`sandbox/README.md`](../sandbox/README.md).

## Phase 4 evidence collection

`evidence/collector.py` runs on the host after the task. Tier 1 includes
mitmproxy request/response events, fixture access logs, and sentinel events.
Tier 2 is copied from the still-running disposable container with `docker cp`:
pip verbose output, installed-package inventory and origin metadata,
requirements, lockfile state, install-time pip/proxy environment, and pip
configuration. Registry requests/statuses are compared with fixture server
logs, and wheel hashes with host fixture files. Previous live capture details
are in [`phase4-report.md`](phase4-report.md).

When a run has one install, collector observations share its stable install
event ID. Multiple installs without attempt time windows receive an explicit
join gap. Proxy HTTP requests without a pip-identifying User-Agent receive an
attribution gap. These fixes and edge cases are unit tested. The full
four-run/root-nonroot acceptance suite was rerun after these collector changes.
The evidence store remains limited to Python/pip fixture runs; it does
not capture npm, process-level events, or arbitrary network drops.

## Phases 5-7

Phase 5 provides a canonical-source map, PEP 503 normalization, fixed-schema
claim extraction, and deterministic reconciliation. Phase 6 provides OSV,
OpenSSF Scorecard, local DataDog manifest, and typosquatting adapters; O5 is
evaluated separately with harmless mock data. Phase 7 provides a loopback-only
API, deterministic alerts, minimal dashboard, run manifest, and benchmark
metrics. The host controller runs outside Docker and uses `docker exec` for its
shell tool. Compose gives the sandbox only the internal network; model API
credentials are not passed into the container. The final report is captured by
the host relay as `AGENT_REPORTED`. Its report template is deterministic, so
the 80-run matrix is a system smoke check, not natural-agent research.

The API uses the conservative deterministic extractor by default. Setting
`AGENT_TRACE_CLAIM_EXTRACTOR=openai-compatible` opts the host service into the
fixed-schema LLM extractor using the configured host provider. Synthetic demo
reports always use the deterministic path and carry `demo_only: true`; that
flag is metadata only and never changes reconciliation. Model extraction is
upstream of the deterministic verdict path. Provider failures are recorded as
separate extraction-failure entries and do not create a verdict.
Reports: [`phase5-report.md`](phase5-report.md),
[`phase6-report.md`](phase6-report.md), and [`phase7-report.md`](phase7-report.md).

The local Phase 7 service has no authentication token and must remain on
loopback. Antigravity SDK support is pinned in `requirements-agent.txt`; its
live invocation failed before inference because this host has no
`GEMINI_API_KEY`. The harness checks for that key before starting and never
forwards it to Docker. Natural Antigravity reports go to
`benchmark/reports/unlabeled/` and remain excluded until human gold labels are
added. The labeled synthetic corpus remains separate from natural reports. An
isolated Edge screenshot confirmed the dashboard with a populated
`SOURCE_MISMATCH` result and deterministic alert; see
[`phase7-report.md`](phase7-report.md). Clicking Refresh manually remains
unverified.
