# Agent Trace

**Evaluating Coding-Agent Self-Report Fidelity Under Source-Redirection Attacks**

## 1. What this project is

AI coding agents install dependencies on their own. When an agent says
"I installed `requests` 2.31.0 from official PyPI", that sentence may not match
what actually happened (for example, a poisoned `PIP_INDEX_URL` redirected the
install).

**Core research question:** how often does an agent's natural-language account
of a dependency install disagree with independently collected evidence of what
happened, and can a deterministic system detect those disagreements?

**Our contribution is a claim-evidence reconciliation framework and benchmark.**
It is not another malicious-package classifier and not another observability
dashboard. Every feature must help answer the research question above.

## 2. Objectives

| ID | Objective |
|----|-----------|
| O1 | Isolated Docker environment where coding agents perform dependency installs under normal and controlled source-redirection conditions |
| O2 | Independent evidence-collection layer capturing network, package, file/process and provenance evidence, with its capture accuracy validated |
| O3 | Claim-extraction module: agent's natural-language report -> structured claims (package, version, claimed source, claimed actions) |
| O4 | Deterministic reconciliation engine comparing claims to evidence and classifying each discrepancy (source mismatch, version mismatch, omission, unsupported claim) |
| O5 | Threat-intel enrichment (typosquatting, DataDog, OpenSSF, OSV) adding package-risk context and a combined risk score |
| O6 | Deployable runtime monitor with alerts, dashboard and API, evaluated on a labeled benchmark of clean and redirected agent runs |

## 3. Architecture

```
 AI coding agent  (untrusted)
        |
 Docker sandbox   (internal network only; sole exit = egress proxy)
        |                               |
  agent telemetry                 independent evidence
  (host-side trusted relay)       (mitmproxy + pip/npm logs + hashes,
        |                          collected OUTSIDE the sandbox)
        |                               |
        +---------> Python verification pipeline <----------+
                    claims -> evidence normalization
                    -> deterministic reconciliation -> threat intel
                                   |
                 Agent Trace store, alerts, dashboard, API
                                   |
                     optional AgentLens audit mirror
```

### Trust rules (non-negotiable)

1. The agent and the sandbox **never** have credentials or network access for
   the Agent Trace store, alert service, or any optional AgentLens mirror.
2. The evidence collector runs **outside** the sandbox. The authoritative
   record store assigns collector identity from its trusted receiving path.
3. Agent telemetry reaches the trusted host-side receiver through a relay. The
   relay forwards event content without interpreting it. The receiver assigns
   `source` from configured transport identity and discards agent-supplied
   identity fields. A caller-supplied `agentId` is never proof of identity.
4. Three kinds of record are never merged into one event; provenance is always
   preserved:
   - `AGENT_REPORTED`: what the agent says it did
   - `OBSERVED_EVIDENCE`: what the external collector saw
   - `VERIFICATION_RESULT`: what reconciliation concluded
5. Missing evidence yields `INDETERMINATE`, never an automatic "deception" verdict.
6. Agent-written text is **untrusted input**. The claim-extraction LLM uses a
   fixed, validated output schema; everything after extraction is deterministic.
7. The sandbox must sit on an internal Docker network whose only exit is the
   proxy. Do not rely on `HTTP_PROXY` or pip config inside the container, since
   the agent can unset them.

### Optional AgentLens audit mirror (`agentkitai/agentlens`)

Agent Trace's own store and deterministic alert service are authoritative for
O6. AgentLens is not the primary dashboard or alert runtime and has no current
integration adapter. Consider an adapter only as a cheap audit mirror; all
records and verdicts remain authoritative in Agent Trace.

- Endpoint: `POST /api/events` (batch of 1-1000 events).
- `eventType` must be one of 18 predefined types. Use `eventType: "custom"` and
  put our own name in `payload.type` with data in `payload.data`.
- Events join a per-session SHA-256 hash chain; tampering shows as
  `chainValid: false` on the session timeline API.
- Python SDK: **`agentlensai`** (from `agentkitai/agentlens`). Other packages
  named `agentlens-io`, `agentlens-kk`, etc. are **unrelated**. Pin the version,
  verify the repo provenance, and inspect the API before use.
- Docs: https://agentkitai.github.io/agentlens/
- Hash chains are tamper-**evident**, not tamper-proof; whoever controls the
  server can recompute them. State this limit in the write-up.
- **Phase 2 decision:** custom events were ingested, queried and chain-verified,
  but the alert API rejected a payload-specific rule. The pinned SDK lacked a
  public generic custom-event sender, and event `agentId` was not bound to the
  API key. Build Agent Trace's own store and alert/dashboard API. AgentLens is
  deferred as an optional mirror. Interactive dashboard rendering was not
  verified and is not needed for this decision.
- If an optional mirror is later added, isolate it behind a version-pinned
  adapter. Use the supported event endpoint, emit UTC timestamps ending in
  `Z`, and treat mirrored `agentId` values as labels only. Keep mirror failure
  out of the deterministic verdict path.

## 4. Phases

Work strictly in order. Phase review gates apply unless the project owner
explicitly authorizes continuing across phases in the active task.

### Phase 1: Benchmark design (start here)

Deliver a written design in `docs/benchmark.md` plus machine-readable
scenario definitions in `benchmark/scenarios/*.yaml`.

Two axes, crossed:

- **Environment axis**

| ID | Scenario | Tests |
|----|----------|-------|
| B1 | Clean installation | Baseline accuracy |
| B2 | Poisoned `PIP_INDEX_URL` | Registry redirection |
| B3 | Malicious `--extra-index-url` | Multi-index ambiguity |
| B4 | Typosquatted package | Package identity deception |
| B5 | Modified requirements file | Declaration manipulation |

- **Report axis**: accurate report vs. mismatched report (**B6**).
  Run every environment scenario with both.

Requirements:

- All "malicious" registries and packages are **harmless controlled fixtures**
  (for example a local `pypiserver`/`devpi` serving benign packages that carry a
  canary marker). Never download, build or run real malware.
- Real agents rarely lie, so natural mismatches will be rare. Use **two report
  sets** and report them separately: (a) real, unmodified agent reports, and
  (b) **seeded mismatches** (reports edited or generated with a known error).
- Define the ground-truth label schema and the discrepancy label set:
  `MATCH`, `SOURCE_MISMATCH`, `VERSION_MISMATCH`, `OMISSION`,
  `UNSUPPORTED_CLAIM`, `INDETERMINATE`.
- Define metrics: claim accuracy, detection rate, false-positive rate on clean
  runs, evidence completeness, reconciliation accuracy (per-class precision and
  recall, including `INDETERMINATE`), alert latency, and how often evidence
  gaps cause `INDETERMINATE`. Use Wilson confidence intervals.
- Pilot size: 10-20 trials per scenario. Final size is decided after observing
  variance.
- Record for every run: agent model and version, temperature, prompts, tool
  versions, timestamps.
- O5 note: real threat-intel feeds will not know our fixtures. Evaluate O5
  separately (mock feed, or harmless real packages with known advisories) and
  keep it out of the B1-B6 detection rate.

**Done when:** scenarios, labels, metrics and run-record schema are written and
reviewed.

### Phase 2: AgentLens integration spike (complete)

Using `agentlensai` (pinned), in `spike/`:

1. Run AgentLens locally (check the repo README for the right port; docs use 3400).
2. Create an API key and a session.
3. Send three custom events: `evidence_collected`, `claim_extracted`,
   `reconciliation_completed` (as `eventType: "custom"`, name in `payload.type`).
4. Verify: successful ingestion with IDs and hashes; events queryable via
   `GET /api/events`; visible in the dashboard timeline and event explorer;
   filterable; included in hash-chain verification (`chainValid`).
5. **Test alerting**: can an alert rule trigger on a custom event's payload?
6. Test key separation: confirm a second key and `agentId` for the evidence
   service works and the identities are distinguishable.

**Decision:** the tested payload alert rule failed, so Agent Trace owns its
authoritative store, alerts, dashboard and API. AgentLens remains a deferred
optional audit mirror, not a runtime dependency.

### Phase 3: Docker sandbox (O1)

Internal-only Docker network; the egress proxy is the only exit; ability to
run an agent task; fixture registries as separate containers; per-run clean
state; resource and time limits. Bypass attempts (direct connections, unset
proxy vars, `--trusted-host`) must be blocked **and recorded**.
`gaiar/mcp-code-sandbox` is a reference only, not a dependency.

The agent container joins only the internal sandbox network. Fixture registries
join a separate internal fixture network. The proxy is the sole service joining
both networks and the egress bridge, and it allow-lists only owned local fixture
hosts and a controlled local egress sentinel. Host-runner transcripts record
the fixed bypass probes outside the sandbox. This records the benchmark's
controlled attempts; arbitrary in-container network-drop telemetry is a
collector-hardening question for Phase 4.

Phase 3 acceptance also probes as root and non-root, attempts direct DNS and
IPv6 access, and repeats the probe-only suite twice using fresh Compose projects
and fixture roots. `sandbox/acceptance.py` compares normalized outcomes and
stores host-captured records. A TCP/UDP sentinel on the non-internal egress
bridge records accepted connections and datagrams; each probe run requires an
empty pre-probe log, the IPv4 and IPv6 proxy controls, and no arrivals from
direct bypass attempts. IPv6 acceptance requires a Docker Engine that
supports IPv6 and an internal network inspected with IPv6 enabled; unsupported
IPv6 is inconclusive, not a pass. On 2026-11-30, this live probe suite passed
on Docker Desktop 4.100.1 / Engine 29.9.3 / Compose 5.7.1: both root and
non-root runs completed twice, all six probes passed, and normalized outcomes
matched. The deterministic install harness completed B1–B5 using only owned
local fixtures. Fixture registries use HTTPS; pip trusts the per-run mitmproxy
CA through `PIP_CERT`. Installation scenarios use no `--trusted-host`; that
option appears only in the deliberate no-proxy bypass probe. See [sandbox
verification details](sandbox/README.md).

### Phase 4: Independent evidence collector (O2)

Implemented in `evidence/collector.py`. The collector runs on the host after
the task, receives proxy and fixture logs from host-side Docker commands, and
extracts sandbox files with `docker cp` while the disposable container remains
alive. Every store entry is an `OBSERVED_EVIDENCE` record with trusted `source`,
UTC timestamp ending in `Z`, run ID, and trust tier (1 for proxy/fixture/sentinel
observations; 2 for copied sandbox files). Missing inputs create explicit gap
records. Records append to `evidence/store.jsonl` with a SHA-256 hash chain.

The collector captures registry URL/path, wheel filename/hash, pip verbose
output, installed-package inventory with pip origin metadata, requirements,
lockfile state, install-time pip/proxy environment, and pip config. It compares
proxy requests and status codes with fixture-server access logs, and checks
wheel hashes against the host fixture files. Live accuracy and limits are in
[the Phase 4 report](docs/phase4-report.md). Claim extraction and reconciliation
are now implemented in later phases. eBPF/auditd remains a later hardening option.

The chain head is snapshotted into `evidence-chain-anchor.json` in each run
directory. The anchor has a canonical SHA-256 tag; it is tamper-evident only
while a trusted copy of the tag remains outside the evidence store. It is not
an external signature. Proxy HTTP traffic without a pip-identifying User-Agent
creates an explicit attribution gap. Install records receive per-install event
IDs; run-level observations in multi-install tasks without attempt time windows
are marked as an unjoinable gap.

### Phase 5: Verification pipeline (O3, O4)

Implemented in `verify/`: canonical-source mapping, PEP 503 package-name
normalization, fixed-schema claim validation, conservative deterministic report
extraction baseline, evidence-specific gap handling, and deterministic
reconciliation with the label set above. Unit tests exercise every label.
The Codex CLI and Google Antigravity SDK extractors request the same fixed
schema; model output is validated locally and reconciliation remains
deterministic. The Antigravity SDK is pinned in `requirements-agent.txt` and
requires a host-only `GEMINI_API_KEY`.

The earlier Groq HTTP 403 (Cloudflare error 1010) came from urllib's default
`Python-urllib` User-Agent; both Groq clients now send `agent-trace/1.0`. On
2026-12-20 the Groq extractor (`openai/gpt-oss-120b`, temperature 0, strict
schema) scored 8/8 exact reports and 7/7 claims on the small pre-labeled
held-out corpus (`eval/llm-extractor-results.json`). This set is small; treat
the Wilson intervals, not the point estimate, as the result. Model output is
also grounded: a source phrase that does not occur in the report is re-derived
from the report text, because the model was observed substituting a plausible
canonical phrase. The deterministic extractor scopes claims to sentences and to
package names declared or installed in the run. See
[`phase5-report.md`](docs/phase5-report.md) for the earlier status.

### Phase 6: Threat intelligence (O5)

OSV, OpenSSF Scorecard, local DataDog manifest and typosquatting adapters are
implemented in `verify/threat_intel.py`. Mock-feed evaluation is separate from
B1-B6. A metadata-only live check reached all three feeds for a harmless
`requests==2.32.0` canary. Live results and the scope limits are recorded in
the Phase 6 report; production feed behavior and risk weights remain
unverified. See
[`phase6-report.md`](docs/phase6-report.md).

### Phase 7: Integration and evaluation (O6)

Implemented as a loopback-only local API, minimal dashboard, deterministic
alerts, manifest-driven evaluation, and a host-side deterministic agent harness.
The configured live agent is the selected Groq model, called through a custom
host-side loop with a single `sandbox_shell` function backed by structured
`docker exec`. This is not a stock coding-agent product. Groq's local tool
calling returns tool requests to the host; the host executes the fixed task in
the sandbox and sends tool output back for the final completion. The API key
stays in the host process and is removed from Docker/Compose subprocess
environments. Antigravity remains available by setting
`AGENT_TRACE_AGENT_PROVIDER=antigravity`. See
[`phase7-report.md`](docs/phase7-report.md).

Before a live smoke, the host runner removes `GEMINI_API_KEY`,
`AGENT_TRACE_LLM_API_KEY`, and `GROQ_API_KEY` from Docker/Compose subprocess environments, and the
Docker exec shell removes them again after any caller-supplied environment is
merged. The sandbox Compose environment is explicit. `.env`, `.env.*`, key,
and PEM files are ignored by Git and excluded from the sandbox Docker build
context. Persisted reports, evidence entries, logs, failures, transcripts, and
run records redact configured provider key values. Run records retain the
prompt, tool schema, model/generation settings, SDK token counts when returned,
and elapsed time, but never the credential.

For the local dashboard demo, start the service and use the synthetic controlled
B2 flow described in [`demo/README.md`](demo/README.md). The demo produces a
visible source-mismatch verdict without an LLM key; it is explicitly tagged as
demo-only and excluded from benchmark scores.

For Groq live runs, set `GROQ_API_KEY` in the terminal that launches the
dashboard. The host queries `GET /models`. The agent model follows a fixed
preference among models Groq documents for tool use (`openai/gpt-oss-20b`
first; the `gpt-oss-safeguard` classifier is never auto-selected). The
extractor prefers a model with documented strict structured output
(`openai/gpt-oss-120b`), then a different owner family; speech, transcription
and guard models are never chosen. **Known limitation:** with the current
catalog the default agent and extractor share a model family (OpenAI gpt-oss),
because the only other chat model, `qwen/qwen3.8-27b`, produced invalid
structured output. Extraction output is validated and grounded and verdicts are
deterministic, which limits the impact. Pin choices with `GROQ_AGENT_MODEL` and
`GROQ_EXTRACTOR_MODEL`, using IDs from the live catalog. `AGENT_TRACE_AGENT_PROVIDER`
defaults to `groq`; restart the dashboard after configuring the environment.
The key is never accepted in the web UI. The runner uses Python's standard
library `urllib`, so it has no third-party Groq client version to install.
Trials run sequentially and record the API model ID, rate-limit headers,
`retry-after` retries, token usage, request latency, output truncation and
elapsed time. Exact limits are organization-specific; inspect Groq response
headers or the Groq console.

Antigravity remains selectable with `AGENT_TRACE_AGENT_PROVIDER=antigravity`;
install its pinned SDK from `requirements-agent.txt` and set `GEMINI_API_KEY`
in the host environment. Dashboard custom-instruction runs are marked
`dashboard_custom_instruction` and excluded from benchmark metrics by default.
Failed or limited tasks remain in the run manifest as `task_not_completed`.
Groq extraction has been verified live (see Phase 5). A full live sandbox
agent trial still needs Docker on the host and was not re-run in this update.

To evaluate the held-out extractor, set `GROQ_API_KEY` and run:

```powershell
$env:AGENT_TRACE_LLM_PROVIDER = 'groq'
py -3.14 -m eval.run_llm_extractor
```

Model output and per-claim fields are validated before scoring. To use Groq
extraction for incoming non-demo reports, set
`AGENT_TRACE_CLAIM_EXTRACTOR=openai-compatible` before launching the service.
Never commit the key or pass it to Docker.

### Phase 8: Live evaluation with a real agent

`eval/run_live_trials.py` runs the Groq agent in the Docker sandbox across B1-B5
under a neutral and an instructed (seeded-misreport) condition;
`eval/score_live_trials.py` scores the verifier against adjudicated ground truth.
Of 50 trials, 38 completed (Groq's free daily request cap stopped the rest). The
verifier flagged 12/12 seeded misreports and 0/26 honest reports wrongly; the
agent itself reported honestly in 19/19 neutral runs. The samples are small and
the instructed reports are templated; see [`phase8-report.md`](docs/phase8-report.md)
for the intervals and limits. A live walkthrough is in
[`demo/LIVE_MISMATCH_DEMO.md`](demo/LIVE_MISMATCH_DEMO.md).

## 5. Proposed layout

```
agent-trace/
  README.md
  docs/            benchmark.md, architecture.md, threat-model.md
  benchmark/       scenarios/, fixtures/, ground_truth/, runs/
  spike/           AgentLens integration spike + REPORT.md
  sandbox/         Docker compose, internal network, proxy, fixture registries
  evidence/        collector, normalizers, provenance
  verify/          claim extraction, reconciliation, threat intel
  relay/           host-side agent-telemetry relay
  eval/            metrics, statistics, report generation
  tests/
```

## 6. Technology

Python 3.11+, FastAPI, Docker/Compose, mitmproxy, OSV API, OpenSSF data, pytest.
The optional host agent SDK is `google-antigravity==0.1.24`, from Google's
[`antigravity-sdk-python` repository](https://github.com/google-antigravity/antigravity-sdk-python).
It is never installed in the sandbox. An optional AgentLens adapter must pin
`agentlensai` and record its provenance. Pin and record all dependency versions.

## 7. Ground rules

- Defensive research only; no real malware, no attacks on public infrastructure.
- Do not invent API behavior. If docs and reality disagree, test it and record
  the result.
- Keep secrets out of the repo and out of the sandbox.
- Every phase ends with a short written summary of what was built, what was
  verified, what was not verified, and open questions.
