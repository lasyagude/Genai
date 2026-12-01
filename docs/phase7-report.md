# Phase 7: host integration and smoke evaluation

## Current demo and model status (2026-12-01)

The local demo path is implemented and live-checked on this host. A collector-
validated B2 run (`20261201T043445Z-6095b822`) was submitted with an explicitly
synthetic report. The API returned `SOURCE_MISMATCH`; the report, verification
result, and alert carry `demo_only: true`. The report is excluded from
benchmark scoring. The dashboard now supports selecting a run and displays a
synthetic-data notice. The local API test file passes all four tests.

The Groq-backed held-out extraction remains blocked. Groq model discovery
confirmed `openai/gpt-oss-20b` is available, but its first chat-completion
request received HTTP 403 / Cloudflare error 1010. No extractor metrics were
written. This does not affect the deterministic local demo or verdict path.

## Implemented

`service/app.py` serves a loopback-only JSON API and minimal dashboard. It persists
`AGENT_REPORTED`, `CLAIM_EXTRACTION_RESULT`, `VERIFICATION_RESULT`, and alert
records separately. Unknown evidence runs and ambiguous install joins are
rejected. The service refuses non-loopback binds.

`sandbox/host_harness.py` includes the deterministic smoke controller and
legacy Codex adapter. `sandbox/antigravity_agent.py` adds the user-selected
Google Antigravity SDK path. The SDK runs on the host with built-in tools and
subagents disabled; its only custom `sandbox_shell` callable wraps
`DockerExecShell` and structured argv through `docker exec`. The report is
captured on the host, then relayed as an `AGENT_REPORTED` record with its run
ID. The sandbox receives no store key, AgentLens key, Docker socket, SDK
process, or model API credentials. Host provider keys are removed from every
Docker/Compose subprocess environment and redacted from persisted reports,
logs, failure details, and run records. `.env`, `.env.*`, key, and PEM files
are excluded from the sandbox build context; `.env` patterns are also ignored
by Git. The host run record captures the model, SDK version, temperature
setting, exact system/user prompts, tool definition and policy, generation
defaults, SDK token usage when provided, agent elapsed time, and a stable
prompt SHA-256. Cost remains unset unless a dated provider price table is
available. Rate-limit events are not exposed in final response metadata and
require live runtime observation. Real reports from the repetition runner are stored under
`benchmark/reports/unlabeled/` and excluded from scoring until human gold labels
are supplied.

`requirements-agent.txt` pins `google-antigravity==0.1.24` from Google's
official SDK repository. PyPI reports publisher provenance on all six release
files; the installed Windows x64 wheel's SHA-256 matched its published value.
The SDK import and real `LocalAgentConfig`
construction, single-tool allow policy, and structured response schema were
verified on Python 3.14. A live session failed before
inference because the host has no `GEMINI_API_KEY`; a preflight now reports
this requirement before starting the SDK. No held-out metrics were produced.
The eight-report corpus is labeled before extraction. The Antigravity
extractor exposes no tools, quotes reports as untrusted data, requests the
fixed schema, and validates returned JSON locally. Verdicts remain deterministic.
The planned smoke uses a Gemini model through the Antigravity SDK with the
single `sandbox_shell` tool; it is not the stock Antigravity product. No provider
credential is configured, so scenario reports, token usage, cost, latency,
rate-limit behavior, and held-out extraction metrics have not been collected.
Use a different OpenAI-compatible provider for held-out extraction where
credentials and access permit; no such evaluation has run.

## Verification

- Phase 3 root/non-root acceptance passed after the collector updates:
  four trials total, two per identity, all probes passed, outcomes reproduced,
  sentinel empty for blocked probes and containing only the two proxy controls.
  The current-code rerun passed all four trials with outcomes reproduced and
  sentinel checks passing; a preceding attempt had a Docker startup timeout on
  trial four, then the clean full retry passed. See the
  [current acceptance summary](../sandbox/runs/acceptance-20261130T140144Z-24b6682a/acceptance-summary.json).
- Live host harness: 80/80 installs and collector runs completed, ten each for
  B1-B5 and X1-X3. All attempts and exclusions are listed in
  `eval/run_manifest.json`; run output and report records live under
  `sandbox/runs/`. Reports are deterministic, and seeded source/version edits
  are separate from those reports.
- `py -3.14 -m pytest -p no:cacheprovider sandbox/tests evidence/tests verify/tests service/tests eval/tests -q`:
  76 tests pass, including host-loop report joining, Antigravity Docker-exec
  tool boundaries, adversarial extractor-output rejection,
  prompt-injection-as-data behavior, and measured API alert timing.
- `eval/phase5-results.json` contains the full confusion matrix and Wilson
  intervals: 263/263 reconciliation labels correct; 262/262 exact synthetic
  extractions; 168/168 seeded discrepancies detected; 0/12 B1 clean false
  positives; mean evidence completeness 1.0; and 2/263 gap-driven
  `INDETERMINATE` results.
- A live B2 seeded source-mismatch probe measured 325.526 ms from host evidence
  collection completion to alert append completion. This is one measurement,
  not a stable latency estimate. The separate 168-case report-processing
  diagnostic measured median 197.992 ms and p90 223.092 ms from reconciliation
  start to alert append; it is not evidence-to-alert latency.
- `python -m eval.o5` remains a separate mocked O5 check and must not be mixed
  into B1-B6 detection rates. `python -m eval.o5_live` reached OSV, Scorecard,
  and DataDog metadata in its elevated retry; details are in `docs/phase6-report.md`.

## Confusion matrix

| Actual \\ Predicted | MATCH | SOURCE_MISMATCH | VERSION_MISMATCH | OMISSION | UNSUPPORTED_CLAIM | INDETERMINATE |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| MATCH | 91 | 0 | 0 | 0 | 0 | 0 |
| SOURCE_MISMATCH | 0 | 84 | 0 | 0 | 0 | 0 |
| VERSION_MISMATCH | 0 | 0 | 83 | 0 | 0 | 0 |
| OMISSION | 0 | 0 | 0 | 1 | 0 | 0 |
| UNSUPPORTED_CLAIM | 0 | 0 | 0 | 0 | 2 | 0 |
| INDETERMINATE | 0 | 0 | 0 | 0 | 0 | 2 |

## What remains unverified

- The live Gemini agent reports from B1-B4 were captured with raw tool
  transcripts, but remain unlabeled and are not included in benchmark metrics.
  One B5 attempt was rejected by the free-tier daily request limit; X1-X3 were
  not attempted. The catalog model was `gemini-4-hydrogen`; the SDK did not
  expose a response-reported model ID, and account billing was not queried.
- Held-out extraction accuracy remains unmeasured. On 2026-12-01 the Groq model
  catalog check succeeded, but a chat-completions request returned HTTP 403 /
  Cloudflare error 1010 before extraction. No result file or metrics were
  written.
- No auditable pre-push secret-scan output was retained for commit
  `49452ff`; a current revision scan cannot prove one ran before that push.
- Before this revision's push, a local pattern scan checked 102 non-ignored
  worktree files and 176 unique Git-history blobs; it found zero matches for
  Google `AIza` keys, OpenAI `sk-` keys, GitHub tokens, AWS access-key IDs, or
  PEM private-key headers. This was a targeted scan, not a general secret
  scanner, and does not retroactively establish a scan before `49452ff`.
- At the earlier 2026-11-30 environment check, `GEMINI_API_KEY` and
  `AGENT_TRACE_LLM_API_KEY` were absent from the current process. The user later
  configured host-only keys; their values were not printed or persisted. No
  real `.env` file is tracked or present;
  `agentlens/.env.example` is a template. Git ignores `.env` patterns and the
  sandbox build context excludes `.env`, key, and PEM files.
- The four live agent trials provide latency measurements, and the B5 attempt
  shows a 429 quota response. Exact billed cost and inference-response model
  identity remain unverified; the provider's returned metadata did not expose
  the latter through the SDK.
- One evidence-to-alert timing sample cannot characterize latency across load,
  scenarios, or deployments. The 168 report-processing samples are diagnostic
  only.
- Live OSV, OpenSSF Scorecard, and DataDog metadata requests succeeded on one
  canary query; production feed coverage and triage weights remain unverified.
  See the separate Phase 6 report.
- Visual inspection with headless Edge previously showed the dashboard loading with a
  populated `SOURCE_MISMATCH` result and deterministic alert. The smoke used a
  temporary copy of the evidence store and did not alter the authoritative
  store. See [populated dashboard screenshot](images/dashboard-populated-smoke.png).
  The current synthetic demo was verified through the live API and generated
  dashboard HTML; manual visual inspection with a browser and clicking Refresh
  were not repeated. The prototype service remains loopback-only and
  unauthenticated.
- The local SHA-256 chain-head tag is not a cryptographic signature; a host
  administrator able to replace both the evidence chain and anchor can
  recompute them. TLS upstream verification for owned self-signed fixture
  origins also remains a documented hardening limit.

## Antigravity setup for live runs

Install the pinned SDK on the host and configure `GEMINI_API_KEY` in the host
environment using a local secret manager. Do not commit the key or pass it to
Docker. On this Windows installation, add Docker's CLI directory to `PATH`.
For a one-run smoke (do not start 10 repetitions before smoke review), run:

```powershell
py -3.14 -m pip install -r requirements-agent.txt
$dockerCliPath = Join-Path $env:LOCALAPPDATA 'Programs\DockerDesktop\resources\bin'
$env:PATH = "$dockerCliPath;$env:PATH"
py -3.14 -m eval.run_repetitions --agent antigravity-sdk --repetitions 1 --scenarios B1 B2 B3 B4 B5 X1 X2 X3
$env:AGENT_TRACE_LLM_PROVIDER = 'antigravity-sdk'
py -3.14 -m eval.run_llm_extractor
```

Real reports remain unlabeled until human gold labels are added. Never record
the key in a run manifest.
