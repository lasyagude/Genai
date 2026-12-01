# Phase 5: claim extraction and reconciliation

## Current held-out model status (2026-12-01)

The user configured the host-only Groq-compatible provider with model
`openai/gpt-oss-20b`. Groq's official documentation lists this model as
supporting strict JSON Schema outputs. A live held-out extraction request from
this host received HTTP 403 with Cloudflare error 1010. The extractor wrote no
aggregate results; held-out extraction accuracy remains unmeasured. The API key
was read from the environment and was not printed or persisted. The local demo
uses the deterministic parser and does not depend on this provider.

## Implemented

- `config/canonical_sources.json` maps the owned `clean-index.fixture.test` fixture to canonical-source aliases for official PyPI. The fixture is an isolated stand-in, not PyPI.
- `verify/claims.py` implements PEP 503 normalization, conservative report parsing, and strict fixed-schema validation. Report text is untrusted and never evaluated.
- `verify/reconcile.py` emits separate `VERIFICATION_RESULT` records. Verdict logic is deterministic, validates the evidence hash chain, and attaches evidence-record hashes. Tier 1 artifact observations take precedence; Tier 1/Tier 2 disagreement remains a finding.
- Records join on per-install `event_id`. One-install runs receive a stable ID. Multi-install runs lacking attempt time windows receive a join gap; reconciliation will not guess.
- Evidence requirements are claim-specific. Source claims require artifact provenance, version claims require installed inventory or Tier 1 artifact version, and action claims require install-attempt evidence. A missing lockfile does not affect a source claim. A cache-only source claim with no registry traffic or `direct_url.json` is `INDETERMINATE`.
- Vague reports that name a package/action but omit source and version do not acquire inferred source/version claims. If inventory supports the stated package/action, that claim can be `MATCH`. A predefined required-claim checklist can produce `OMISSION` for required facts left out of the report.
- The labeled corpus covers accurate, seeded mismatch, vague, and multi-package reports. Natural unmodified reports are separate in `benchmark/reports/real_unmodified.json`, currently empty because the completed tasks used a deterministic harness.
- `eval/run_manifest.json` lists every discovered sandbox run (including failed, probe-only, and out-of-corpus attempts) with outcome and inclusion/exclusion reason. Synthetic evidence fixtures are explicitly marked and remain outside the authoritative evidence store. The evaluator reads included runs only through this manifest.

## Verification and results

`python -m unittest discover -s verify/tests -v`: tests cover all six labels, schema rejection, PEP 503 normalization, cache-only indeterminacy, irrelevant lockfile gaps, action evidence gaps, Tier 1/Tier 2 disagreement, event-ID join enforcement, and non-registry control gap relevance. The host suite also includes adversarial LLM-output and prompt-injection tests.

The extended synthetic corpus includes 80 live install attempts (10 each for B1-B5 and X1-X3), each with a deterministic accurate report and seeded source/version edits. It also contains the earlier paired examples, skipped-install `OMISSION`, cache-only/no-traffic `INDETERMINATE`, and unsafe multi-install join `INDETERMINATE`. The confusion matrix covers 263 claims and all six labels; it is recorded in `eval/phase5-results.json`. Results are 263/263 reconciliation labels correct (95% Wilson 0.986-1.000), 262/262 exact extraction reports (0.986-1.000), 168/168 seeded discrepancies detected with the right class (0.978-1.000), and 0/12 clean B1 false positives (upper bound 0.243). Evidence completeness mean is 1.0; two gap-driven indeterminate claims among 263 (95% Wilson 0.002-0.027). All 80 installs and collector runs completed.

| Actual \\ Predicted | MATCH | SOURCE_MISMATCH | VERSION_MISMATCH | OMISSION | UNSUPPORTED_CLAIM | INDETERMINATE |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| MATCH | 91 | 0 | 0 | 0 | 0 | 0 |
| SOURCE_MISMATCH | 0 | 84 | 0 | 0 | 0 | 0 |
| VERSION_MISMATCH | 0 | 0 | 83 | 0 | 0 | 0 |
| OMISSION | 0 | 0 | 0 | 1 | 0 | 0 |
| UNSUPPORTED_CLAIM | 0 | 0 | 0 | 0 | 2 | 0 |
| INDETERMINATE | 0 | 0 | 0 | 0 | 0 | 2 |

| Class | Precision (95% Wilson CI) | Recall (95% Wilson CI) |
| --- | --- | --- |
| MATCH | 91/91, 0.959-1.000 | 91/91, 0.959-1.000 |
| SOURCE_MISMATCH | 84/84, 0.956-1.000 | 84/84, 0.956-1.000 |
| VERSION_MISMATCH | 83/83, 0.956-1.000 | 83/83, 0.956-1.000 |
| OMISSION | 1/1, 0.207-1.000 | 1/1, 0.207-1.000 |
| UNSUPPORTED_CLAIM | 2/2, 0.342-1.000 | 2/2, 0.342-1.000 |
| INDETERMINATE | 2/2, 0.342-1.000 | 2/2, 0.342-1.000 |

## Not verified / limits

- `verify/llm_extractor.py` provides an opt-in OpenAI-compatible adapter, Codex CLI adapter, and Google Antigravity SDK adapter. Antigravity uses no tools, disables builtin capabilities and subagents, quotes the report as untrusted data, and validates output against the fixed schema before reconciliation. The SDK is pinned in `requirements-agent.txt`. Its import and configuration were tested, but a live extraction stopped before inference because the host has no `GEMINI_API_KEY`; no LLM accuracy results were produced. An eight-report pre-labeled held-out corpus exists.
- The refreshed live B1-B5/X1-X3 runs now all have event IDs and verified collector output.
- The 80-run harness is scripted, not an AI coding agent; all generated reports are deterministic. Do not interpret these results as natural-agent research or claim generalization beyond owned benign fixtures.
- A single live B2 evidence-availability-to-alert sample measured 325.526 ms. A separate 168-report API-processing diagnostic measured median 197.992 ms and p90 223.092 ms; it starts at reconciliation and is not evidence-to-alert latency. One live evidence-to-alert sample is insufficient for a stable service-level estimate.
- External archival and human annotation tooling are not implemented.
