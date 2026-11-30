# Phase 6: threat-intelligence enrichment

## Implemented

`verify/threat_intel.py` provides isolated adapters for OSV package/version queries, OpenSSF Scorecard repository results, a local DataDog PyPI manifest, and a transparent name-similarity typosquatting signal. It returns a capped deterministic triage score plus individual signals and feed-coverage flags. The score is not a probability and does not modify the reconciliation label. The service attaches the enrichment object to verdict records.

O5 is evaluated separately from B1–B6 using synthetic mock-feed cases in `eval/o5_fixture.json`; no malicious package archives are downloaded, opened, built, or executed. Three cases pass the expected mock-score thresholds. The DataDog project documents that its manifest is a metadata list and that sample archives contain actively malicious software; this implementation only supports reading the manifest and never handles those archives. [DataDog dataset README](https://github.com/DataDog/malicious-software-packages-dataset/blob/main/README.md?plain=1)

The OSV adapter follows the documented PyPI package/version query shape. [OSV query API](https://google.github.io/osv.dev/quickstart/) The Scorecard adapter uses the published results endpoint for repositories with a published score. [OpenSSF Scorecard API](https://api.scorecard.dev/)

## Verification and limits

`python -m unittest discover -s verify/tests -v` passes tests for mocked OSV request shape, local manifest semantics, Scorecard path validation, typosquatting signal behavior, and score capping. `python -m eval.o5` reports 3/3 synthetic expectations met (95% Wilson interval 0.438–1.000).

No live OSV, Scorecard, or DataDog result was used in the B1-B6 benchmark. The live metadata smoke check below is a separate one-package canary and does not evaluate feed coverage or risk weights. Fixture packages do not map to public threat feeds, so O5's benchmark result remains the separate mocked evaluation. Dataset age, false positives, Scorecard repository mapping, feed outages/cache policy, and production weights remain unverified. A malicious-package listing is risk context, not evidence that an agent report is inaccurate.

## Live metadata smoke check (2026-11-30)

Added `python -m eval.o5_live`, a separate optional check that queries OSV for
`requests==2.32.0`, OpenSSF Scorecard for `github.com/psf/requests`, and reads
only DataDog's raw PyPI JSON manifest. It does not contact package indexes or
download, build, or install any package artifact. The first attempt from the
restricted workspace failed with `URLError`; retrying the same metadata-only
script outside that boundary reached all three feeds:
OSV returned four advisories for the requested package/version, Scorecard
returned score 7.8 across 14 checks, and the 1,834-entry DataDog manifest did
not list the target package. The current adapters produced a deterministic
triage score of 63 (60 OSV points plus 3 Scorecard points). This verifies live
request/response parsing for one known package/repository, not the correctness
of production risk weights, advisory applicability, or feed completeness.
`eval/o5-live-results.json` records the result. It remains outside B1-B6.
