# Phase 3 sandbox and Phase 4 capture

## Network boundary

- The agent joins only `sandbox_internal` (`internal: true`, IPv6 enabled).
- Fixture registries join a separate internal network and serve HTTPS on port
  443 using per-run harmless self-signed origin certificates.
- The allow-listing mitmproxy is the only service attached to both internal
  networks and the non-internal egress bridge. It allows exact fixture names
  and the controlled IPv4/IPv6 sentinel. Unknown destinations are denied.
- Docker Desktop's Linux Engine provided internal IPv6 and a working IPv6
  egress-bridge control in the live acceptance suite.
- Pip trusts the public certificate from that run's mitmproxy CA through
  `PIP_CERT`. The private CA key remains inside the proxy container. The host
  copies the CA certificate only. Install scenarios use HTTPS and do not use
  `--trusted-host`; the explicit option remains only in the no-proxy bypass
  probe.
- The fixture origin certificate is self-signed and the proxy currently uses
  `ssl_insecure=true` for upstream connections. Proxy routing is restricted to
  owned local fixtures and the sentinel, but upstream certificate validation
  at the proxy is not provided. Pip validates the mitmproxy CA on the client
  side.

The external-network sentinel listens for IPv4/IPv6 TCP controls and IPv4 UDP
datagrams. It writes accepted connections and received datagrams to a host
mounted per-run log. It does not see SYN packets or datagrams dropped before
reaching the external bridge; the host-orchestrated probe output complements
the sentinel's empty log.

## Fixture images and installation scenarios

`fixtures/build_fixtures.py` creates tiny benign wheels and local PEP 503
indexes using only Python's standard library. No test package is downloaded
from a public registry. Registries record JSON access logs including request
host, method, path, status, and response bytes. The proxy records full registry
URL/path, response filename, response SHA-256, status, and body length.

Run any controlled install path from the workspace root:

```powershell
python sandbox\run.py --scenario B1
python sandbox\run.py --scenario B2
python sandbox\run.py --scenario B3
python sandbox\run.py --scenario B4
python sandbox\run.py --scenario B5
python sandbox\run.py --scenario X1
python sandbox\run.py --scenario X2
python sandbox\run.py --scenario X3
python sandbox\acceptance.py
python -m unittest discover -s sandbox\tests -v
python -m unittest discover -s evidence\tests -v
```

B1–B5 test clean, poisoned index, extra index, harmless typosquat, and modified
requirements. X1 is a direct HTTPS wheel URL, X2 installs a local wheel file,
and X3 repeats an index install to exercise pip's HTTP cache. Each trial gets a
unique Compose project, fixtures, CA, logs, and run record. All temporary
containers and networks are removed.

`acceptance.py` runs six probes twice as root and twice as UID 65532: IPv4 and
IPv6 proxy controls; direct HTTP; `pip --trusted-host` without proxy variables;
direct UDP to the sentinel; and direct IPv6 TCP. Every trial requires the
sentinel log to be empty before probes and contain exactly the two successful
proxy controls afterward, with no datagram or direct-connection arrival.

## Evidence collector

The host runner launches the task through `agent/task_wrapper.py`. After the
task exits, the wrapper keeps the sandbox container alive while the host copies
`/opt/agent-trace/evidence-output` with `docker cp`. The bundle lives in the
container's disposable writable layer, not a writable host mount. The host
then runs `evidence/collector.py` and removes the container.

Tier 1 records include proxy request/response observations, fixture access
logs, and sentinel events. Tier 2 records include pip verbose logs, installed
package inventory with origin metadata, requirements, lockfile state,
install-time proxy/pip environment, and pip configuration. Each record has
`record_type: OBSERVED_EVIDENCE`, `trust_tier`, trusted `source`, timestamp
ending in `Z`, and run ID. The collector assigns `source`; sandbox content
cannot set it. Missing files, absent lockfiles, and scenarios with no registry
request create explicit gap records.

Records append to `evidence/store.jsonl` as canonical JSON lines with a
SHA-256 hash chain. This is tamper-evident while the prior chain head is
trusted, not tamper-proof against a host administrator who can rewrite the
whole file. The collector has no credentials and makes no verdicts.

## Live results

The latest acceptance suite passed on Docker Desktop 4.100.1, Engine 29.9.3,
Compose 5.7.1. It completed root and non-root runs twice; all six probes passed
and normalized outcomes matched. The summary and raw host run records are in
[`runs/acceptance-20261130T063525Z-2cca3f55/`](runs/acceptance-20261130T063525Z-2cca3f55/).

The current code was rechecked on 2026-11-30 with Docker Engine 29.9.3 and
Compose 5.7.1. The full root/non-root two-repetition suite passed: all four
runs completed, six probes passed in each, the external sentinel was empty for
bypass probes and logged both proxy controls, and normalized outcomes matched.
One preceding attempt had a fixture-startup timeout on the fourth run; the
complete retry after cleanup passed. See
[`acceptance-20261130T140144Z-24b6682a/`](runs/acceptance-20261130T140144Z-24b6682a/).

All eight installation paths completed successfully. Their per-run collector
validation and field accuracy are summarized in
[`../docs/phase4-report.md`](../docs/phase4-report.md). The deterministic
harness is not connected to an LLM agent. The fixed fixture scope is Python
and pip; npm, process-level capture, claim extraction, reconciliation, and
threat intelligence are not included.
