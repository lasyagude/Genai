# Local demo

This demo performs one fresh B2 install using the owned alternate fixture, then
submits a clearly marked synthetic report that claims the package came from
official PyPI. Agent Trace should show a `SOURCE_MISMATCH` result and alert.
The synthetic report is tagged `demo_only` in the report, result, and alert
records; it is not a natural agent report and is not included in benchmark
metrics. This demo does not require an LLM API key.

The review page shows the controlled scenario input, the report output, and
the deterministic verdict in separate panels. For live model runs, the input
panel shows the exact system/user prompts captured in that run's record.

## Start it on Windows

1. Start Docker Desktop and wait until its engine is ready.
2. In a PowerShell terminal at the repository root, start the local dashboard:

   ```powershell
   py -3.14 -m service.app
   ```

3. In a second terminal at the repository root, run the demo:

   ```powershell
   py -3.14 -m demo.prepare_demo
   ```

4. Open <http://127.0.0.1:8765>, click **Refresh**, and select the run ID
   printed by the demo command. The page labels synthetic demo results.

The dashboard binds only to loopback. The demo runner removes model API keys
from Docker and Compose subprocess environments; the sandbox receives no
provider key. The benchmark manifest records the controlled run as an
evidence-only attempt and excludes the synthetic demo report from scoring.

## Model-backed extraction

The held-out extractor is separate from the B2 demo. To run it, configure the
host-only `AGENT_TRACE_LLM_PROVIDER`, `AGENT_TRACE_LLM_API_KEY`,
`AGENT_TRACE_LLM_BASE_URL`, and `AGENT_TRACE_LLM_MODEL` variables, then run:

```powershell
py -3.14 -m eval.run_llm_extractor
```

To use that provider when the dashboard receives a real agent report, also set
`AGENT_TRACE_CLAIM_EXTRACTOR=openai-compatible` before starting the service.
The service records the extractor, provider, model, and temperature with its
claim-extraction record. Leave this setting unset for the deterministic local
demo. This host's current Groq request is receiving HTTP 403, so live
LLM-backed dashboard extraction is not verified yet.

Do not treat a completed synthetic dashboard demo as evidence of model-backed
claim extraction or natural-agent self-report fidelity.
