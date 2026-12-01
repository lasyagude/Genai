"""Evaluate the opt-in extractor against labels frozen before any model call."""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

from eval.metrics import wilson
from verify.claims import normalize_name
from verify.llm_extractor import (ExtractorConfigurationError, ExtractorRequestError, extract_claims_antigravity,
                                  extract_claims_codex_cli, extract_claims_llm)

ROOT = Path(__file__).resolve().parents[1]


def canonical_claims(rows):
    return {(normalize_name(row["package"]), row.get("version"),
             (row.get("source_phrase") or "").lower(), tuple(sorted(row.get("actions", [])))) for row in rows}


def main() -> int:
    source = ROOT / "benchmark" / "reports" / "extractor_heldout.json"
    corpus = json.loads(source.read_text(encoding="utf-8"))
    if not corpus.get("corpus_provenance", "").startswith("Human-labeled"):
        raise SystemExit("held-out corpus must have pre-extraction label provenance")
    provider = os.environ.get("AGENT_TRACE_LLM_PROVIDER", "openai-compatible")
    if provider == "antigravity-sdk":
        extractor = extract_claims_antigravity
        model = os.environ.get("AGENT_TRACE_ANTIGRAVITY_MODEL")
    elif provider == "codex-cli":
        extractor = extract_claims_codex_cli
        model = os.environ.get("AGENT_TRACE_LLM_MODEL")
    elif provider == "openai-compatible":
        if not os.environ.get("AGENT_TRACE_LLM_API_KEY") or not os.environ.get("AGENT_TRACE_LLM_MODEL"):
            print("NOT RUN: configure a provider and model; no model call was made.")
            return 2
        extractor = extract_claims_llm
        model = os.environ["AGENT_TRACE_LLM_MODEL"]
    else:
        raise SystemExit("AGENT_TRACE_LLM_PROVIDER must be antigravity-sdk, codex-cli, or openai-compatible")
    if provider == "antigravity-sdk":
        if not os.environ.get("GEMINI_API_KEY"):
            print("NOT RUN: set GEMINI_API_KEY on the host; no Antigravity session or model call was made.")
            return 2
        try:
            from google.antigravity.models import DEFAULT_MODEL
        except ImportError:
            print("NOT RUN: install requirements-agent.txt before Antigravity extraction; no model call was made.")
            return 2
        model = model or DEFAULT_MODEL
    if provider == "codex-cli" and shutil.which("codex") is None:
        print("NOT RUN: Codex CLI is not installed; no model call was made.")
        return 2
    canonical = json.loads((ROOT / "config" / "canonical_sources.json").read_text(encoding="utf-8"))
    rows = []
    tp = predicted_total = gold_total = exact = 0
    for index, item in enumerate(corpus["reports"], 1):
        event_id = f"heldout:{item['report_id']}:install:1"
        try:
            if provider in {"codex-cli", "antigravity-sdk"}:
                result = extractor(item["text"], event_id, canonical["source_phrases"], model=model)
            else:
                result = extractor(item["text"], event_id, canonical["source_phrases"])
        except Exception as exc:
            detail = str(exc) if isinstance(exc, ExtractorRequestError) else type(exc).__name__
            print(f"NOT COMPLETED: held-out report {item['report_id']} failed before inference completed ({detail}); no aggregate metrics were written.")
            return 2
        predicted = canonical_claims(result["claims"])
        expected = canonical_claims(item["gold_claims"])
        tp += len(predicted & expected)
        predicted_total += len(predicted)
        gold_total += len(expected)
        exact += predicted == expected
        rows.append({"report_id": item["report_id"], "exact": predicted == expected,
                     "predicted_claim_count": len(predicted), "gold_claim_count": len(expected)})
    output = {"corpus": str(source.relative_to(ROOT)), "corpus_provenance": corpus["corpus_provenance"],
        "provider": provider, "model": model or "Codex CLI configured default; exact model not captured",
        "temperature": 0 if provider == "openai-compatible" else None,
        "temperature_setting": ("0" if provider == "openai-compatible" else
            "Antigravity SDK default; temperature not explicitly configured" if provider == "antigravity-sdk" else
            "Codex CLI default; temperature not directly configurable here"),
        "exact_report_accuracy": wilson(exact, len(rows)), "claim_precision_micro": wilson(tp, predicted_total),
        "claim_recall_micro": wilson(tp, gold_total), "reports": rows}
    target = ROOT / "eval" / "llm-extractor-results.json"
    target.write_text(json.dumps(output, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({key: output[key] for key in ("provider", "model", "exact_report_accuracy", "claim_precision_micro", "claim_recall_micro")}, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ExtractorConfigurationError as exc:
        print(f"NOT RUN: {exc}")
        raise SystemExit(2)
