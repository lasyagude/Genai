"""Keep host model credentials out of Docker subprocesses and persisted output."""

from __future__ import annotations

import os
from typing import Any

SECRET_ENV_NAMES = ("GEMINI_API_KEY", "AGENT_TRACE_LLM_API_KEY", "GROQ_API_KEY")


def docker_client_environment(source: dict[str, str] | None = None) -> dict[str, str]:
    """Copy Docker CLI environment without model/provider credentials."""
    values = dict(os.environ if source is None else source)
    for name in SECRET_ENV_NAMES:
        values.pop(name, None)
    return values


def redact_text(value: str) -> str:
    """Remove configured provider secrets from a string before it is persisted."""
    for name in SECRET_ENV_NAMES:
        secret = os.environ.get(name)
        if secret:
            value = value.replace(secret, "[REDACTED]")
    return value


def redact_value(value: Any) -> Any:
    """Recursively sanitize strings in host records and telemetry payloads."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact_value(item) for item in value]
    if isinstance(value, tuple):
        return [redact_value(item) for item in value]
    if isinstance(value, dict):
        return {key: redact_value(item) for key, item in value.items()}
    return value
