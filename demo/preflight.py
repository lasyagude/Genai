"""Check local prerequisites before opening the external presentation."""

from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path


def docker_command() -> str | None:
    command = shutil.which("docker")
    if command:
        return command
    local_app_data = os.environ.get("LOCALAPPDATA")
    if local_app_data:
        candidate = Path(local_app_data) / "Programs" / "DockerDesktop" / "resources" / "bin" / "docker.exe"
        if candidate.is_file():
            return str(candidate)
    return None


def check_docker() -> tuple[bool, str]:
    command = docker_command()
    if not command:
        return False, "Docker CLI not found. Install/start Docker Desktop and add its CLI to PATH."
    try:
        result = subprocess.run([command, "info", "--format", "{{.ServerVersion}}"],
            capture_output=True, text=True, timeout=6, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False, "Docker Desktop did not respond. Start it and wait until its engine is ready."
    if result.returncode or not result.stdout.strip():
        return False, "Docker Desktop is not ready. Start it and wait until its engine is ready."
    try:
        compose = subprocess.run([command, "compose", "version"], capture_output=True,
            text=True, timeout=6, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return False, "Docker Compose did not respond. Update or restart Docker Desktop."
    if compose.returncode:
        return False, "Docker Compose is unavailable. Update Docker Desktop before presenting."
    return True, f"Docker Engine {result.stdout.strip()} and Compose are ready."


def check_port() -> tuple[bool, str]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        try:
            probe.bind(("127.0.0.1", 8765))
        except OSError:
            return False, "Port 8765 is occupied. Close the old Agent Trace server, then rerun this check."
    return True, "Port 8765 is available for the dashboard."


def check_provider() -> tuple[bool, str]:
    provider = os.environ.get("AGENT_TRACE_AGENT_PROVIDER", "groq").strip().lower()
    if provider == "groq":
        if not os.environ.get("GROQ_API_KEY"):
            return False, "GROQ_API_KEY is not set in this terminal's environment."
        try:
            from sandbox.openai_compatible_agent import choose_models, list_models
            models = list_models()
            agent_model, extractor_model = choose_models(models)
        except Exception as exc:
            return False, f"Groq readiness check failed ({type(exc).__name__}); check network access, key, and model availability."
        return True, f"Groq API is reachable; agent {agent_model}, extractor {extractor_model}."
    if provider == "antigravity":
        if not os.environ.get("GEMINI_API_KEY"):
            return False, "GEMINI_API_KEY is not set in this terminal's environment."
        try:
            import google.antigravity.models  # noqa: F401
        except ImportError:
            return False, "Google Antigravity SDK is missing. Install requirements-agent.txt first."
        return True, "Gemini credentials and Google Antigravity SDK are present."
    return False, f"Unsupported provider '{provider}'. Select groq or antigravity."


def main() -> int:
    checks = [
        (sys.version_info >= (3, 14), f"Python {sys.version_info.major}.{sys.version_info.minor} "
            + ("is ready." if sys.version_info >= (3, 14) else "found; Python 3.14 or newer is required.")),
        check_docker(),
        check_port(),
        check_provider(),
    ]
    for passed, message in checks:
        print(f"[{'READY' if passed else 'BLOCKED'}] {message}")
    if not all(passed for passed, _ in checks):
        print("\nPresentation readiness check failed. Fix the blocked items and run this command again.")
        return 1
    print("\nAll checks passed. Start the dashboard with: py -3.14 -m service.app")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
