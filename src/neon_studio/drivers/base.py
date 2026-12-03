"""base.py — Abstract driver interface, result schema, official Gemini model catalog, and backend auto-detection."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
import importlib.util
import os
import re
import shutil
from typing import Any, Mapping


class BackendUnavailableError(RuntimeError):
    """Raised when a requested Gemini backend is missing required credentials, binaries, or optional packages."""


DEFAULT_GEMINI_MODEL = "gemini-2.5-pro"

# Canonical catalog mapping official slugs to official public Gemini API model IDs.
KNOWN_GEMINI_MODELS: dict[str, str] = {
    "gemini-2.5-pro": "gemini-2.5-pro",
    "gemini-2.5-flash": "gemini-2.5-flash",
    "gemini-2.5-flash-lite": "gemini-2.5-flash-lite",
    "gemini-2.0-flash": "gemini-2.0-flash",
    "gemini-flash-latest": "gemini-flash-latest",
    "gemini-pro-latest": "gemini-pro-latest",
}

_FRIENDLY_MODEL_ALIASES: dict[str, str] = {
    "auto": DEFAULT_GEMINI_MODEL,
    "default": DEFAULT_GEMINI_MODEL,
    "2.5-pro": "gemini-2.5-pro",
    "2.5-flash": "gemini-2.5-flash",
    "2.5-flash-lite": "gemini-2.5-flash-lite",
    "2.0-flash": "gemini-2.0-flash",
    "flash": "gemini-2.5-flash",
    "flash-lite": "gemini-2.5-flash-lite",
    "flash-latest": "gemini-flash-latest",
    "pro": "gemini-2.5-pro",
    "pro-latest": "gemini-pro-latest",
}

# Strict model ID pattern: alphanumeric start (blocks leading '-' option injection) + safe chars, max 80.
VALID_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,79}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")

VALID_BACKENDS: frozenset[str] = frozenset({"auto", "api", "cli", "hitl"})
_BACKEND_ALIASES: dict[str, str] = {
    "auto": "auto",
    "api": "api",
    "gemini-api": "api",
    "rest": "api",
    "cli": "cli",
    "gemini-cli": "cli",
    "hitl": "hitl",
    "hitl-bridge": "hitl",
    "copy-paste": "hitl",
    "bridge": "hitl",
}


def validate_model_id(model_id: str) -> str:
    """Validate a resolved Gemini model identifier against injection and path traversal."""
    raw_input = str(model_id or "")
    if _CONTROL_CHARS_RE.search(raw_input):
        raise ValueError(f"Unsafe model identifier (control characters rejected): {raw_input!r}")
    cleaned = raw_input.strip()
    if not cleaned:
        raise ValueError("Gemini model identifier must not be empty.")
    if cleaned.startswith("-"):
        raise ValueError(f"Unsafe model identifier (leading dash rejected): {cleaned!r}")
    if ".." in cleaned or "//" in cleaned:
        raise ValueError(f"Unsafe model identifier (path sequence rejected): {cleaned!r}")
    if not VALID_MODEL_ID_RE.match(cleaned):
        raise ValueError(f"Invalid Gemini model identifier: {cleaned!r}")
    return cleaned


def resolve_model_id(name: str) -> str:
    """Resolve a friendly model name or slug to an official Gemini model ID with safe custom passthrough."""
    raw_input = str(name or "")
    if _CONTROL_CHARS_RE.search(raw_input):
        raise ValueError(f"Unsafe model identifier (control characters rejected): {raw_input!r}")
    raw = raw_input.strip()
    if not raw:
        return DEFAULT_GEMINI_MODEL

    # Strip optional Google API resource prefix ("models/gemini-2.5-pro").
    if raw.lower().startswith("models/"):
        raw = raw[7:].strip()
        if not raw:
            return DEFAULT_GEMINI_MODEL

    slug = re.sub(r"[\s_]+", "-", raw.lower())
    if slug in KNOWN_GEMINI_MODELS:
        return KNOWN_GEMINI_MODELS[slug]
    if slug in _FRIENDLY_MODEL_ALIASES:
        return _FRIENDLY_MODEL_ALIASES[slug]

    # Passthrough for custom or preview model IDs after strict validation.
    return validate_model_id(raw)


def _safe_find_spec(module_name: str) -> bool:
    """Check module availability via importlib.util.find_spec without importing it."""
    try:
        return importlib.util.find_spec(module_name) is not None
    except (ImportError, ModuleNotFoundError, ValueError, AttributeError):
        return False


def detect_available_backends(env: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Detect locally available ToS-compliant Gemini backends without exposing raw API keys."""
    effective_env: Mapping[str, str] = os.environ if env is None else env

    gemini_key_present = bool((effective_env.get("GEMINI_API_KEY") or "").strip())
    google_key_present = bool((effective_env.get("GOOGLE_API_KEY") or "").strip())
    has_api_key = gemini_key_present or google_key_present
    api_key_env = (
        "GEMINI_API_KEY"
        if gemini_key_present
        else ("GOOGLE_API_KEY" if google_key_present else "")
    )

    genai_sdk_installed = _safe_find_spec("google.genai")
    if env is not None and "PATH" in env:
        cli_binary = shutil.which("gemini", path=env["PATH"])
    else:
        cli_binary = shutil.which("gemini")

    if has_api_key:
        recommended = "api"
        setup_hint = ""
    elif cli_binary:
        recommended = "cli"
        setup_hint = ""
    else:
        recommended = "hitl"
        setup_hint = (
            "No unattended Gemini backend is configured yet (HITL Copy-Paste Bridge is ready now). "
            "For unattended runs, set GEMINI_API_KEY (Official Gemini API) or install @google/gemini-cli."
        )

    return {
        "api": {
            "available": has_api_key,
            "has_api_key": has_api_key,
            "api_key_env": api_key_env,
            "sdk_installed": genai_sdk_installed,
            "transport": "sdk" if genai_sdk_installed else "urllib_rest",
        },
        "cli": {
            "available": bool(cli_binary),
            "binary_path": cli_binary or "",
        },
        "hitl": {
            "available": True,
            "mode": "copy_paste_bridge",
        },
        "recommended": recommended,
        "setup_hint": setup_hint,
    }


def resolve_backend(requested: str = "auto", env: Mapping[str, str] | None = None) -> str:
    """Resolve the active Gemini backend ('api', 'cli', or 'hitl').

    In 'auto' mode:
      1. 'api' if GEMINI_API_KEY or GOOGLE_API_KEY is set
      2. 'cli' if the official 'gemini' CLI is on PATH
      3. 'hitl' (Human-in-the-Loop Copy-Paste Bridge — always available, zero browser automation)
    """
    norm = (requested or "auto").strip().lower()
    canonical = _BACKEND_ALIASES.get(norm)
    if canonical is None:
        raise ValueError(
            f"Unknown Gemini backend {requested!r}. Expected one of: auto, api, cli, hitl."
        )
    if canonical != "auto":
        return canonical

    detected = detect_available_backends(env=env)
    if detected["api"]["has_api_key"]:
        return "api"
    if detected["cli"]["available"]:
        return "cli"
    return "hitl"


@dataclass
class DriverResult:
    """Normalized turn result returned by any Neon Studio Gemini backend driver."""

    response_text: str
    chat_url: str = ""
    end_signal: str = "done"
    backend: str = "api"
    model_id: str = ""
    latency_ms: float = 0.0
    input_tokens: int = 0
    output_tokens: int = 0
    cached_tokens: int = 0
    thinking_tokens: int = 0
    usage_source: str = "estimated"
    raw_usage: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a dict compatible with worker.py and telemetry pipelines."""
        in_tok = max(0, int(self.input_tokens))
        out_tok = max(0, int(self.output_tokens))
        cached_tok = max(0, int(self.cached_tokens))
        think_tok = max(0, int(self.thinking_tokens))
        return {
            "response_text": str(self.response_text),
            "chat_url": str(self.chat_url),
            "end_signal": str(self.end_signal),
            "backend": str(self.backend),
            "model_id": str(self.model_id),
            "latency_ms": round(float(self.latency_ms), 2),
            "usage": {
                "input_tokens": in_tok,
                "output_tokens": out_tok,
                "cached_tokens": cached_tok,
                "thinking_tokens": think_tok,
                "total_tokens": in_tok + out_tok + think_tok,
                "usage_source": str(self.usage_source),
                "raw_usage": dict(self.raw_usage),
            },
        }


class BaseGeminiDriver(ABC):
    """Abstract base class for pluggable 100% ToS-compliant Gemini backend drivers."""

    name: str = "base"

    @abstractmethod
    async def send(
        self,
        session: dict[str, Any],
        prompt: str,
        *,
        model: str,
        reasoning: str = "high",
        web_tool: str = "",
        attachments: list[str] | None = None,
        history: list[dict[str, Any]] | None = None,
    ) -> DriverResult:
        """Send a prompt to Gemini and return a normalized DriverResult."""

    @abstractmethod
    def health_check(self) -> dict[str, Any]:
        """Return safe, non-secret backend readiness diagnostics."""

    async def close(self) -> None:
        """Release any held resources."""
        return None
