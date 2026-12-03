"""Pluggable 100% ToS-compliant Gemini backend drivers for Neon Studio (Official API, Official CLI, HITL Bridge)."""
from __future__ import annotations

from typing import Any

from neon_studio.drivers.api_driver import (
    DEFAULT_API_BASE_URL,
    MAX_ATTACHMENT_BYTES,
    OfficialGeminiApiDriver,
    REASONING_THINKING_BUDGETS,
)
from neon_studio.drivers.base import (
    BackendUnavailableError,
    BaseGeminiDriver,
    DEFAULT_GEMINI_MODEL,
    DriverResult,
    KNOWN_GEMINI_MODELS,
    VALID_BACKENDS,
    detect_available_backends,
    resolve_backend,
    resolve_model_id,
    validate_model_id,
)
from neon_studio.drivers.cli_driver import (
    CLI_MODEL_ID_RE,
    GeminiCliDriver,
    parse_cli_output,
    validate_cli_model_id,
)
from neon_studio.drivers.hitl_driver import (
    HitlPendingTurn,
    HitlWebBridgeDriver,
    build_hitl_prompt_package,
)


def create_driver(backend: str = "auto", **kwargs: Any) -> BaseGeminiDriver:
    """Instantiate a Gemini backend driver by name ('auto', 'api', 'cli', or 'hitl')."""
    selected = resolve_backend(backend)
    if selected == "api":
        return OfficialGeminiApiDriver(**kwargs)
    if selected == "cli":
        return GeminiCliDriver(**kwargs)
    if selected == "hitl":
        return HitlWebBridgeDriver(**kwargs)
    raise ValueError(f"Unsupported backend: {selected!r}")


__all__ = [
    "BackendUnavailableError",
    "BaseGeminiDriver",
    "CLI_MODEL_ID_RE",
    "DEFAULT_API_BASE_URL",
    "DEFAULT_GEMINI_MODEL",
    "DriverResult",
    "GeminiCliDriver",
    "HitlPendingTurn",
    "HitlWebBridgeDriver",
    "KNOWN_GEMINI_MODELS",
    "MAX_ATTACHMENT_BYTES",
    "OfficialGeminiApiDriver",
    "REASONING_THINKING_BUDGETS",
    "VALID_BACKENDS",
    "build_hitl_prompt_package",
    "create_driver",
    "detect_available_backends",
    "parse_cli_output",
    "resolve_backend",
    "resolve_model_id",
    "validate_cli_model_id",
    "validate_model_id",
]
