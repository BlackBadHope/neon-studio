"""Pluggable Gemini backend drivers for Neon Studio (Official API, Official CLI, Optional Web Ultra)."""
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
from neon_studio.drivers.web_driver import (
    PLAYWRIGHT_INSTALL_HINT,
    UltraWebDriver,
    is_playwright_installed,
)


def create_driver(backend: str = "auto", **kwargs: Any) -> BaseGeminiDriver:
    """Instantiate a Gemini backend driver by name ('auto', 'api', 'cli', or 'web')."""
    selected = resolve_backend(backend)
    if selected == "api":
        return OfficialGeminiApiDriver(**kwargs)
    if selected == "cli":
        return GeminiCliDriver(**kwargs)
    if selected == "web":
        return UltraWebDriver(**kwargs)
    raise ValueError(f"Unsupported backend: {selected!r}")


__all__ = [
    "BackendUnavailableError",
    "BaseGeminiDriver",
    "CLI_MODEL_ID_RE",
    "DEFAULT_API_BASE_URL",
    "DEFAULT_GEMINI_MODEL",
    "DriverResult",
    "GeminiCliDriver",
    "KNOWN_GEMINI_MODELS",
    "MAX_ATTACHMENT_BYTES",
    "OfficialGeminiApiDriver",
    "PLAYWRIGHT_INSTALL_HINT",
    "REASONING_THINKING_BUDGETS",
    "UltraWebDriver",
    "create_driver",
    "detect_available_backends",
    "is_playwright_installed",
    "parse_cli_output",
    "resolve_backend",
    "resolve_model_id",
    "validate_cli_model_id",
    "validate_model_id",
]
