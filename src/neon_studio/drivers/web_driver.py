"""web_driver.py — Optional Web Gemini Ultra Playwright driver adapter (zero top-level playwright import)."""
from __future__ import annotations

import inspect
import time
from typing import Any, Awaitable, Callable

from neon_studio.drivers.base import (
    BackendUnavailableError,
    BaseGeminiDriver,
    DriverResult,
    _safe_find_spec,
)

PLAYWRIGHT_INSTALL_HINT = "Install optional web driver: pip install 'neon-studio[web]'"


def is_playwright_installed() -> bool:
    """Return True if optional playwright package is discoverable without importing it."""
    return _safe_find_spec("playwright")


class UltraWebDriver(BaseGeminiDriver):
    """Decoupled adapter wrapping an injected Playwright web_send_fn from worker.py."""

    name: str = "web"

    def __init__(
        self,
        web_send_fn: Callable[..., Awaitable[Any]] | None = None,
        *,
        require_playwright: bool = True,
        close_fn: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        self._web_send_fn = web_send_fn
        self.require_playwright = bool(require_playwright)
        self._close_fn = close_fn

    def health_check(self) -> dict[str, Any]:
        pw_ok = is_playwright_installed()
        bound = self._web_send_fn is not None
        return {
            "backend": self.name,
            "available": pw_ok and bound,
            "playwright_installed": pw_ok,
            "adapter_bound": bound,
            "setup_hint": "" if pw_ok else PLAYWRIGHT_INSTALL_HINT,
        }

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
        del history  # Web Gemini maintains conversation history on the browser chat URL.

        if self.require_playwright and not is_playwright_installed():
            raise BackendUnavailableError(PLAYWRIGHT_INSTALL_HINT)

        if self._web_send_fn is None:
            raise BackendUnavailableError(
                f"UltraWebDriver is not bound to a Playwright web_send_fn. {PLAYWRIGHT_INSTALL_HINT}"
            )

        t0 = time.perf_counter()
        sig = inspect.signature(self._web_send_fn)
        params = sig.parameters
        accepts_kwargs = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in params.values())
        if accepts_kwargs or "attachments" in params:
            raw = await self._web_send_fn(
                session,
                prompt,
                model,
                reasoning,
                web_tool,
                attachments=attachments,
            )
        else:
            raw = await self._web_send_fn(
                session,
                prompt,
                model,
                reasoning,
                web_tool,
            )
        latency_ms = (time.perf_counter() - t0) * 1000.0

        if isinstance(raw, DriverResult):
            if raw.latency_ms <= 0.0:
                raw.latency_ms = latency_ms
            return raw

        if isinstance(raw, dict):
            usage = raw.get("usage") if isinstance(raw.get("usage"), dict) else {}
            return DriverResult(
                response_text=str(raw.get("response_text") or ""),
                chat_url=str(raw.get("chat_url") or (session or {}).get("chat_url") or ""),
                end_signal=str(raw.get("end_signal") or "done"),
                backend="web",
                model_id=str(raw.get("model_id") or model),
                latency_ms=float(raw.get("latency_ms") or latency_ms),
                input_tokens=int(usage.get("input_tokens") or 0),
                output_tokens=int(usage.get("output_tokens") or 0),
                cached_tokens=int(usage.get("cached_tokens") or 0),
                thinking_tokens=int(usage.get("thinking_tokens") or 0),
                usage_source=str(usage.get("usage_source") or "estimated"),
                raw_usage=dict(usage.get("raw_usage") or {}),
            )

        return DriverResult(
            response_text=str(raw or ""),
            chat_url=str((session or {}).get("chat_url") or ""),
            end_signal="done",
            backend="web",
            model_id=str(model),
            latency_ms=latency_ms,
            usage_source="estimated",
        )

    async def close(self) -> None:
        if self._close_fn is not None:
            await self._close_fn()
