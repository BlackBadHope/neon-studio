"""api_driver.py — Official Gemini API driver (optional google-genai SDK + zero-dep HTTPS stdlib REST fallback)."""
from __future__ import annotations

import asyncio
import base64
import json
import mimetypes
import os
from pathlib import Path
import re
import time
from typing import Any
import urllib.error
import urllib.parse
import urllib.request

from neon_studio import __version__
from neon_studio.drivers.base import (
    BackendUnavailableError,
    BaseGeminiDriver,
    DEFAULT_GEMINI_MODEL,
    DriverResult,
    _safe_find_spec,
    resolve_model_id,
)
from neon_studio.protocol import truncate_text_or_json

DEFAULT_API_BASE_URL = "https://generativelanguage.googleapis.com"
MAX_ATTACHMENT_BYTES = 4 * 1024 * 1024  # 4 MB per attachment
_CACHED_CONTENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$")

REASONING_THINKING_BUDGETS: dict[str, int] = {
    "none": 0,
    "off": 0,
    "low": 1024,
    "medium": 8192,
    "high": 24576,
}

_TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".txt", ".md", ".markdown", ".rst", ".json", ".jsonl", ".csv", ".tsv",
        ".log", ".py", ".pyi", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
        ".html", ".htm", ".css", ".scss", ".yml", ".yaml", ".toml", ".ini",
        ".cfg", ".xml", ".svg", ".sql", ".go", ".rs", ".java", ".kt", ".c",
        ".cc", ".cpp", ".h", ".hpp", ".cs", ".rb", ".php", ".sh", ".bash",
        ".zsh", ".ps1", ".psm1", ".bat", ".cmd", ".dockerfile", ".gitignore",
    }
)

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

_KEY_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"AIza[0-9A-Za-z\-_]{20,}"),
    re.compile(r"(?i)(x-goog-api-key\s*[:=]\s*)([^\s,;'\"]+)"),
    re.compile(r"(?i)([?&]key=)([^&\s'\"]+)"),
)


def _redact_key(text: str, api_key: str = "") -> str:
    """Scrub API keys (exact, URL-encoded, header, or Google key patterns) from any text."""
    out = str(text or "")
    key = (api_key or "").strip()
    if key:
        out = out.replace(key, "[REDACTED_API_KEY]")
        encoded = urllib.parse.quote(key, safe="")
        if encoded and encoded != key:
            out = out.replace(encoded, "[REDACTED_API_KEY]")
    out = _KEY_PATTERNS[0].sub("[REDACTED_API_KEY]", out)
    out = _KEY_PATTERNS[1].sub(r"\1[REDACTED_API_KEY]", out)
    out = _KEY_PATTERNS[2].sub(r"\1[REDACTED_API_KEY]", out)
    return out


def _validate_base_url(base_url: str) -> str:
    """Enforce HTTPS for remote endpoints; permit HTTP strictly for loopback test servers."""
    raw = str(base_url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()

    if parsed.username or parsed.password:
        raise ValueError("API base_url must not contain embedded credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("API base_url must not contain query parameters or fragments.")
    if not host:
        raise ValueError(f"Invalid API base_url (missing host): {raw!r}")
    if scheme == "https":
        return raw
    if scheme == "http" and host in _LOOPBACK_HOSTS:
        return raw
    raise ValueError(
        "OfficialGeminiApiDriver requires an HTTPS base_url (HTTP is allowed only for local loopback test servers)."
    )


def _normalize_reasoning(reasoning: str) -> int | None:
    key = (reasoning or "").strip().lower()
    if not key:
        return None
    return REASONING_THINKING_BUDGETS.get(key)


def _map_finish_reason(reason: str) -> str:
    norm = (reason or "").strip().upper()
    if not norm or norm == "STOP":
        return "done"
    return norm.lower()


def _is_text_attachment(path: Path, mime_type: str, data: bytes) -> bool:
    if path.suffix.lower() in _TEXT_EXTENSIONS:
        return b"\x00" not in data
    if mime_type.startswith("text/") or mime_type in ("application/json", "application/xml"):
        return b"\x00" not in data
    return False


def _load_attachment_parts(
    attachments: list[str] | None,
    *,
    max_bytes: int = MAX_ATTACHMENT_BYTES,
) -> list[dict[str, Any]]:
    """Read local attachments (<=4MB each) into Gemini content parts (UTF-8 text or base64 inlineData)."""
    parts: list[dict[str, Any]] = []
    if not attachments:
        return parts
    for raw_path in attachments:
        p = Path(raw_path).expanduser()
        if not p.exists() or not p.is_file():
            raise FileNotFoundError(f"Attachment not found: {p.name}")
        size = p.stat().st_size
        if size > max_bytes:
            raise ValueError(
                f"Attachment {p.name!r} exceeds the {max_bytes // (1024 * 1024)} MB limit ({size} bytes)."
            )
        data = p.read_bytes()
        if len(data) > max_bytes:
            raise ValueError(
                f"Attachment {p.name!r} exceeds the {max_bytes // (1024 * 1024)} MB limit."
            )
        guessed, _ = mimetypes.guess_type(p.name)
        mime_type = guessed or "application/octet-stream"
        if _is_text_attachment(p, mime_type, data):
            text_content = data.decode("utf-8", errors="replace")
            parts.append({"text": f"[Attachment: {p.name}]\n{text_content}"})
        else:
            b64 = base64.b64encode(data).decode("ascii")
            parts.append(
                {
                    "inlineData": {
                        "mimeType": mime_type,
                        "data": b64,
                    }
                }
            )
    return parts


def _build_contents(
    prompt: str,
    *,
    history: list[dict[str, Any]] | None = None,
    attachment_parts: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Convert multi-turn history + current prompt/attachments into Gemini generateContent contents."""
    contents: list[dict[str, Any]] = []
    extra_system: list[str] = []

    for item in history or []:
        if not isinstance(item, dict):
            continue
        raw_role = str(item.get("role") or "user").strip().lower()
        text = str(item.get("content") if "content" in item else item.get("text") or "")
        raw_parts = item.get("parts")
        if raw_role == "system":
            if text.strip():
                extra_system.append(text.strip())
            continue
        role = "model" if raw_role in ("model", "assistant") else "user"
        if isinstance(raw_parts, list) and raw_parts:
            contents.append({"role": role, "parts": raw_parts})
        elif text:
            contents.append({"role": role, "parts": [{"text": text}]})

    user_parts: list[dict[str, Any]] = [{"text": str(prompt)}]
    if attachment_parts:
        user_parts.extend(attachment_parts)
    contents.append({"role": "user", "parts": user_parts})
    return contents, extra_system


def _validate_cached_content(handle: str | None) -> str | None:
    """Validate an optional Gemini explicit context cache handle (e.g. 'cachedContents/abc123')."""
    if handle is None:
        return None
    cleaned = str(handle).strip()
    if not cleaned:
        return None
    if ".." in cleaned or "//" in cleaned or not _CACHED_CONTENT_RE.match(cleaned):
        raise ValueError(f"Invalid cachedContent handle: {handle!r}")
    return cleaned


class OfficialGeminiApiDriver(BaseGeminiDriver):
    """Official Gemini API backend using google-genai SDK when available or zero-dep stdlib HTTPS REST."""

    name: str = "api"

    def __init__(
        self,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        timeout_s: float = 120.0,
        prefer_sdk: bool = True,
        default_model: str = DEFAULT_GEMINI_MODEL,
        system_instruction: str = "",
        max_attachment_bytes: int = MAX_ATTACHMENT_BYTES,
        cached_content: str | None = None,
    ) -> None:
        self._explicit_api_key = (api_key or "").strip()
        self._custom_base_url = _validate_base_url(base_url) if base_url is not None else None
        self.base_url = self._custom_base_url or DEFAULT_API_BASE_URL
        self.timeout_s = max(1.0, float(timeout_s))
        self.prefer_sdk = bool(prefer_sdk)
        self.default_model = resolve_model_id(default_model)
        self.system_instruction = str(system_instruction or "")
        self.max_attachment_bytes = max(1, int(max_attachment_bytes))
        self.cached_content = _validate_cached_content(cached_content)

    def _resolve_api_key(self) -> str:
        if self._explicit_api_key:
            return self._explicit_api_key
        return (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()

    def _use_sdk(self) -> bool:
        if not self.prefer_sdk or self._custom_base_url is not None:
            return False
        return _safe_find_spec("google.genai")

    def health_check(self) -> dict[str, Any]:
        has_key = bool(self._resolve_api_key())
        sdk_installed = _safe_find_spec("google.genai")
        return {
            "backend": self.name,
            "available": has_key,
            "has_api_key": has_key,
            "sdk_installed": sdk_installed,
            "transport": "sdk" if (has_key and self._use_sdk()) else "urllib_rest",
            "base_url": self.base_url,
            "cached_content": self.cached_content or "",
            "setup_hint": (
                ""
                if has_key
                else "Set GEMINI_API_KEY (or GOOGLE_API_KEY) to enable the Official Gemini API backend."
            ),
        }

    def _build_rest_payload(
        self,
        prompt: str,
        *,
        reasoning: str,
        attachments: list[str] | None,
        history: list[dict[str, Any]] | None,
        system_instruction: str,
        response_mime_type: str | None = None,
        response_schema: dict[str, Any] | None = None,
        cached_content: str | None = None,
    ) -> dict[str, Any]:
        att_parts = _load_attachment_parts(attachments, max_bytes=self.max_attachment_bytes)
        contents, history_sys = _build_contents(prompt, history=history, attachment_parts=att_parts)

        payload: dict[str, Any] = {"contents": contents}
        eff_cache = _validate_cached_content(cached_content if cached_content is not None else self.cached_content)
        if eff_cache:
            payload["cachedContent"] = eff_cache

        sys_chunks = [c for c in [system_instruction.strip(), *history_sys] if c]
        if sys_chunks:
            payload["systemInstruction"] = {"parts": [{"text": "\n\n".join(sys_chunks)}]}

        gen_cfg: dict[str, Any] = {}
        budget = _normalize_reasoning(reasoning)
        if budget is not None:
            gen_cfg["thinkingConfig"] = {"thinkingBudget": budget}

        if response_schema is not None:
            if not isinstance(response_schema, dict):
                raise ValueError("response_schema must be a JSON Schema dict.")
            gen_cfg["responseSchema"] = response_schema
            gen_cfg["responseMimeType"] = (response_mime_type or "application/json").strip()
        elif response_mime_type:
            gen_cfg["responseMimeType"] = str(response_mime_type).strip()

        if gen_cfg:
            payload["generationConfig"] = gen_cfg
        return payload

    def _rest_request_sync(
        self,
        *,
        api_key: str,
        model_id: str,
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        safe_model = urllib.parse.quote(model_id, safe="._-")
        url = f"{self.base_url}/v1beta/models/{safe_model}:generateContent"
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json",
                "x-goog-api-key": api_key,
                "User-Agent": f"neon-studio/{__version__}",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                raw_bytes = resp.read()
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = truncate_text_or_json(exc.read().decode("utf-8", errors="replace"), max_chars=1000)
            except Exception:
                err_body = ""
            safe_detail = _redact_key(err_body or str(exc.reason or exc), api_key)
            raise RuntimeError(f"Gemini API HTTP {exc.code}: {safe_detail}") from None
        except urllib.error.URLError as exc:
            safe_detail = _redact_key(str(exc.reason or exc), api_key)
            raise RuntimeError(f"Gemini API network error: {safe_detail}") from None
        except Exception as exc:
            safe_detail = _redact_key(str(exc), api_key)
            raise RuntimeError(f"Gemini API request failed: {safe_detail}") from None

        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except Exception as exc:
            safe_detail = _redact_key(str(exc), api_key)
            raise RuntimeError(f"Gemini API returned invalid JSON: {safe_detail}") from None
        if not isinstance(parsed, dict):
            raise RuntimeError("Gemini API returned an unexpected non-object JSON payload.")
        return parsed

    @staticmethod
    def _parse_rest_response(
        data: dict[str, Any],
        *,
        model_id: str,
        latency_ms: float,
    ) -> DriverResult:
        candidates = data.get("candidates")
        text_chunks: list[str] = []
        fallback_chunks: list[str] = []
        finish_reason = "STOP"

        if isinstance(candidates, list) and candidates:
            first = candidates[0] if isinstance(candidates[0], dict) else {}
            finish_reason = str(first.get("finishReason") or "STOP")
            content = first.get("content")
            parts = content.get("parts") if isinstance(content, dict) else []
            if isinstance(parts, list):
                for part in parts:
                    if not isinstance(part, dict):
                        continue
                    part_text = part.get("text")
                    if not isinstance(part_text, str):
                        continue
                    fallback_chunks.append(part_text)
                    if not part.get("thought"):
                        text_chunks.append(part_text)

        response_text = "".join(text_chunks) if text_chunks else "".join(fallback_chunks)

        usage_meta = data.get("usageMetadata")
        if isinstance(usage_meta, dict) and usage_meta:
            input_tokens = int(usage_meta.get("promptTokenCount") or 0)
            output_tokens = int(usage_meta.get("candidatesTokenCount") or 0)
            cached_tokens = int(usage_meta.get("cachedContentTokenCount") or 0)
            thinking_tokens = int(usage_meta.get("thoughtsTokenCount") or 0)
            usage_source = "api_exact"
            raw_usage = dict(usage_meta)
        else:
            input_tokens = 0
            output_tokens = 0
            cached_tokens = 0
            thinking_tokens = 0
            usage_source = "estimated"
            raw_usage = {}

        return DriverResult(
            response_text=response_text,
            chat_url="",
            end_signal=_map_finish_reason(finish_reason),
            backend="api",
            model_id=model_id,
            latency_ms=latency_ms,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cached_tokens=cached_tokens,
            thinking_tokens=thinking_tokens,
            usage_source=usage_source,
            raw_usage=raw_usage,
        )

    def _sdk_request_sync(
        self,
        *,
        api_key: str,
        model_id: str,
        prompt: str,
        reasoning: str,
        attachments: list[str] | None,
        history: list[dict[str, Any]] | None,
        system_instruction: str,
        response_mime_type: str | None = None,
        response_schema: dict[str, Any] | None = None,
        cached_content: str | None = None,
    ) -> DriverResult:
        t0 = time.perf_counter()
        try:
            from google import genai  # type: ignore[import-not-found]
        except Exception as exc:
            raise BackendUnavailableError(
                f"google-genai SDK import failed: {_redact_key(str(exc), api_key)}"
            ) from None

        payload = self._build_rest_payload(
            prompt,
            reasoning=reasoning,
            attachments=attachments,
            history=history,
            system_instruction=system_instruction,
            response_mime_type=response_mime_type,
            response_schema=response_schema,
            cached_content=cached_content,
        )
        config_dict: dict[str, Any] = {}
        if "systemInstruction" in payload:
            sys_parts = payload["systemInstruction"].get("parts") or []
            if sys_parts and isinstance(sys_parts[0], dict):
                config_dict["system_instruction"] = sys_parts[0].get("text", "")
        if "cachedContent" in payload:
            config_dict["cached_content"] = payload["cachedContent"]
        gen_cfg = payload.get("generationConfig") or {}
        if "thinkingConfig" in gen_cfg:
            config_dict["thinking_config"] = {
                "thinking_budget": gen_cfg["thinkingConfig"]["thinkingBudget"]
            }
        if "responseMimeType" in gen_cfg:
            config_dict["response_mime_type"] = gen_cfg["responseMimeType"]
        if "responseSchema" in gen_cfg:
            config_dict["response_schema"] = gen_cfg["responseSchema"]

        try:
            client = genai.Client(api_key=api_key)
            kwargs: dict[str, Any] = {
                "model": model_id,
                "contents": payload["contents"],
            }
            if config_dict:
                kwargs["config"] = config_dict
            resp = client.models.generate_content(**kwargs)
        except Exception as exc:
            safe_detail = _redact_key(str(exc), api_key)
            raise RuntimeError(f"Gemini SDK request failed: {safe_detail}") from None

        latency_ms = (time.perf_counter() - t0) * 1000.0
        response_text = str(getattr(resp, "text", "") or "")

        um = getattr(resp, "usage_metadata", None)
        raw_usage: dict[str, Any] = {}
        if um is not None:
            input_tokens = int(getattr(um, "prompt_token_count", 0) or 0)
            output_tokens = int(getattr(um, "candidates_token_count", 0) or 0)
            cached_tokens = int(getattr(um, "cached_content_token_count", 0) or 0)
            thinking_tokens = int(getattr(um, "thoughts_token_count", 0) or 0)
            raw_usage = {
                "promptTokenCount": input_tokens,
                "candidatesTokenCount": output_tokens,
                "cachedContentTokenCount": cached_tokens,
                "thoughtsTokenCount": thinking_tokens,
            }
            usage_source = "api_exact"
        else:
            input_tokens = output_tokens = cached_tokens = thinking_tokens = 0
            usage_source = "estimated"

        finish_reason = "STOP"
        cands = getattr(resp, "candidates", None)
        if isinstance(cands, list) and cands:
            fr = getattr(cands[0], "finish_reason", None)
            if fr is not None:
                finish_reason = str(getattr(fr, "name", fr))

        return DriverResult(
            response_text=response_text,
            chat_url="",
            end_signal=_map_finish_reason(finish_reason),
            backend="api",
            model_id=model_id,
            latency_ms=latency_ms,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            cached_tokens=cached_tokens,
            thinking_tokens=thinking_tokens,
            usage_source=usage_source,
            raw_usage=raw_usage,
        )

    async def send(
        self,
        session: dict[str, Any],
        prompt: str,
        *,
        model: str = "",
        reasoning: str = "high",
        web_tool: str = "",
        attachments: list[str] | None = None,
        history: list[dict[str, Any]] | None = None,
        system_instruction: str | None = None,
        response_mime_type: str | None = None,
        response_schema: dict[str, Any] | None = None,
        cached_content: str | None = None,
    ) -> DriverResult:
        del web_tool
        api_key = self._resolve_api_key()
        if not api_key:
            raise BackendUnavailableError(
                "GEMINI_API_KEY (or GOOGLE_API_KEY) is not set. Export GEMINI_API_KEY to use the "
                "Official Gemini API backend, or switch to --backend cli / --backend hitl."
            )

        model_id = resolve_model_id(model or self.default_model)
        eff_sys = (
            system_instruction
            if system_instruction is not None
            else str((session or {}).get("system_instruction") or self.system_instruction)
        )
        eff_cache = (
            cached_content
            if cached_content is not None
            else (session or {}).get("cached_content")
        )

        if self._use_sdk():
            return await asyncio.to_thread(
                self._sdk_request_sync,
                api_key=api_key,
                model_id=model_id,
                prompt=prompt,
                reasoning=reasoning,
                attachments=attachments,
                history=history,
                system_instruction=eff_sys,
                response_mime_type=response_mime_type,
                response_schema=response_schema,
                cached_content=eff_cache,
            )

        payload = self._build_rest_payload(
            prompt,
            reasoning=reasoning,
            attachments=attachments,
            history=history,
            system_instruction=eff_sys,
            response_mime_type=response_mime_type,
            response_schema=response_schema,
            cached_content=eff_cache,
        )
        t0 = time.perf_counter()
        data = await asyncio.to_thread(
            self._rest_request_sync,
            api_key=api_key,
            model_id=model_id,
            payload=payload,
        )
        latency_ms = (time.perf_counter() - t0) * 1000.0
        return self._parse_rest_response(data, model_id=model_id, latency_ms=latency_ms)
