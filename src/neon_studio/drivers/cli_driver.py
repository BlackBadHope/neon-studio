"""cli_driver.py — Official Gemini CLI subprocess backend driver (shell=False, stdin delivery, strict validation)."""
from __future__ import annotations

import asyncio
import json
from pathlib import Path
import re
import shutil
import time
from typing import Any, Sequence

from neon_studio.drivers.base import (
    BackendUnavailableError,
    BaseGeminiDriver,
    DEFAULT_GEMINI_MODEL,
    DriverResult,
    resolve_model_id,
)
from neon_studio.policy import assert_no_secrets, hidden_subprocess_kwargs, redact_secrets, strip_ansi_and_c0
from neon_studio.protocol import truncate_text_or_json

CLI_MODEL_ID_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,80}$")


def validate_cli_model_id(model_id: str) -> str:
    """Strictly validate model_id before passing --model to the Gemini CLI."""
    raw_input = str(model_id or "")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_input):
        raise ValueError(f"Rejected model_id containing control characters: {raw_input!r}")
    raw = raw_input.strip()
    if not raw:
        raise ValueError("Gemini CLI model_id must not be empty.")
    if raw.startswith("-"):
        raise ValueError(f"Rejected model_id starting with '-' (option injection): {raw!r}")
    if ".." in raw:
        raise ValueError(f"Rejected model_id containing '..': {raw!r}")
    if not CLI_MODEL_ID_RE.match(raw):
        raise ValueError(f"Invalid Gemini CLI model_id (must match {CLI_MODEL_ID_RE.pattern}): {raw!r}")
    return raw


def _extract_json_object(text: str) -> dict[str, Any] | None:
    """Parse a JSON object from CLI stdout, tolerating leading diagnostic lines."""
    stripped = text.strip()
    if not stripped:
        return None
    try:
        parsed = json.loads(stripped)
        if isinstance(parsed, dict):
            return parsed
    except json.JSONDecodeError:
        pass

    # Fallback: scan for the first top-level JSON object in mixed stdout.
    start = stripped.find("{")
    end = stripped.rfind("}")
    if start != -1 and end > start:
        try:
            parsed = json.loads(stripped[start : end + 1])
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            pass
    return None


def _extract_token_stats(payload: dict[str, Any]) -> tuple[int, int, int, int, str, dict[str, Any]]:
    """Extract token counts from known Gemini CLI JSON output schemas."""
    # Schema 1: official @google/gemini-cli --output-format json -> stats.models.<model>.tokens
    stats = payload.get("stats")
    if isinstance(stats, dict):
        models_map = stats.get("models")
        if isinstance(models_map, dict) and models_map:
            in_tok = out_tok = cached_tok = think_tok = 0
            found_any = False
            for entry in models_map.values():
                if not isinstance(entry, dict):
                    continue
                tokens = entry.get("tokens")
                if not isinstance(tokens, dict):
                    continue
                found_any = True
                in_tok += int(tokens.get("prompt") or tokens.get("input") or 0)
                out_tok += int(tokens.get("candidates") or tokens.get("output") or 0)
                cached_tok += int(tokens.get("cached") or 0)
                think_tok += int(tokens.get("thoughts") or tokens.get("thinking") or 0)
            if found_any:
                return in_tok, out_tok, cached_tok, think_tok, "cli_exact", dict(stats)

    # Schema 2: usageMetadata (camelCase)
    um = payload.get("usageMetadata")
    if isinstance(um, dict) and um:
        return (
            int(um.get("promptTokenCount") or 0),
            int(um.get("candidatesTokenCount") or 0),
            int(um.get("cachedContentTokenCount") or 0),
            int(um.get("thoughtsTokenCount") or 0),
            "cli_exact",
            dict(um),
        )

    # Schema 3: flat usage dict (snake_case)
    usage = payload.get("usage")
    if isinstance(usage, dict) and usage:
        return (
            int(usage.get("input_tokens") or usage.get("prompt_tokens") or 0),
            int(usage.get("output_tokens") or usage.get("candidates_tokens") or 0),
            int(usage.get("cached_tokens") or 0),
            int(usage.get("thinking_tokens") or usage.get("thoughts_tokens") or 0),
            "cli_exact",
            dict(usage),
        )

    return 0, 0, 0, 0, "estimated", {}


def parse_cli_output(stdout_text: str) -> tuple[str, int, int, int, int, str, dict[str, Any]]:
    """Parse Gemini CLI stdout (JSON preferred, clean plain-text fallback)."""
    cleaned = strip_ansi_and_c0(stdout_text or "").strip()
    obj = _extract_json_object(cleaned)
    if obj is not None:
        text_val: str | None = None
        for key in ("response", "response_text", "text", "output", "content"):
            val = obj.get(key)
            if isinstance(val, str):
                text_val = val
                break
        if text_val is not None:
            in_t, out_t, cached_t, think_t, src, raw_u = _extract_token_stats(obj)
            return text_val, in_t, out_t, cached_t, think_t, src, raw_u

    return cleaned, 0, 0, 0, 0, "estimated", {}


def _format_stdin_prompt(
    prompt: str,
    *,
    history: list[dict[str, Any]] | None = None,
    system_instruction: str = "",
    attachments: list[str] | None = None,
) -> str:
    sections: list[str] = []
    if system_instruction and system_instruction.strip():
        sections.append(f"[System Instruction]\n{system_instruction.strip()}")
    if history:
        lines: list[str] = ["[Conversation History]"]
        for item in history:
            if not isinstance(item, dict):
                continue
            role = str(item.get("role") or "user").strip().lower()
            content = str(item.get("content") if "content" in item else item.get("text") or "").strip()
            if content:
                lines.append(f"{role}: {content}")
        if len(lines) > 1:
            sections.append("\n".join(lines))
    if attachments:
        att_chunks: list[str] = []
        for raw_att in attachments:
            p = Path(str(raw_att)).expanduser()
            if not p.is_file():
                continue
            raw_bytes = p.read_bytes()
            if len(raw_bytes) <= 256 * 1024 and b"\x00" not in raw_bytes:
                text = strip_ansi_and_c0(raw_bytes.decode("utf-8", errors="replace"))
                assert_no_secrets(text, context=f"cli_attachment:{p.name}")
                att_chunks.append(f"[Attachment: {p.name}]\n{text}")
        if att_chunks:
            sections.append("\n\n".join(att_chunks))
    if not sections:
        return str(prompt)
    sections.append(f"[Current Prompt]\n{prompt}")
    return "\n\n".join(sections)


class GeminiCliDriver(BaseGeminiDriver):
    """Official Gemini CLI backend using asyncio.create_subprocess_exec (shell=False)."""

    name: str = "cli"

    def __init__(
        self,
        *,
        binary: str | Sequence[str] | None = None,
        extra_args: Sequence[str] | None = None,
        timeout_s: float = 300.0,
        default_model: str = DEFAULT_GEMINI_MODEL,
        output_format: str = "json",
        cwd: str | Path | None = None,
    ) -> None:
        self._explicit_binary = binary
        self.extra_args = [str(a) for a in (extra_args or ())]
        self.timeout_s = max(0.1, float(timeout_s))
        self.default_model = validate_cli_model_id(resolve_model_id(default_model))
        self.output_format = (output_format or "json").strip().lower()
        self.cwd = str(Path(cwd).expanduser()) if cwd is not None else None

    def _resolve_binary_argv(self) -> list[str]:
        if self._explicit_binary is None:
            found = shutil.which("gemini")
            if not found:
                raise BackendUnavailableError(
                    "Official 'gemini' CLI not found on PATH. Install @google/gemini-cli "
                    "or switch to --backend api / --backend hitl."
                )
            return [found]
        if isinstance(self._explicit_binary, str):
            raw = self._explicit_binary.strip()
            if not raw:
                raise BackendUnavailableError("Gemini CLI binary path is empty.")
            resolved = raw if Path(raw).exists() else shutil.which(raw)
            if not resolved:
                raise BackendUnavailableError(f"Gemini CLI binary not found: {raw!r}")
            return [resolved]
        argv = [str(x) for x in self._explicit_binary if str(x)]
        if not argv:
            raise BackendUnavailableError("Gemini CLI argv prefix is empty.")
        return argv

    def health_check(self) -> dict[str, Any]:
        try:
            argv = self._resolve_binary_argv()
            available = True
            binary_display = argv[0]
            hint = ""
        except BackendUnavailableError as exc:
            available = False
            binary_display = ""
            hint = str(exc)
        return {
            "backend": self.name,
            "available": available,
            "binary_path": binary_display,
            "timeout_s": self.timeout_s,
            "setup_hint": hint,
        }

    def _build_argv(self, binary_argv: list[str], model_id: str) -> list[str]:
        validated = validate_cli_model_id(model_id)
        argv = [*binary_argv, "--model", validated]
        if self.output_format == "json":
            argv.extend(["--output-format", "json"])
        argv.extend(self.extra_args)
        argv.extend(["-p", ""])
        return argv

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
    ) -> DriverResult:
        del reasoning, web_tool

        raw_model = str(model).strip() if model else self.default_model
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in str(model or "")):
            raise ValueError("Rejected model_id containing control characters.")
        if raw_model.startswith("-"):
            validate_cli_model_id(raw_model)
        resolved_model = resolve_model_id(raw_model)
        validated_model = validate_cli_model_id(resolved_model)

        binary_argv = self._resolve_binary_argv()
        argv = self._build_argv(binary_argv, validated_model)
        eff_sys = (
            system_instruction
            if system_instruction is not None
            else str((session or {}).get("system_instruction") or "")
        )
        stdin_text = _format_stdin_prompt(
            prompt,
            history=history,
            system_instruction=eff_sys,
            attachments=attachments,
        )
        stdin_bytes = stdin_text.encode("utf-8")

        t0 = time.perf_counter()
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=self.cwd,
            **hidden_subprocess_kwargs(),
        )
        try:
            stdout_b, stderr_b = await asyncio.wait_for(
                proc.communicate(input=stdin_bytes),
                timeout=self.timeout_s,
            )
        except asyncio.TimeoutError:
            try:
                proc.kill()
            except ProcessLookupError:
                pass
            try:
                await proc.communicate()
            except Exception:
                pass
            raise TimeoutError(
                f"Gemini CLI timed out after {self.timeout_s:.1f}s (model={validated_model})."
            ) from None

        latency_ms = (time.perf_counter() - t0) * 1000.0
        stdout_text = stdout_b.decode("utf-8", errors="replace")
        stderr_text = stderr_b.decode("utf-8", errors="replace")

        if proc.returncode != 0:
            clean_err = truncate_text_or_json(
                redact_secrets(strip_ansi_and_c0(stderr_text or stdout_text).strip()),
                max_chars=1000,
            )
            raise RuntimeError(f"Gemini CLI exited with code {proc.returncode}: {clean_err}")

        text, in_tok, out_tok, cached_tok, think_tok, usage_src, raw_usage = parse_cli_output(stdout_text)
        return DriverResult(
            response_text=text,
            chat_url="",
            end_signal="done",
            backend="cli",
            model_id=validated_model,
            latency_ms=latency_ms,
            input_tokens=in_tok,
            output_tokens=out_tok,
            cached_tokens=cached_tok,
            thinking_tokens=think_tok,
            usage_source=usage_src,
            raw_usage=raw_usage,
        )
