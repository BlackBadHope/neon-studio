"""hitl_driver.py — 100% Google ToS-compliant Human-in-the-Loop Copy-Paste Bridge driver.

Pattern: RepoPrompt / Aider copy-paste bridge (zero browser automation, zero DOM scraping, zero hidden windows).
Neon Studio builds a scrubbed, Path-Jailed, CAS-SHA256-pinned prompt package. The user manually copies it
into their own chat UI and pastes the model's response back via `submit_response()` / `POST /api/hitl/{turn_id}/submit`.
The pasted response then flows through Neon Studio's full fail-closed pipeline (protocol parser, policy, CAS, GO-Gate, P0 Ledger).
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import threading
import time
from typing import Any, Callable
import uuid

from neon_studio.drivers.base import (
    BaseGeminiDriver,
    DEFAULT_GEMINI_MODEL,
    DriverResult,
    resolve_model_id,
)
from neon_studio.policy import (
    assert_no_secrets,
    resolve_workspace_path,
    strip_ansi_and_c0,
    utc_now,
)
from neon_studio.protocol import compact_json_payload, truncate_text_or_json

MAX_HITL_CONTEXT_FILE_BYTES = 256 * 1024  # 256 KB per pinned context file
DEFAULT_HITL_MAX_PACKAGE_CHARS = 48_000


@dataclass
class HitlPendingTurn:
    """Represents one active Human-in-the-Loop prompt awaiting a human-pasted response."""

    turn_id: str
    session_id: str
    model_id: str
    prompt_package: str
    prompt_sha256: str
    pinned_files: list[dict[str, Any]] = field(default_factory=list)
    char_count: int = 0
    created_utc: str = ""

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "turn_id": self.turn_id,
            "session_id": self.session_id,
            "model_id": self.model_id,
            "prompt_package": self.prompt_package,
            "prompt_sha256": self.prompt_sha256,
            "pinned_files": list(self.pinned_files),
            "char_count": self.char_count,
            "created_utc": self.created_utc,
        }


def build_hitl_prompt_package(
    prompt: str,
    *,
    session_id: str = "",
    turn_id: str = "",
    model: str = DEFAULT_GEMINI_MODEL,
    workspace_root: Path | str | None = None,
    context_files: list[str] | None = None,
    history: list[dict[str, Any]] | None = None,
    attachments: list[str] | None = None,
    max_chars: int = DEFAULT_HITL_MAX_PACKAGE_CHARS,
) -> HitlPendingTurn:
    """Build a scrubbed, Path-Jailed, CAS-SHA256-pinned prompt package for manual human copy-paste."""
    clean_prompt = strip_ansi_and_c0(str(prompt or "")).strip()
    if not clean_prompt:
        raise ValueError("HITL prompt must be non-empty.")
    assert_no_secrets(clean_prompt, context="hitl_prompt")

    model_id = resolve_model_id(model or DEFAULT_GEMINI_MODEL)
    eff_turn_id = str(turn_id or f"hitl-{uuid.uuid4().hex[:12]}")
    eff_session_id = str(session_id or "")

    pinned_files: list[dict[str, Any]] = []
    file_sections: list[str] = []

    if context_files and workspace_root is not None:
        ws_root = Path(workspace_root).resolve()
        for raw_rel in context_files:
            rel_str = str(raw_rel or "").strip()
            if not rel_str:
                continue
            resolved = resolve_workspace_path(rel_str, ws_root)
            if not resolved.is_file():
                raise FileNotFoundError(f"Context file not found: {rel_str}")
            raw_bytes = resolved.read_bytes()
            if len(raw_bytes) > MAX_HITL_CONTEXT_FILE_BYTES:
                raise ValueError(
                    f"Context file {rel_str!r} exceeds {MAX_HITL_CONTEXT_FILE_BYTES // 1024} KB limit."
                )
            text = strip_ansi_and_c0(raw_bytes.decode("utf-8", errors="replace"))
            assert_no_secrets(text, context=f"hitl_context_file:{rel_str}")
            digest = hashlib.sha256(raw_bytes).hexdigest()
            rel_posix = str(resolved.relative_to(ws_root)).replace("\\", "/")
            pinned_files.append(
                {
                    "path": rel_posix,
                    "expected_sha256": digest,
                    "bytes": len(raw_bytes),
                }
            )
            file_sections.append(
                f"### File: {rel_posix} (expected_sha256={digest})\n```text\n{text}\n```"
            )

    attachment_notes: list[str] = []
    for raw_att in attachments or []:
        p = Path(str(raw_att)).expanduser()
        if p.is_file():
            attachment_notes.append(f"- {p.name} ({p.stat().st_size} bytes)")

    parts: list[str] = [
        f"<!-- NEON-STUDIO HITL BRIDGE | turn_id={eff_turn_id} | model={model_id} -->",
        "Copy this package into your browser chat session and paste the complete reply back into Neon Studio.",
        "Any tool calls (`gemini-tool-call`) in your reply will be verified through Path Jail, Secret Scrubber, CAS SHA-256, GO-Gate, and P0 Ledger.",
    ]

    if pinned_files:
        cas_manifest = compact_json_payload({"pinned_files": pinned_files}, max_chars=4000)
        parts.append(f"## Pinned Workspace CAS Manifest\n```json\n{cas_manifest}\n```")

    if file_sections:
        parts.append("## Pinned Context Files\n" + "\n\n".join(file_sections))

    if history:
        hist_lines: list[str] = ["## Recent Conversation History"]
        for item in history[-10:]:
            if not isinstance(item, dict):
                continue
            role = str(item.get("role") or "user").strip().lower()
            content = strip_ansi_and_c0(
                str(item.get("content") if "content" in item else item.get("text") or "")
            ).strip()
            if content:
                assert_no_secrets(content, context="hitl_history")
                hist_lines.append(f"**{role}:** {truncate_text_or_json(content, max_chars=2000)}")
        if len(hist_lines) > 1:
            parts.append("\n".join(hist_lines))

    if attachment_notes:
        parts.append("## Local Attachments (attach manually in your browser if needed)\n" + "\n".join(attachment_notes))

    parts.append("## Prompt\n" + clean_prompt)

    package = "\n\n".join(parts)
    if max_chars > 0 and len(package) > max_chars:
        package = truncate_text_or_json(package, max_chars=max_chars)
    package = strip_ansi_and_c0(package)
    assert_no_secrets(package, context="hitl_prompt_package")

    pkg_sha = hashlib.sha256(package.encode("utf-8")).hexdigest()
    return HitlPendingTurn(
        turn_id=eff_turn_id,
        session_id=eff_session_id,
        model_id=model_id,
        prompt_package=package,
        prompt_sha256=pkg_sha,
        pinned_files=pinned_files,
        char_count=len(package),
        created_utc=utc_now(),
    )


class HitlWebBridgeDriver(BaseGeminiDriver):
    """Human-in-the-Loop Copy-Paste Bridge driver (100% ToS-compliant, zero browser automation)."""

    name: str = "hitl"

    def __init__(
        self,
        *,
        workspace_root: Path | str | None = None,
        on_event: Callable[[dict[str, Any]], Any] | None = None,
        timeout_s: float = 1800.0,
        default_model: str = DEFAULT_GEMINI_MODEL,
        max_package_chars: int = DEFAULT_HITL_MAX_PACKAGE_CHARS,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve() if workspace_root is not None else None
        self._on_event = on_event
        self.timeout_s = max(1.0, float(timeout_s))
        self.default_model = resolve_model_id(default_model)
        self.max_package_chars = max(512, int(max_package_chars))
        self._lock = threading.Lock()
        self._pending: dict[str, tuple[HitlPendingTurn, asyncio.AbstractEventLoop, asyncio.Future[str]]] = {}

    def health_check(self) -> dict[str, Any]:
        with self._lock:
            pending_count = len(self._pending)
        return {
            "backend": self.name,
            "available": True,
            "mode": "human_in_the_loop_copy_paste",
            "pending_turns": pending_count,
            "timeout_s": self.timeout_s,
            "setup_hint": "",
        }

    def list_pending(self) -> list[dict[str, Any]]:
        """Return all currently awaiting HITL prompt packages (safe for UI rendering)."""
        with self._lock:
            return [entry[0].to_public_dict() for entry in self._pending.values()]

    def submit_response(self, turn_id: str, response_text: str) -> dict[str, Any]:
        """Deliver a human-pasted model response to the awaiting HITL turn (thread-safe)."""
        tid = str(turn_id or "").strip()
        if not tid:
            raise ValueError("turn_id is required.")
        clean_resp = strip_ansi_and_c0(str(response_text or "")).strip()
        if not clean_resp:
            raise ValueError("response_text must not be empty.")
        assert_no_secrets(clean_resp, context="hitl_submitted_response")

        with self._lock:
            entry = self._pending.get(tid)
        if entry is None:
            raise KeyError(f"No pending HITL turn found for turn_id={tid!r}")

        pending_turn, loop, fut = entry

        def _resolve() -> None:
            if not fut.done():
                fut.set_result(clean_resp)

        loop.call_soon_threadsafe(_resolve)
        if self._on_event is not None:
            self._on_event(
                {
                    "type": "hitl_response_submitted",
                    "turn_id": tid,
                    "session_id": pending_turn.session_id,
                    "char_count": len(clean_resp),
                }
            )
        return {
            "ok": True,
            "turn_id": tid,
            "session_id": pending_turn.session_id,
            "char_count": len(clean_resp),
        }

    def cancel_turn(self, turn_id: str, *, reason: str = "Cancelled by user") -> dict[str, Any]:
        """Cancel a pending HITL turn (thread-safe)."""
        tid = str(turn_id or "").strip()
        with self._lock:
            entry = self._pending.get(tid)
        if entry is None:
            return {"ok": False, "turn_id": tid, "cancelled": False, "error": "Pending HITL turn not found"}

        pending_turn, loop, fut = entry

        def _cancel() -> None:
            if not fut.done():
                fut.cancel()

        loop.call_soon_threadsafe(_cancel)
        if self._on_event is not None:
            self._on_event(
                {
                    "type": "hitl_turn_cancelled",
                    "turn_id": tid,
                    "session_id": pending_turn.session_id,
                    "reason": str(reason or "Cancelled by user"),
                }
            )
        return {"ok": True, "turn_id": tid, "session_id": pending_turn.session_id, "cancelled": True}

    def cancel_session(self, session_id: str) -> int:
        """Cancel all pending HITL turns belonging to a session."""
        sid = str(session_id or "").strip()
        with self._lock:
            matching = [tid for tid, (pt, _, _) in self._pending.items() if pt.session_id == sid]
        for tid in matching:
            self.cancel_turn(tid, reason="Session cancelled")
        return len(matching)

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
        context_files: list[str] | None = None,
        turn_id: str = "",
    ) -> DriverResult:
        del reasoning, web_tool
        sess = session or {}
        eff_session_id = str(sess.get("session_id") or "")
        eff_turn_id = str(turn_id or f"hitl-{uuid.uuid4().hex[:12]}")
        eff_model = resolve_model_id(model or self.default_model)

        pending_turn = build_hitl_prompt_package(
            prompt,
            session_id=eff_session_id,
            turn_id=eff_turn_id,
            model=eff_model,
            workspace_root=self.workspace_root,
            context_files=context_files,
            history=history,
            attachments=attachments,
            max_chars=self.max_package_chars,
        )

        loop = asyncio.get_running_loop()
        fut: asyncio.Future[str] = loop.create_future()
        with self._lock:
            self._pending[pending_turn.turn_id] = (pending_turn, loop, fut)

        t0 = time.perf_counter()
        if self._on_event is not None:
            self._on_event(
                {
                    "type": "hitl_prompt_ready",
                    **pending_turn.to_public_dict(),
                }
            )

        try:
            response_text = await asyncio.wait_for(fut, timeout=self.timeout_s)
        except asyncio.TimeoutError:
            raise TimeoutError(
                f"HITL Copy-Paste Bridge timed out waiting for pasted response after {self.timeout_s:.0f}s "
                f"(turn_id={pending_turn.turn_id})."
            ) from None
        finally:
            with self._lock:
                self._pending.pop(pending_turn.turn_id, None)

        latency_ms = (time.perf_counter() - t0) * 1000.0
        est_in = max(1, len(pending_turn.prompt_package) // 4)
        est_out = max(1, len(response_text) // 4)
        return DriverResult(
            response_text=response_text,
            chat_url="",
            end_signal="done",
            backend="hitl",
            model_id=eff_model,
            latency_ms=latency_ms,
            input_tokens=est_in,
            output_tokens=est_out,
            usage_source="estimated",
            raw_usage={
                "hitl_turn_id": pending_turn.turn_id,
                "prompt_sha256": pending_turn.prompt_sha256,
                "pinned_files_count": len(pending_turn.pinned_files),
            },
        )
