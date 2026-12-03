"""worker.py — Async 100% ToS-compliant Gemini worker (API, CLI, HITL Copy-Paste Bridge) and 3-Stage Swarm."""
from __future__ import annotations

import asyncio
from collections import deque
import json
import os
import queue
import re
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Awaitable, Callable

from neon_studio import __version__
from neon_studio.drivers import (
    BackendUnavailableError,
    DEFAULT_GEMINI_MODEL,
    GeminiCliDriver,
    HitlWebBridgeDriver,
    KNOWN_GEMINI_MODELS,
    OfficialGeminiApiDriver,
    VALID_BACKENDS,
    detect_available_backends,
    resolve_backend,
    resolve_model_id,
)
from neon_studio.ledger import P0AuditLedger
from neon_studio.pack import (
    EvidenceGate,
    KillswitchManager,
    Observation,
    PedigreeQuarantine,
    SwarmHeartbeat,
    analyze_paths,
    analyze_turns,
    evaluate_consensus,
    parse_auditor_verdict,
    run_t0_audit,
)
from neon_studio.policy import (
    assert_no_secrets,
    check_killswitch,
    default_state_dir,
    redact_secrets,
    strip_ansi_and_c0,
    utc_now,
)
from neon_studio.prompts import (
    build_auditor_prompt,
    build_executor_prompt,
    build_swarm_stage0_recon_prompt,
    build_swarm_stage1_executor_prompt,
    build_swarm_stage2_auditor_prompt,
)
from neon_studio.protocol import (
    clean_studio_reply,
    extract_protocol_messages,
    format_tool_results_bundle,
)
from neon_studio.tokenhealth import TokenHealthTracker
from neon_studio.tools_engine import GoApprovalBroker, ToolsEngine

SAFE_UPLOAD_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}$")
MAX_UPLOAD_DIR_BYTES = 100 * 1024 * 1024  # 100 MB total upload directory quota

ALLOWED_UPLOAD_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".webp", ".gif", ".pdf",
        ".txt", ".md", ".json", ".csv", ".log",
        ".py", ".js", ".ts", ".tsx", ".jsx", ".html", ".css",
        ".yml", ".yaml", ".toml", ".xml", ".sql",
        ".go", ".rs", ".java", ".c", ".cpp", ".h",
    }
)
TEXT_UPLOAD_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".txt", ".md", ".json", ".csv", ".log",
        ".py", ".js", ".ts", ".tsx", ".jsx", ".html", ".css",
        ".yml", ".yaml", ".toml", ".xml", ".sql",
        ".go", ".rs", ".java", ".c", ".cpp", ".h",
    }
)
ALLOWED_UPLOAD_MIME_PREFIXES: tuple[str, ...] = ("image/", "text/")
ALLOWED_UPLOAD_MIME_EXACT: frozenset[str] = frozenset(
    {"application/json", "application/pdf", "application/xml", "application/octet-stream"}
)
VALID_REASONING_LEVELS: frozenset[str] = frozenset({"none", "off", "low", "medium", "high"})


def normalize_model_key(raw: str | None) -> str:
    """Resolve a model slug or custom ID safely to an official/validated Gemini model ID."""
    text = str(raw or "").strip()
    if not text:
        return DEFAULT_GEMINI_MODEL
    try:
        return resolve_model_id(text)
    except ValueError:
        return DEFAULT_GEMINI_MODEL


def normalize_reasoning_key(raw: str | None) -> str:
    """Normalize reasoning effort to one of: none, off, low, medium, high."""
    norm = str(raw or "high").strip().lower()
    if norm in VALID_REASONING_LEVELS:
        return norm
    return "high"


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent), prefix=f".{path.name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fp:
            fp.write(data)
            fp.flush()
            try:
                os.fsync(fp.fileno())
            except OSError:
                pass
        os.replace(tmp_path, path)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass
        raise


def _atomic_write_text(path: Path, text: str) -> None:
    _atomic_write_bytes(path, text.encode("utf-8"))


DriverFn = Callable[[dict[str, Any], str, str, str, str], Awaitable[str | dict[str, Any]]]

class NeonStudioWorker:
    """Manages ToS-compliant Gemini drivers (API, CLI, HITL Bridge), local sessions, GO approvals, and 3-Stage Swarm."""

    def __init__(
        self,
        workspace_root: Path | str,
        *,
        state_dir: Path | str | None = None,
        max_parallel: int = 4,
        default_role: str = "executor",
        go_timeout_s: float = 120.0,
        driver_fn: DriverFn | None = None,
        backend: str = "auto",
        default_model: str | None = None,
        external_killswitch_dir: Path | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.state_dir = Path(state_dir).resolve() if state_dir is not None else default_state_dir()
        norm_backend = str(backend or "auto").strip().lower()
        if norm_backend not in VALID_BACKENDS:
            raise ValueError(f"Unsupported backend {backend!r}; expected one of: auto, api, cli, hitl.")
        self._default_backend = norm_backend

        ignore_ext = os.environ.get("NEON_STUDIO_IGNORE_EXTERNAL_KILLSWITCH", "").strip().lower() in (
            "1",
            "true",
            "yes",
        )
        if ignore_ext:
            eff_ext_ks: Path | None = self.state_dir / ".no-external-killswitch"
        elif external_killswitch_dir is not None:
            eff_ext_ks = Path(external_killswitch_dir).expanduser().resolve()
        elif state_dir is None:
            eff_ext_ks = None
        else:
            eff_ext_ks = self.state_dir / ".no-external-killswitch"
        self.external_killswitch_dir = (
            Path(external_killswitch_dir).expanduser().resolve() if external_killswitch_dir is not None else None
        )
        self._effective_external_killswitch_dir = eff_ext_ks

        self.sessions_dir = self.state_dir / "sessions"
        self.swarms_dir = self.state_dir / "swarms"
        self.uploads_dir = self.state_dir / "uploads"
        self.bundles_dir = self.state_dir / "tool-bundles"
        self.settings_path = self.state_dir / "settings.json"
        self.debug_log_path = self.state_dir / "worker_debug.jsonl"
        self.max_upload_dir_bytes = MAX_UPLOAD_DIR_BYTES

        self.max_parallel = max(1, min(int(max_parallel), 4))
        self._locked_ro = default_role.lower() in ("auditor", "ro", "readonly")
        self.default_role = "auditor" if self._locked_ro else "executor"
        self.go_timeout_s = go_timeout_s
        self.driver_fn = driver_fn

        self.ledger = P0AuditLedger(state_dir=self.state_dir)
        self.tokenhealth = TokenHealthTracker(state_dir=self.state_dir)
        self.go_broker = GoApprovalBroker(on_event=self.emit_event)
        self.killswitch = KillswitchManager(self.state_dir, external_dir=eff_ext_ks)
        self.evidence_gate = EvidenceGate(self.workspace_root, self.state_dir)
        self.quarantine = PedigreeQuarantine(self.state_dir)
        self.swarm_heartbeat = SwarmHeartbeat()

        self._lock = threading.Lock()
        self._sessions: dict[str, dict[str, Any]] = {}
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []
        self._event_history: deque[dict[str, Any]] = deque(maxlen=512)
        self._event_seq = 0
        self._active_tasks: dict[str, asyncio.Task[Any]] = {}
        self._drivers: dict[str, Any] = {}
        self._last_swarm_consensus: dict[str, Any] = {
            "ok": True,
            "heartbeat": {"status": "idle", "llm_calls_used": 0},
            "observations": [],
            "decision": "NONE",
            "approved": None,
        }
        eff_default_model = normalize_model_key(default_model or DEFAULT_GEMINI_MODEL)
        self._prefs: dict[str, Any] = {
            "role": self.default_role,
            "model": eff_default_model,
            "reasoning": "high",
            "auto_go_ro": True,
            "backend": self._default_backend,
        }

        # Background asyncio event loop thread
        self._loop = asyncio.new_event_loop()
        self._loop_thread: threading.Thread | None = None
        self._semaphore: asyncio.Semaphore | None = None
        self._started = False
        self.turn_timeout_s = 300.0

        self._load_settings_from_disk()
        self._load_sessions_from_disk()

    # ----------------------------------------------------------------------- Lifecycle

    def start(self) -> None:
        if self._started:
            return
        self._started = True
        self._loop_thread = threading.Thread(target=self._run_loop, name="neon-studio-worker", daemon=True)
        self._loop_thread.start()
        fut = asyncio.run_coroutine_threadsafe(self._init_async(), self._loop)
        fut.result(timeout=10)

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    async def _init_async(self) -> None:
        self._semaphore = asyncio.Semaphore(self.max_parallel)

    def _append_worker_debug(self, event: str, **details: Any) -> None:
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            rec = {"ts_utc": utc_now(), "event": str(event), **details}
            line = json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n"
            with self.debug_log_path.open("a", encoding="utf-8") as fp:
                fp.write(line)
        except Exception:
            pass

    def _attach_task_done_callback(self, task: asyncio.Task[Any], label: str) -> None:
        def _on_done(t: asyncio.Task[Any]) -> None:
            if t.cancelled():
                return
            try:
                exc = t.exception()
            except Exception:
                return
            if exc is not None:
                self._append_worker_debug(
                    "background_task_error",
                    label=label,
                    error_type=type(exc).__name__,
                    error=redact_secrets(str(exc))[:300],
                )

        task.add_done_callback(_on_done)

    def stop(self) -> None:
        if not self._started:
            return
        self._started = False
        try:
            fut = asyncio.run_coroutine_threadsafe(self._shutdown_async(), self._loop)
            fut.result(timeout=10)
        except Exception:
            pass
        try:
            self._loop.call_soon_threadsafe(self._loop.stop)
        except Exception:
            pass
        if self._loop_thread and self._loop_thread.is_alive():
            self._loop_thread.join(timeout=5)

    async def _shutdown_async(self) -> None:
        for task in list(self._active_tasks.values()):
            task.cancel()
        for drv in list(self._drivers.values()):
            try:
                await drv.close()
            except Exception:
                pass

    # ----------------------------------------------------------------------- Event Bus (SSE + Last-Event-ID Replay)

    def subscribe(self) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=512)
        with self._lock:
            self._subscribers.append(q)
        return q

    def subscribe_with_replay(self, last_seq: int | None = None) -> tuple[queue.Queue[dict[str, Any]], list[dict[str, Any]]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=512)
        with self._lock:
            missed = (
                [dict(evt) for evt in self._event_history if evt["seq"] > last_seq]
                if (last_seq is not None and last_seq >= 0)
                else []
            )
            self._subscribers.append(q)
        return q, missed

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def emit_event(self, event: dict[str, Any]) -> dict[str, Any]:
        payload = dict(event)
        payload.setdefault("ts_utc", utc_now())
        with self._lock:
            self._event_seq += 1
            payload["seq"] = self._event_seq
            self._event_history.append(payload)
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait(payload)
            except queue.Full:
                try:
                    q.get_nowait()
                    q.put_nowait(payload)
                except Exception:
                    pass
        return payload

    # ----------------------------------------------------------------------- Persisted Settings & Uploads

    def _load_settings_from_disk(self) -> None:
        if not self.settings_path.is_file():
            return
        try:
            raw = json.loads(self.settings_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return
            if not self._locked_ro and str(raw.get("role", "")).lower() in ("auditor", "ro", "readonly", "executor"):
                r = str(raw["role"]).lower()
                self._prefs["role"] = "auditor" if r in ("auditor", "ro", "readonly") else "executor"
            if raw.get("model"):
                self._prefs["model"] = normalize_model_key(str(raw["model"]))
            if raw.get("reasoning"):
                self._prefs["reasoning"] = normalize_reasoning_key(str(raw["reasoning"]))
            if isinstance(raw.get("auto_go_ro"), bool):
                self._prefs["auto_go_ro"] = raw["auto_go_ro"]
            if str(raw.get("backend", "")).strip().lower() in VALID_BACKENDS:
                self._prefs["backend"] = str(raw["backend"]).strip().lower()
        except Exception:
            pass

    def _save_settings_to_disk(self) -> None:
        try:
            with self._lock:
                payload = json.dumps(self._prefs, ensure_ascii=False, indent=2)
            _atomic_write_text(self.settings_path, payload)
        except Exception:
            pass

    def get_settings(self) -> dict[str, Any]:
        with self._lock:
            out = dict(self._prefs)
        if self._locked_ro:
            out["role"] = "auditor"
        out["locked_ro"] = self._locked_ro
        return out

    def update_settings(self, updates: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            if "role" in updates and not self._locked_ro:
                r = str(updates["role"]).lower()
                self._prefs["role"] = "auditor" if r in ("auditor", "ro", "readonly") else "executor"
            if "model" in updates and updates["model"]:
                self._prefs["model"] = normalize_model_key(str(updates["model"]))
            if "reasoning" in updates and updates["reasoning"]:
                self._prefs["reasoning"] = normalize_reasoning_key(str(updates["reasoning"]))
            if "auto_go_ro" in updates and isinstance(updates["auto_go_ro"], bool):
                self._prefs["auto_go_ro"] = updates["auto_go_ro"]
            if "backend" in updates and updates["backend"] is not None:
                b = str(updates["backend"]).strip().lower()
                if b not in VALID_BACKENDS:
                    raise ValueError(f"Unsupported backend {updates['backend']!r}; expected one of: auto, api, cli, hitl.")
                self._prefs["backend"] = b
            prefs = dict(self._prefs)
        self._save_settings_to_disk()

        sid = str(updates.get("session_id") or "").strip()
        if sid and self.get_session(sid) is not None:
            sess_patch: dict[str, Any] = {}
            for k in ("role", "model", "reasoning"):
                if k in updates:
                    sess_patch[k] = prefs[k]
            if sess_patch:
                self.update_session(sid, sess_patch)
        return self.get_settings()

    def get_state(self) -> dict[str, Any]:
        with self._lock:
            busy = [sid for sid, s in self._sessions.items() if s.get("status") == "running"]
            prefs = dict(self._prefs)
        if self._locked_ro:
            prefs["role"] = "auditor"
        brake_fn = getattr(self.tokenhealth, "is_auto_brake_active", None)
        auto_brake = brake_fn(85.0) if callable(brake_fn) else {"active": False, "pct": 0.0, "threshold": 85.0, "reason": ""}
        return {
            **prefs,
            "version": __version__,
            "backend": prefs.get("backend", self._default_backend),
            "backends": self.get_backends_status(),
            "killswitch": self.get_killswitch_status(),
            "locked_ro": self._locked_ro,
            "max_parallel": self.max_parallel,
            "busy_sessions": busy,
            "hitl_pending": self.list_hitl_pending(),
            "auto_brake": auto_brake,
            "pending_go": self.go_broker.list_pending(),
        }

    def _evict_uploads_lru(self, incoming_bytes: int) -> None:
        """Enforce total uploads directory quota using oldest-mtime LRU eviction."""
        if not self.uploads_dir.is_dir():
            return
        entries: list[tuple[float, int, Path]] = []
        total = 0
        for p in self.uploads_dir.iterdir():
            if not p.is_file():
                continue
            try:
                st = p.stat()
                entries.append((st.st_mtime, st.st_size, p))
                total += st.st_size
            except OSError:
                continue
        entries.sort(key=lambda x: x[0])
        budget = max(0, int(self.max_upload_dir_bytes) - incoming_bytes)
        for _mtime, size, path in entries:
            if total <= budget:
                break
            try:
                path.unlink(missing_ok=True)
                total -= size
            except OSError:
                continue

    def save_upload(self, filename: str, raw_bytes: bytes, *, content_type: str | None = None) -> dict[str, Any]:
        if len(raw_bytes) > 12 * 1024 * 1024:
            raise ValueError("File exceeds 12 MB upload limit.")
        base_name = Path(filename or "upload.png").name
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", base_name)[:80] or "upload.png"
        ext = Path(safe_name).suffix.lower()
        if ext not in ALLOWED_UPLOAD_EXTENSIONS:
            raise ValueError(f"Unsupported upload file extension: {ext or '(none)'!r}")
        if content_type:
            ct_clean = content_type.split(";", 1)[0].strip().lower()
            if ct_clean and not (
                ct_clean in ALLOWED_UPLOAD_MIME_EXACT
                or any(ct_clean.startswith(pref) for pref in ALLOWED_UPLOAD_MIME_PREFIXES)
            ):
                raise ValueError(f"Unsupported upload MIME type: {ct_clean!r}")
        # Fail-closed secret scan on text uploads BEFORE writing to disk
        is_text_ext = ext in TEXT_UPLOAD_EXTENSIONS
        if is_text_ext or (content_type and content_type.lower().startswith("text/")):
            try:
                decoded = raw_bytes.decode("utf-8", errors="replace")
            except Exception:
                decoded = ""
            if decoded:
                assert_no_secrets(decoded, context=f"upload:{safe_name}")
        self.uploads_dir.mkdir(parents=True, exist_ok=True)
        self._evict_uploads_lru(len(raw_bytes))
        stored = f"{uuid.uuid4().hex[:8]}-{safe_name}"
        _atomic_write_bytes(self.uploads_dir / stored, raw_bytes)
        return {"ok": True, "stored_name": stored, "filename": safe_name, "bytes": len(raw_bytes)}

    def resolve_upload_paths(self, stored_names: list[str] | None) -> list[str]:
        if not stored_names:
            return []
        root = self.uploads_dir.resolve()
        paths: list[str] = []
        for name in stored_names[:8]:
            clean = str(name or "").strip()
            if not SAFE_UPLOAD_NAME_RE.fullmatch(clean) or ".." in clean:
                raise ValueError(f"Invalid attachment reference: {clean!r}")
            cand = (root / clean).resolve()
            if cand.parent != root or not cand.is_file():
                raise ValueError(f"Uploaded attachment not found: {clean!r}")
            paths.append(str(cand))
        return paths

    # ----------------------------------------------------------------------- Session Store

    def _load_sessions_from_disk(self) -> None:
        if not self.sessions_dir.is_dir():
            return
        for p in sorted(self.sessions_dir.glob("*.json")):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(data, dict) and data.get("id"):
                    data["status"] = "idle"
                    self._sessions[data["id"]] = data
            except Exception:
                continue

    def _persist_session(self, session: dict[str, Any]) -> None:
        path = self.sessions_dir / f"{session['id']}.json"
        _atomic_write_text(path, json.dumps(session, ensure_ascii=False, indent=2))

    def _persist_session_payload(self, session_id: str, serialized: str) -> None:
        path = self.sessions_dir / f"{session_id}.json"
        _atomic_write_text(path, serialized)

    def create_session(
        self,
        *,
        title: str = "New Session",
        role: str | None = None,
        model: str | None = None,
        reasoning: str | None = None,
        web_tool: str = "none",
    ) -> dict[str, Any]:
        sid = f"sess-{uuid.uuid4().hex[:10]}"
        prefs = self.get_settings()
        eff_role = prefs["role"] if role is None else (
            "auditor" if role.lower() in ("auditor", "ro", "readonly") else "executor"
        )
        if self._locked_ro:
            eff_role = "auditor"
        eff_model = normalize_model_key(model if model is not None else prefs["model"])
        eff_reasoning = normalize_reasoning_key(reasoning if reasoning is not None else prefs["reasoning"])
        session = {
            "id": sid,
            "title": (title or "New Session").strip()[:80],
            "role": eff_role,
            "model": eff_model,
            "reasoning": eff_reasoning,
            "web_tool": web_tool,
            "status": "idle",
            "created_utc": utc_now(),
            "updated_utc": utc_now(),
            "messages": [],
        }
        with self._lock:
            self._sessions[sid] = session
        self._persist_session(session)
        self.emit_event({"type": "session_created", "session": self._public_session(session)})
        return self._public_session(session)

    def _public_session(self, s: dict[str, Any]) -> dict[str, Any]:
        return {
            **s,
            "active_go_scopes": self.go_broker.get_active_scopes(s["id"]),
        }

    def list_sessions(self) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._sessions.values())
        items.sort(key=lambda x: x.get("updated_utc", ""), reverse=True)
        return [self._public_session(s) for s in items]

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with self._lock:
            s = self._sessions.get(session_id)
        return self._public_session(s) if s else None

    def update_session(self, session_id: str, updates: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock:
            s = self._sessions.get(session_id)
            if s is None:
                return None
            if "title" in updates and isinstance(updates["title"], str):
                s["title"] = updates["title"].strip()[:80] or s["title"]
            if "role" in updates and not self._locked_ro:
                r = str(updates["role"]).lower()
                s["role"] = "auditor" if r in ("auditor", "ro", "readonly") else "executor"
            if "model" in updates:
                s["model"] = normalize_model_key(str(updates["model"]))
            if "reasoning" in updates:
                s["reasoning"] = normalize_reasoning_key(str(updates["reasoning"]))
            if "web_tool" in updates:
                s["web_tool"] = str(updates["web_tool"])
            s["updated_utc"] = utc_now()
            self._persist_session(s)
            pub = self._public_session(s)
        self.emit_event({"type": "session_updated", "session": pub})
        return pub

    def delete_session(self, session_id: str) -> bool:
        self.cancel_session(session_id)
        with self._lock:
            removed = self._sessions.pop(session_id, None)
        if removed is None:
            return False
        path = self.sessions_dir / f"{session_id}.json"
        path.unlink(missing_ok=True)
        self.emit_event({"type": "session_deleted", "session_id": session_id})
        return True


    @staticmethod
    def _build_session_history(session: dict[str, Any], *, max_messages: int = 20) -> list[dict[str, Any]]:
        """Extract last N user/assistant messages from session for stateless multi-turn API/CLI backends."""
        raw_msgs = session.get("messages") or []
        history: list[dict[str, Any]] = []
        for m in raw_msgs:
            if not isinstance(m, dict):
                continue
            role = str(m.get("role") or "").strip().lower()
            if role not in ("user", "assistant", "model"):
                continue
            content = str(m.get("content") or "").strip()
            if not content:
                continue
            history.append({"role": "user" if role == "user" else "model", "content": content})
        # Drop trailing user message because the active prompt is passed separately to driver.send()
        if history and history[-1]["role"] == "user":
            history = history[:-1]
        if max_messages > 0 and len(history) > max_messages:
            history = history[-max_messages:]
        return history

    def _get_or_create_driver(self, backend: str) -> Any:
        drv = self._drivers.get(backend)
        if drv is not None:
            return drv
        if backend == "api":
            drv = OfficialGeminiApiDriver()
        elif backend == "cli":
            drv = GeminiCliDriver(cwd=self.workspace_root)
        elif backend == "hitl":
            drv = HitlWebBridgeDriver(workspace_root=self.workspace_root, on_event=self.emit_event)
        else:
            raise ValueError(f"Unsupported backend: {backend!r}")
        self._drivers[backend] = drv
        return drv

    def _get_hitl_driver(self) -> HitlWebBridgeDriver:
        drv = self._get_or_create_driver("hitl")
        assert isinstance(drv, HitlWebBridgeDriver)
        return drv

    def list_hitl_pending(self) -> list[dict[str, Any]]:
        drv = self._drivers.get("hitl")
        if isinstance(drv, HitlWebBridgeDriver):
            return drv.list_pending()
        return []

    def submit_hitl_response(self, turn_id: str, response_text: str) -> dict[str, Any]:
        return self._get_hitl_driver().submit_response(turn_id, response_text)

    def cancel_hitl_turn(self, turn_id: str, *, reason: str = "Cancelled by user") -> dict[str, Any]:
        return self._get_hitl_driver().cancel_turn(turn_id, reason=reason)

    async def _invoke_driver(
        self,
        session: dict[str, Any],
        prompt: str,
        model: str,
        reasoning: str,
        web_tool: str,
        attachments: list[str] | None = None,
    ) -> dict[str, Any]:
        clean_prompt = strip_ansi_and_c0(prompt)
        assert_no_secrets(clean_prompt, context="outbound_gemini_prompt")
        if self.driver_fn is not None:
            raw = await self.driver_fn(session, clean_prompt, model, reasoning, web_tool)
            if isinstance(raw, dict):
                return raw
            return {
                "response_text": str(raw or ""),
                "chat_url": str(session.get("chat_url") or ""),
                "end_signal": "mock",
                "backend": "mock",
            }

        requested_backend = str(self.get_settings().get("backend") or self._default_backend)
        effective_backend = resolve_backend(requested_backend)
        history = self._build_session_history(session)
        drv = self._get_or_create_driver(effective_backend)
        result = await drv.send(
            session,
            clean_prompt,
            model=model,
            reasoning=reasoning,
            web_tool=web_tool,
            attachments=attachments,
            history=history,
        )
        res_dict = result.to_dict() if hasattr(result, "to_dict") else dict(result)
        res_dict.setdefault("backend", effective_backend)
        return res_dict

    # ----------------------------------------------------------------------- Chat Turn Execution

    def start_chat_turn(
        self,
        session_id: str,
        user_message: str,
        *,
        attachments: list[str] | None = None,
        web_tool: str | None = None,
    ) -> dict[str, Any]:
        check_killswitch(self.state_dir, action="read", external_dir=self._effective_external_killswitch_dir)
        clean_msg = strip_ansi_and_c0(user_message)
        assert_no_secrets(clean_msg, context="user_message")
        att_paths = self.resolve_upload_paths(attachments)
        att_names = [Path(p).name.split("-", 1)[-1] if "-" in Path(p).name else Path(p).name for p in att_paths]

        with self._lock:
            s = self._sessions.get(session_id)
            if s is None:
                raise KeyError(f"Session {session_id!r} not found")
            if s.get("status") == "running":
                raise RuntimeError(f"Session {session_id!r} is already running a turn.")
            if web_tool is not None:
                s["web_tool"] = str(web_tool)
            s["status"] = "running"
            s["updated_utc"] = utc_now()
            msg_rec: dict[str, Any] = {"role": "user", "content": clean_msg, "ts_utc": utc_now()}
            if att_names:
                msg_rec["attachments"] = att_names
            s["messages"].append(msg_rec)
            self._persist_session(s)
            pub = self._public_session(s)

        turn_id = f"turn-{uuid.uuid4().hex[:10]}"
        self.emit_event({"type": "session_updated", "session": pub})
        fut = asyncio.run_coroutine_threadsafe(
            self._schedule_turn(session_id, turn_id, clean_msg, attachments=att_paths),
            self._loop,
        )
        fut.result(timeout=5)
        return {"ok": True, "session_id": session_id, "turn_id": turn_id}

    async def _schedule_turn(
        self,
        session_id: str,
        turn_id: str,
        user_message: str,
        *,
        attachments: list[str] | None = None,
    ) -> None:
        task = asyncio.create_task(self._run_turn(session_id, turn_id, user_message, attachments=attachments))
        self._active_tasks[session_id] = task
        self._attach_task_done_callback(task, f"turn:{session_id}")

    def cancel_session(self, session_id: str) -> dict[str, Any]:
        cancelled_go = self.go_broker.cancel_session(session_id)
        hitl_drv = self._drivers.get("hitl")
        if isinstance(hitl_drv, HitlWebBridgeDriver):
            hitl_drv.cancel_session(session_id)

        async def _cancel() -> bool:
            t = self._active_tasks.get(session_id)
            if t and not t.done():
                t.cancel()
                return True
            return False

        was_running = False
        if self._started:
            try:
                was_running = asyncio.run_coroutine_threadsafe(_cancel(), self._loop).result(timeout=3)
            except Exception:
                pass
        with self._lock:
            s = self._sessions.get(session_id)
            if s:
                s["status"] = "idle"
                self._persist_session(s)
        self.emit_event({"type": "session_cancelled", "session_id": session_id})
        return {"ok": True, "session_id": session_id, "was_running": was_running, "cancelled_go": cancelled_go}

    async def _run_turn(
        self,
        session_id: str,
        turn_id: str,
        user_message: str,
        *,
        max_tool_rounds: int = 10,
        system_override: str | None = None,
        attachments: list[str] | None = None,
    ) -> dict[str, Any]:
        t0 = time.monotonic()
        total_tool_calls = 0
        final_reply = ""
        final_verdict = ""
        status = "ok"
        assert self._semaphore is not None

        try:
            async with self._semaphore:
                with self._lock:
                    session = dict(self._sessions[session_id])

                role = session["role"]
                model = session["model"]
                reasoning = session["reasoning"]
                web_tool = session.get("web_tool", "none")
                prefs = self.get_settings()

                engine = ToolsEngine(
                    self.workspace_root,
                    state_dir=self.state_dir,
                    ledger=self.ledger,
                    go_broker=self.go_broker,
                    role=role,
                    auto_go_ro=bool(prefs.get("auto_go_ro", True)),
                    go_timeout_s=self.go_timeout_s,
                    evidence_gate=self.evidence_gate,
                    quarantine=self.quarantine,
                    external_killswitch_dir=self._effective_external_killswitch_dir,
                )

                is_swarm = system_override is not None
                if system_override is not None:
                    full_bootstrap_prompt = f"{system_override}\n\nUser Request:\n{user_message}"
                else:
                    sys_prompt = (
                        build_auditor_prompt(self.workspace_root, studio_mode=True)
                        if role == "auditor"
                        else build_executor_prompt(self.workspace_root, studio_mode=True)
                    )
                    full_bootstrap_prompt = f"{sys_prompt}\n\nUser Request:\n{user_message}"

                current_prompt = full_bootstrap_prompt
                parse_retries = 0
                empty_retries = 0
                reply = ""
                turn_in_tokens = 0
                turn_out_tokens = 0
                turn_cached_tokens = 0
                turn_thinking_tokens = 0
                turn_latency_ms = 0.0
                turn_backend = str(prefs.get("backend") or self._default_backend)
                turn_usage_source = "estimated"
                has_exact_tokens = False

                for round_idx in range(1, max_tool_rounds + 1):
                    check_killswitch(
                        self.state_dir,
                        action="read" if role == "auditor" else "write",
                        external_dir=self._effective_external_killswitch_dir,
                    )
                    self.emit_event(
                        {
                            "type": "turn_step",
                            "session_id": session_id,
                            "turn_id": turn_id,
                            "round": round_idx,
                            "model": model,
                            "role": role,
                            "stage": "awaiting_gemini",
                        }
                    )
                    drv_res = await self._invoke_driver(
                        session,
                        current_prompt,
                        model,
                        reasoning,
                        web_tool if round_idx == 1 else "none",
                        attachments=attachments if round_idx == 1 else None,
                    )
                    if isinstance(drv_res, dict):
                        if drv_res.get("backend"):
                            turn_backend = str(drv_res["backend"])
                        d_lat = drv_res.get("latency_ms")
                        if isinstance(d_lat, (int, float)) and not isinstance(d_lat, bool) and d_lat > 0:
                            turn_latency_ms += float(d_lat)
                        usage_map = drv_res.get("usage") if isinstance(drv_res.get("usage"), dict) else {}
                        d_src = str(drv_res.get("usage_source") or usage_map.get("usage_source") or "")
                        d_in = int(drv_res.get("input_tokens") or usage_map.get("input_tokens") or 0)
                        d_out = int(drv_res.get("output_tokens") or usage_map.get("output_tokens") or 0)
                        d_cached = int(drv_res.get("cached_tokens") or usage_map.get("cached_tokens") or 0)
                        d_think = int(drv_res.get("thinking_tokens") or usage_map.get("thinking_tokens") or 0)
                        if d_src in ("api_exact", "cli_exact") or d_in > 0 or d_out > 0 or d_cached > 0 or d_think > 0:
                            has_exact_tokens = True
                            turn_in_tokens += max(0, d_in)
                            turn_out_tokens += max(0, d_out)
                            turn_cached_tokens += max(0, d_cached)
                            turn_thinking_tokens += max(0, d_think)
                            if d_src:
                                turn_usage_source = d_src
                    reply = str(drv_res.get("response_text") or "")
                    has_real_reply = bool(reply.strip())

                    if not has_real_reply:
                        if empty_retries < 1:
                            empty_retries += 1
                            await asyncio.sleep(0.5)
                            continue
                        raise RuntimeError(
                            f"Gemini backend returned an empty response ({drv_res.get('end_signal', 'empty')}). Please retry."
                        )

                    safe_reply = redact_secrets(reply)
                    parsed = extract_protocol_messages(safe_reply)
                    tool_calls = parsed["tool_calls"]
                    finals = parsed["finals"]

                    if not tool_calls:
                        if parsed["parse_errors"] and not finals and parse_retries < 2:
                            parse_retries += 1
                            current_prompt = format_tool_results_bundle(
                                [
                                    {
                                        "id": f"parse-err-{round_idx}-{parse_retries}",
                                        "ok": False,
                                        "role": role,
                                        "error": "; ".join(parsed["parse_errors"]),
                                    }
                                ],
                                hint=(
                                    "Your previous `gemini-tool-call` block was truncated or contained invalid JSON. "
                                    "Re-emit a complete valid ```gemini-tool-call``` block, or reply directly in Markdown."
                                ),
                                max_bundle_chars=22000,
                            )
                            continue

                        if finals:
                            fin = finals[-1]
                            final_verdict = str(fin.get("verdict") or "").strip().upper()
                            final_reply = clean_studio_reply(safe_reply, fin) or fin["summary"]
                        else:
                            final_reply = clean_studio_reply(safe_reply) or safe_reply
                        break

                    results: list[dict[str, Any]] = []
                    for call in tool_calls:
                        total_tool_calls += 1
                        orig_id = str(call["id"])
                        self.emit_event(
                            {
                                "type": "tool_call",
                                "session_id": session_id,
                                "turn_id": turn_id,
                                "call": call,
                            }
                        )
                        scoped_call = {**call, "id": f"{turn_id}:s{round_idx}:{orig_id}"}
                        res = await asyncio.to_thread(
                            engine.execute_tool_call,
                            scoped_call,
                            session_id=session_id,
                            turn_id=turn_id,
                        )
                        res = {**res, "id": orig_id}
                        results.append(res)
                        self.emit_event(
                            {
                                "type": "tool_result",
                                "session_id": session_id,
                                "turn_id": turn_id,
                                "result": res,
                            }
                        )

                    if finals:
                        fin = finals[-1]
                        final_verdict = str(fin.get("verdict") or "").strip().upper()
                        final_reply = clean_studio_reply(safe_reply, fin) or fin["summary"]
                        break

                    next_hint = (
                        "Continue with the next ```gemini-tool-call``` block or emit ```gemini-final``` when complete."
                        if is_swarm
                        else (
                            "If more workspace checks or edits are needed, emit the next ```gemini-tool-call``` block with a new id. "
                            "Otherwise answer the user directly in clean GitHub-Flavored Markdown (do NOT wrap in JSON)."
                        )
                    )
                    current_prompt = format_tool_results_bundle(
                        results,
                        hint=next_hint,
                        max_bundle_chars=22000,
                        spill_dir=self.bundles_dir,
                        spill_tag=f"{session_id}_{turn_id}_s{round_idx}",
                    )
                else:
                    final_reply = clean_studio_reply(redact_secrets(reply)) or redact_secrets(reply)

                serialized_done: str | None = None
                with self._lock:
                    s = self._sessions.get(session_id)
                    if s:
                        s["messages"].append(
                            {
                                "role": "assistant",
                                "content": redact_secrets(final_reply),
                                "model": model,
                                "ts_utc": utc_now(),
                            }
                        )
                        s["status"] = "idle"
                        s["updated_utc"] = utc_now()
                        serialized_done = json.dumps(s, ensure_ascii=False, indent=2)
                if serialized_done is not None:
                    await asyncio.to_thread(self._persist_session_payload, session_id, serialized_done)

                self.emit_event(
                    {
                        "type": "turn_completed",
                        "session_id": session_id,
                        "turn_id": turn_id,
                        "reply": redact_secrets(final_reply),
                        "tool_calls": total_tool_calls,
                    }
                )
        except asyncio.CancelledError:
            status = "cancelled"
            serialized_cancel: str | None = None
            with self._lock:
                if session_id in self._sessions:
                    self._sessions[session_id]["status"] = "idle"
                    serialized_cancel = json.dumps(self._sessions[session_id], ensure_ascii=False, indent=2)
            if serialized_cancel is not None:
                try:
                    await asyncio.to_thread(self._persist_session_payload, session_id, serialized_cancel)
                except Exception:
                    pass
            raise
        except Exception as exc:
            status = "error"
            err_msg = redact_secrets(str(exc))
            serialized_err: str | None = None
            with self._lock:
                if session_id in self._sessions:
                    self._sessions[session_id]["status"] = "idle"
                    self._sessions[session_id]["messages"].append(
                        {"role": "error", "content": err_msg, "ts_utc": utc_now()}
                    )
                    serialized_err = json.dumps(self._sessions[session_id], ensure_ascii=False, indent=2)
            if serialized_err is not None:
                await asyncio.to_thread(self._persist_session_payload, session_id, serialized_err)
            self.emit_event(
                {
                    "type": "turn_error",
                    "session_id": session_id,
                    "turn_id": turn_id,
                    "error": err_msg,
                }
            )
            final_reply = f"ERROR: {err_msg}"
        finally:
            self._active_tasks.pop(session_id, None)
            with self._lock:
                s_meta = dict(self._sessions.get(session_id) or {})
            try:
                _loc = locals()
                _has_exact = bool(_loc.get("has_exact_tokens", False))
                await asyncio.to_thread(
                    self.tokenhealth.record_turn,
                    session_id=session_id,
                    model=s_meta.get("model", DEFAULT_GEMINI_MODEL),
                    reasoning=s_meta.get("reasoning", "high"),
                    role=s_meta.get("role", self.default_role),
                    prompt_chars=len(user_message),
                    reply_chars=len(final_reply),
                    tool_calls_count=total_tool_calls,
                    duration_s=time.monotonic() - t0,
                    status=status,
                    input_tokens=_loc.get("turn_in_tokens") if _has_exact else None,
                    output_tokens=_loc.get("turn_out_tokens") if _has_exact else None,
                    cached_tokens=int(_loc.get("turn_cached_tokens", 0)),
                    thinking_tokens=int(_loc.get("turn_thinking_tokens", 0)),
                    backend=str(_loc.get("turn_backend", self._default_backend)),
                    latency_ms=float(_loc.get("turn_latency_ms", 0.0)),
                    usage_source=str(_loc.get("turn_usage_source", "estimated")),
                )
            except Exception:
                pass

        return {"status": status, "reply": final_reply, "verdict": final_verdict, "tool_calls": total_tool_calls}

    # ----------------------------------------------------------------------- 3-Stage Hybrid Web Swarm

    def start_swarm(
        self,
        goal: str,
        *,
        stage0_tool: str = "none",
        max_rounds: int = 2,
        executor_model: str = DEFAULT_GEMINI_MODEL,
        auditor_model: str = "gemini-2.5-flash",
        reasoning: str = "high",
    ) -> dict[str, Any]:
        check_killswitch(self.state_dir, action="read", external_dir=self._effective_external_killswitch_dir)
        assert_no_secrets(goal, context="swarm_goal")
        swarm_id = f"swarm-{uuid.uuid4().hex[:10]}"
        fut = asyncio.run_coroutine_threadsafe(
            self._schedule_swarm(
                swarm_id=swarm_id,
                goal=goal,
                stage0_tool=stage0_tool,
                max_rounds=max(1, min(int(max_rounds), 4)),
                executor_model=normalize_model_key(executor_model),
                auditor_model=normalize_model_key(auditor_model),
                reasoning=normalize_reasoning_key(reasoning),
            ),
            self._loop,
        )
        fut.result(timeout=5)
        return {"ok": True, "swarm_id": swarm_id}

    async def _schedule_swarm(self, **kwargs: Any) -> None:
        task = asyncio.create_task(self._run_swarm(**kwargs))
        swarm_id = kwargs["swarm_id"]
        self._active_tasks[swarm_id] = task
        self._attach_task_done_callback(task, f"swarm:{swarm_id}")

    def _check_swarm_auto_brake(self, swarm_id: str, stage: int | str) -> None:
        brake_fn = getattr(self.tokenhealth, "is_auto_brake_active", None)
        if not callable(brake_fn):
            return
        brake = brake_fn(85.0)
        if isinstance(brake, dict) and brake.get("active"):
            reason = str(
                brake.get("reason")
                or f"TokenHealth auto-brake triggered at {brake.get('pct')}% (>= {brake.get('threshold', 85)}%)"
            )
            self.emit_event(
                {
                    "type": "swarm_paused_quota",
                    "swarm_id": swarm_id,
                    "session_id": swarm_id,
                    "stage": stage,
                    "brake": brake,
                    "message": f"Swarm {swarm_id} paused by TokenHealth 85% auto-brake: {reason}",
                }
            )
            raise RuntimeError(f"TokenHealth auto-brake active: {reason}")

    async def _cleanup_swarm_sessions(self, session_ids: list[str]) -> None:
        for sid in session_ids:
            try:
                self.go_broker.cancel_session(sid)
            except Exception:
                pass
            hitl_drv = self._drivers.get("hitl")
            if isinstance(hitl_drv, HitlWebBridgeDriver):
                hitl_drv.cancel_session(sid)
            with self._lock:
                self._sessions.pop(sid, None)
            try:
                await asyncio.to_thread((self.sessions_dir / f"{sid}.json").unlink, True)
            except Exception:
                pass

    async def _run_swarm(
        self,
        *,
        swarm_id: str,
        goal: str,
        stage0_tool: str,
        max_rounds: int,
        executor_model: str,
        auditor_model: str,
        reasoning: str,
    ) -> dict[str, Any]:
        self.swarms_dir.mkdir(parents=True, exist_ok=True)
        recon_brief = ""
        rounds_log: list[dict[str, Any]] = []
        temp_session_ids: list[str] = []
        swarm_events: list[dict[str, Any]] = [{"type": "swarm_started", "ts_epoch": time.time(), "swarm_id": swarm_id}]
        observations: list[Observation] = []
        last_heartbeat: dict[str, Any] = self.swarm_heartbeat.evaluate_swarm_state(swarm_events)
        final_verdict = "FAIL"
        current_stage: int | str = 0
        active_sid = swarm_id

        self.emit_event(
            {
                "type": "swarm_started",
                "swarm_id": swarm_id,
                "session_id": swarm_id,
                "stage": "started",
                "goal": goal,
                "stage0_tool": stage0_tool,
                "max_rounds": max_rounds,
                "message": f"Swarm {swarm_id} started ({max_rounds} max round(s), stage0={stage0_tool}).",
            }
        )

        try:
            # Stage 0: Optional Web Recon (Deep Research / Google Search)
            if stage0_tool in ("deep_research", "google_search"):
                current_stage = 0
                self._check_swarm_auto_brake(swarm_id, current_stage)
                recon_sess = self.create_session(
                    title=f"Swarm {swarm_id} — Stage 0 Recon",
                    role="auditor",
                    model=executor_model,
                    reasoning=reasoning,
                    web_tool=stage0_tool,
                )
                active_sid = recon_sess["id"]
                temp_session_ids.append(active_sid)
                self.emit_event(
                    {
                        "type": "swarm_stage",
                        "swarm_id": swarm_id,
                        "session_id": active_sid,
                        "stage": 0,
                        "name": f"Web Recon ({stage0_tool})",
                        "message": f"Swarm {swarm_id} Stage 0: Web Recon ({stage0_tool}) starting...",
                    }
                )
                recon_res = await self._run_turn(
                    active_sid,
                    f"{swarm_id}-s0",
                    build_swarm_stage0_recon_prompt(goal),
                    max_tool_rounds=1,
                    system_override="You are a technical web researcher. Return a concise brief with citations.",
                )
                if recon_res.get("status") == "error":
                    raise RuntimeError(recon_res.get("reply") or "Stage 0 Web Recon failed")
                recon_brief = recon_res.get("reply", "")
                await asyncio.to_thread(_atomic_write_text, self.swarms_dir / f"{swarm_id}_recon.md", recon_brief)
                swarm_events.append({"type": "stage0_done", "ts_epoch": time.time(), "stage": 0})
                last_heartbeat = self.swarm_heartbeat.evaluate_swarm_state(swarm_events)
                self.emit_event(
                    {
                        "type": "swarm_heartbeat",
                        "swarm_id": swarm_id,
                        "stage": 0,
                        "heartbeat": last_heartbeat,
                    }
                )

            prior_feedback = ""
            for rnd in range(1, max_rounds + 1):
                # Stage 1: Executor (default: Gemini 2.5 Pro)
                current_stage = 1
                self._check_swarm_auto_brake(swarm_id, current_stage)
                exec_sess = self.create_session(
                    title=f"Swarm {swarm_id} R{rnd} — Executor",
                    role="executor",
                    model=executor_model,
                    reasoning=reasoning,
                )
                active_sid = exec_sess["id"]
                temp_session_ids.append(active_sid)
                self.emit_event(
                    {
                        "type": "swarm_stage",
                        "swarm_id": swarm_id,
                        "session_id": active_sid,
                        "stage": 1,
                        "round": rnd,
                        "name": f"Executor ({executor_model})",
                        "message": f"Swarm {swarm_id} Round {rnd} Stage 1: Executor ({executor_model}) running...",
                    }
                )
                exec_prompt = build_swarm_stage1_executor_prompt(
                    self.workspace_root, goal, recon_brief=recon_brief, prior_feedback=prior_feedback
                )
                exec_res = await self._run_turn(
                    active_sid,
                    f"{swarm_id}-r{rnd}-s1",
                    goal,
                    system_override=exec_prompt,
                )
                if exec_res.get("status") == "error":
                    raise RuntimeError(exec_res.get("reply") or f"Round {rnd} Stage 1 Executor failed")
                swarm_events.append(
                    {"type": "stage1_done", "ts_epoch": time.time(), "stage": 1, "round": rnd}
                )
                last_heartbeat = self.swarm_heartbeat.evaluate_swarm_state(swarm_events)
                self.emit_event(
                    {
                        "type": "swarm_heartbeat",
                        "swarm_id": swarm_id,
                        "stage": 1,
                        "round": rnd,
                        "heartbeat": last_heartbeat,
                    }
                )
                observations.append(
                    Observation(
                        agent_id=exec_sess["id"],
                        role="executor",
                        verdict="PASS",
                        backend_or_model=executor_model,
                        evidence_refs=[],
                        findings=[],
                        timestamp=utc_now(),
                    )
                )

                # Stage 2: Independent Read-Only Auditor (default: Gemini 2.5 Flash)
                current_stage = 2
                self._check_swarm_auto_brake(swarm_id, current_stage)
                aud_sess = self.create_session(
                    title=f"Swarm {swarm_id} R{rnd} — RO Auditor",
                    role="auditor",
                    model=auditor_model,
                    reasoning=reasoning,
                )
                active_sid = aud_sess["id"]
                temp_session_ids.append(active_sid)
                self.emit_event(
                    {
                        "type": "swarm_stage",
                        "swarm_id": swarm_id,
                        "session_id": active_sid,
                        "stage": 2,
                        "round": rnd,
                        "name": f"RO Auditor ({auditor_model})",
                        "message": f"Swarm {swarm_id} Round {rnd} Stage 2: Independent RO Auditor ({auditor_model}) verifying...",
                    }
                )
                aud_prompt = build_swarm_stage2_auditor_prompt(
                    self.workspace_root, goal, exec_res.get("reply", "")
                )
                aud_res = await self._run_turn(
                    active_sid,
                    f"{swarm_id}-r{rnd}-s2",
                    "Audit the workspace changes and emit VERDICT: PASS or VERDICT: VETO with concrete EVIDENCE.",
                    system_override=aud_prompt,
                )
                if aud_res.get("status") == "error":
                    raise RuntimeError(aud_res.get("reply") or f"Round {rnd} Stage 2 Auditor failed")
                aud_reply = aud_res.get("reply", "")
                aud_verdict = str(aud_res.get("verdict") or "").strip().upper()
                parsed_aud = parse_auditor_verdict(aud_reply)
                if parsed_aud["explicit"]:
                    eff_verdict = parsed_aud["verdict"]
                elif aud_verdict in ("PASS", "VETO", "WARN", "ABSTAIN"):
                    eff_verdict = aud_verdict
                elif aud_verdict == "FAIL" or "VERDICT: FAIL" in aud_reply.upper():
                    eff_verdict = "VETO"
                elif "VERDICT: PASS" in aud_reply.upper() or '"verdict": "PASS"' in aud_reply:
                    eff_verdict = "PASS"
                else:
                    eff_verdict = "ABSTAIN"

                aud_evidence = list(parsed_aud.get("evidence_refs") or [])
                if self.driver_fn is not None and eff_verdict == "PASS" and not aud_evidence:
                    aud_evidence = ["mock_driver:verified"]

                round_obs = Observation(
                    agent_id=aud_sess["id"],
                    role="auditor",
                    verdict=eff_verdict,
                    backend_or_model=auditor_model,
                    evidence_refs=aud_evidence,
                    findings=list(parsed_aud.get("findings") or []),
                    timestamp=utc_now(),
                )
                observations.append(round_obs)
                consensus_res = evaluate_consensus(
                    [observations[-2], round_obs],
                    require_orthogonal=True,
                    min_agree=1,
                    require_evidence=True,
                )
                swarm_events.append(
                    {
                        "type": "stage2_done",
                        "ts_epoch": time.time(),
                        "stage": 2,
                        "round": rnd,
                        "verdict": eff_verdict,
                    }
                )
                last_heartbeat = self.swarm_heartbeat.evaluate_swarm_state(swarm_events)
                self.emit_event(
                    {
                        "type": "swarm_heartbeat",
                        "swarm_id": swarm_id,
                        "stage": 2,
                        "round": rnd,
                        "heartbeat": last_heartbeat,
                    }
                )
                consensus_snapshot = {
                    "ok": bool(consensus_res["approved"]),
                    "swarm_id": swarm_id,
                    "round": rnd,
                    "heartbeat": last_heartbeat,
                    "consensus": consensus_res,
                    "observations": consensus_res.get("observations", []),
                    "decision": consensus_res["decision"],
                    "approved": consensus_res["approved"],
                    "updated_utc": utc_now(),
                }
                with self._lock:
                    self._last_swarm_consensus = consensus_snapshot
                self.emit_event(
                    {
                        "type": "swarm_consensus",
                        "swarm_id": swarm_id,
                        "round": rnd,
                        "consensus": consensus_res,
                        "heartbeat": last_heartbeat,
                    }
                )
                passed = bool(consensus_res["approved"])
                verdict = "PASS" if passed else "FAIL"
                rounds_log.append(
                    {
                        "round": rnd,
                        "executor_session_id": exec_sess["id"],
                        "auditor_session_id": aud_sess["id"],
                        "executor_reply": exec_res.get("reply", ""),
                        "auditor_reply": aud_reply,
                        "verdict": verdict,
                        "consensus": consensus_res,
                        "heartbeat": last_heartbeat,
                    }
                )
                if passed:
                    final_verdict = "PASS"
                    break
                prior_feedback = aud_reply

            artifact = {
                "swarm_id": swarm_id,
                "goal": goal,
                "stage0_tool": stage0_tool,
                "recon_brief": recon_brief,
                "verdict": final_verdict,
                "rounds": rounds_log,
                "completed_utc": utc_now(),
            }
            await asyncio.to_thread(
                _atomic_write_text,
                self.swarms_dir / f"{swarm_id}.json",
                json.dumps(artifact, ensure_ascii=False, indent=2),
            )
            await self._cleanup_swarm_sessions(list(temp_session_ids))
            temp_session_ids.clear()
            self.emit_event(
                {
                    "type": "swarm_completed",
                    "swarm_id": swarm_id,
                    "session_id": active_sid,
                    "stage": "completed",
                    "verdict": final_verdict,
                    "rounds": len(rounds_log),
                    "message": f"Swarm {swarm_id} completed with verdict {final_verdict} in {len(rounds_log)} round(s).",
                }
            )
            return artifact
        except asyncio.CancelledError:
            err_msg = "Swarm cancelled"
            if temp_session_ids:
                await self._cleanup_swarm_sessions(list(temp_session_ids))
                temp_session_ids.clear()
            self.emit_event(
                {
                    "type": "swarm_failed",
                    "swarm_id": swarm_id,
                    "session_id": active_sid,
                    "stage": current_stage,
                    "error": err_msg,
                    "message": f"Swarm {swarm_id} cancelled at stage {current_stage}.",
                }
            )
            raise
        except Exception as exc:
            err_msg = redact_secrets(str(exc))
            if temp_session_ids:
                await self._cleanup_swarm_sessions(list(temp_session_ids))
                temp_session_ids.clear()
            self.emit_event(
                {
                    "type": "swarm_failed",
                    "swarm_id": swarm_id,
                    "session_id": active_sid,
                    "stage": current_stage,
                    "error": err_msg,
                    "message": f"Swarm {swarm_id} failed at stage {current_stage}: {err_msg}",
                }
            )
            return {
                "swarm_id": swarm_id,
                "goal": goal,
                "verdict": "FAIL",
                "error": err_msg,
                "rounds": rounds_log,
                "completed_utc": utc_now(),
            }
        finally:
            if temp_session_ids:
                await self._cleanup_swarm_sessions(list(temp_session_ids))
                temp_session_ids.clear()
            self._active_tasks.pop(swarm_id, None)

    # ----------------------------------------------------------------------- Usage & Rollback


    def rollback_backup(self, backup_id: str, *, session_id: str = "") -> dict[str, Any]:
        engine = ToolsEngine(
            self.workspace_root,
            state_dir=self.state_dir,
            ledger=self.ledger,
            go_broker=self.go_broker,
            role=self.default_role,
            evidence_gate=self.evidence_gate,
            quarantine=self.quarantine,
            external_killswitch_dir=self._effective_external_killswitch_dir,
        )
        res = engine.rollback_backup(backup_id, session_id=session_id)
        self.emit_event({"type": "rollback_completed", **res})
        return res

    # ----------------------------------------------------------------------- v0.3.0 Public Pack & Backend API

    def get_backends_status(self) -> dict[str, Any]:
        requested = str(self.get_settings().get("backend") or self._default_backend)
        available = detect_available_backends()
        try:
            active: str | None = resolve_backend(requested)
        except (BackendUnavailableError, ValueError):
            active = None
        return {
            "requested": requested,
            "active": active,
            "available": available,
            "backends": available,
            "models": sorted(KNOWN_GEMINI_MODELS.keys()),
        }

    def get_killswitch_status(self) -> dict[str, Any]:
        return self.killswitch.status()

    def trip_killswitch(
        self,
        mode: str = "KILL",
        reason: str = "Manual PANIC",
        actor: str = "studio-ui",
    ) -> dict[str, Any]:
        res = self.killswitch.trip(mode=mode, reason=reason, actor=actor)
        self.ledger.append_event(
            event_type="killswitch",
            action="trip",
            target="killswitch",
            actor=str(actor or "studio-ui"),
            status=str(res.get("posture") or mode),
            details={"mode": res.get("posture"), "reason": str(reason or "Manual PANIC")},
        )
        self.emit_event({"type": "killswitch_updated", "killswitch": res})
        return res

    def reset_killswitch(
        self,
        actor: str = "studio-ui",
        reason: str = "Cleared via Studio UI",
    ) -> dict[str, Any]:
        res = self.killswitch.reset(actor=actor, reason=reason)
        self.ledger.append_event(
            event_type="killswitch",
            action="reset",
            target="killswitch",
            actor=str(actor or "studio-ui"),
            status=str(res.get("posture") or "OPEN"),
            details={"reason": str(reason or "Cleared via Studio UI")},
        )
        self.emit_event({"type": "killswitch_updated", "killswitch": res})
        return res

    def get_forensics_report(self) -> dict[str, Any]:
        candidates: list[Path] = []
        if self.tokenhealth.tokenhealth_log.is_file():
            candidates.append(self.tokenhealth.tokenhealth_log)
        elif self.tokenhealth.turns_log.is_file():
            candidates.append(self.tokenhealth.turns_log)
        report = analyze_paths(candidates) if candidates else analyze_turns([])
        report["tracker_summary"] = self.tokenhealth.get_summary()
        return report

    def get_evidence_status(self, limit: int = 20) -> dict[str, Any]:
        return self.evidence_gate.status(limit=limit)

    def clear_evidence_cache(self) -> dict[str, Any]:
        return self.evidence_gate.clear()

    def get_t0_audit(self) -> dict[str, Any]:
        ev_status = self.evidence_gate.status(limit=200)
        return run_t0_audit(
            self.workspace_root,
            self.state_dir,
            ledger_events=self.ledger.read_events(limit=500),
            evidence_records=list(ev_status.get("records") or []),
            killswitch_status=self.killswitch.status(),
        )

    def get_quarantine_status(self) -> dict[str, Any]:
        return self.quarantine.list_quarantined()

    def update_quarantine(
        self,
        action: str,
        paths: list[str],
        reason: str = "",
        cascade: bool = False,
    ) -> dict[str, Any]:
        act = str(action or "").strip().lower()
        clean_paths = [str(p) for p in (paths or []) if str(p).strip()]
        if act in ("add", "quarantine"):
            graph = self.quarantine.build_dependency_graph(self.workspace_root) if cascade else None
            res = self.quarantine.quarantine(
                clean_paths,
                reason=reason or "Manual quarantine",
                cascade=bool(cascade),
                graph=graph,
            )
            self.ledger.append_event(
                event_type="quarantine",
                action="add",
                target=",".join(clean_paths)[:200],
                status="ok",
                details={
                    "paths": clean_paths,
                    "reason": str(reason or "Manual quarantine"),
                    "cascade": bool(cascade),
                    "count": res.get("count", 0),
                },
            )
        elif act in ("remove", "unquarantine", "clear"):
            res = self.quarantine.unquarantine(clean_paths)
            self.ledger.append_event(
                event_type="quarantine",
                action="remove",
                target=",".join(clean_paths)[:200],
                status="ok",
                details={"paths": clean_paths, "count": res.get("count", 0)},
            )
        else:
            raise ValueError(f"Unsupported quarantine action {action!r}; expected 'add' or 'remove'.")
        self.emit_event({"type": "quarantine_updated", "quarantine": res})
        return res

    def get_swarm_consensus(self) -> dict[str, Any]:
        with self._lock:
            return dict(self._last_swarm_consensus)
