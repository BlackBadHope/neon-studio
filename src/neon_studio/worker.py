"""worker.py — Async multi-tab Playwright worker, cross-platform browser/sandbox check, and 3-Stage Hybrid Web Swarm."""
from __future__ import annotations

import asyncio
from collections import deque
import json
import os
import queue
import re
import shutil
import subprocess
import sys
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Awaitable, Callable

from neon_studio.ledger import P0AuditLedger
from neon_studio.policy import (
    assert_no_secrets,
    check_killswitch,
    default_state_dir,
    hidden_subprocess_kwargs,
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
from neon_studio.web_features import (
    CAPTCHA_IFRAME_SELECTOR,
    DEEP_RESEARCH_PROGRESS_MARKERS,
    DOM_CLEAN_RESPONSE_JS,
    PROMPT_INPUT_SELECTORS,
    RESPONSE_BODY_SELECTOR,
    RESPONSE_SELECTOR,
    SEND_BUTTON_SELECTORS,
    STOP_BUTTON_SELECTORS,
    async_attach_files,
    async_extract_immersive_panel,
    async_fetch_gemini_usage,
    async_maybe_confirm_deep_research,
    detect_signin_required,
    match_model_key,
    match_reasoning_key,
    reconstruct_fenced_blocks,
    select_model,
    select_reasoning,
    toggle_web_tool,
)

GEMINI_APP_URL = "https://gemini.google.com/app"
VALID_CHAT_URL_RE = re.compile(r"^https://gemini\.google\.com/app/[A-Za-z0-9_-]{6,}")
SAFE_UPLOAD_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,120}$")

# Hardened Chromium launch flags (keep Chromium sandbox intact, prevent ghost-window occlusion throttling)
_PW_DISABLED_FEATURES: tuple[str, ...] = (
    "AvoidUnnecessaryBeforeUnloadCheckSync",
    "DestroyProfileOnBrowserClose",
    "HttpsUpgrades",
    "HttpsFirstBalancedModeAutoEnable",
    "LensOverlay",
    "MediaRouter",
    "PaintHolding",
    "ThirdPartyStoragePartitioning",
    "AvoidCorsURLLoaderRestartOnRedirect",
    "TcpPortRandomizationWin",
    "OptimizationHints",
    "NetworkTimeServiceQuerying",
    "AimEnabled",
    "PreconnectToSearch",
    "msForceBrowserSignIn",
    "msEdgeUpdateLaunchServicesPreferredVersion",
)
_DROP_FEATURES: tuple[str, ...] = (
    "HttpsUpgrades",
    "HttpsFirstBalancedModeAutoEnable",
    "ThirdPartyStoragePartitioning",
)
_PW_DISABLE_FEATURES_ARG = "--disable-features=" + ",".join(_PW_DISABLED_FEATURES)
_OUR_DISABLE_FEATURES_ARG = "--disable-features=" + ",".join(
    f for f in _PW_DISABLED_FEATURES if f not in _DROP_FEATURES
)

_HARDENED_IGNORE_DEFAULT_ARGS: list[str] = [
    "--enable-automation",
    "--no-sandbox",
    "--disable-gpu-sandbox",
    "--disable-seccomp-filter-sandbox",
    "--disable-popup-blocking",
    "--enable-unsafe-swiftshader",
    "--unsafely-disable-devtools-self-xss-warnings",
    "--disable-ipc-flooding-protection",
    "--disable-component-update",
    "--disable-background-networking",
    "--do-not-de-elevate",
    _PW_DISABLE_FEATURES_ARG,
]

_HARDENED_LAUNCH_ARGS: list[str] = [
    _OUR_DISABLE_FEATURES_ARG,
    "--window-size=1280,900",
    "--window-position=80,80",
    "--disable-backgrounding-occluded-windows",
    "--disable-renderer-backgrounding",
]

THINKING_ACTIVE_SELECTORS: str = (
    "mat-progress-bar, mat-spinner, mat-progress-spinner, [aria-busy='true'], "
    "button:has-text('Answer now'), button:has-text('Відповісти зараз'), button:has-text('Ответить сейчас')"
)

DriverFn = Callable[[dict[str, Any], str, str, str, str], Awaitable[str | dict[str, Any]]]


# --------------------------------------------------------------------------- Cross-Platform Browser & Sandbox Audit


def detect_browser_executable() -> str | None:
    """Detect an installed Chromium-based browser across Windows, macOS, and Linux."""
    if sys.platform == "win32":
        candidates = [
            Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "Google/Chrome/Application/chrome.exe",
            Path(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")) / "Google/Chrome/Application/chrome.exe",
            Path(os.environ.get("LOCALAPPDATA", "")) / "Google/Chrome/Application/chrome.exe",
            Path(os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")) / "Microsoft/Edge/Application/msedge.exe",
            Path(os.environ.get("PROGRAMFILES", r"C:\Program Files")) / "Microsoft/Edge/Application/msedge.exe",
        ]
        for c in candidates:
            if c.is_file():
                return str(c)
        for name in ("chrome", "msedge", "chromium"):
            found = shutil.which(name)
            if found:
                return found
        return None

    if sys.platform == "darwin":
        candidates = [
            Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            Path("/Applications/Chromium.app/Contents/MacOS/Chromium"),
            Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
            Path.home() / "Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        ]
        for c in candidates:
            if c.is_file():
                return str(c)
        return shutil.which("google-chrome") or shutil.which("chromium")

    # Linux / POSIX
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge"):
        found = shutil.which(name)
        if found:
            return found
    return None


def audit_chrome_sandbox(profile_dir: Path | str | None = None) -> dict[str, Any]:
    """Cross-platform check verifying no Chromium instance for profile_dir runs with --no-sandbox."""
    target_marker = str(Path(profile_dir).resolve()).lower() if profile_dir else "chrome-profile"
    matched_pids: list[int] = []
    unsafe_pids: list[int] = []

    try:
        if sys.platform == "win32":
            shell = shutil.which("pwsh") or shutil.which("powershell")
            if shell:
                cmd = [
                    shell,
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'chrome|chromium|msedge' } "
                    "| Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress",
                ]
                proc = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=8,
                    stdin=subprocess.DEVNULL,
                    **hidden_subprocess_kwargs(),
                )
                raw = (proc.stdout or "").strip()
                if raw:
                    items = json.loads(raw)
                    if isinstance(items, dict):
                        items = [items]
                    for item in items:
                        cmdline = str(item.get("CommandLine") or "")
                        if target_marker in cmdline.lower():
                            pid = int(item.get("ProcessId") or 0)
                            matched_pids.append(pid)
                            if "--no-sandbox" in cmdline.lower():
                                unsafe_pids.append(pid)
        elif sys.platform.startswith("linux"):
            proc_root = Path("/proc")
            if proc_root.is_dir():
                for entry in proc_root.iterdir():
                    if not entry.name.isdigit():
                        continue
                    try:
                        cmdline = (entry / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore")
                    except Exception:
                        continue
                    low = cmdline.lower()
                    if any(b in low for b in ("chrome", "chromium", "msedge")) and target_marker in low:
                        pid = int(entry.name)
                        matched_pids.append(pid)
                        if "--no-sandbox" in low:
                            unsafe_pids.append(pid)
        else:
            # macOS / BSD
            proc = subprocess.run(["ps", "-eo", "pid,command"], capture_output=True, text=True, timeout=8)
            for line in (proc.stdout or "").splitlines():
                low = line.lower()
                if any(b in low for b in ("chrome", "chromium", "msedge")) and target_marker in low:
                    parts = line.strip().split(None, 1)
                    if parts and parts[0].isdigit():
                        pid = int(parts[0])
                        matched_pids.append(pid)
                        if "--no-sandbox" in low:
                            unsafe_pids.append(pid)
    except Exception as exc:
        return {
            "ok": True,
            "platform": sys.platform,
            "matched_pids": matched_pids,
            "unsafe_pids": unsafe_pids,
            "warning": str(exc),
        }

    return {
        "ok": len(unsafe_pids) == 0,
        "platform": sys.platform,
        "matched_pids": matched_pids,
        "unsafe_pids": unsafe_pids,
    }


def _list_win32_browser_procs() -> list[dict[str, Any]]:
    if sys.platform != "win32":
        return []
    shell = shutil.which("pwsh") or shutil.which("powershell")
    if not shell:
        return []
    cmd = [
        shell,
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Get-CimInstance Win32_Process | Where-Object { $_.Name -match 'chrome|chromium|msedge' } "
        "| Select-Object ProcessId,ParentProcessId,CommandLine | ConvertTo-Json -Compress",
    ]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=8, stdin=subprocess.DEVNULL, **hidden_subprocess_kwargs()
        )
        raw = (proc.stdout or "").strip()
        if not raw:
            return []
        items = json.loads(raw)
        if isinstance(items, dict):
            items = [items]
        return items if isinstance(items, list) else []
    except Exception:
        return []


def _find_profile_root_pid(profile_dir: Path) -> int:
    if sys.platform != "win32":
        return 0
    prof_norm = str(profile_dir.resolve()).replace("/", "\\").lower().rstrip("\\")
    for item in _list_win32_browser_procs():
        cmd = str(item.get("CommandLine") or "").replace("/", "\\").replace('"', "").lower()
        if cmd and "--type=" not in cmd and f"--user-data-dir={prof_norm}" in cmd:
            return int(item.get("ProcessId") or 0)
    return 0


def _find_pid_tree_hwnds(root_pid: int, *, profile_dir: Path | None = None) -> list[int]:
    if sys.platform != "win32" or not root_pid:
        return []
    try:
        import ctypes
        from ctypes import wintypes

        procs = _list_win32_browser_procs()
        if profile_dir is not None:
            prof_norm = str(profile_dir.resolve()).replace("/", "\\").lower().rstrip("\\")
            verified = False
            for p in procs:
                if int(p.get("ProcessId") or 0) == root_pid:
                    cmd = str(p.get("CommandLine") or "").replace("/", "\\").replace('"', "").lower()
                    if f"--user-data-dir={prof_norm}" in cmd:
                        verified = True
                    break
            if not verified:
                return []

        children: dict[int, list[int]] = {}
        for p in procs:
            ppid = int(p.get("ParentProcessId") or 0)
            cpid = int(p.get("ProcessId") or 0)
            if cpid:
                children.setdefault(ppid, []).append(cpid)
        pids: set[int] = {root_pid}
        stack = [root_pid]
        while stack:
            cur = stack.pop()
            for ch in children.get(cur, []):
                if ch not in pids:
                    pids.add(ch)
                    stack.append(ch)

        user32 = ctypes.windll.user32
        hwnds: list[int] = []

        @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        def _enum_cb(hwnd: int, _lparam: int) -> bool:
            pid = wintypes.DWORD(0)
            user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
            if pid.value in pids and user32.GetWindow(hwnd, 4) == 0:
                cls_buf = ctypes.create_unicode_buffer(128)
                user32.GetClassNameW(hwnd, cls_buf, 128)
                if cls_buf.value.startswith("Chrome_WidgetWin"):
                    if user32.IsWindowVisible(hwnd) or user32.IsIconic(hwnd):
                        hwnds.append(int(hwnd))
            return True

        user32.EnumWindows(_enum_cb, 0)
        return hwnds
    except Exception:
        return []


def ghost_hide_chrome_windows(root_pid: int, *, profile_dir: Path | None = None) -> int:
    """Ghost-hide isolated Chrome on Windows (alpha=0, click-through, no taskbar icon, NOT minimized -> zero Win11 DWM throttling)."""
    if sys.platform != "win32" or not root_pid:
        return 0
    try:
        import ctypes

        user32 = ctypes.windll.user32
        hwnds = _find_pid_tree_hwnds(root_pid, profile_dir=profile_dir)
        GWL_EXSTYLE = -20
        WS_EX_TRANSPARENT = 0x00000020
        WS_EX_TOOLWINDOW = 0x00000080
        WS_EX_APPWINDOW = 0x00040000
        WS_EX_LAYERED = 0x00080000
        WS_EX_NOACTIVATE = 0x08000000
        LWA_ALPHA = 0x00000002
        HWND_BOTTOM = 1
        SWP_NOSIZE = 0x0001
        SWP_NOMOVE = 0x0002
        SWP_NOACTIVATE = 0x0010
        SWP_FRAMECHANGED = 0x0020
        SW_HIDE = 0
        SW_SHOWNOACTIVATE = 4
        count = 0
        for hwnd in hwnds:
            ex = user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
            new_ex = (ex | WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW) & (~WS_EX_APPWINDOW)
            if new_ex != ex:
                user32.ShowWindow(hwnd, SW_HIDE)
                user32.SetWindowLongW(hwnd, GWL_EXSTYLE, new_ex)
            user32.SetLayeredWindowAttributes(hwnd, 0, 0, LWA_ALPHA)
            user32.ShowWindow(hwnd, SW_SHOWNOACTIVATE)
            user32.SetWindowPos(hwnd, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_FRAMECHANGED)
            count += 1
        return count
    except Exception:
        return 0


def show_chrome_windows(root_pid: int, *, profile_dir: Path | None = None) -> int:
    """Restore alpha=255, taskbar icon, and foreground focus strictly for isolated Chrome windows."""
    if sys.platform != "win32" or not root_pid:
        return 0
    try:
        import ctypes

        user32 = ctypes.windll.user32
        hwnds = _find_pid_tree_hwnds(root_pid, profile_dir=profile_dir)
        GWL_EXSTYLE = -20
        WS_EX_TRANSPARENT = 0x00000020
        WS_EX_TOOLWINDOW = 0x00000080
        WS_EX_LAYERED = 0x00080000
        WS_EX_NOACTIVATE = 0x08000000
        LWA_ALPHA = 0x00000002
        HWND_TOP = 0
        SWP_NOSIZE = 0x0001
        SWP_NOMOVE = 0x0002
        SWP_FRAMECHANGED = 0x0020
        SW_HIDE = 0
        SW_SHOW = 5
        SW_RESTORE = 9
        count = 0
        for hwnd in hwnds:
            ex = user32.GetWindowLongW(hwnd, GWL_EXSTYLE)
            if ex & (WS_EX_TRANSPARENT | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW):
                user32.ShowWindow(hwnd, SW_HIDE)
                new_ex = ex & (~(WS_EX_TRANSPARENT | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW))
                user32.SetWindowLongW(hwnd, GWL_EXSTYLE, new_ex)
            if ex & WS_EX_LAYERED:
                user32.SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA)
            if user32.IsIconic(hwnd):
                user32.ShowWindow(hwnd, SW_RESTORE)
            else:
                user32.ShowWindow(hwnd, SW_SHOW)
            user32.SetWindowPos(hwnd, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED)
            try:
                user32.SetForegroundWindow(hwnd)
            except Exception:
                pass
            count += 1
        return count
    except Exception:
        return 0


# --------------------------------------------------------------------------- Async Multi-Tab Worker


class NeonStudioWorker:
    """Manages isolated Playwright browser tabs, local sessions, GO approvals, and 3-Stage Hybrid Web Swarm."""

    def __init__(
        self,
        workspace_root: Path | str,
        *,
        state_dir: Path | str | None = None,
        profile_dir: Path | str | None = None,
        max_parallel: int = 4,
        default_role: str = "executor",
        go_timeout_s: float = 120.0,
        driver_fn: DriverFn | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.state_dir = Path(state_dir).resolve() if state_dir is not None else default_state_dir()
        self.profile_dir = (
            Path(profile_dir).expanduser().resolve()
            if profile_dir is not None
            else (self.state_dir / "chrome-profile")
        )
        self.sessions_dir = self.state_dir / "sessions"
        self.swarms_dir = self.state_dir / "swarms"
        self.uploads_dir = self.state_dir / "uploads"
        self.bundles_dir = self.state_dir / "tool-bundles"
        self.settings_path = self.state_dir / "settings.json"
        self.debug_log_path = self.state_dir / "worker_debug.jsonl"

        self.max_parallel = max(1, min(int(max_parallel), 4))
        self._locked_ro = default_role.lower() in ("auditor", "ro", "readonly")
        self.default_role = "auditor" if self._locked_ro else "executor"
        self.go_timeout_s = go_timeout_s
        self.driver_fn = driver_fn

        # Strictly zero background gemini.google.com polling (/usage fetched only on explicit user action)
        self._usage_poll_interval_s = 0.0

        self.ledger = P0AuditLedger(state_dir=self.state_dir)
        self.tokenhealth = TokenHealthTracker(state_dir=self.state_dir)
        self.go_broker = GoApprovalBroker(on_event=self.emit_event)

        self._lock = threading.Lock()
        self._sessions: dict[str, dict[str, Any]] = {}
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []
        self._event_history: deque[dict[str, Any]] = deque(maxlen=512)
        self._event_seq = 0
        self._active_tasks: dict[str, asyncio.Task[Any]] = {}
        self._prefs: dict[str, Any] = {
            "role": self.default_role,
            "model": "gemini-4-neon",
            "reasoning": "high",
            "auto_go_ro": True,
        }

        # Background asyncio event loop thread
        self._loop = asyncio.new_event_loop()
        self._loop_thread: threading.Thread | None = None
        self._semaphore: asyncio.Semaphore | None = None
        self._send_input_lock: asyncio.Lock | None = None
        self._playwright: Any = None
        self._browser_ctx: Any = None
        self._browser_pid: int = 0
        self._user_shown_browser: bool = False
        self._signed_in: bool = False
        self._signin_required: bool = False
        self._signin_watch_task: asyncio.Task[Any] | None = None
        self._pages: dict[str, Any] = {}
        self._page_modes: dict[str, tuple[int, str, str]] = {}
        self._usage_page: Any = None
        self._started = False
        self.turn_timeout_s = 300.0
        self.stable_s = 3.0
        self.signin_wait_s = 180.0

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
        self._send_input_lock = asyncio.Lock()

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

    @staticmethod
    def _profile_locked(profile_dir: Path) -> bool:
        lock = profile_dir / "lockfile"
        if not lock.exists():
            return False
        try:
            with lock.open("a"):
                return False
        except PermissionError:
            return True
        except Exception:
            return False

    @classmethod
    def mark_clean_exit(cls, profile_dir: Path, wait_s: float = 8.0) -> bool:
        """Patch Chromium Default/Preferences exit_type=Normal after shutdown to suppress crash-restore banners."""
        deadline = time.monotonic() + wait_s
        while cls._profile_locked(profile_dir) and time.monotonic() < deadline:
            time.sleep(0.25)
        if cls._profile_locked(profile_dir):
            return False
        pref = profile_dir / "Default" / "Preferences"
        if not pref.is_file():
            return False
        try:
            data = json.loads(pref.read_text(encoding="utf-8"))
            prof = data.setdefault("profile", {})
            if prof.get("exit_type") == "Normal" and prof.get("exited_cleanly") is True:
                return True
            prof["exit_type"] = "Normal"
            prof["exited_cleanly"] = True
            tmp = pref.with_name(f"Preferences.{os.getpid()}.tmp")
            tmp.write_text(json.dumps(data, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
            os.replace(tmp, pref)
            return True
        except Exception:
            return False

    async def _close_browser_async(self) -> None:
        was_open = self._browser_ctx is not None or self._playwright is not None
        self._pages.clear()
        self._page_modes.clear()
        self._usage_page = None
        self._browser_pid = 0
        if self._browser_ctx is not None:
            try:
                await self._browser_ctx.close()
            except Exception:
                pass
            self._browser_ctx = None
        if self._playwright is not None:
            try:
                await self._playwright.stop()
            except Exception:
                pass
            self._playwright = None
        if was_open:
            try:
                await asyncio.to_thread(self.mark_clean_exit, self.profile_dir)
            except Exception:
                pass

    async def _shutdown_async(self) -> None:
        if self._signin_watch_task and not self._signin_watch_task.done():
            self._signin_watch_task.cancel()
        for task in list(self._active_tasks.values()):
            task.cancel()
        await self._close_browser_async()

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
                self._prefs["model"] = match_model_key(str(raw["model"]))
            if raw.get("reasoning"):
                self._prefs["reasoning"] = match_reasoning_key(str(raw["reasoning"]))
            if isinstance(raw.get("auto_go_ro"), bool):
                self._prefs["auto_go_ro"] = raw["auto_go_ro"]
        except Exception:
            pass

    def _save_settings_to_disk(self) -> None:
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            self.settings_path.write_text(json.dumps(self._prefs, ensure_ascii=False, indent=2), encoding="utf-8")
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
                self._prefs["model"] = match_model_key(str(updates["model"]))
            if "reasoning" in updates and updates["reasoning"]:
                self._prefs["reasoning"] = match_reasoning_key(str(updates["reasoning"]))
            if "auto_go_ro" in updates and isinstance(updates["auto_go_ro"], bool):
                self._prefs["auto_go_ro"] = updates["auto_go_ro"]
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

    def has_profile_session_cookies(self) -> bool:
        """Metadata-only check (zero cookie values read) for first-run onboarding status."""
        if self.driver_fn is not None or self._signed_in:
            return True
        if self._signin_required:
            return False
        for rel in ("Default/Network/Cookies", "Default/Cookies", "Network/Cookies", "Cookies"):
            cand = self.profile_dir / rel
            try:
                if cand.is_file() and cand.stat().st_size > 16384:
                    return True
            except Exception:
                continue
        return False

    def get_state(self) -> dict[str, Any]:
        with self._lock:
            busy = [sid for sid, s in self._sessions.items() if s.get("status") == "running"]
            prefs = dict(self._prefs)
        if self._locked_ro:
            prefs["role"] = "auditor"
        return {
            **prefs,
            "locked_ro": self._locked_ro,
            "max_parallel": self.max_parallel,
            "busy_sessions": busy,
            "browser_running": self._browser_ctx is not None,
            "browser_visible": self._user_shown_browser,
            "signin_required": self._signin_required,
            "onboarding_needed": not self.has_profile_session_cookies(),
            "pending_go": self.go_broker.list_pending(),
        }

    def save_upload(self, filename: str, raw_bytes: bytes) -> dict[str, Any]:
        if len(raw_bytes) > 12 * 1024 * 1024:
            raise ValueError("File exceeds 12 MB upload limit.")
        base_name = Path(filename or "upload.png").name
        safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", base_name)[:80] or "upload.png"
        self.uploads_dir.mkdir(parents=True, exist_ok=True)
        stored = f"{uuid.uuid4().hex[:8]}-{safe_name}"
        (self.uploads_dir / stored).write_bytes(raw_bytes)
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
                    if data.get("chat_url") and not VALID_CHAT_URL_RE.match(str(data["chat_url"])):
                        data.pop("chat_url", None)
                        data.pop("bootstrapped_role", None)
                    self._sessions[data["id"]] = data
            except Exception:
                continue

    def _persist_session(self, session: dict[str, Any]) -> None:
        self.sessions_dir.mkdir(parents=True, exist_ok=True)
        path = self.sessions_dir / f"{session['id']}.json"
        path.write_text(json.dumps(session, ensure_ascii=False, indent=2), encoding="utf-8")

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
        eff_model = match_model_key(model if model is not None else prefs["model"])
        eff_reasoning = match_reasoning_key(reasoning if reasoning is not None else prefs["reasoning"])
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
                s["model"] = match_model_key(str(updates["model"]))
            if "reasoning" in updates:
                s["reasoning"] = match_reasoning_key(str(updates["reasoning"]))
            if "web_tool" in updates:
                s["web_tool"] = str(updates["web_tool"])
            s["updated_utc"] = utc_now()
            self._persist_session(s)
            pub = self._public_session(s)
        self.emit_event({"type": "session_updated", "session": pub})
        return pub

    def delete_session(self, session_id: str) -> bool:
        self.cancel_session(session_id)
        if self._started:
            async def _close_tab() -> None:
                pg = self._pages.pop(session_id, None)
                self._page_modes.pop(session_id, None)
                if pg is not None:
                    try:
                        if not pg.is_closed():
                            await pg.close()
                    except Exception:
                        pass

            try:
                asyncio.run_coroutine_threadsafe(_close_tab(), self._loop).result(timeout=3)
            except Exception:
                pass
        with self._lock:
            removed = self._sessions.pop(session_id, None)
        if removed is None:
            return False
        path = self.sessions_dir / f"{session_id}.json"
        path.unlink(missing_ok=True)
        self.emit_event({"type": "session_deleted", "session_id": session_id})
        return True

    # ----------------------------------------------------------------------- Playwright Browser Driver

    def open_login_browser(self, *, auto_hide_when_signed_in: bool = True) -> dict[str, Any]:
        """Launch or bring to front the isolated Chromium profile at gemini.google.com/app for manual sign-in."""
        if self.driver_fn is not None:
            return {"ok": True, "mode": "mock", "signin_required": False, "message": "Mock driver active (no browser window needed)."}
        if not self._started:
            self.start()
        fut = asyncio.run_coroutine_threadsafe(
            self._open_login_browser_async(auto_hide_when_signed_in=auto_hide_when_signed_in),
            self._loop,
        )
        return fut.result(timeout=40)

    def show_browser(self) -> dict[str, Any]:
        return self.open_login_browser(auto_hide_when_signed_in=False)

    def hide_browser(self) -> dict[str, Any]:
        if self.driver_fn is not None:
            return {"ok": True, "mode": "mock", "hidden_windows": 0}
        self._user_shown_browser = False
        pid = self._browser_pid or _find_profile_root_pid(self.profile_dir)
        self._browser_pid = pid
        hidden = ghost_hide_chrome_windows(pid, profile_dir=self.profile_dir) if pid else 0
        self.emit_event({"type": "browser_visibility", "visible": False, "hidden_windows": hidden})
        return {"ok": True, "visible": False, "hidden_windows": hidden}

    async def _watch_signin_and_autohide(self, page: Any) -> None:
        deadline = time.monotonic() + 300.0
        try:
            while time.monotonic() < deadline and self._started:
                await asyncio.sleep(1.2)
                if page.is_closed():
                    return
                url = (getattr(page, "url", "") or "").lower()
                if not url.startswith("https://gemini.google.com/"):
                    continue
                if await detect_signin_required(page):
                    continue
                if await self._async_find_visible_editor(page) is not None:
                    self._signed_in = True
                    self._signin_required = False
                    self._user_shown_browser = False
                    pid = self._browser_pid or await asyncio.to_thread(_find_profile_root_pid, self.profile_dir)
                    self._browser_pid = pid
                    if pid:
                        await asyncio.to_thread(ghost_hide_chrome_windows, pid, profile_dir=self.profile_dir)
                    self.emit_event(
                        {
                            "type": "signin_completed",
                            "signed_in": True,
                            "message": "Signed in to Google Gemini! Isolated browser automatically hidden in ghost mode.",
                        }
                    )
                    return
        except asyncio.CancelledError:
            return
        except Exception:
            return

    async def _open_login_browser_async(self, *, auto_hide_when_signed_in: bool = True) -> dict[str, Any]:
        self._user_shown_browser = True
        ctx = await self._ensure_browser_context(start_hidden=False)
        owned = {self._usage_page} if self._usage_page is not None else set()
        page = None
        for cand in list(getattr(ctx, "pages", []) or []):
            if cand not in owned and not cand.is_closed():
                page = cand
                break
        if page is None:
            page = await ctx.new_page()
        if not (page.url or "").startswith("https://gemini.google.com/"):
            await page.goto(GEMINI_APP_URL, wait_until="domcontentloaded", timeout=30000)

        pid = self._browser_pid or await asyncio.to_thread(_find_profile_root_pid, self.profile_dir)
        self._browser_pid = pid
        if pid:
            await asyncio.to_thread(show_chrome_windows, pid, profile_dir=self.profile_dir)
        try:
            await page.bring_to_front()
        except Exception:
            pass

        needs_signin = await detect_signin_required(page)
        self._signin_required = needs_signin
        if not needs_signin:
            self._signed_in = True
            if auto_hide_when_signed_in:
                self._user_shown_browser = False
                if pid:
                    await asyncio.to_thread(ghost_hide_chrome_windows, pid, profile_dir=self.profile_dir)
                self.emit_event(
                    {
                        "type": "signin_completed",
                        "signed_in": True,
                        "message": "Google Gemini session is signed in and ready (ghost mode active).",
                    }
                )
                return {
                    "ok": True,
                    "url": page.url,
                    "signin_required": False,
                    "visible": False,
                    "message": "Already signed in to Google Gemini! Isolated browser hidden in ghost mode.",
                }
            return {
                "ok": True,
                "url": page.url,
                "signin_required": False,
                "visible": True,
                "message": "Showing isolated Neon Studio Chromium window.",
            }

        if auto_hide_when_signed_in:
            if self._signin_watch_task is None or self._signin_watch_task.done():
                self._signin_watch_task = asyncio.create_task(self._watch_signin_and_autohide(page))

        return {
            "ok": True,
            "url": page.url,
            "signin_required": True,
            "visible": True,
            "message": (
                "Opened isolated Neon Studio browser. Sign in to Google Gemini once — "
                "the window hides automatically as soon as you're signed in!"
            ),
        }

    async def _ensure_browser_context(self, *, start_hidden: bool = True) -> Any:
        if self._browser_ctx is not None:
            try:
                _ = self._browser_ctx.pages
                return self._browser_ctx
            except Exception:
                await self._close_browser_async()
        from playwright.async_api import async_playwright

        self.profile_dir.mkdir(parents=True, exist_ok=True)
        self._playwright = await async_playwright().start()
        executable = detect_browser_executable()
        launch_kwargs: dict[str, Any] = {
            "user_data_dir": str(self.profile_dir),
            "headless": False,
            "viewport": {"width": 1280, "height": 900},
            "chromium_sandbox": True,
            "ignore_default_args": list(_HARDENED_IGNORE_DEFAULT_ARGS),
            "args": list(_HARDENED_LAUNCH_ARGS),
        }
        if executable:
            launch_kwargs["executable_path"] = executable
        self._browser_ctx = await self._playwright.chromium.launch_persistent_context(**launch_kwargs)
        if sys.platform == "win32":
            pid = await asyncio.to_thread(_find_profile_root_pid, self.profile_dir)
            self._browser_pid = pid
            if pid and start_hidden and not self._user_shown_browser:
                await asyncio.to_thread(ghost_hide_chrome_windows, pid, profile_dir=self.profile_dir)
        return self._browser_ctx

    async def _get_or_create_page(self, session_id: str, desired_url: str = "") -> Any:
        target_url = desired_url if VALID_CHAT_URL_RE.match(desired_url or "") else GEMINI_APP_URL
        for attempt in range(2):
            ctx = await self._ensure_browser_context(start_hidden=not self._user_shown_browser)
            try:
                page = self._pages.get(session_id)
                if page is not None:
                    try:
                        if not page.is_closed():
                            _ = page.url
                        else:
                            page = None
                            self._pages.pop(session_id, None)
                            self._page_modes.pop(session_id, None)
                    except Exception:
                        page = None
                        self._pages.pop(session_id, None)
                        self._page_modes.pop(session_id, None)

                if page is None:
                    owned = set(self._pages.values()) | ({self._usage_page} if self._usage_page is not None else set())
                    for cand in list(getattr(ctx, "pages", []) or []):
                        if cand not in owned:
                            try:
                                if not cand.is_closed() and (cand.url or "") in ("about:blank", "", "chrome://newtab/"):
                                    page = cand
                                    break
                            except Exception:
                                continue
                    if page is None:
                        page = await ctx.new_page()
                    self._pages[session_id] = page

                cur_url = getattr(page, "url", "") or ""
                if cur_url.rstrip("/") != target_url.rstrip("/"):
                    if not target_url.startswith("https://gemini.google.com/"):
                        raise RuntimeError(f"Blocked non-Gemini chat URL: {target_url[:80]}")
                    self._page_modes.pop(session_id, None)
                    await page.goto(target_url, wait_until="domcontentloaded", timeout=45000)

                if sys.platform == "win32" and not self._user_shown_browser and self._browser_pid:
                    await asyncio.to_thread(ghost_hide_chrome_windows, self._browser_pid, profile_dir=self.profile_dir)
                return page
            except Exception as exc:
                self._pages.pop(session_id, None)
                self._page_modes.pop(session_id, None)
                if attempt == 0 and ("closed" in str(exc).lower() or "targetclosed" in type(exc).__name__.lower()):
                    await self._close_browser_async()
                    continue
                raise
        raise RuntimeError("Failed to open isolated Chromium session tab.")

    async def _async_guard_gemini_page(self, page: Any, *, allow_signin: bool = False) -> None:
        """Fail closed on CAPTCHA/anti-bot or unexpected redirects; never bypasses verification."""
        url = (getattr(page, "url", "") or "").strip()
        low_url = url.lower()
        if "accounts.google.com" in low_url or await detect_signin_required(page):
            if allow_signin:
                return
            self._signin_required = True
            raise RuntimeError(
                "Web Gemini sign-in required. Click 'Sign in to Google Gemini' to sign in inside the isolated Neon Studio window."
            )
        if url and not url.startswith("https://gemini.google.com/"):
            raise RuntimeError(f"Unexpected navigation away from gemini.google.com: {url[:100]}")
        try:
            title_low = (await page.title() or "").lower()
        except Exception:
            title_low = ""
        for word in ("captcha", "unusual traffic", "verify you are human", "незвичайний трафік", "необычный трафик"):
            if word in title_low:
                raise RuntimeError("Google verification / CAPTCHA detected — stopping without bypass.")
        try:
            if await page.locator(CAPTCHA_IFRAME_SELECTOR).count() > 0:
                raise RuntimeError("Inline CAPTCHA iframe detected — stopping without bypass.")
        except RuntimeError:
            raise
        except Exception:
            pass

    async def _async_find_visible_editor(self, page: Any) -> Any | None:
        for sel in PROMPT_INPUT_SELECTORS:
            try:
                loc = page.locator(sel).first
                if await loc.count() > 0 and await loc.is_visible():
                    return loc
            except Exception:
                continue
        return None

    async def _async_wait_for_input_or_signin(self, page: Any, session_id: str, *, timeout_s: float = 45.0) -> Any:
        """Wait for the Gemini prompt editor; if sign-in is required, surface window and auto-hide once signed in."""
        notified_signin = False
        deadline = time.monotonic() + timeout_s
        while True:
            if await detect_signin_required(page):
                if not notified_signin:
                    notified_signin = True
                    self._signin_required = True
                    deadline = time.monotonic() + self.signin_wait_s
                    pid = self._browser_pid or await asyncio.to_thread(_find_profile_root_pid, self.profile_dir)
                    self._browser_pid = pid
                    if pid:
                        await asyncio.to_thread(show_chrome_windows, pid, profile_dir=self.profile_dir)
                    try:
                        await page.bring_to_front()
                    except Exception:
                        pass
                    self.emit_event(
                        {
                            "type": "signin_required",
                            "session_id": session_id,
                            "message": (
                                f"Google sign-in required. Sign in inside the open Neon Studio window "
                                f"(waiting up to {int(self.signin_wait_s)}s; auto-hides when done)."
                            ),
                        }
                    )
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        "Timed out waiting for Google sign-in. Click 'Sign in to Google Gemini', sign in, and retry."
                    )
                await asyncio.sleep(1.0)
                continue

            await self._async_guard_gemini_page(page, allow_signin=False)
            editor = await self._async_find_visible_editor(page)
            if editor is not None:
                self._signed_in = True
                self._signin_required = False
                if notified_signin and not self._user_shown_browser and self._browser_pid:
                    await asyncio.to_thread(ghost_hide_chrome_windows, self._browser_pid, profile_dir=self.profile_dir)
                    self.emit_event({"type": "signin_completed", "signed_in": True, "message": "Signed in! Continuing turn..."})
                return editor
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Timed out after {int(timeout_s)}s waiting for Gemini Web prompt input box.")
            await asyncio.sleep(0.5)

    async def _async_inject_composer_text(self, page: Any, box: Any, text: str) -> tuple[str, int]:
        """Inject multi-line text into Gemini's Quill editor with >=85% length & tail verification (zero execCommand)."""
        await box.wait_for(state="visible", timeout=30000)
        await box.click(timeout=10000)
        expected_trim = text.strip()
        min_expected = max(1, int(len(expected_trim) * 0.85)) if expected_trim else 0
        tail_probe = expected_trim[-min(32, len(expected_trim)):] if expected_trim else ""

        async def _notify_and_measure() -> tuple[bool, int]:
            cur = str(
                await box.evaluate(
                    """(el) => {
                        el.dispatchEvent(new Event('input', {bubbles: true}));
                        el.dispatchEvent(new Event('change', {bubbles: true}));
                        return (el.innerText || el.textContent || '').replace(/\\r\\n/g, '\\n').trim();
                    }"""
                )
                or ""
            )
            ok_len = len(cur) >= min_expected
            ok_tail = (not tail_probe) or (tail_probe in cur)
            return (ok_len and ok_tail), len(cur)

        try:
            await box.fill(text, timeout=15000)
            ok, measured = await _notify_and_measure()
            if ok:
                return "fill", measured
        except Exception:
            pass

        try:
            cur2 = str(
                await box.evaluate(
                    """(el, val) => {
                        el.focus();
                        el.innerHTML = '';
                        try {
                            const dt = new DataTransfer();
                            dt.setData('text/plain', val);
                            const pev = new ClipboardEvent('paste', {bubbles: true, cancelable: true, clipboardData: dt});
                            el.dispatchEvent(pev);
                        } catch (_) {}
                        let got = (el.innerText || el.textContent || '').replace(/\\r\\n/g, '\\n').trim();
                        if (got.length < Math.max(1, Math.floor(val.trim().length * 0.85))) {
                            el.innerHTML = '';
                            for (const ln of val.split('\\n')) {
                                const p = document.createElement('p');
                                if (ln) p.textContent = ln;
                                else p.appendChild(document.createElement('br'));
                                el.appendChild(p);
                            }
                        }
                        el.dispatchEvent(new Event('input', {bubbles: true}));
                        el.dispatchEvent(new Event('change', {bubbles: true}));
                        return (el.innerText || el.textContent || '').replace(/\\r\\n/g, '\\n').trim();
                    }""",
                    text,
                )
                or ""
            )
            if len(cur2) >= min_expected and ((not tail_probe) or (tail_probe in cur2)):
                return "quill_dom", len(cur2)
        except Exception:
            pass

        try:
            await box.evaluate("(el) => { el.focus(); el.innerHTML = ''; }")
        except Exception:
            pass
        if page is not None:
            await page.keyboard.insert_text(text)
        _, measured3 = await _notify_and_measure()
        return "insert_text", measured3

    async def _async_extract_last_response_body(self, page: Any) -> tuple[str, bool]:
        """Extract latest model-response as clean GFM Markdown (tables, headings, fenced blocks, zero <model-thoughts>)."""
        responses = page.locator(RESPONSE_SELECTOR)
        count = await responses.count()
        if count <= 0:
            responses = page.locator("message-content, model-response .markdown")
            count = await responses.count()
            if count <= 0:
                return "", False
        last = responses.nth(count - 1)
        try:
            txt = str(await last.evaluate(DOM_CLEAN_RESPONSE_JS) or "").strip()
        except Exception:
            body_loc = last.locator(RESPONSE_BODY_SELECTOR)
            target = body_loc.last if await body_loc.count() > 0 else last
            txt = (await target.inner_text(timeout=5000) or "").strip()
        code_blocks: list[dict[str, Any]] = []
        try:
            code_blocks = await last.evaluate(
                """(el) => {
                    const blocks = [];
                    for (const cb of el.querySelectorAll('code-block, pre')) {
                        if (cb.closest('model-thoughts, [data-test-id*="thought"], .thoughts-container')) continue;
                        if (cb.tagName.toLowerCase() === 'pre' && cb.closest('code-block')) continue;
                        const langEl = cb.querySelector('.code-block-decoration span, [class*="language"]');
                        const codeEl = cb.querySelector('code') || cb;
                        const lang = (langEl ? langEl.innerText : '').trim().toLowerCase();
                        const code = (codeEl ? codeEl.innerText : '').trim();
                        if (code) blocks.push({lang, code});
                    }
                    return blocks;
                }"""
            )
        except Exception:
            code_blocks = []
        txt = reconstruct_fenced_blocks(txt, code_blocks)
        return txt, bool(txt.strip())

    async def _async_is_stop_visible(self, page: Any) -> bool:
        for sel in STOP_BUTTON_SELECTORS:
            try:
                loc = page.locator(sel).first
                if await loc.count() > 0 and await loc.is_visible():
                    return True
            except Exception:
                continue
        return False

    async def _async_is_thinking_visible(self, page: Any) -> bool:
        try:
            loc = page.locator(THINKING_ACTIVE_SELECTORS)
            cnt = await loc.count()
            for i in range(min(cnt, 4)):
                if await loc.nth(i).is_visible():
                    return True
            return False
        except Exception:
            return False

    async def _async_click_stop_if_visible(self, page: Any) -> bool:
        for sel in STOP_BUTTON_SELECTORS:
            try:
                loc = page.locator(sel).first
                if await loc.count() > 0 and await loc.is_visible():
                    await loc.click(timeout=2000)
                    await asyncio.sleep(0.25)
                    return True
            except Exception:
                continue
        return False

    async def _async_trigger_send(self, page: Any) -> None:
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            for sel in SEND_BUTTON_SELECTORS:
                try:
                    btn = page.locator(sel).first
                    if await btn.count() > 0 and await btn.is_visible() and await btn.is_enabled():
                        await btn.click(timeout=8000)
                        return
                except Exception:
                    continue
            await asyncio.sleep(0.15)
        await page.keyboard.press("Enter")

    async def _async_wait_submission_accepted(self, page: Any, u0: int, n0: int, *, wait_s: float = 5.0) -> bool:
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            try:
                if await page.locator("user-query").count() > u0:
                    return True
                if await page.locator(RESPONSE_SELECTOR).count() > n0:
                    return True
                if await self._async_is_stop_visible(page):
                    return True
                if u0 == 0 and VALID_CHAT_URL_RE.match(getattr(page, "url", "") or ""):
                    return True
            except Exception:
                pass
            await asyncio.sleep(0.25)
        return False

    def _append_worker_debug(self, rec: dict[str, Any]) -> None:
        try:
            self.debug_log_path.parent.mkdir(parents=True, exist_ok=True)
            safe_rec = dict(rec)
            for k in ("toast", "tail"):
                if safe_rec.get(k):
                    safe_rec[k] = redact_secrets(str(safe_rec[k]))
            with self.debug_log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(safe_rec, ensure_ascii=False) + "\n")
        except Exception:
            pass

    async def _send_via_playwright_once(
        self,
        session: dict[str, Any],
        prompt: str,
        model: str,
        reasoning: str,
        web_tool: str,
        attachments: list[str] | None = None,
    ) -> dict[str, Any]:
        session_id = session["id"]
        desired_url = str(session.get("chat_url") or "")
        page = await self._get_or_create_page(session_id, desired_url=desired_url)

        sandbox_check = await asyncio.to_thread(audit_chrome_sandbox, self.profile_dir)
        if not sandbox_check.get("ok", True):
            raise RuntimeError(f"Chromium sandbox check failed: {sandbox_check}")

        if self._send_input_lock is None:
            self._send_input_lock = asyncio.Lock()

        async with self._send_input_lock:
            if len(self._pages) > 1:
                try:
                    await page.bring_to_front()
                    if sys.platform == "win32" and not self._user_shown_browser and self._browser_pid:
                        await asyncio.to_thread(ghost_hide_chrome_windows, self._browser_pid, profile_dir=self.profile_dir)
                except Exception:
                    pass

            editor = await self._async_wait_for_input_or_signin(page, session_id, timeout_s=45.0)
            mode_key = (id(page), (model or "auto").lower(), (reasoning or "default").lower())
            if self._page_modes.get(session_id) != mode_key:
                if model and model.lower() != "auto":
                    m_res = await select_model(page, model)
                    if m_res.get("ok") and not m_res.get("already_selected"):
                        self.emit_event(
                            {
                                "type": "model_selected",
                                "session_id": session_id,
                                "message": f"Web Gemini switched to {m_res.get('display', model)}",
                            }
                        )
                if reasoning and reasoning.lower() not in ("default", ""):
                    await select_reasoning(page, reasoning)
                self._page_modes[session_id] = mode_key

            if attachments:
                await async_attach_files(
                    page,
                    attachments,
                    status_cb=lambda m: self.emit_event({"type": "status", "session_id": session_id, "message": m}),
                )
            if web_tool and web_tool != "none":
                await toggle_web_tool(page, web_tool)

            u0 = await page.locator("user-query").count()
            n0 = await page.locator(RESPONSE_SELECTOR).count()
            prev_last_txt = ""
            if n0 > 0:
                try:
                    prev_last_txt, _ = await self._async_extract_last_response_body(page)
                except Exception:
                    prev_last_txt = ""

            send_how, injected_len = await self._async_inject_composer_text(page, editor, prompt)
            await self._async_trigger_send(page)
            submitted = await self._async_wait_submission_accepted(page, u0, n0, wait_s=5.0)
            if not submitted:
                try:
                    rem = (await editor.inner_text(timeout=2000) or "").strip()
                    if len(rem) < max(1, int(len(prompt.strip()) * 0.85)):
                        h2, injected_len = await self._async_inject_composer_text(page, editor, prompt)
                        send_how = f"{h2}+retry"
                    await self._async_trigger_send(page)
                    await self._async_wait_submission_accepted(page, u0, n0, wait_s=3.5)
                except Exception:
                    pass
            try:
                rem_len = len((await editor.inner_text(timeout=1500) or "").strip())
            except Exception:
                rem_len = 0

        # Release _send_input_lock immediately so 1-4 parallel tabs stream/wait concurrently
        t0 = time.monotonic()
        last_len = 0
        last_change = t0
        last_active_ts = t0
        end_signal = "timeout"
        saw_new = False
        saw_activity = False
        dr_confirmed = False
        cnt = n0
        effective_timeout = max(self.turn_timeout_s, 600.0) if web_tool == "deep_research" else self.turn_timeout_s
        min_idle = 20.0 if web_tool == "deep_research" else (8.0 if web_tool in ("image", "video", "music", "canvas") else self.stable_s)

        while time.monotonic() - t0 < effective_timeout:
            await self._async_guard_gemini_page(page, allow_signin=False)
            now = time.monotonic()

            if web_tool == "deep_research" and not dr_confirmed:
                if await async_maybe_confirm_deep_research(page):
                    dr_confirmed = True
                    saw_activity = True
                    last_change = now
                    last_active_ts = now
                    self.emit_event(
                        {
                            "type": "deep_research_running",
                            "session_id": session_id,
                            "message": "Deep Research plan confirmed — gathering sources...",
                        }
                    )

            stop_vis = await self._async_is_stop_visible(page)
            thinking_vis = False if stop_vis else await self._async_is_thinking_visible(page)
            if stop_vis or thinking_vis:
                saw_activity = True
                last_active_ts = now

            cnt = await page.locator(RESPONSE_SELECTOR).count()
            has_candidate = cnt > n0
            txt = ""
            has_body = False
            if has_candidate:
                txt, has_body = await self._async_extract_last_response_body(page)
            elif cnt > 0 and saw_activity:
                cand_txt, cand_body = await self._async_extract_last_response_body(page)
                if cand_body and cand_txt.strip() != prev_last_txt.strip():
                    has_candidate = True
                    txt, has_body = cand_txt, cand_body

            if has_candidate:
                saw_new = True
                saw_activity = True
                cur_len = len(txt)
                if cur_len != last_len:
                    last_len = cur_len
                    last_change = now
                    last_active_ts = now

                if has_body and not stop_vis and not thinking_vis:
                    idle_for = now - last_change
                    parsed = extract_protocol_messages(txt)
                    if (parsed["tool_calls"] or parsed["finals"]) and idle_for >= 1.5:
                        end_signal = "protocol-block+idle"
                        break
                    if web_tool == "deep_research":
                        low_txt = txt.lower()
                        if any(mk in low_txt for mk in DEEP_RESEARCH_PROGRESS_MARKERS) and (now - t0) < (effective_timeout - 30.0):
                            await asyncio.sleep(1.0)
                            continue
                    looks_incomplete = (txt.count("```") % 2 == 1) or (
                        '"tool"' in txt and '"args"' in txt and not (parsed["tool_calls"] or parsed["finals"])
                    )
                    req_idle = max(min_idle, 10.0) if looks_incomplete else min_idle
                    if idle_for >= req_idle:
                        end_signal = "idle-stable"
                        break
            else:
                try:
                    u_now = await page.locator("user-query").count()
                except Exception:
                    u_now = u0
                if (
                    not saw_new
                    and cnt == 0
                    and u_now <= u0
                    and not stop_vis
                    and not thinking_vis
                    and (getattr(page, "url", "") or "").rstrip("/") == GEMINI_APP_URL.rstrip("/")
                    and (now - t0) >= 35.0
                    and (now - last_active_ts) >= 15.0
                ):
                    end_signal = "stuck-on-landing"
                    break
                if (
                    not saw_new
                    and not stop_vis
                    and not thinking_vis
                    and (now - t0) >= 25.0
                    and (now - last_active_ts) >= 15.0
                ):
                    end_signal = "stream-dropped-no-response"
                    break

            await asyncio.sleep(0.55)

        if end_signal == "timeout":
            await self._async_click_stop_if_visible(page)

        body_text = ""
        if saw_new or (saw_activity and cnt > 0):
            body_text, _ = await self._async_extract_last_response_body(page)
            if not saw_new and body_text.strip() == prev_last_txt.strip():
                body_text = ""
            if body_text and web_tool in ("deep_research", "canvas", "google_search"):
                panel_text = await async_extract_immersive_panel(page)
                if panel_text and panel_text not in body_text:
                    body_text = f"{body_text}\n\n---\n{panel_text}".strip()

        cur_url = getattr(page, "url", "") or ""
        gen_s = round(time.monotonic() - t0, 2)
        toast_txt = ""
        page_tail = ""
        if not body_text:
            try:
                toast_txt = str(
                    await page.evaluate(
                        "() => Array.from(document.querySelectorAll('mat-snack-bar-container, simple-snack-bar, [role=\"alert\"]')).map(e => (e.innerText||'').trim()).filter(Boolean).join(' | ').slice(0, 240)"
                    )
                )
            except Exception:
                toast_txt = ""
            try:
                page_tail = str(await page.evaluate("() => ((document.querySelector('main') || document.body).innerText || '').slice(-320)"))
            except Exception:
                page_tail = ""

        self._append_worker_debug(
            {
                "ts_utc": utc_now(),
                "sid": session_id,
                "prompt_len": len(prompt),
                "injected_len": injected_len,
                "send_how": send_how,
                "rem_len": rem_len,
                "u0": u0,
                "n0": n0,
                "cnt": cnt,
                "saw_new": saw_new,
                "saw_activity": saw_activity,
                "end_signal": end_signal,
                "gen_s": gen_s,
                "resp_len": len(body_text),
                "url": cur_url,
                "toast": toast_txt,
                "tail": page_tail,
            }
        )
        return {
            "response_text": body_text.strip(),
            "chat_url": cur_url,
            "end_signal": end_signal,
            "send_how": send_how,
            "generation_s": gen_s,
        }

    async def _send_via_playwright(
        self,
        session: dict[str, Any],
        prompt: str,
        model: str,
        reasoning: str,
        web_tool: str,
        attachments: list[str] | None = None,
    ) -> dict[str, Any]:
        session_id = session["id"]
        clean_prompt = strip_ansi_and_c0(prompt)
        for target_attempt in range(2):
            try:
                return await self._send_via_playwright_once(
                    session, clean_prompt, model, reasoning, web_tool, attachments=attachments
                )
            except Exception as exc:
                self._pages.pop(session_id, None)
                self._page_modes.pop(session_id, None)
                if target_attempt == 0 and ("closed" in str(exc).lower() or "targetclosed" in type(exc).__name__.lower()):
                    self.emit_event(
                        {
                            "type": "browser_recover",
                            "session_id": session_id,
                            "message": "Browser tab closed unexpectedly — relaunching and retrying...",
                        }
                    )
                    await self._close_browser_async()
                    continue
                raise
        raise RuntimeError("Failed to send prompt to Web Gemini after tab recovery.")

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
            return {"response_text": str(raw or ""), "chat_url": str(session.get("chat_url") or ""), "end_signal": "mock"}
        return await self._send_via_playwright(session, clean_prompt, model, reasoning, web_tool, attachments=attachments)

    # ----------------------------------------------------------------------- Chat Turn Execution

    def start_chat_turn(
        self,
        session_id: str,
        user_message: str,
        *,
        attachments: list[str] | None = None,
        web_tool: str | None = None,
    ) -> dict[str, Any]:
        check_killswitch(self.state_dir)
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

    def cancel_session(self, session_id: str) -> dict[str, Any]:
        cancelled_go = self.go_broker.cancel_session(session_id)

        async def _cancel() -> bool:
            pg = self._pages.get(session_id)
            if pg is not None:
                await self._async_click_stop_if_visible(pg)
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
                )

                is_swarm = system_override is not None
                already_bootstrapped = (
                    not is_swarm
                    and session.get("bootstrapped_role") == role
                    and VALID_CHAT_URL_RE.match(str(session.get("chat_url") or "")) is not None
                )
                if system_override is not None:
                    full_bootstrap_prompt = f"{system_override}\n\nUser Request:\n{user_message}"
                else:
                    sys_prompt = (
                        build_auditor_prompt(self.workspace_root, studio_mode=True)
                        if role == "auditor"
                        else build_executor_prompt(self.workspace_root, studio_mode=True)
                    )
                    full_bootstrap_prompt = f"{sys_prompt}\n\nUser Request:\n{user_message}"

                current_prompt = user_message if already_bootstrapped else full_bootstrap_prompt
                parse_retries = 0
                empty_retries = 0
                reply = ""

                for round_idx in range(1, max_tool_rounds + 1):
                    check_killswitch(self.state_dir)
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
                    reply = str(drv_res.get("response_text") or "")
                    cand_url = str(drv_res.get("chat_url") or "")
                    has_real_reply = bool(reply.strip())

                    if has_real_reply and VALID_CHAT_URL_RE.match(cand_url):
                        session["chat_url"] = cand_url
                        if not is_swarm:
                            session["bootstrapped_role"] = role
                        with self._lock:
                            s_live = self._sessions.get(session_id)
                            if s_live is not None:
                                s_live["chat_url"] = cand_url
                                if not is_swarm:
                                    s_live["bootstrapped_role"] = role
                                self._persist_session(s_live)

                    if not has_real_reply:
                        if empty_retries < 1:
                            empty_retries += 1
                            if round_idx == 1 and not session.get("bootstrapped_role"):
                                current_prompt = full_bootstrap_prompt
                            await asyncio.sleep(0.5)
                            continue
                        raise RuntimeError(
                            f"Web Gemini returned an empty response ({drv_res.get('end_signal', 'empty')}). Please retry."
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
                        self._persist_session(s)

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
            with self._lock:
                if session_id in self._sessions:
                    self._sessions[session_id]["status"] = "idle"
                    self._persist_session(self._sessions[session_id])
            raise
        except Exception as exc:
            status = "error"
            err_msg = redact_secrets(str(exc))
            with self._lock:
                if session_id in self._sessions:
                    self._sessions[session_id]["status"] = "idle"
                    self._sessions[session_id]["messages"].append(
                        {"role": "error", "content": err_msg, "ts_utc": utc_now()}
                    )
                    self._persist_session(self._sessions[session_id])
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
                s_meta = self._sessions.get(session_id) or {}
            self.tokenhealth.record_turn(
                session_id=session_id,
                model=s_meta.get("model", "gemini-4-neon"),
                reasoning=s_meta.get("reasoning", "high"),
                role=s_meta.get("role", self.default_role),
                prompt_chars=len(user_message),
                reply_chars=len(final_reply),
                tool_calls_count=total_tool_calls,
                duration_s=time.monotonic() - t0,
                status=status,
            )

        return {"status": status, "reply": final_reply, "verdict": final_verdict, "tool_calls": total_tool_calls}

    # ----------------------------------------------------------------------- 3-Stage Hybrid Web Swarm

    def start_swarm(
        self,
        goal: str,
        *,
        stage0_tool: str = "none",
        max_rounds: int = 2,
        executor_model: str = "gemini-4-neon",
        auditor_model: str = "gemini-4-carbon",
        reasoning: str = "high",
    ) -> dict[str, Any]:
        check_killswitch(self.state_dir)
        assert_no_secrets(goal, context="swarm_goal")
        swarm_id = f"swarm-{uuid.uuid4().hex[:10]}"
        fut = asyncio.run_coroutine_threadsafe(
            self._schedule_swarm(
                swarm_id=swarm_id,
                goal=goal,
                stage0_tool=stage0_tool,
                max_rounds=max(1, min(int(max_rounds), 4)),
                executor_model=match_model_key(executor_model),
                auditor_model=match_model_key(auditor_model),
                reasoning=match_reasoning_key(reasoning),
            ),
            self._loop,
        )
        fut.result(timeout=5)
        return {"ok": True, "swarm_id": swarm_id}

    async def _schedule_swarm(self, **kwargs: Any) -> None:
        task = asyncio.create_task(self._run_swarm(**kwargs))
        self._active_tasks[kwargs["swarm_id"]] = task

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
        final_verdict = "FAIL"

        self.emit_event(
            {
                "type": "swarm_started",
                "swarm_id": swarm_id,
                "goal": goal,
                "stage0_tool": stage0_tool,
                "max_rounds": max_rounds,
            }
        )

        try:
            # Stage 0: Optional Web Recon (Deep Research / Google Search)
            if stage0_tool in ("deep_research", "google_search"):
                self.emit_event(
                    {"type": "swarm_stage", "swarm_id": swarm_id, "stage": 0, "name": f"Web Recon ({stage0_tool})"}
                )
                recon_sess = self.create_session(
                    title=f"Swarm {swarm_id} — Stage 0 Recon",
                    role="auditor",
                    model=executor_model,
                    reasoning=reasoning,
                    web_tool=stage0_tool,
                )
                recon_res = await self._run_turn(
                    recon_sess["id"],
                    f"{swarm_id}-s0",
                    build_swarm_stage0_recon_prompt(goal),
                    max_tool_rounds=1,
                    system_override="You are a technical web researcher. Return a concise brief with citations.",
                )
                recon_brief = recon_res.get("reply", "")
                (self.swarms_dir / f"{swarm_id}_recon.md").write_text(recon_brief, encoding="utf-8")

            prior_feedback = ""
            for rnd in range(1, max_rounds + 1):
                # Stage 1: Executor (Gemini 4 Neon)
                self.emit_event(
                    {
                        "type": "swarm_stage",
                        "swarm_id": swarm_id,
                        "stage": 1,
                        "round": rnd,
                        "name": f"Executor ({executor_model})",
                    }
                )
                exec_sess = self.create_session(
                    title=f"Swarm {swarm_id} R{rnd} — Executor",
                    role="executor",
                    model=executor_model,
                    reasoning=reasoning,
                )
                exec_prompt = build_swarm_stage1_executor_prompt(
                    self.workspace_root, goal, recon_brief=recon_brief, prior_feedback=prior_feedback
                )
                exec_res = await self._run_turn(
                    exec_sess["id"],
                    f"{swarm_id}-r{rnd}-s1",
                    goal,
                    system_override=exec_prompt,
                )

                # Stage 2: Independent Read-Only Auditor (Gemini 4 Carbon)
                self.emit_event(
                    {
                        "type": "swarm_stage",
                        "swarm_id": swarm_id,
                        "stage": 2,
                        "round": rnd,
                        "name": f"RO Auditor ({auditor_model})",
                    }
                )
                aud_sess = self.create_session(
                    title=f"Swarm {swarm_id} R{rnd} — RO Auditor",
                    role="auditor",
                    model=auditor_model,
                    reasoning=reasoning,
                )
                aud_prompt = build_swarm_stage2_auditor_prompt(
                    self.workspace_root, goal, exec_res.get("reply", "")
                )
                aud_res = await self._run_turn(
                    aud_sess["id"],
                    f"{swarm_id}-r{rnd}-s2",
                    "Audit the workspace changes and emit VERDICT: PASS or VERDICT: FAIL.",
                    system_override=aud_prompt,
                )
                aud_reply = aud_res.get("reply", "")
                aud_verdict = str(aud_res.get("verdict") or "").strip().upper()
                passed = (
                    aud_verdict == "PASS"
                    or "VERDICT: PASS" in aud_reply.upper()
                    or '"verdict": "PASS"' in aud_reply
                )
                verdict = "PASS" if passed else "FAIL"
                rounds_log.append(
                    {
                        "round": rnd,
                        "executor_session_id": exec_sess["id"],
                        "auditor_session_id": aud_sess["id"],
                        "executor_reply": exec_res.get("reply", ""),
                        "auditor_reply": aud_reply,
                        "verdict": verdict,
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
            (self.swarms_dir / f"{swarm_id}.json").write_text(
                json.dumps(artifact, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            self.emit_event(
                {
                    "type": "swarm_completed",
                    "swarm_id": swarm_id,
                    "verdict": final_verdict,
                    "rounds": len(rounds_log),
                }
            )
            return artifact
        finally:
            self._active_tasks.pop(swarm_id, None)

    # ----------------------------------------------------------------------- Usage & Rollback

    def refresh_usage(self) -> dict[str, Any]:
        if self.driver_fn is not None:
            return self.tokenhealth.get_summary()
        fut = asyncio.run_coroutine_threadsafe(self._refresh_usage_async(), self._loop)
        return fut.result(timeout=35)

    async def _refresh_usage_async(self) -> dict[str, Any]:
        ctx = await self._ensure_browser_context()
        parsed, self._usage_page = await async_fetch_gemini_usage(ctx, existing_page=self._usage_page)
        recorded = self.tokenhealth.record_usage(parsed)
        self.emit_event({"type": "usage_updated", "usage": recorded["snapshot"], "alerts": recorded["alerts"]})
        return self.tokenhealth.get_summary()

    def rollback_backup(self, backup_id: str, *, session_id: str = "") -> dict[str, Any]:
        engine = ToolsEngine(
            self.workspace_root,
            state_dir=self.state_dir,
            ledger=self.ledger,
            go_broker=self.go_broker,
            role=self.default_role,
        )
        res = engine.rollback_backup(backup_id, session_id=session_id)
        self.emit_event({"type": "rollback_completed", **res})
        return res
