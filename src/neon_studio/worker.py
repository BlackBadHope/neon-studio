"""worker.py — Async multi-tab Playwright worker, cross-platform browser/sandbox check, and 3-Stage Hybrid Web Swarm."""
from __future__ import annotations

import asyncio
import json
import os
import queue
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
    redact_secrets,
    utc_now,
)
from neon_studio.prompts import (
    build_auditor_prompt,
    build_executor_prompt,
    build_swarm_stage0_recon_prompt,
    build_swarm_stage1_executor_prompt,
    build_swarm_stage2_auditor_prompt,
)
from neon_studio.protocol import extract_protocol_messages, format_tool_results_bundle
from neon_studio.tokenhealth import TokenHealthTracker
from neon_studio.tools_engine import GoApprovalBroker, ToolsEngine
from neon_studio.web_features import (
    CAPTCHA_IFRAME_SELECTOR,
    DEEP_RESEARCH_PROGRESS_MARKERS,
    PROMPT_INPUT_SELECTORS,
    RESPONSE_BODY_SELECTOR,
    RESPONSE_SELECTOR,
    SEND_BUTTON_SELECTORS,
    STOP_BUTTON_SELECTORS,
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

# Hardened Chromium launch flags (keep Chromium sandbox intact, strip Playwright-weakened flags)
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
]

DriverFn = Callable[[dict[str, Any], str, str, str, str], Awaitable[str]]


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
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=8)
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


# --------------------------------------------------------------------------- Async Multi-Tab Worker


class NeonStudioWorker:
    """Manages isolated Playwright browser tabs, local sessions, GO approvals, and 3-Stage Hybrid Web Swarm."""

    def __init__(
        self,
        workspace_root: Path | str,
        *,
        state_dir: Path | str | None = None,
        max_parallel: int = 4,
        default_role: str = "executor",
        go_timeout_s: float = 120.0,
        driver_fn: DriverFn | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.state_dir = Path(state_dir).resolve() if state_dir is not None else default_state_dir()
        self.profile_dir = self.state_dir / "chrome-profile"
        self.sessions_dir = self.state_dir / "sessions"
        self.swarms_dir = self.state_dir / "swarms"
        self.max_parallel = max(1, min(int(max_parallel), 4))
        self.default_role = "auditor" if default_role.lower() in ("auditor", "ro", "readonly") else "executor"
        self.go_timeout_s = go_timeout_s
        self.driver_fn = driver_fn

        self.ledger = P0AuditLedger(state_dir=self.state_dir)
        self.tokenhealth = TokenHealthTracker(state_dir=self.state_dir)
        self.go_broker = GoApprovalBroker(on_event=self.emit_event)

        self._lock = threading.Lock()
        self._sessions: dict[str, dict[str, Any]] = {}
        self._subscribers: list[queue.Queue[dict[str, Any]]] = []
        self._active_tasks: dict[str, asyncio.Task[Any]] = {}

        # Background asyncio event loop thread
        self._loop = asyncio.new_event_loop()
        self._loop_thread: threading.Thread | None = None
        self._semaphore: asyncio.Semaphore | None = None
        self._send_input_lock: asyncio.Lock | None = None
        self._playwright: Any = None
        self._browser_ctx: Any = None
        self._pages: dict[str, Any] = {}
        self._usage_page: Any = None
        self._started = False
        self.turn_timeout_s = 180.0
        self.stable_s = 3.0
        self.signin_wait_s = 180.0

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

    async def _shutdown_async(self) -> None:
        for task in list(self._active_tasks.values()):
            task.cancel()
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

    # ----------------------------------------------------------------------- Event Bus (SSE)

    def subscribe(self) -> queue.Queue[dict[str, Any]]:
        q: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=256)
        with self._lock:
            self._subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.Queue[dict[str, Any]]) -> None:
        with self._lock:
            if q in self._subscribers:
                self._subscribers.remove(q)

    def emit_event(self, event: dict[str, Any]) -> None:
        payload = dict(event)
        payload.setdefault("ts_utc", utc_now())
        with self._lock:
            subs = list(self._subscribers)
        for q in subs:
            try:
                q.put_nowait(payload)
            except queue.Full:
                pass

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
        self.sessions_dir.mkdir(parents=True, exist_ok=True)
        path = self.sessions_dir / f"{session['id']}.json"
        path.write_text(json.dumps(session, ensure_ascii=False, indent=2), encoding="utf-8")

    def create_session(
        self,
        *,
        title: str = "New Session",
        role: str | None = None,
        model: str = "gemini-4-neon",
        reasoning: str = "high",
        web_tool: str = "none",
    ) -> dict[str, Any]:
        sid = f"sess-{uuid.uuid4().hex[:10]}"
        eff_role = self.default_role if role is None else (
            "auditor" if role.lower() in ("auditor", "ro", "readonly") else "executor"
        )
        # If server launched with --ro, lock all sessions to auditor
        if self.default_role == "auditor":
            eff_role = "auditor"
        session = {
            "id": sid,
            "title": (title or "New Session").strip()[:80],
            "role": eff_role,
            "model": match_model_key(model),
            "reasoning": match_reasoning_key(reasoning),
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
            if "role" in updates and self.default_role != "auditor":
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
        with self._lock:
            removed = self._sessions.pop(session_id, None)
        if removed is None:
            return False
        path = self.sessions_dir / f"{session_id}.json"
        path.unlink(missing_ok=True)
        self.emit_event({"type": "session_deleted", "session_id": session_id})
        return True

    # ----------------------------------------------------------------------- Playwright Browser Driver

    def open_login_browser(self) -> dict[str, Any]:
        """Launch or bring to front the isolated Chromium profile at gemini.google.com/app for manual sign-in."""
        if self.driver_fn is not None:
            return {"ok": True, "mode": "mock", "message": "Mock driver active (no browser window needed)."}
        if not self._started:
            self.start()
        fut = asyncio.run_coroutine_threadsafe(self._open_login_browser_async(), self._loop)
        return fut.result(timeout=35)

    async def _open_login_browser_async(self) -> dict[str, Any]:
        ctx = await self._ensure_browser_context()
        page = ctx.pages[0] if getattr(ctx, "pages", None) else await ctx.new_page()
        if not (page.url or "").startswith("https://gemini.google.com/"):
            await page.goto(GEMINI_APP_URL, wait_until="domcontentloaded", timeout=30000)
        try:
            await page.bring_to_front()
        except Exception:
            pass
        needs_signin = await detect_signin_required(page)
        msg = (
            "Opened isolated Neon Studio Chromium window. Sign in to your Google account there; your session stays strictly in ~/.neon-studio/chrome-profile."
            if needs_signin
            else "Isolated Neon Studio Chromium window is signed in and ready."
        )
        return {"ok": True, "url": page.url, "signin_required": needs_signin, "message": msg}

    async def _ensure_browser_context(self) -> Any:
        if self._browser_ctx is not None:
            return self._browser_ctx
        from playwright.async_api import async_playwright

        self.profile_dir.mkdir(parents=True, exist_ok=True)
        self._playwright = await async_playwright().start()
        executable = detect_browser_executable()
        launch_kwargs: dict[str, Any] = {
            "user_data_dir": str(self.profile_dir),
            "headless": False,
            "chromium_sandbox": True,
            "ignore_default_args": list(_HARDENED_IGNORE_DEFAULT_ARGS),
            "args": ["--disable-blink-features=AutomationControlled"],
        }
        if executable:
            launch_kwargs["executable_path"] = executable
        self._browser_ctx = await self._playwright.chromium.launch_persistent_context(**launch_kwargs)
        return self._browser_ctx

    async def _get_or_create_page(self, session_id: str, desired_url: str = "") -> Any:
        page = self._pages.get(session_id)
        if page is not None:
            try:
                if not page.is_closed():
                    return page
            except Exception:
                pass
        ctx = await self._ensure_browser_context()
        page = await ctx.new_page()
        target_url = desired_url if desired_url.startswith("https://gemini.google.com/") else GEMINI_APP_URL
        await page.goto(target_url, wait_until="domcontentloaded", timeout=30000)
        self._pages[session_id] = page
        return page

    async def _async_guard_gemini_page(self, page: Any, *, allow_signin: bool = False) -> None:
        """Fail closed on CAPTCHA/anti-bot or unexpected redirects; never bypasses verification."""
        url = (getattr(page, "url", "") or "").strip()
        low_url = url.lower()
        if "accounts.google.com" in low_url or await detect_signin_required(page):
            if allow_signin:
                return
            raise RuntimeError(
                "Web Gemini sign-in required. Click 'Sign in to Gemini' to sign in inside the isolated Neon Studio Chromium window."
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
        """Wait for the Gemini prompt editor; if sign-in is required, wait interactively up to signin_wait_s."""
        notified_signin = False
        deadline = time.monotonic() + timeout_s
        while True:
            if await detect_signin_required(page):
                if not notified_signin:
                    notified_signin = True
                    deadline = time.monotonic() + self.signin_wait_s
                    try:
                        await page.bring_to_front()
                    except Exception:
                        pass
                    self.emit_event(
                        {
                            "type": "signin_required",
                            "session_id": session_id,
                            "message": (
                                f"Google sign-in required. Please sign in inside the open Neon Studio Chromium window "
                                f"(waiting up to {int(self.signin_wait_s)}s; your session stays locally in ~/.neon-studio/chrome-profile)."
                            ),
                        }
                    )
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        "Timed out waiting for Google sign-in. Click 'Sign in to Gemini', sign in, and retry."
                    )
                await asyncio.sleep(1.0)
                continue

            await self._async_guard_gemini_page(page, allow_signin=False)
            editor = await self._async_find_visible_editor(page)
            if editor is not None:
                return editor
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Timed out after {int(timeout_s)}s waiting for Gemini Web prompt input box.")
            await asyncio.sleep(0.5)

    async def _async_extract_last_response_body(self, page: Any) -> tuple[str, bool]:
        """Extract latest model-response text and reconstruct fenced gemini-tool-call/gemini-final code blocks."""
        responses = page.locator(RESPONSE_SELECTOR)
        count = await responses.count()
        if count <= 0:
            responses = page.locator("message-content, model-response .markdown")
            count = await responses.count()
            if count <= 0:
                return "", False
        last = responses.nth(count - 1)
        body_loc = last.locator(RESPONSE_BODY_SELECTOR)
        target = body_loc.last if await body_loc.count() > 0 else last
        txt = (await target.inner_text(timeout=5000) or "").strip()
        code_blocks: list[dict[str, Any]] = []
        try:
            code_blocks = await target.evaluate(
                """(el) => {
                    const blocks = [];
                    for (const cb of el.querySelectorAll('code-block, pre')) {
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

    async def _send_via_playwright(
        self,
        session: dict[str, Any],
        prompt: str,
        model: str,
        reasoning: str,
        web_tool: str,
    ) -> str:
        session_id = session["id"]
        desired_url = str(session.get("chat_url") or "")
        page = await self._get_or_create_page(session_id, desired_url=desired_url)

        # Verify Chromium sandbox integrity before sending any workspace context
        sandbox_check = await asyncio.to_thread(audit_chrome_sandbox, self.profile_dir)
        if not sandbox_check.get("ok", True):
            raise RuntimeError(f"Chromium sandbox check failed: {sandbox_check}")

        if self._send_input_lock is None:
            self._send_input_lock = asyncio.Lock()

        for attempt in range(2):
            async with self._send_input_lock:
                try:
                    await page.bring_to_front()
                except Exception:
                    pass
                editor = await self._async_wait_for_input_or_signin(page, session_id, timeout_s=45.0)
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
                if web_tool and web_tool != "none":
                    await toggle_web_tool(page, web_tool)

                n0 = await page.locator(RESPONSE_SELECTOR).count()
                await editor.click(timeout=10000)

                # Multiline / large prompts with code fences are safer via insert_text on Quill contenteditable
                use_insert_text = len(prompt) > 2500 or "\n" in prompt
                if use_insert_text:
                    try:
                        await page.keyboard.insert_text(prompt)
                    except Exception:
                        await editor.fill(prompt, timeout=15000)
                else:
                    try:
                        await editor.fill(prompt, timeout=15000)
                    except Exception:
                        await page.keyboard.insert_text(prompt)

                await asyncio.sleep(0.35)
                sent = False
                for sel in SEND_BUTTON_SELECTORS:
                    try:
                        btn = page.locator(sel).first
                        if await btn.count() > 0 and await btn.is_visible() and await btn.is_enabled():
                            await btn.click(timeout=10000)
                            sent = True
                            break
                    except Exception:
                        continue
                if not sent:
                    await page.keyboard.press("Enter")

            # Release _send_input_lock immediately so 1-4 parallel tabs stream/wait concurrently
            t0 = time.monotonic()
            last_len = 0
            last_change = t0
            saw_new = False
            dr_confirmed = False
            effective_timeout = max(self.turn_timeout_s, 600.0) if web_tool == "deep_research" else self.turn_timeout_s
            min_idle = 20.0 if web_tool == "deep_research" else (8.0 if web_tool in ("image", "video", "music", "canvas") else self.stable_s)

            while time.monotonic() - t0 < effective_timeout:
                await self._async_guard_gemini_page(page, allow_signin=False)
                if web_tool == "deep_research" and not dr_confirmed:
                    if await async_maybe_confirm_deep_research(page):
                        dr_confirmed = True
                        last_change = time.monotonic()
                        self.emit_event(
                            {
                                "type": "deep_research_running",
                                "session_id": session_id,
                                "message": "Deep Research plan confirmed — gathering sources...",
                            }
                        )

                cnt = await page.locator(RESPONSE_SELECTOR).count()
                if cnt > n0:
                    saw_new = True
                    txt, has_body = await self._async_extract_last_response_body(page)
                    cur_len = len(txt)
                    if cur_len != last_len:
                        last_len = cur_len
                        last_change = time.monotonic()

                    stop_vis = await self._async_is_stop_visible(page)
                    if has_body and not stop_vis:
                        idle_for = time.monotonic() - last_change
                        parsed = extract_protocol_messages(txt)
                        if (parsed["tool_calls"] or parsed["finals"]) and idle_for >= 1.5:
                            break
                        if web_tool == "deep_research":
                            low_txt = txt.lower()
                            if any(mk in low_txt for mk in DEEP_RESEARCH_PROGRESS_MARKERS) and (time.monotonic() - t0) < (effective_timeout - 30.0):
                                await asyncio.sleep(1.0)
                                continue
                        if idle_for >= min_idle:
                            break
                await asyncio.sleep(0.6)

            body_text = ""
            if saw_new:
                body_text, _ = await self._async_extract_last_response_body(page)
                if web_tool in ("deep_research", "canvas", "google_search"):
                    panel_text = await async_extract_immersive_panel(page)
                    if panel_text and panel_text not in body_text:
                        body_text = f"{body_text}\n\n---\n{panel_text}".strip()

            # Persist chat URL for multi-turn continuity
            cur_url = getattr(page, "url", "") or ""
            if cur_url.startswith("https://gemini.google.com/app/"):
                with self._lock:
                    s = self._sessions.get(session_id)
                    if s is not None:
                        s["chat_url"] = cur_url
                        self._persist_session(s)

            if body_text.strip() or attempt == 1:
                return body_text.strip()
            await asyncio.sleep(1.5)

        return ""

    async def _invoke_driver(
        self,
        session: dict[str, Any],
        prompt: str,
        model: str,
        reasoning: str,
        web_tool: str,
    ) -> str:
        assert_no_secrets(prompt, context="outbound_gemini_prompt")
        if self.driver_fn is not None:
            return await self.driver_fn(session, prompt, model, reasoning, web_tool)
        return await self._send_via_playwright(session, prompt, model, reasoning, web_tool)

    # ----------------------------------------------------------------------- Chat Turn Execution

    def start_chat_turn(self, session_id: str, user_message: str) -> dict[str, Any]:
        check_killswitch(self.state_dir)
        assert_no_secrets(user_message, context="user_message")
        with self._lock:
            s = self._sessions.get(session_id)
            if s is None:
                raise KeyError(f"Session {session_id!r} not found")
            if s.get("status") == "running":
                raise RuntimeError(f"Session {session_id!r} is already running a turn.")
            s["status"] = "running"
            s["updated_utc"] = utc_now()
            s["messages"].append({"role": "user", "content": user_message, "ts_utc": utc_now()})
            self._persist_session(s)

        turn_id = f"turn-{uuid.uuid4().hex[:10]}"
        fut = asyncio.run_coroutine_threadsafe(
            self._schedule_turn(session_id, turn_id, user_message),
            self._loop,
        )
        fut.result(timeout=5)
        return {"ok": True, "session_id": session_id, "turn_id": turn_id}

    async def _schedule_turn(self, session_id: str, turn_id: str, user_message: str) -> None:
        task = asyncio.create_task(self._run_turn(session_id, turn_id, user_message))
        self._active_tasks[session_id] = task

    def cancel_session(self, session_id: str) -> dict[str, Any]:
        cancelled_go = self.go_broker.cancel_session(session_id)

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
        max_tool_rounds: int = 8,
        system_override: str | None = None,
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

                engine = ToolsEngine(
                    self.workspace_root,
                    state_dir=self.state_dir,
                    ledger=self.ledger,
                    go_broker=self.go_broker,
                    role=role,
                    go_timeout_s=self.go_timeout_s,
                )

                sys_prompt = system_override or (
                    build_auditor_prompt(self.workspace_root)
                    if role == "auditor"
                    else build_executor_prompt(self.workspace_root)
                )
                current_prompt = f"{sys_prompt}\n\nUser Request:\n{user_message}"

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
                    reply = await self._invoke_driver(session, current_prompt, model, reasoning, web_tool)
                    final_reply = reply

                    parsed = extract_protocol_messages(reply)
                    tool_calls = parsed["tool_calls"]
                    finals = parsed["finals"]

                    if not tool_calls:
                        if finals:
                            final_reply = finals[-1]["summary"]
                            final_verdict = str(finals[-1].get("verdict") or "").strip().upper()
                        break

                    results: list[dict[str, Any]] = []
                    for call in tool_calls:
                        total_tool_calls += 1
                        self.emit_event(
                            {
                                "type": "tool_call",
                                "session_id": session_id,
                                "turn_id": turn_id,
                                "call": call,
                            }
                        )
                        res = await asyncio.to_thread(
                            engine.execute_tool_call,
                            call,
                            session_id=session_id,
                            turn_id=turn_id,
                        )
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
                        final_reply = finals[-1]["summary"]
                        final_verdict = str(finals[-1].get("verdict") or "").strip().upper()
                        break

                    current_prompt = format_tool_results_bundle(
                        results,
                        hint="Continue with the next tool call or emit ```gemini-final when complete.",
                    )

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
