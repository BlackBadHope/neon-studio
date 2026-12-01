"""Comprehensive regression tests for Neon Studio v0.2.0 stability, GFM Markdown, SSE replay, uploads, CLI, and 1-click installers."""
from __future__ import annotations

import asyncio
import base64
import http.client
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any

import pytest

from neon_studio import __version__
from neon_studio.cli import build_parser, main
from neon_studio.policy import SecretLeakError, assert_no_secrets, find_secrets, strip_ansi_and_c0
from neon_studio.prompts import build_executor_prompt
from neon_studio.protocol import (
    clean_studio_reply,
    extract_protocol_messages,
    format_tool_results_bundle,
)
from neon_studio.server import STATIC_INDEX, NeonStudioServer
from neon_studio.tools_engine import ToolsEngine
from neon_studio.web_features import DOM_CLEAN_RESPONSE_JS
from neon_studio.worker import NeonStudioWorker, detect_browser_executable

REPO_ROOT = Path(__file__).resolve().parents[1]

TINY_PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)


def test_version_is_030() -> None:
    assert __version__ == "0.3.0"


def test_ansi_strip_and_secret_scrubber_json_escaped_markdown() -> None:
    dirty = "\x1b[31;1mERROR:\x1b[0m failed\x00\x07\nline2\tok"
    assert strip_ansi_and_c0(dirty) == "ERROR: failed\nline2\tok"

    # JSON-escaped Markdown with benign 'password: none\ncheck' must NOT false-positive
    md_payload = {
        "id": "c1",
        "ok": True,
        "result": {
            "path": "docs/AUTH.md",
            "content": "### Auth\ncredentials:\n\n```text\ndemo@example.com\n```\npassword: none\ncheck token:",
        },
    }
    dumped = json.dumps(md_payload, ensure_ascii=False)
    assert find_secrets(dumped) == []
    assert_no_secrets(dumped, context="json_escaped_md")

    # Real JSON-escaped secret assignment MUST still fail closed
    leaked = json.dumps({"note": 'api_key = "real_secret_token_value_999999"'})
    assert find_secrets(leaked) != []
    with pytest.raises(SecretLeakError):
        assert_no_secrets(leaked, context="json_escaped_secret")


def test_bundle_compaction_22kb_cap_and_spill_file(tmp_path: Path) -> None:
    huge_results = [
        {"id": "c1", "ok": True, "tool": "read_file", "result": {"path": "big_a.py", "content": "A" * 30000}},
        {"id": "c2", "ok": True, "tool": "read_file", "result": {"path": "big_b.py", "content": "B" * 30000}},
    ]
    spill_dir = tmp_path / "spills"
    bundle = format_tool_results_bundle(
        huge_results,
        hint="Reply in Markdown.",
        max_bundle_chars=22000,
        spill_dir=spill_dir,
        spill_tag="sess1_s1",
    )
    assert len(bundle) <= 22500
    assert (spill_dir / "sess1_s1.json").is_file()
    assert "_spilled_full_output" in bundle


def test_truncated_tool_call_detection_and_clean_studio_reply() -> None:
    truncated = 'Code snippet\n[\n  {\n    "id": "c9",\n    "tool": "read_file",\n    "args": {\n      "path": "src/'
    parsed = extract_protocol_messages(truncated)
    assert parsed["tool_calls"] == []

    unclosed = '```gemini-tool-call\n{"id": "c2", "tool": "list_dir", "args": {'
    assert extract_protocol_messages(unclosed)["parse_errors"]

    # Preserve user-facing ```json blocks
    user_md = 'Here is the config:\n\n```json\n{"port": 18955, "strict": true}\n```\n'
    cleaned_user = clean_studio_reply(user_md)
    assert '"port": 18955' in cleaned_user
    assert "```json" in cleaned_user

    # Strip internal protocol gemini-final inside ```json
    proto_md = 'All checks passed.\n\n```json\n{"role": "executor", "status": "completed", "summary": "Done"}\n```'
    assert clean_studio_reply(proto_md) == "All checks passed."

    # Studio prompt omits mandatory gemini-final wrapper
    studio_p = build_executor_prompt(Path("."), studio_mode=True)
    assert "do NOT wrap your final user-facing reply in `gemini-final`" in studio_p


def test_quill_multiline_injection_and_fallback(tmp_path: Path) -> None:
    worker_src = (REPO_ROOT / "src" / "neon_studio" / "worker.py").read_text(encoding="utf-8")
    assert "execCommand('insertText'" not in worker_src
    assert "u_now <= u0" in worker_src

    class FakeQuillBox:
        def __init__(self, truncate_fill: bool = False) -> None:
            self.truncate_fill = truncate_fill
            self.text = ""

        async def wait_for(self, **_kw: Any) -> None:
            return None

        async def click(self, **_kw: Any) -> None:
            return None

        async def fill(self, val: str, **_kw: Any) -> None:
            self.text = val.splitlines()[0] if self.truncate_fill else val

        async def evaluate(self, script: str, arg: Any = None) -> Any:
            if arg is not None and "ClipboardEvent" in script:
                self.text = str(arg)
            return self.text.strip()

    worker = NeonStudioWorker(tmp_path, state_dir=tmp_path / "state")
    worker.start()
    try:
        multi = "Header line\nLine 2\n" + ("x" * 1800) + "\nFinal verification tail"
        b1 = FakeQuillBox(truncate_fill=False)
        how1, n1 = asyncio.run_coroutine_threadsafe(
            worker._async_inject_composer_text(None, b1, multi), worker._loop
        ).result(timeout=5)
        assert how1 == "fill"
        assert n1 == len(multi.strip())

        b2 = FakeQuillBox(truncate_fill=True)
        how2, n2 = asyncio.run_coroutine_threadsafe(
            worker._async_inject_composer_text(None, b2, multi), worker._loop
        ).result(timeout=5)
        assert how2 == "quill_dom"
        assert n2 == len(multi.strip())
    finally:
        worker.stop()


def test_landing_url_guard_step_idempotency_and_parse_retry(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    (ws / "a.txt").write_text("alpha\n", encoding="utf-8")
    (ws / "b.txt").write_text("beta\n", encoding="utf-8")
    state = tmp_path / "state"

    # Direct ToolsEngine same-step idempotency check
    eng = ToolsEngine(ws, state_dir=state, role="auditor")
    r_ok = eng.execute_tool_call({"id": "s1:c1", "tool": "read_file", "args": {"path": "a.txt"}})
    assert r_ok["ok"] is True
    r_replay = eng.execute_tool_call({"id": "s1:c1", "tool": "read_file", "args": {"path": "a.txt"}})
    assert r_replay["idempotent_replay"] is True
    r_conflict = eng.execute_tool_call({"id": "s1:c1", "tool": "read_file", "args": {"path": "b.txt"}})
    assert r_conflict["ok"] is False
    assert "idempotency_conflict" in r_conflict["error"]

    scripted: list[Any] = []
    prompts_seen: list[str] = []

    async def scripted_driver(session: dict, prompt: str, model: str, reasoning: str, web_tool: str) -> Any:
        prompts_seen.append(prompt)
        return scripted.pop(0)

    worker = NeonStudioWorker(ws, state_dir=state, driver_fn=scripted_driver)
    worker.start()
    try:
        assert worker._usage_poll_interval_s == 0.0

        # 1) Bare landing URL + empty replies -> never saves chat_url='/app', marks error
        s_empty = worker.create_session(title="Empty Landing")
        scripted.extend(
            [
                {"response_text": "", "chat_url": "https://gemini.google.com/app", "end_signal": "stream-dropped-no-response"},
                {"response_text": "", "chat_url": "https://gemini.google.com/app", "end_signal": "stream-dropped-no-response"},
            ]
        )
        worker.start_chat_turn(s_empty["id"], "Hello")
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            cur = worker.get_session(s_empty["id"])
            if cur and cur["status"] == "idle" and len(cur["messages"]) >= 2:
                break
            time.sleep(0.03)
        cur = worker.get_session(s_empty["id"])
        assert cur is not None
        assert cur.get("chat_url") is None
        assert cur.get("bootstrapped_role") is None
        assert cur["messages"][-1]["role"] == "error"

        # 2) Truncated JSON retry + reusing id 'c1' across Step 1 and Step 2 without conflict
        s_steps = worker.create_session(title="Multi-Step c1")
        scripted.extend(
            [
                {
                    "response_text": '```gemini-tool-call\n{"id":"c1","tool":"read_file","args":{"path":"a.txt"}}\n```',
                    "chat_url": "https://gemini.google.com/app/abcdef123456",
                },
                {
                    "response_text": '```gemini-tool-call\n{"id":"c1","tool":"read_file","args":{"path":',
                    "chat_url": "https://gemini.google.com/app/abcdef123456",
                },
                {
                    "response_text": '```gemini-tool-call\n{"id":"c1","tool":"read_file","args":{"path":"b.txt"}}\n```',
                    "chat_url": "https://gemini.google.com/app/abcdef123456",
                },
                {
                    "response_text": "| File | Content |\n| --- | --- |\n| a.txt | alpha |\n| b.txt | beta |",
                    "chat_url": "https://gemini.google.com/app/abcdef123456",
                },
            ]
        )
        worker.start_chat_turn(s_steps["id"], "Read a.txt and b.txt into a table")
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            cur2 = worker.get_session(s_steps["id"])
            if cur2 and cur2["status"] == "idle" and len(cur2["messages"]) >= 2:
                break
            time.sleep(0.03)
        cur2 = worker.get_session(s_steps["id"])
        assert cur2 is not None
        assert cur2.get("chat_url") == "https://gemini.google.com/app/abcdef123456"
        assert cur2.get("bootstrapped_role") == "executor"
        assert "| a.txt | alpha |" in cur2["messages"][-1]["content"]
    finally:
        worker.stop()


def test_tab_isolation_and_target_closed_recovery(tmp_path: Path) -> None:
    class FakePage:
        def __init__(self, url: str = "about:blank", closed: bool = False) -> None:
            self.url = url
            self._closed = closed

        def is_closed(self) -> bool:
            return self._closed

        async def goto(self, u: str, **_kw: Any) -> None:
            if self._closed:
                raise RuntimeError("TargetClosedError: page closed")
            self.url = u

        async def close(self) -> None:
            self._closed = True

    class FakeCtx:
        def __init__(self, pages: list[FakePage], fail_once: bool = False) -> None:
            self.pages = pages
            self.fail_once = fail_once

        async def new_page(self) -> FakePage:
            if self.fail_once:
                self.fail_once = False
                raise RuntimeError("TargetClosedError: browser context closed")
            p = FakePage("about:blank")
            self.pages.append(p)
            return p

        async def close(self) -> None:
            return None

    worker = NeonStudioWorker(tmp_path, state_dir=tmp_path / "state")
    worker.start()
    try:
        usage_pg = FakePage("https://gemini.google.com/usage")
        other_chat = FakePage("https://gemini.google.com/app/existingchat1")
        ctx1 = FakeCtx([usage_pg, other_chat], fail_once=True)
        ctx2 = FakeCtx([FakePage("about:blank")], fail_once=False)
        calls = [0]

        async def fake_ensure(*, start_hidden: bool = True) -> Any:
            calls[0] += 1
            if worker._browser_ctx is None:
                worker._browser_ctx = ctx1 if calls[0] == 1 else ctx2
                worker._usage_page = usage_pg if calls[0] == 1 else None
                if calls[0] == 1:
                    worker._pages["other-sess"] = other_chat
            return worker._browser_ctx

        worker._ensure_browser_context = fake_ensure  # type: ignore[method-assign]
        pg = asyncio.run_coroutine_threadsafe(
            worker._get_or_create_page("sess-1", "https://gemini.google.com/app/newchat12345"),
            worker._loop,
        ).result(timeout=5)
        assert pg is not usage_pg
        assert pg is not other_chat
        assert pg.url == "https://gemini.google.com/app/newchat12345"
        assert calls[0] == 2
    finally:
        worker.stop()


def test_sse_last_event_id_replay_uploads_and_settings_persistence(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    state = tmp_path / "state"

    async def noop_drv(s: dict, p: str, m: str, r: str, w: str) -> str:
        return "ok"

    w1 = NeonStudioWorker(ws, state_dir=state, driver_fn=noop_drv)
    srv = NeonStudioServer(w1, host="127.0.0.1", port=0)
    srv.start(background=True)
    try:
        hdrs = {"X-Neon-CSRF": srv.csrf_token, "Content-Type": "application/json"}

        # 1. PNG /api/upload -> HTTP 201
        conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
        conn.request(
            "POST",
            "/api/upload",
            body=json.dumps({"filename": "clip.png", "content_b64": TINY_PNG_B64}),
            headers=hdrs,
        )
        up_resp = conn.getresponse()
        up_data = json.loads(up_resp.read().decode("utf-8"))
        conn.close()
        assert up_resp.status == 201
        assert up_data["ok"] is True
        assert up_data["stored_name"].endswith("clip.png")
        assert len(w1.resolve_upload_paths([up_data["stored_name"]])) == 1
        with pytest.raises(ValueError):
            w1.resolve_upload_paths(["../outside.png"])

        # 2. Persist settings via /api/settings
        conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
        conn.request(
            "POST",
            "/api/settings",
            body=json.dumps({"role": "auditor", "model": "gemini-4-carbon", "reasoning": "medium"}),
            headers=hdrs,
        )
        st_resp = conn.getresponse()
        st_data = json.loads(st_resp.read().decode("utf-8"))
        conn.close()
        assert st_resp.status == 200
        assert st_data["settings"]["role"] == "auditor"
        assert st_data["settings"]["model"] == "gemini-4-carbon"

        # 3. SSE Last-Event-ID replay
        ev1 = w1.emit_event({"type": "status", "message": "first"})
        ev2 = w1.emit_event({"type": "turn_completed", "session_id": "s-1", "reply": "done"})
        sse_conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
        sse_conn.request(
            "GET",
            f"/api/events?token={srv.csrf_token}",
            headers={"Last-Event-ID": str(ev1["seq"])},
        )
        sse_resp = sse_conn.getresponse()
        assert sse_resp.status == 200
        buf = ""
        deadline = time.monotonic() + 3.0
        while f"id: {ev2['seq']}" not in buf and time.monotonic() < deadline:
            buf += sse_resp.read1(2048).decode("utf-8", errors="replace")
        sse_conn.close()
        assert "retry: 2000" in buf
        assert "event: snapshot" in buf
        assert f"id: {ev2['seq']}" in buf
        assert "turn_completed" in buf
    finally:
        srv.shutdown()

    # 4. Restart a second worker on the same state_dir -> settings restored from disk
    w2 = NeonStudioWorker(ws, state_dir=state, driver_fn=noop_drv)
    assert w2.get_settings()["role"] == "auditor"
    assert w2.get_settings()["model"] == "gemini-4-carbon"
    assert w2.get_settings()["reasoning"] == "medium"


def test_dom_clean_response_js_converts_gfm_tables_and_strips_thoughts() -> None:
    exe = detect_browser_executable()
    sync_playwright = pytest.importorskip("playwright.sync_api").sync_playwright

    sample_html = """
    <model-response>
      <model-thoughts><p>Hidden internal chain of thought</p></model-thoughts>
      <message-content>
        <div class="markdown">
          <p>Summary ready.</p>
          <h3>Module Overview (<code>hello.py</code>)</h3>
          <table>
            <thead><tr><th>Function</th><th>Purpose</th></tr></thead>
            <tbody>
              <tr><td><code>greet()</code></td><td>Prints <strong>Hello</strong> world</td></tr>
            </tbody>
          </table>
          <code-block>
            <div class="code-block-decoration"><span>Code snippet</span><button>Copy</button></div>
            <pre><code>{"ok": true}</code></pre>
          </code-block>
        </div>
      </message-content>
      <button>Yes</button>
    </model-response>
    """
    launch_kw: dict[str, Any] = {"headless": True}
    if exe:
        launch_kw["executable_path"] = exe

    try:
        with sync_playwright() as pw:
            br = pw.chromium.launch(**launch_kw)
            try:
                pg = br.new_page()
                pg.set_content(sample_html)
                md = pg.locator("model-response").first.evaluate(DOM_CLEAN_RESPONSE_JS)
            finally:
                br.close()
    except Exception as exc:
        if "Executable doesn't exist" in str(exc):
            pytest.skip("Chromium binary not installed in minimal test runner")
        raise

    assert "Hidden internal chain of thought" not in md
    assert "Code snippet" not in md
    assert "\nYes" not in md
    assert "### Module Overview (`hello.py`)" in md
    assert "| Function | Purpose |\n| --- | --- |\n| `greet()` | Prints **Hello** world |" in md
    assert '```json\n{"ok": true}\n```' in md


def test_cli_workspace_profile_reuse_and_installer_syntax(tmp_path: Path) -> None:
    parser = build_parser()
    ns = parser.parse_args(["--workspace", str(tmp_path), "--profile-dir", str(tmp_path / "prof"), "--no-open"])
    assert Path(ns.root) == tmp_path
    assert Path(ns.profile_dir) == tmp_path / "prof"

    # Running NeonStudioServer on default-like port -> second CLI launch on same workspace reuses & exits 0
    ws = tmp_path / "ws"
    ws.mkdir()
    w = NeonStudioWorker(ws, state_dir=tmp_path / "state", driver_fn=lambda *_: asyncio.sleep(0))
    srv = NeonStudioServer(w, host="127.0.0.1", port=0)
    srv.start(background=True)
    try:
        from unittest import mock

        with mock.patch("neon_studio.cli. build_parser" if False else "neon_studio.cli._pick_free_port", return_value=0):
            # Simulate default non-explicit port matching running server
            parser_default = build_parser()
            parser_default.set_defaults(port=srv.port)
            with mock.patch("neon_studio.cli.build_parser", return_value=parser_default):
                rc = main(["--workspace", str(ws), "--no-open"])
                assert rc == 0
    finally:
        srv.shutdown()

    # Validate UI inline JS syntax via node --check (if node installed) + required v0.2.0 UI hooks
    html = STATIC_INDEX.read_text(encoding="utf-8")
    m = re.search(r"<script(?:\s+[^>]*)?>([\s\S]*?)</script>", html)
    assert m is not None
    js_code = m.group(1)
    for required_sym in ("renderMarkdown", "md-tbl", "handleStaleToken", "reconcileBusySessions", "uploadingCount", "onboarding-banner"):
        assert required_sym in html

    # Verify installer hardening guarantees
    ps1_text = (REPO_ROOT / "install.ps1").read_text(encoding="utf-8")
    assert "NeonStudioWorkspace" in ps1_text
    assert "pwsh.exe" in ps1_text
    assert "[string]$Ref" in ps1_text
    sh_text = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
    assert "NeonStudioWorkspace" in sh_text
    assert "python3-venv" in sh_text
    assert "install-deps chromium" in sh_text
    assert 'Exec="$VENV_DIR/bin/neon-studio" --root "$WORKSPACE_DIR"' in sh_text

    node_bin = shutil.which("node")
    if node_bin:
        with tempfile.NamedTemporaryFile("w", suffix=".js", encoding="utf-8", delete=False) as tf:
            tf.write(js_code)
            js_path = Path(tf.name)
        try:
            proc = subprocess.run([node_bin, "--check", str(js_path)], capture_output=True, text=True, timeout=10)
            assert proc.returncode == 0, f"JS syntax error: {proc.stderr}"
        finally:
            js_path.unlink(missing_ok=True)

    # Validate install.ps1 AST + DryRun if pwsh is available
    ps1_path = REPO_ROOT / "install.ps1"
    assert ps1_path.is_file()
    pwsh_bin = shutil.which("pwsh")
    if pwsh_bin:
        ast_cmd = (
            f"$t=$null; $e=$null; "
            f"[System.Management.Automation.Language.Parser]::ParseFile('{ps1_path}', [ref]$t, [ref]$e) | Out-Null; "
            f"if ($e.Count -gt 0) {{ Write-Error ($e | Out-String); exit 1 }}"
        )
        p_ast = subprocess.run([pwsh_bin, "-NoProfile", "-Command", ast_cmd], capture_output=True, text=True, timeout=15)
        assert p_ast.returncode == 0, f"install.ps1 AST error: {p_ast.stderr}"

        p_dry = subprocess.run(
            [pwsh_bin, "-NoProfile", "-File", str(ps1_path), "-DryRun"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert p_dry.returncode == 0, f"install.ps1 -DryRun failed: {p_dry.stderr}"

    # Validate install.sh uses LF line endings (no CRLF) and sh -n passes if POSIX sh is available
    sh_path = REPO_ROOT / "install.sh"
    sh_bytes = sh_path.read_bytes()
    assert b"\r\n" not in sh_bytes, "install.sh must use LF line endings for curl | sh compatibility"
    sh_bin = shutil.which("sh")
    if sh_bin and "system32" not in sh_bin.lower():
        p_sh = subprocess.run([sh_bin, "-n", str(sh_path)], capture_output=True, text=True, timeout=10)
        assert p_sh.returncode == 0, f"install.sh syntax error: {p_sh.stderr}"


def test_round1_qa_fixes_anti_occlusion_favicon_xss_and_empty_chat_url_guard(tmp_path: Path) -> None:
    from neon_studio.web_features import build_model_picker_selectors
    from neon_studio.worker import (
        THINKING_ACTIVE_SELECTORS,
        _HARDENED_IGNORE_DEFAULT_ARGS,
        _HARDENED_LAUNCH_ARGS,
    )

    # 1. Anti-occlusion flags, 300s timeout, Answer-now active thinking selector, scoped menu hints, mark_clean_exit
    assert "--disable-backgrounding-occluded-windows" in _HARDENED_LAUNCH_ARGS
    assert "--disable-renderer-backgrounding" in _HARDENED_LAUNCH_ARGS
    assert "--window-size=1280,900" in _HARDENED_LAUNCH_ARGS
    assert not any("AutomationControlled" in a for a in _HARDENED_LAUNCH_ARGS)
    assert any(a.startswith("--disable-features=") for a in _HARDENED_IGNORE_DEFAULT_ARGS)
    assert any(a.startswith("--disable-features=") for a in _HARDENED_LAUNCH_ARGS)
    assert "Answer now" in THINKING_ACTIVE_SELECTORS
    assert "Відповісти зараз" in THINKING_ACTIVE_SELECTORS

    picker_sels = build_model_picker_selectors()
    assert "button:has-text('Gemini')" not in picker_sels
    assert "button[aria-haspopup='menu']:has-text('Gemini')" in picker_sels

    prof = tmp_path / "prof"
    (prof / "Default").mkdir(parents=True)
    (prof / "Default" / "Preferences").write_text(
        json.dumps({"profile": {"exit_type": "Crashed", "exited_cleanly": False}}), encoding="utf-8"
    )
    assert NeonStudioWorker.mark_clean_exit(prof) is True
    prefs_after = json.loads((prof / "Default" / "Preferences").read_text(encoding="utf-8"))
    assert prefs_after["profile"]["exit_type"] == "Normal"
    assert prefs_after["profile"]["exited_cleanly"] is True

    # 2. Empty step on a valid /app/<id> URL must NOT persist chat_url on session
    ws = tmp_path / "ws_a&b"
    ws.mkdir()
    scripted = [
        {"response_text": "", "chat_url": "https://gemini.google.com/app/abandoned12345", "end_signal": "timeout"},
        {"response_text": "", "chat_url": "https://gemini.google.com/app/abandoned12345", "end_signal": "timeout"},
    ]

    async def empty_valid_url_drv(s: dict, p: str, m: str, r: str, w: str) -> Any:
        return scripted.pop(0)

    w = NeonStudioWorker(ws, state_dir=tmp_path / "state", driver_fn=empty_valid_url_drv)
    assert w.turn_timeout_s == 300.0
    w.start()
    try:
        sess = w.create_session(title="Timeout Valid URL")
        w.start_chat_turn(sess["id"], "Test")
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            cur = w.get_session(sess["id"])
            if cur and cur["status"] == "idle" and len(cur["messages"]) >= 2:
                break
            time.sleep(0.03)
        cur = w.get_session(sess["id"])
        assert cur is not None
        assert cur.get("chat_url") is None
        assert cur.get("bootstrapped_role") is None
    finally:
        w.stop()

    # 3. HTML escaping on workspace_root + GET /favicon.ico HTTP 200 + zero browser console errors
    w_srv = NeonStudioWorker(ws, state_dir=tmp_path / "state2", driver_fn=lambda *_: asyncio.sleep(0))
    # Simulate tricky characters in workspace_root display rendering
    w_srv.workspace_root = Path("/tmp/project\"onload=\"alert(1)&<script>bad()</script>")
    srv = NeonStudioServer(w_srv, host="127.0.0.1", port=0)
    srv.start(background=True)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
        conn.request("GET", "/")
        r_idx = conn.getresponse()
        idx_html = r_idx.read().decode("utf-8")
        conn.close()
        assert r_idx.status == 200
        assert "<script>bad()</script>" not in idx_html
        assert "&lt;script&gt;bad()&lt;/script&gt;" in idx_html
        assert "&quot;onload=&quot;" in idx_html
        assert 'rel="icon"' in idx_html

        conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
        conn.request("GET", "/favicon.ico")
        r_fav = conn.getresponse()
        fav_body = r_fav.read()
        conn.close()
        assert r_fav.status == 200
        assert b"<svg" in fav_body

        # Real headless browser zero-console-error check (runs when optional [web] Playwright is installed)
        exe = detect_browser_executable()
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            sync_playwright = None  # type: ignore[assignment]

        if sync_playwright is not None:
            launch_kw: dict[str, Any] = {"headless": True}
            if exe:
                launch_kw["executable_path"] = exe
            try:
                with sync_playwright() as pw:
                    br = pw.chromium.launch(**launch_kw)
                    try:
                        pg = br.new_page()
                        console_errors: list[str] = []
                        page_errors: list[str] = []
                        pg.on("console", lambda msg: console_errors.append(msg.text) if msg.type == "error" else None)
                        pg.on("pageerror", lambda err: page_errors.append(str(err)))
                        pg.goto(f"http://127.0.0.1:{srv.port}/", wait_until="load", timeout=10000)
                        pg.wait_for_function(
                            "() => document.getElementById('sse-status') && document.getElementById('sse-status').textContent === 'SSE: connected'",
                            timeout=5000,
                        )
                        pg.wait_for_timeout(400)
                        assert console_errors == [], f"Browser console errors: {console_errors}"
                        assert page_errors == [], f"Browser page errors: {page_errors}"
                    finally:
                        br.close()
            except Exception as exc:
                if "Executable doesn't exist" not in str(exc):
                    raise
    finally:
        srv.shutdown()

    # 4. install.ps1 trailing-backslash escaping present
    ps1_txt = (REPO_ROOT / "install.ps1").read_text(encoding="utf-8")
    assert "EndsWith('\\')" in ps1_txt

