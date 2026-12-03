"""Comprehensive regression tests for Neon Studio v0.2.0 stability, GFM Markdown, SSE replay, uploads, CLI, and 1-click installers."""
from __future__ import annotations

import asyncio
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
from neon_studio.worker import NeonStudioWorker

REPO_ROOT = Path(__file__).resolve().parents[1]

TINY_PNG_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="
)


def test_version_is_040() -> None:
    assert __version__ == "0.4.0"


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
            body=json.dumps({"role": "auditor", "model": "gemini-2.5-flash", "reasoning": "medium"}),
            headers=hdrs,
        )
        st_resp = conn.getresponse()
        st_data = json.loads(st_resp.read().decode("utf-8"))
        conn.close()
        assert st_resp.status == 200
        assert st_data["settings"]["role"] == "auditor"
        assert st_data["settings"]["model"] == "gemini-2.5-flash"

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
    assert w2.get_settings()["model"] == "gemini-2.5-flash"
    assert w2.get_settings()["reasoning"] == "medium"


def test_parse_retry_and_step_idempotency_and_empty_response_guard(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    (ws / "demo.txt").write_text("hello\n", encoding="utf-8")
    state = tmp_path / "state"

    # 1. ToolsEngine idempotency cache replays same call_id without re-executing
    eng = ToolsEngine(ws, state_dir=state, role="auditor")
    c = {"id": "idem-1", "tool": "read_file", "args": {"path": "demo.txt", "start_line": 1, "end_line": 5}}
    r1 = eng.execute_tool_call(c, session_id="s1", turn_id="t1")
    r2 = eng.execute_tool_call(c, session_id="s1", turn_id="t1")
    assert r1["ok"] is True
    assert r2["ok"] is True
    assert r2["result"] == r1["result"]

    # 2. Empty response retries once then raises clear error
    async def empty_driver(*_args: Any) -> dict[str, Any]:
        return {"response_text": "", "chat_url": "", "end_signal": "empty"}

    w_empty = NeonStudioWorker(ws, state_dir=tmp_path / "st_empty", driver_fn=empty_driver)
    w_empty.start()
    try:
        sess = w_empty.create_session(title="EmptyGuard")
        w_empty.start_chat_turn(sess["id"], "hello")
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            cur = w_empty.get_session(sess["id"])
            if cur and cur["status"] == "idle" and len(cur["messages"]) >= 2:
                break
            time.sleep(0.03)
        cur = w_empty.get_session(sess["id"])
        assert cur is not None
        assert "empty response" in cur["messages"][-1]["content"].lower()
    finally:
        w_empty.stop()


def test_cli_workspace_reuse_and_installer_syntax(tmp_path: Path) -> None:
    parser = build_parser()
    ns = parser.parse_args(["--workspace", str(tmp_path), "--backend", "hitl", "--no-open"])
    assert Path(ns.root) == tmp_path
    assert ns.backend == "hitl"

    ws = tmp_path / "ws"
    ws.mkdir()
    w = NeonStudioWorker(ws, state_dir=tmp_path / "state", driver_fn=lambda *_: asyncio.sleep(0))
    srv = NeonStudioServer(w, host="127.0.0.1", port=0)
    srv.start(background=True)
    try:
        from unittest import mock

        with mock.patch("neon_studio.cli._pick_free_port", return_value=0):
            parser_default = build_parser()
            parser_default.set_defaults(port=srv.port)
            with mock.patch("neon_studio.cli.build_parser", return_value=parser_default):
                rc = main(["--workspace", str(ws), "--no-open"])
                assert rc == 0
    finally:
        srv.shutdown()

    html = STATIC_INDEX.read_text(encoding="utf-8")
    m = re.search(r"<script(?:\s+[^>]*)?>([\s\S]*?)</script>", html)
    assert m is not None
    js_code = m.group(1)
    for required_sym in ("renderMarkdown", "md-tbl", "handleStaleToken", "reconcileBusySessions", "uploadingCount", "hitl-bridge-panel"):
        assert required_sym in html

    ps1_text = (REPO_ROOT / "install.ps1").read_text(encoding="utf-8")
    assert "NeonStudioWorkspace" in ps1_text
    assert "pwsh.exe" in ps1_text
    assert "[string]$Ref" in ps1_text
    sh_text = (REPO_ROOT / "install.sh").read_text(encoding="utf-8")
    assert "NeonStudioWorkspace" in sh_text
    assert "python3-venv" in sh_text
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

    sh_path = REPO_ROOT / "install.sh"
    sh_bytes = sh_path.read_bytes()
    assert b"\r\n" not in sh_bytes, "install.sh must use LF line endings for curl | sh compatibility"
    sh_bin = shutil.which("sh")
    if sh_bin and "system32" not in sh_bin.lower():
        p_sh = subprocess.run([sh_bin, "-n", str(sh_path)], capture_output=True, text=True, timeout=10)
        assert p_sh.returncode == 0, f"install.sh syntax error: {p_sh.stderr}"


def test_favicon_and_workspace_root_xss_escaping(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    w_srv = NeonStudioWorker(ws, state_dir=tmp_path / "state2", driver_fn=lambda *_: asyncio.sleep(0))
    w_srv.workspace_root = Path('/tmp/project"onload="alert(1)&<script>bad()</script>')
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
    finally:
        srv.shutdown()
