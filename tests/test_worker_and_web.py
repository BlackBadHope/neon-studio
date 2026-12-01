"""Tests for web_features.py (EN/RU/UK DOM helpers, /usage parser), tokenhealth.py, and worker.py (parallel + 3-stage swarm)."""
from __future__ import annotations

import asyncio
import time
from pathlib import Path

from neon_studio.tokenhealth import TokenHealthTracker
from neon_studio.web_features import (
    MODEL_PICKER_BUTTON_HINTS,
    SIGNIN_SELECTORS,
    build_model_picker_selectors,
    match_model_key,
    match_reasoning_key,
    parse_gemini_usage_text,
)
from neon_studio.worker import NeonStudioWorker, audit_chrome_sandbox


def test_multilocale_dom_selectors_include_en_auto_and_signin_ru() -> None:
    assert "Auto" in MODEL_PICKER_BUTTON_HINTS
    assert "Авто" in MODEL_PICKER_BUTTON_HINTS
    sels = build_model_picker_selectors()
    assert any("Auto" in s for s in sels)
    assert any("Sign in" in s for s in SIGNIN_SELECTORS)
    assert any("Войти" in s for s in SIGNIN_SELECTORS)

    assert match_model_key("Auto") == "auto"
    assert match_model_key("Авто") == "auto"
    assert match_model_key("Gemini 4 Neon") == "gemini-4-neon"
    assert match_model_key("4 Carbon") == "gemini-4-carbon"
    assert match_model_key("Hydrogen") == "gemini-4-hydrogen"
    assert match_reasoning_key("High") == "high"
    assert match_reasoning_key("Высокий") == "high"


def test_usage_parser_en_ru_uk() -> None:
    en_text = (
        "Google AI ULTRA\n"
        "Current usage\n"
        "42% used\n"
        "Resets at 18:30\n"
        "Weekly limit\n"
        "19% used\n"
        "Resets Monday\n"
        "Extra usage Off\n"
    )
    en = parse_gemini_usage_text(en_text, page_url="https://gemini.google.com/usage")
    assert en["ok"] is True
    assert en["plan"] == "ULTRA"
    assert en["current_pct"] == 42
    assert en["weekly_pct"] == 19

    ru_text = (
        "ULTRA\n"
        "Текущее использование\n"
        "Использовано 65%\n"
        "Сбросится через 2 ч.\n"
        "Недельный лимит\n"
        "Использовано 31%\n"
    )
    ru = parse_gemini_usage_text(ru_text)
    assert ru["ok"] is True
    assert ru["current_pct"] == 65
    assert ru["weekly_pct"] == 31


def test_tokenhealth_local_tracking_and_dedup(tmp_path: Path) -> None:
    th = TokenHealthTracker(state_dir=tmp_path / "state", warn_thresholds=(75, 90))
    r1 = th.record_usage({"ok": True, "current_pct": 80, "weekly_pct": 20})
    assert len(r1["alerts"]) == 1
    assert r1["alerts"][0]["threshold_pct"] == 75

    # Duplicate at same threshold does not re-fire
    r2 = th.record_usage({"ok": True, "current_pct": 82, "weekly_pct": 20})
    assert r2["alerts"] == []

    # Crossing 90 fires new alert
    r3 = th.record_usage({"ok": True, "current_pct": 92, "weekly_pct": 20})
    assert len(r3["alerts"]) == 1
    assert r3["alerts"][0]["threshold_pct"] == 90

    th.record_turn(
        session_id="s1",
        model="gemini-4-neon",
        reasoning="high",
        role="executor",
        prompt_chars=120,
        reply_chars=300,
        tool_calls_count=2,
        duration_s=1.5,
    )
    assert th.usage_log.exists()
    assert th.turns_log.exists()


def test_cross_platform_sandbox_audit_runs_cleanly(tmp_path: Path) -> None:
    res = audit_chrome_sandbox(tmp_path / "nonexistent-profile")
    assert res["ok"] is True
    assert res["unsafe_pids"] == []


def test_worker_3stage_hybrid_web_swarm_e2e(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    (ws / "hello.txt").write_text("v1\n", encoding="utf-8")
    state = tmp_path / "state"

    calls: list[tuple[str, str, str]] = []

    async def mock_driver(session: dict, prompt: str, model: str, reasoning: str, web_tool: str) -> str:
        calls.append((session["role"], model, web_tool))
        if web_tool == "deep_research":
            return "Stage 0 Recon Brief: verified best practices."
        if session["role"] == "executor":
            return '```gemini-final\n{"role":"executor","status":"completed","summary":"Updated hello.txt","verdict":"PASS"}\n```'
        return '```gemini-final\n{"role":"auditor","status":"completed","summary":"Verified all changes cleanly on disk.","verdict":"PASS"}\n```'

    worker = NeonStudioWorker(ws, state_dir=state, max_parallel=2, driver_fn=mock_driver)
    worker.start()
    try:
        q = worker.subscribe()
        started = worker.start_swarm(
            "Verify and improve hello.txt",
            stage0_tool="deep_research",
            max_rounds=2,
            executor_model="gemini-4-neon",
            auditor_model="gemini-4-carbon",
            reasoning="high",
        )
        assert started["ok"] is True
        swarm_id = started["swarm_id"]

        # Wait for swarm_completed event
        completed_evt = None
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            try:
                evt = q.get(timeout=0.2)
                if evt.get("type") == "swarm_completed" and evt.get("swarm_id") == swarm_id:
                    completed_evt = evt
                    break
            except Exception:
                pass

        assert completed_evt is not None
        assert completed_evt["verdict"] == "PASS"
        assert ("auditor", "gemini-4-neon", "deep_research") in calls
        assert ("executor", "gemini-4-neon", "none") in calls
        assert ("auditor", "gemini-4-carbon", "none") in calls
        assert (state / "swarms" / f"{swarm_id}_recon.md").exists()
        assert (state / "swarms" / f"{swarm_id}.json").exists()
    finally:
        worker.stop()


def test_ro_worker_blocks_rollback_and_shell_escapes(tmp_path: Path) -> None:
    import pytest
    from neon_studio.policy import classify_shell_command
    from neon_studio.tools_engine import RolePermissionError

    for bad_cmd in (
        "cat .env",
        "cat ../.env",
        "Get-Content ~/.ssh/id_rsa",
        "cat /etc/passwd",
        "Get-Content C:\\Users\\alice\\secret.txt",
        "ls ../outside",
        "env",
        "printenv",
        "Get-ChildItem Env:",
    ):
        assert classify_shell_command(bad_cmd) == "denied", f"expected denied for {bad_cmd!r}"

    assert classify_shell_command("git status") == "ro"
    assert classify_shell_command("pytest -q") == "ro"

    ws = tmp_path / "repo"
    ws.mkdir()
    worker = NeonStudioWorker(ws, state_dir=tmp_path / "state", default_role="auditor")
    with pytest.raises(RolePermissionError):
        worker.rollback_backup("bak-0123456789ab")


def test_v011_fenced_block_reconstruction_and_multilocale_selectors() -> None:
    from neon_studio.protocol import extract_protocol_messages
    from neon_studio.web_features import (
        DEEP_RESEARCH_CONFIRM_LABELS,
        REASONING_MENU_HEADERS,
        REASONING_OPTIONS,
        reconstruct_fenced_blocks,
    )

    raw_inner_text = "I checked the repository and prepared a tool call."
    code_blocks = [
        {"lang": "gemini-tool-call", "code": '{"id":"c1","tool":"read_file","args":{"path":"README.md"}}'},
        {"lang": "gemini-final", "code": '{"role":"executor","status":"completed","summary":"Done","verdict":"PASS"}'},
    ]
    rebuilt = reconstruct_fenced_blocks(raw_inner_text, code_blocks)
    parsed = extract_protocol_messages(rebuilt)
    assert len(parsed["tool_calls"]) == 1
    assert parsed["tool_calls"][0]["tool"] == "read_file"
    assert len(parsed["finals"]) == 1
    assert parsed["finals"][0]["verdict"] == "PASS"

    assert "Start research" in DEEP_RESEARCH_CONFIRM_LABELS
    assert "Thinking level" in REASONING_MENU_HEADERS
    assert "More thinking" in REASONING_OPTIONS["high"]["labels"]
    assert "Less thinking" in REASONING_OPTIONS["low"]["labels"]


def test_v011_browser_login_endpoint_requires_csrf(tmp_path: Path) -> None:
    import urllib.error
    import urllib.request
    from neon_studio.server import NeonStudioServer

    ws = tmp_path / "repo"
    ws.mkdir()

    async def noop_driver(s, p, m, r, w):
        return "ok"

    worker = NeonStudioWorker(ws, state_dir=tmp_path / "state", driver_fn=noop_driver)
    srv = NeonStudioServer(worker, host="127.0.0.1", port=0)
    srv.start(background=True)
    try:
        base = f"http://127.0.0.1:{srv.port}"
        # Without CSRF -> 403
        req_no_csrf = urllib.request.Request(f"{base}/api/browser/login", data=b"{}", method="POST")
        try:
            urllib.request.urlopen(req_no_csrf, timeout=5)
            assert False, "expected 403 without CSRF"
        except urllib.error.HTTPError as e:
            assert e.code == 403

        # With CSRF -> 200
        req_ok = urllib.request.Request(
            f"{base}/api/browser/login",
            data=b"{}",
            method="POST",
            headers={
                "X-Neon-CSRF": srv.csrf_token,
                "Origin": base,
                "Content-Type": "application/json",
            },
        )
        with urllib.request.urlopen(req_ok, timeout=5) as resp:
            assert resp.status == 200
            body = resp.read().decode("utf-8")
            assert '"ok": true' in body
    finally:
        srv.shutdown()
