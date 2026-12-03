"""Tests for tokenhealth.py, NeonStudioWorker (3-stage swarm, RO auditor, HITL Copy-Paste Bridge HTTP E2E)."""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from neon_studio.policy import classify_shell_command
from neon_studio.server import NeonStudioServer
from neon_studio.tokenhealth import TokenHealthTracker
from neon_studio.tools_engine import RolePermissionError
from neon_studio.worker import NeonStudioWorker


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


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
        model="gemini-2.5-pro",
        reasoning="high",
        role="executor",
        prompt_chars=120,
        reply_chars=300,
        tool_calls_count=2,
        duration_s=1.5,
    )
    assert th.usage_log.exists()
    assert th.turns_log.exists()


def test_worker_3stage_swarm_e2e(tmp_path: Path) -> None:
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
            executor_model="gemini-2.5-pro",
            auditor_model="gemini-2.5-flash",
            reasoning="high",
        )
        assert started["ok"] is True
        swarm_id = started["swarm_id"]

        completed_evt = None
        stage_evts: list[dict] = []
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            try:
                evt = q.get(timeout=0.2)
                if evt.get("type") == "swarm_stage" and evt.get("swarm_id") == swarm_id:
                    stage_evts.append(evt)
                if evt.get("type") == "swarm_completed" and evt.get("swarm_id") == swarm_id:
                    completed_evt = evt
                    break
            except Exception:
                pass

        assert completed_evt is not None
        assert completed_evt["verdict"] == "PASS"
        assert completed_evt.get("message")
        assert completed_evt.get("session_id")
        assert completed_evt.get("stage") == "completed"
        assert len(stage_evts) >= 3
        for se in stage_evts:
            assert se.get("message")
            assert se.get("session_id")
            assert "stage" in se
        assert ("auditor", "gemini-2.5-pro", "deep_research") in calls
        assert ("executor", "gemini-2.5-pro", "none") in calls
        assert ("auditor", "gemini-2.5-flash", "none") in calls
        assert (state / "swarms" / f"{swarm_id}_recon.md").exists()
        assert (state / "swarms" / f"{swarm_id}.json").exists()
        assert worker.list_sessions() == []
    finally:
        worker.stop()


def test_ro_worker_blocks_rollback_and_shell_escapes(tmp_path: Path) -> None:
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
    assert classify_shell_command("pytest -q") in ("mutating", "denied")

    ws = tmp_path / "repo"
    ws.mkdir()
    worker = NeonStudioWorker(ws, state_dir=tmp_path / "state", default_role="auditor")
    with pytest.raises(RolePermissionError):
        worker.rollback_backup("bak-0123456789ab")


def test_hitl_copy_paste_bridge_http_e2e_with_tool_execution(tmp_path: Path) -> None:
    """End-to-end HITL Copy-Paste Bridge over loopback HTTP -> protocol -> RO tool execution -> final answer."""
    ws = tmp_path / "repo"
    ws.mkdir()
    (ws / "readme.txt").write_text("hello hitl bridge\n", encoding="utf-8")
    state = tmp_path / "state"

    worker = NeonStudioWorker(ws, state_dir=state, backend="hitl")
    server = NeonStudioServer(worker, host="127.0.0.1", port=0)
    server.start(background=True)
    try:
        base = server.base_url
        hdrs = {"X-Neon-CSRF": server.csrf_token}

        # Removed browser-automation routes must return 404
        code_removed, _ = _http_json(f"{base}/api/browser/login", method="POST", body={}, headers=hdrs)
        assert code_removed == 404

        code, created = _http_json(
            f"{base}/api/sessions",
            method="POST",
            body={"title": "HITL Session", "model": "gemini-2.5-pro"},
            headers=hdrs,
        )
        assert code == 201
        sid = created["session"]["id"]

        # Start a chat turn using HITL backend
        code, turn_res = _http_json(
            f"{base}/api/sessions/{sid}/chat",
            method="POST",
            body={"message": "Read readme.txt and summarize it."},
            headers=hdrs,
        )
        assert code == 200
        assert turn_res["ok"] is True

        # Wait for Round 1 pending HITL prompt
        pending1: list[dict] = []
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            code, p_res = _http_json(f"{base}/api/hitl/pending", headers=hdrs)
            assert code == 200
            if p_res["pending"]:
                pending1 = p_res["pending"]
                break
            time.sleep(0.05)
        assert len(pending1) == 1
        tid1 = pending1[0]["turn_id"]
        assert "Read readme.txt" in pending1[0]["prompt_package"]

        # Submit pasted response containing a deterministic read_file tool call
        tool_reply = (
            "```gemini-tool-call\n"
            '{"id": "c1", "tool": "read_file", "args": {"path": "readme.txt", "start_line": 1, "end_line": 10}}\n'
            "```"
        )
        # Missing CSRF must fail 403
        code_no_csrf, _ = _http_json(
            f"{base}/api/hitl/{tid1}/submit",
            method="POST",
            body={"response_text": tool_reply},
        )
        assert code_no_csrf == 403

        code, sub1 = _http_json(
            f"{base}/api/hitl/{tid1}/submit",
            method="POST",
            body={"response_text": tool_reply},
            headers=hdrs,
        )
        assert code == 200
        assert sub1["ok"] is True

        # Wait for Round 2 pending HITL prompt containing the local tool result!
        pending2: list[dict] = []
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            code, p_res = _http_json(f"{base}/api/hitl/pending", headers=hdrs)
            if p_res["pending"] and p_res["pending"][0]["turn_id"] != tid1:
                pending2 = p_res["pending"]
                break
            time.sleep(0.05)
        assert len(pending2) == 1
        tid2 = pending2[0]["turn_id"]
        assert "hello hitl bridge" in pending2[0]["prompt_package"]

        # Submit final pasted response
        code, sub2 = _http_json(
            f"{base}/api/hitl/{tid2}/submit",
            method="POST",
            body={"response_text": "Summary: readme.txt contains 'hello hitl bridge'."},
            headers=hdrs,
        )
        assert code == 200

        # Wait for session to settle to idle with final assistant message
        deadline = time.monotonic() + 5.0
        final_sess = None
        while time.monotonic() < deadline:
            code, s_res = _http_json(f"{base}/api/sessions/{sid}", headers=hdrs)
            if code == 200 and s_res["session"]["status"] == "idle" and len(s_res["session"]["messages"]) >= 2:
                final_sess = s_res["session"]
                break
            time.sleep(0.05)
        assert final_sess is not None
        assert "hello hitl bridge" in final_sess["messages"][-1]["content"]
    finally:
        server.shutdown()


def test_swarm_failure_cleanup(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    state = tmp_path / "state"

    async def failing_driver(session: dict, prompt: str, model: str, reasoning: str, web_tool: str) -> str:
        raise RuntimeError("simulated backend failure")

    worker = NeonStudioWorker(ws, state_dir=state, driver_fn=failing_driver)
    worker.start()
    try:
        q = worker.subscribe()
        started = worker.start_swarm("Test failure cleanup", max_rounds=1)
        sid = started["swarm_id"]
        failed_evt = None
        deadline = time.monotonic() + 6.0
        while time.monotonic() < deadline:
            try:
                evt = q.get(timeout=0.2)
                if evt.get("type") == "swarm_failed" and evt.get("swarm_id") == sid:
                    failed_evt = evt
                    break
            except Exception:
                pass
        assert failed_evt is not None
        assert failed_evt.get("message")
        assert failed_evt.get("session_id")
        assert worker.list_sessions() == []
    finally:
        worker.stop()
