"""Tests for tools_engine.py (CAS patch/create/delete + rollback, cross-platform shell, GO scopes/revoke) and protocol.py."""
from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

from neon_studio.ledger import P0AuditLedger
from neon_studio.policy import CommandPolicyError
from neon_studio.protocol import extract_protocol_messages, format_tool_results_bundle
from neon_studio.tools_engine import (
    CasConflictError,
    GoApprovalBroker,
    GoDeniedError,
    RolePermissionError,
    ToolsEngine,
    sha256_file,
)


def _auto_approver(broker: GoApprovalBroker, *, scope: str = "once", approve: bool = True) -> threading.Thread:
    stop_flag = threading.Event()

    def _loop() -> None:
        deadline = time.monotonic() + 5.0
        while not stop_flag.is_set() and time.monotonic() < deadline:
            pending = broker.list_pending()
            if pending:
                broker.decide(pending[0]["go_id"], approved=approve, scope=scope)
                return
            time.sleep(0.02)

    t = threading.Thread(target=_loop, daemon=True)
    t.start()
    return t


def test_cas_create_patch_delete_and_1click_rollback(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    state = tmp_path / "state"
    broker = GoApprovalBroker()
    ledger = P0AuditLedger(state_dir=state)
    eng = ToolsEngine(ws, state_dir=state, ledger=ledger, go_broker=broker, role="executor", go_timeout_s=5.0)

    # 1. Create file (grant session_files scope on first approval)
    t = _auto_approver(broker, scope="session_files")
    c_res = eng.create_file("app.py", "x = 1\n", session_id="s1", turn_id="t1")
    t.join(timeout=2)
    assert (ws / "app.py").read_text(encoding="utf-8") == "x = 1\n"
    sha1 = c_res["sha256"]

    # 2. CAS mismatch must fail
    with pytest.raises(CasConflictError):
        eng.patch_file("app.py", "x = 1", "x = 2", expected_sha256="0" * 64, session_id="s1", turn_id="t1")

    # 3. Valid CAS patch (auto-approved via session_files scope!)
    p_res = eng.patch_file("app.py", "x = 1", "x = 2", expected_sha256=sha1, session_id="s1", turn_id="t1")
    assert (ws / "app.py").read_text(encoding="utf-8") == "x = 2\n"
    assert "-x = 1" in p_res["diff"]
    assert "+x = 2" in p_res["diff"]
    sha2 = p_res["sha256"]

    # 4. Real delete_file with CAS + automatic .bak
    d_res = eng.delete_file("app.py", expected_sha256=sha2, session_id="s1", turn_id="t1")
    assert d_res["deleted"] is True
    assert not (ws / "app.py").exists()

    # 5. 1-click rollback restores deleted file byte-for-byte
    rb_del = eng.rollback_backup(d_res["backup_id"], session_id="s1")
    assert rb_del["action"] == "restored"
    assert (ws / "app.py").read_text(encoding="utf-8") == "x = 2\n"
    assert sha256_file(ws / "app.py") == sha2

    # 6. Rollback patch back to sha1
    rb_patch = eng.rollback_backup(p_res["backup_id"], session_id="s1")
    assert rb_patch["after_sha256"] == sha1
    assert (ws / "app.py").read_text(encoding="utf-8") == "x = 1\n"

    # 7. Ledger chain verified
    v = ledger.verify_chain()
    assert v["ok"] is True
    assert v["count"] == 5  # create, patch, delete, rollback delete, rollback patch


def test_go_scopes_revoke_cancel_and_timeout(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    state = tmp_path / "state"
    broker = GoApprovalBroker()
    eng = ToolsEngine(ws, state_dir=state, go_broker=broker, role="executor", go_timeout_s=0.15)

    # Timeout fail-closed
    with pytest.raises(GoDeniedError, match="timed out"):
        eng.create_file("a.txt", "hi", session_id="s1", turn_id="t1")

    # Approve with turn_files scope
    eng.go_timeout_s = 3.0
    t = _auto_approver(broker, scope="turn_files")
    eng.create_file("a.txt", "hi", session_id="s1", turn_id="t1")
    t.join(timeout=2)

    # Same turn auto-approved
    eng.create_file("b.txt", "hi2", session_id="s1", turn_id="t1")

    # Instant 1-click revoke -> next call requires GO again and times out
    rev = broker.revoke_scope("s1")
    assert rev["revoked"] is True
    eng.go_timeout_s = 0.12
    with pytest.raises(GoDeniedError):
        eng.create_file("c.txt", "hi3", session_id="s1", turn_id="t1")

    # Per-session cancel unblocks pending GO immediately
    eng.go_timeout_s = 5.0
    def _cancel_soon() -> None:
        time.sleep(0.08)
        broker.cancel_session("s2")

    ct = threading.Thread(target=_cancel_soon, daemon=True)
    ct.start()
    with pytest.raises(GoDeniedError, match="Session cancelled"):
        eng.create_file("d.txt", "hi4", session_id="s2", turn_id="t2")
    ct.join(timeout=2)


def test_auditor_role_isolation_and_cross_platform_shell(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    (ws / "sample.py").write_text("print('hello')\n", encoding="utf-8")
    state = tmp_path / "state"
    auditor = ToolsEngine(ws, state_dir=state, role="auditor", auto_go_ro=True)

    # Read-only tools work
    rd = auditor.read_file("sample.py")
    assert "hello" in rd["content"]
    assert auditor.list_dir(".")["entries"][0]["name"] == "sample.py"
    assert len(auditor.search_text("hello")["hits"]) == 1

    # RO shell works cross-platform
    sh = auditor.run_shell("python --version")
    assert sh["classification"] == "ro"
    assert sh["returncode"] == 0

    # Mutating tools & shell blocked in auditor
    with pytest.raises(RolePermissionError):
        auditor.create_file("x.txt", "nope")
    with pytest.raises(RolePermissionError):
        auditor.run_shell("mkdir should_not_run")
    with pytest.raises(CommandPolicyError):
        auditor.run_shell("rm -rf /")


def test_protocol_extract_fenced_and_fallback_json() -> None:
    fenced = (
        "Let me inspect README.\n"
        "````gemini-tool-call\n"
        '{"id": "c1", "tool": "read_file", "args": {"path": "README.md"}}\n'
        "````\n"
    )
    parsed = extract_protocol_messages(fenced)
    assert len(parsed["tool_calls"]) == 1
    assert parsed["tool_calls"][0]["tool"] == "read_file"
    assert parsed["parse_errors"] == []

    # Fallback raw JSON without fence
    raw_final = '{"role": "auditor", "status": "completed", "summary": "All good", "verdict": "PASS"}'
    parsed_f = extract_protocol_messages(raw_final)
    assert len(parsed_f["finals"]) == 1
    assert parsed_f["finals"][0]["verdict"] == "PASS"

    bundle = format_tool_results_bundle([{"id": "c1", "ok": True, "result": {"lines": 5}}])
    assert "```gemini-tool-result" in bundle
