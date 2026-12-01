"""Tests for Neon Studio Wave 1 Safety & Audit Harness Pack (killswitch, evidence, audit)."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from neon_studio.ledger import P0AuditLedger
from neon_studio.pack import (
    DEFAULT_HOOK_COMMAND,
    KILL,
    LOCKDOWN,
    OPEN,
    POSTURE_SEVERITY,
    READ_ONLY,
    EvidenceGate,
    KillswitchHalted,
    KillswitchManager,
    KillswitchPosture,
    PedigreeQuarantine,
    lint_policy_rules,
    parse_test_counts,
    redact_failtail,
    run_t0_audit,
)


# --------------------------------------------------------------------------- Killswitch Tests


def test_killswitch_four_postures_and_actions(tmp_path: Path) -> None:
    ks = KillswitchManager(state_dir=tmp_path / "state", external_dir=tmp_path / "ext")
    assert POSTURE_SEVERITY == {"OPEN": 0, "READ_ONLY": 1, "LOCKDOWN": 2, "KILL": 3}

    # Default OPEN
    st = ks.status()
    assert st["posture"] == OPEN.value
    assert st["active"] is False
    assert st["allows_read"] is True
    assert st["allows_write"] is True
    assert ks.check_action("read")["posture"] == "OPEN"
    assert ks.check_action("write")["posture"] == "OPEN"

    # READ_ONLY allows read, blocks write
    st = ks.trip(READ_ONLY, reason="maintenance", actor="operator")
    assert st["posture"] == "READ_ONLY"
    assert st["active"] is True
    assert st["allows_read"] is True
    assert st["allows_write"] is False
    assert ks.check_action("read")["posture"] == "READ_ONLY"
    with pytest.raises(KillswitchHalted):
        ks.check_action("write")

    # LOCKDOWN blocks both read and write
    st = ks.trip(KillswitchPosture.LOCKDOWN, reason="incident")
    assert st["posture"] == "LOCKDOWN"
    assert st["allows_read"] is False
    assert st["allows_write"] is False
    with pytest.raises(KillswitchHalted):
        ks.check_action("read")
    with pytest.raises(KillswitchHalted):
        ks.check_action("write")

    # KILL blocks both
    st = ks.trip(KILL, reason="emergency")
    assert st["posture"] == "KILL"
    with pytest.raises(KillswitchHalted):
        ks.check_action("read")

    # Reset back to OPEN
    st = ks.reset(actor="owner", reason="all clear")
    assert st["posture"] == "OPEN"
    assert st["active"] is False
    assert ks.check_action("write")["posture"] == "OPEN"


def test_killswitch_corrupt_json_fail_closed(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    ext_dir = tmp_path / "ext"
    state_dir.mkdir(parents=True)
    ext_dir.mkdir(parents=True)

    # Corrupt local JSON -> fail-closed KILL
    (state_dir / "killswitch.json").write_text("{not valid json", encoding="utf-8")
    ks = KillswitchManager(state_dir=state_dir, external_dir=ext_dir)
    st = ks.status()
    assert st["posture"] == "KILL"
    assert st["sources"]["local"]["corrupt"] is True
    with pytest.raises(KillswitchHalted):
        ks.check_action("read")

    # Non-dict JSON in external -> fail-closed KILL even when local is OPEN
    ks.reset()
    (ext_dir / "state.json").write_text('["not", "a", "dict"]', encoding="utf-8")
    st2 = ks.status()
    assert st2["posture"] == "KILL"
    assert st2["sources"]["external"]["corrupt"] is True
    with pytest.raises(KillswitchHalted):
        ks.check_action("read")


@pytest.mark.parametrize(
    ("payload", "expected_posture"),
    [
        ({"enabled": True}, "KILL"),
        ({"halted": True}, "KILL"),
        ({"global_enabled": True}, "KILL"),
        ({"mode": "READ_ONLY", "enabled": True}, "READ_ONLY"),
        ({"mode": "LOCKDOWN"}, "LOCKDOWN"),
        ({"mode": "KILL"}, "KILL"),
        ({"enabled": False, "halted": False}, "OPEN"),
    ],
)
def test_killswitch_legacy_compatibility(
    tmp_path: Path, payload: dict[str, Any], expected_posture: str
) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir(parents=True)
    (state_dir / "killswitch.json").write_text(json.dumps(payload), encoding="utf-8")
    ks = KillswitchManager(state_dir=state_dir, external_dir=tmp_path / "ext")
    assert ks.status()["posture"] == expected_posture


def test_killswitch_dual_path_precedence(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    ext_dir = tmp_path / "ext"
    state_dir.mkdir(parents=True)
    ext_dir.mkdir(parents=True)
    ks = KillswitchManager(state_dir=state_dir, external_dir=ext_dir)

    # Local OPEN + External LOCKDOWN -> LOCKDOWN
    ks.reset()
    (ext_dir / "state.json").write_text(
        json.dumps({"mode": "LOCKDOWN", "reason": "ext lockdown"}), encoding="utf-8"
    )
    assert ks.status()["posture"] == "LOCKDOWN"

    # Local KILL + External READ_ONLY -> KILL
    ks.trip(KILL, reason="local panic")
    (ext_dir / "state.json").write_text(json.dumps({"mode": "READ_ONLY"}), encoding="utf-8")
    assert ks.status()["posture"] == "KILL"


def test_killswitch_install_hooks_dry_run_and_idempotent(tmp_path: Path) -> None:
    home = tmp_path / "home"
    # Pre-seed existing Claude settings to verify preservation & backup
    claude_cfg = home / ".claude" / "settings.json"
    claude_cfg.parent.mkdir(parents=True)
    claude_cfg.write_text(
        json.dumps(
            {
                "theme": "dark",
                "hooks": {
                    "PreToolUse": [
                        {"matcher": "Bash", "hooks": [{"type": "command", "command": "echo user-hook"}]}
                    ]
                },
            }
        ),
        encoding="utf-8",
    )

    ks = KillswitchManager(state_dir=tmp_path / "state", external_dir=tmp_path / "ext")

    # Dry run makes zero writes
    dry = ks.install_hooks(
        targets=("gemini-cli", "claude", "codex", "cursor"),
        dry_run=True,
        home_dir=home,
    )
    assert len(dry) == 4
    assert all(r["dry_run"] is True and r["status"] == "would_install" for r in dry)
    assert not (home / ".gemini" / "settings.json").exists()
    assert not (home / ".cursor" / "hooks.json").exists()

    # Real install
    installed = ks.install_hooks(
        targets=("gemini-cli", "claude", "codex", "cursor"),
        dry_run=False,
        home_dir=home,
    )
    by_target = {r["target"]: r for r in installed}
    assert by_target["claude"]["status"] == "installed"
    assert by_target["claude"]["backup"] is not None
    assert Path(by_target["claude"]["backup"]).exists()

    # Verify Claude preserved theme + existing user hook + added Neon Studio hook
    claude_doc = json.loads(claude_cfg.read_text(encoding="utf-8"))
    assert claude_doc["theme"] == "dark"
    pre_entries = claude_doc["hooks"]["PreToolUse"]
    assert len(pre_entries) == 2
    assert pre_entries[0]["hooks"][0]["command"] == "echo user-hook"
    assert pre_entries[1]["hooks"][0]["command"] == DEFAULT_HOOK_COMMAND

    # Verify Gemini CLI uses BeforeTool
    gemini_doc = json.loads((home / ".gemini" / "settings.json").read_text(encoding="utf-8"))
    assert gemini_doc["hooks"]["BeforeTool"][0]["hooks"][0]["command"] == DEFAULT_HOOK_COMMAND

    # Verify Cursor uses failClosed: true
    cursor_doc = json.loads((home / ".cursor" / "hooks.json").read_text(encoding="utf-8"))
    assert cursor_doc["hooks"]["beforeShellExecution"][0]["failClosed"] is True
    assert cursor_doc["hooks"]["beforeMCPExecution"][0]["command"] == DEFAULT_HOOK_COMMAND

    # Idempotent re-run
    second = ks.install_hooks(
        targets=("gemini-cli", "claude", "codex", "cursor"),
        dry_run=False,
        home_dir=home,
    )
    assert all(r["status"] == "unchanged" and r["changed"] is False for r in second)


def test_killswitch_cloud_panic_sync_https_and_cache(tmp_path: Path) -> None:
    ks = KillswitchManager(state_dir=tmp_path / "state", external_dir=tmp_path / "ext")

    # Rejects non-HTTPS
    with pytest.raises(ValueError, match="https://"):
        ks.sync_cloud_panic("http://example.com", "key-123")

    calls: list[str] = []

    def fake_fetch(endpoint: str, api_key: str, timeout_s: float) -> dict[str, Any]:
        calls.append(endpoint)
        assert api_key == "test-key"
        return {"master_panic": True, "reason": "Remote PANIC pressed"}

    res1 = ks.sync_cloud_panic(
        "https://control.example.test",
        "test-key",
        cache_ttl_s=60.0,
        fetcher=fake_fetch,
    )
    assert res1["from_cache"] is False
    assert res1["master_panic"] is True
    assert len(calls) == 1
    # Local latched to KILL
    assert ks.status()["posture"] == "KILL"

    # Second call hits TTL cache (no network/fetcher call)
    res2 = ks.sync_cloud_panic(
        "https://control.example.test",
        "test-key",
        cache_ttl_s=60.0,
        fetcher=fake_fetch,
    )
    assert res2["from_cache"] is True
    assert len(calls) == 1


# --------------------------------------------------------------------------- EvidenceGate Tests


def test_evidence_gate_cache_hit_invalidation_and_redaction(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    src_file = ws / "app.py"
    src_file.write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")

    # Ignored dirs should not affect fingerprint
    ignored = ws / "__pycache__" / "app.cpython-312.pyc"
    ignored.parent.mkdir()
    ignored.write_bytes(b"bytecode-1")

    gate = EvidenceGate(ws, state_dir=tmp_path / "state")
    fp1 = gate.workspace_fingerprint()
    ignored.write_bytes(b"bytecode-2-changed")
    assert gate.workspace_fingerprint() == fp1

    run_calls = 0

    def fake_runner(argv: list[str], cwd: Path, timeout_s: float) -> tuple[int, str, str]:
        nonlocal run_calls
        run_calls += 1
        return (0, "====== 7 passed, 1 skipped in 0.12s ======", "")

    # First run executes
    r1 = gate.run_evidence(["pytest", "-q"], runner=fake_runner)
    assert r1["cached"] is False
    assert r1["passed"] is True
    assert r1["test_counts"]["passed"] == 7
    assert r1["test_counts"]["skipped"] == 1
    assert run_calls == 1

    # Second run hits cache without re-running!
    r2 = gate.run_evidence(["pytest", "-q"], runner=fake_runner)
    assert r2["cached"] is True
    assert r2["saved_run"] is True
    assert r2["passed"] is True
    assert run_calls == 1

    # Force re-run executes
    r3 = gate.run_evidence(["pytest", "-q"], force=True, runner=fake_runner)
    assert r3["cached"] is False
    assert run_calls == 2

    # Editing workspace file invalidates cache!
    src_file.write_text("def add(a, b):\n    return a + b + 1\n", encoding="utf-8")
    assert gate.workspace_fingerprint() != fp1
    assert gate.find_cached_pass(["pytest", "-q"]) is None

    def failing_runner(argv: list[str], cwd: Path, timeout_s: float) -> tuple[int, str, str]:
        nonlocal run_calls
        run_calls += 1
        return (
            1,
            "1 failed, 6 passed\nFAILED test_add\n",
            "token=ghp_1234567890abcdef1234567890abcdef1234",
        )

    r4 = gate.run_evidence(["pytest", "-q"], runner=failing_runner)
    assert r4["passed"] is False
    assert r4["cached"] is False
    assert "ghp_1234567890" not in r4["failtail"]
    assert "[REDACTED" in r4["failtail"]

    st = gate.status()
    assert st["total_entries"] == 4
    assert st["cache_hits_saved"] == 1
    assert st["executed_runs"] == 3
    assert st["failed_runs"] == 1

    cleared = gate.clear()
    assert cleared["cleared"] is True
    assert cleared["removed_entries"] == 4
    assert gate.status()["total_entries"] == 0


def test_parse_test_counts_multiple_runners() -> None:
    assert parse_test_counts("Ran 12 tests in 0.05s\n\nOK")["passed"] == 12
    assert parse_test_counts("Tests  4 passed (4)")["passed"] == 4
    go_out = "--- PASS: TestAlpha (0.00s)\n--- PASS: TestBeta (0.00s)\n--- FAIL: TestGamma (0.01s)\n"
    go_counts = parse_test_counts(go_out)
    assert go_counts["passed"] == 2
    assert go_counts["failed"] == 1


# --------------------------------------------------------------------------- Audit, Linter & Quarantine Tests


def test_redact_failtail_strips_ansi_secrets_and_bounds() -> None:
    lines = [f"\x1b[31mline {i}\x1b[0m" for i in range(60)]
    lines.append("Authorization: Bearer sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456")
    raw = "\n".join(lines)

    out = redact_failtail(raw, max_lines=10, max_chars=500)
    assert "\x1b[" not in out
    assert "sk-proj-ABCDEFGHIJKLMNOPQRSTUVWXYZ123456" not in out
    assert "[REDACTED" in out
    assert len(out.splitlines()) <= 10
    assert len(out) <= 500


def test_lint_policy_rules() -> None:
    good = [
        {
            "id": "deploy_web",
            "kind": "write",
            "target": "services/web.conf",
            "rollback": "git checkout -- services/web.conf",
            "expect": r"(?m)^status=ok$",
        },
        {
            "id": "check_health",
            "kind": "read",
            "target": "services/web.conf",
            "expect": r"healthy",
        },
    ]
    res_good = lint_policy_rules(good)
    assert res_good["ok"] is True
    assert res_good["errors"] == []
    assert res_good["warnings"] == []

    bad = [
        {"kind": "read"},  # missing id + missing expect warning
        {"id": "dup", "kind": "write", "target": "*", "expect": "foo^bar"},  # broad wildcard + bad anchor + missing rollback
        {"id": "dup", "kind": "unknown_kind"},  # duplicate id + invalid kind
    ]
    res_bad = lint_policy_rules(bad)
    assert res_bad["ok"] is False
    err_codes = {e["code"] for e in res_bad["errors"]}
    warn_codes = {w["code"] for w in res_bad["warnings"]}
    assert "missing_id" in err_codes
    assert "duplicate_id" in err_codes
    assert "invalid_kind" in err_codes
    assert "broad_write_wildcard" in err_codes
    assert "invalid_expect_anchor" in err_codes
    assert "missing_rollback" in warn_codes
    assert "missing_expect" in warn_codes


def test_pedigree_quarantine_graph_blast_radius_and_cascade(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    (ws / "pkg").mkdir(parents=True)
    (ws / "pkg" / "__init__.py").write_text("", encoding="utf-8")
    (ws / "pkg" / "core.py").write_text("VALUE = 1\n", encoding="utf-8")
    (ws / "pkg" / "service.py").write_text("from pkg.core import VALUE\n", encoding="utf-8")
    (ws / "pkg" / "cli.py").write_text("from . import service\n", encoding="utf-8")
    (ws / "web").mkdir()
    (ws / "web" / "util.js").write_text("export const x = 1;\n", encoding="utf-8")
    (ws / "web" / "app.js").write_text("import { x } from './util';\n", encoding="utf-8")

    pq = PedigreeQuarantine(state_dir=tmp_path / "state")
    graph = pq.build_dependency_graph(ws)
    assert "pkg/core.py" in graph["pkg/service.py"]
    assert "pkg/service.py" in graph["pkg/cli.py"]
    assert "web/util.js" in graph["web/app.js"]

    # BFS transitive dependents of pkg/core.py -> service.py, cli.py
    radius = pq.blast_radius("pkg/core.py", graph)
    assert radius == ["pkg/service.py", "pkg/cli.py"]

    # Cascading quarantine
    q_res = pq.quarantine(["pkg/core.py"], "broken invariant", cascade=True, graph=graph)
    assert q_res["quarantined"] == ["pkg/core.py"]
    assert q_res["cascaded"] == ["pkg/cli.py", "pkg/service.py"]
    assert q_res["total_quarantined"] == 3

    blocked, reason = pq.is_quarantined("pkg/cli.py")
    assert blocked is True
    assert "Cascaded quarantine" in reason

    assert pq.list_quarantined()["count"] == 3

    # Unquarantine one file
    pq.unquarantine(["pkg/cli.py"])
    assert pq.is_quarantined("pkg/cli.py") == (False, "")
    assert pq.list_quarantined()["count"] == 2


def test_run_t0_audit_healthy_and_degraded(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    state_dir = tmp_path / "state"

    # Healthy setup: valid ledger event, passing executed evidence, OPEN killswitch, 0 quarantined
    ledger = P0AuditLedger(state_dir=state_dir)
    ledger.append_event(event_type="apply", action="write_file", target="app.py", status="ok")

    gate = EvidenceGate(ws, state_dir=state_dir)
    gate.run_evidence(["pytest"], runner=lambda argv, cwd, t: (0, "5 passed", ""))

    healthy = run_t0_audit(ws, state_dir=state_dir)
    assert healthy["score"] == 100
    assert healthy["grade"] == "A"
    assert healthy["corridor_open"] is True
    assert healthy["findings"] == []

    # Degraded: active KILL + quarantined file + glass-cage cache-only evidence
    pq = PedigreeQuarantine(state_dir=state_dir)
    pq.quarantine(["bad.py"], "flaky")

    degraded = run_t0_audit(
        ws,
        state_dir=state_dir,
        evidence_records=[{"cached": True, "saved_run": True, "passed": True}],
        killswitch_status={"posture": "KILL", "sources": {"local": {"corrupt": False}}},
    )
    assert degraded["corridor_open"] is False
    assert degraded["score"] < 60
    codes = {f["code"] for f in degraded["findings"]}
    assert "glass_cage_zero_real_runs" in codes
    assert "killswitch_halted" in codes
    assert "quarantined_files_active" in codes
