"""Integration tests for Neon Studio v0.3.0: MCP server, CLI harness subcommands, upgraded doctor, and Wave 2 HTTP routes."""
from __future__ import annotations

import io
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from neon_studio.cli import build_parser, main, run_doctor
from neon_studio.drivers.base import detect_available_backends
from neon_studio.mcp_server import NeonMCPServer
from neon_studio.pack.audit import PedigreeQuarantine, run_t0_audit
from neon_studio.pack.evidence import EvidenceGate
from neon_studio.pack.forensics import analyze_paths, analyze_turns
from neon_studio.pack.killswitch import KillswitchManager
from neon_studio.server import NeonStudioServer
from neon_studio.worker import NeonStudioWorker


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any], dict[str, str]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdrs = dict(headers or {})
    if data is not None:
        hdrs.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8")), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        return exc.code, json.loads(raw), dict(exc.headers)


# --------------------------------------------------------------------------- MCP Server Tests

def test_mcp_server_protocol_and_all_seven_tools(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    state = tmp_path / "state"
    state.mkdir()

    # Seed tokenhealth.jsonl for forensics
    (state / "tokenhealth.jsonl").write_text(
        json.dumps(
            {
                "turn_index": 1,
                "model": "gemini-4-neon",
                "input_tokens": 1000,
                "output_tokens": 200,
                "cached_tokens": 500,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    mcp = NeonMCPServer(workspace_root=ws, state_dir=state)

    # initialize + ping + notifications/initialized
    init_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp is not None
    assert init_resp["result"]["serverInfo"]["name"] == "neon-studio"
    assert mcp.handle_request({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    ping_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert ping_resp == {"jsonrpc": "2.0", "id": 2, "result": {}}

    # tools/list returns all 7 tools
    list_resp = mcp.handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    assert list_resp is not None
    tool_names = {t["name"] for t in list_resp["result"]["tools"]}
    assert tool_names == {
        "neon_backends_status",
        "neon_killswitch_status",
        "neon_killswitch_trip",
        "neon_forensics_analyze",
        "neon_evidence_status",
        "neon_audit_t0",
        "neon_ledger_verify",
    }

    # Call all 7 tools
    for idx, (tool_name, args) in enumerate(
        [
            ("neon_backends_status", {}),
            ("neon_killswitch_status", {}),
            ("neon_killswitch_trip", {"mode": "READ_ONLY", "reason": "MCP test"}),
            ("neon_forensics_analyze", {}),
            ("neon_evidence_status", {"limit": 10}),
            ("neon_audit_t0", {}),
            ("neon_ledger_verify", {}),
        ],
        start=10,
    ):
        resp = mcp.handle_request(
            {
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": args},
            }
        )
        assert resp is not None
        assert resp["result"]["isError"] is False
        payload = json.loads(resp["result"]["content"][0]["text"])
        assert isinstance(payload, dict)

    # Unknown tool -> JSON-RPC -32602 error
    bad_tool = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": "nonexistent_tool", "arguments": {}},
        }
    )
    assert bad_tool is not None
    assert bad_tool["error"]["code"] == -32602

    # Unknown method -> JSON-RPC -32601 error
    bad_method = mcp.handle_request({"jsonrpc": "2.0", "id": 100, "method": "unknown/method"})
    assert bad_method is not None
    assert bad_method["error"]["code"] == -32601

    # serve_stdio with StringIO streams (non-blocking)
    stdin_buf = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        + "\n{invalid json\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"})
        + "\n"
    )
    stdout_buf = io.StringIO()
    assert mcp.serve_stdio(stdin=stdin_buf, stdout=stdout_buf) == 0
    lines = [json.loads(line) for line in stdout_buf.getvalue().splitlines() if line.strip()]
    assert len(lines) == 2
    assert lines[0]["result"] == {}
    assert lines[1]["error"]["code"] == -32700


# --------------------------------------------------------------------------- CLI Subcommands & Doctor Tests

def test_cli_doctor_passes_without_playwright(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    state = tmp_path / "state"

    # Mock Playwright as absent
    import neon_studio.drivers.base as drv_base

    orig_find = drv_base._safe_find_spec
    monkeypatch.setattr(
        drv_base,
        "_safe_find_spec",
        lambda name: False if name == "playwright" else orig_find(name),
    )

    report = run_doctor(root=ws, state_dir=state)
    assert report["ok"] is True
    assert report["playwright"]["ok"] is False
    assert report["playwright"]["optional"] is True

    rc = main(["doctor", "--root", str(ws), "--state-dir", str(state), "--json"])
    assert rc == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["ok"] is True
    assert "backends" in parsed
    assert "evidence" in parsed
    assert "cloud_witness" in parsed


def test_cli_harness_subcommands(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    state = tmp_path / "state"

    parser = build_parser()
    ns = parser.parse_args(["--backend", "api", "--model", "gemini-4-neon"])
    assert ns.backend == "api"
    assert ns.model == "gemini-4-neon"

    # killswitch status / trip / check / reset / install-hooks --dry-run
    assert main(["killswitch", "status", "--state-dir", str(state), "--json"]) == 0
    ks_status = json.loads(capsys.readouterr().out)
    assert ks_status["posture"] == "OPEN"

    assert main(["killswitch", "trip", "--mode", "LOCKDOWN", "--reason", "Test", "--state-dir", str(state), "--json"]) == 0
    ks_trip = json.loads(capsys.readouterr().out)
    assert ks_trip["posture"] == "LOCKDOWN"

    assert main(["killswitch", "check", "--state-dir", str(state), "--json"]) == 2
    capsys.readouterr()

    assert main(["killswitch", "reset", "--state-dir", str(state), "--json"]) == 0
    ks_reset = json.loads(capsys.readouterr().out)
    assert ks_reset["posture"] == "OPEN"

    assert main(["killswitch", "install-hooks", "--dry-run", "--state-dir", str(state), "--json"]) == 0
    hooks = json.loads(capsys.readouterr().out)
    assert isinstance(hooks, list) and len(hooks) >= 1

    # forensics --json
    assert main(["forensics", "--state-dir", str(state), "--json"]) == 0
    fr_out = json.loads(capsys.readouterr().out)
    assert fr_out["total_turns"] == 0

    # evidence status --json
    assert main(["evidence", "status", "--root", str(ws), "--state-dir", str(state), "--json"]) == 0
    ev_out = json.loads(capsys.readouterr().out)
    assert ev_out["total_entries"] == 0

    # audit t0 --json
    assert main(["audit", "t0", "--root", str(ws), "--state-dir", str(state), "--json"]) == 0
    au_out = json.loads(capsys.readouterr().out)
    assert au_out["corridor_open"] is True


# --------------------------------------------------------------------------- HTTP Wave 2 Routes Tests

def test_server_wave2_endpoints_and_validation(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    (ws / "app.py").write_text("print('ok')\n", encoding="utf-8")
    state = tmp_path / "state"

    worker = NeonStudioWorker(ws, state_dir=state)
    server = NeonStudioServer(worker, host="127.0.0.1", port=0)
    server.start(background=True)
    try:
        base = server.base_url
        hdrs = {"X-Neon-CSRF": server.csrf_token}

        # CSRF enforced on Wave 2 endpoints
        code, _, _ = _http_json(f"{base}/api/backends")
        assert code == 403
        code, _, _ = _http_json(f"{base}/api/killswitch", method="POST", body={"action": "trip", "mode": "KILL"})
        assert code == 403

        # GET /api/backends
        code, data, _ = _http_json(f"{base}/api/backends", headers=hdrs)
        assert code == 200
        assert data["ok"] is True
        assert "backends" in data

        # GET / POST /api/killswitch
        code, data, _ = _http_json(f"{base}/api/killswitch", headers=hdrs)
        assert code == 200 and data["killswitch"]["posture"] == "OPEN"

        code, err, _ = _http_json(
            f"{base}/api/killswitch",
            method="POST",
            body={"action": "trip", "mode": "BAD_MODE"},
            headers=hdrs,
        )
        assert code == 400

        code, data, _ = _http_json(
            f"{base}/api/killswitch",
            method="POST",
            body={"action": "trip", "mode": "READ_ONLY", "reason": "Audit"},
            headers=hdrs,
        )
        assert code == 200 and data["killswitch"]["posture"] == "READ_ONLY"

        code, data, _ = _http_json(
            f"{base}/api/killswitch",
            method="POST",
            body={"action": "reset", "reason": "Done"},
            headers=hdrs,
        )
        assert code == 200 and data["killswitch"]["posture"] == "OPEN"

        # GET /api/forensics
        code, data, _ = _http_json(f"{base}/api/forensics", headers=hdrs)
        assert code == 200 and data["ok"] is True and "forensics" in data

        # GET /api/evidence + bad limit 400 + POST /api/evidence/clear
        code, _, _ = _http_json(f"{base}/api/evidence?limit=abc", headers=hdrs)
        assert code == 400
        code, data, _ = _http_json(f"{base}/api/evidence?limit=10", headers=hdrs)
        assert code == 200 and data["ok"] is True and "evidence" in data
        code, data, _ = _http_json(f"{base}/api/evidence/clear", method="POST", body={}, headers=hdrs)
        assert code == 200 and data["ok"] is True

        # GET /api/audit/t0
        code, data, _ = _http_json(f"{base}/api/audit/t0", headers=hdrs)
        assert code == 200 and data["ok"] is True and "audit" in data

        # GET / POST /api/audit/quarantine + validation
        code, data, _ = _http_json(f"{base}/api/audit/quarantine", headers=hdrs)
        assert code == 200 and data["ok"] is True
        code, _, _ = _http_json(
            f"{base}/api/audit/quarantine",
            method="POST",
            body={"action": "add", "paths": []},
            headers=hdrs,
        )
        assert code == 400
        code, data, _ = _http_json(
            f"{base}/api/audit/quarantine",
            method="POST",
            body={"action": "add", "paths": ["app.py"], "reason": "Test", "cascade": False},
            headers=hdrs,
        )
        assert code == 200 and data["ok"] is True

        # GET /api/swarm/consensus
        code, data, _ = _http_json(f"{base}/api/swarm/consensus", headers=hdrs)
        assert code == 200 and data["ok"] is True and "consensus" in data
    finally:
        server.shutdown()


def test_qa_regressions_mcp_tighten_only_control_chars_and_ui_contracts(tmp_path: Path) -> None:
    import pytest
    from neon_studio.drivers.base import resolve_model_id, validate_model_id
    from neon_studio.drivers.cli_driver import GeminiCliDriver, validate_cli_model_id

    # SEC-01: MCP neon_killswitch_trip must be tighten-only (reject OPEN)
    mcp = NeonMCPServer(workspace_root=tmp_path, state_dir=tmp_path / "state")
    trip_ok = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "neon_killswitch_trip", "arguments": {"mode": "KILL", "reason": "panic"}},
        }
    )
    assert trip_ok is not None and trip_ok["result"]["isError"] is False
    disarm_attempt = mcp.handle_request(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "neon_killswitch_trip", "arguments": {"mode": "OPEN", "reason": "bypass"}},
        }
    )
    assert disarm_attempt is not None and disarm_attempt["result"]["isError"] is True
    assert KillswitchManager(state_dir=tmp_path / "state").status()["posture"] == "KILL"

    # SEC-02: Control characters / newlines in model_id must be rejected, never silently stripped
    for bad in ("a\nb", "gemini-4-neon\r\n--bad", "gemini-4-neon\x00", "gemini-4-neon\tfoo"):
        with pytest.raises(ValueError):
            resolve_model_id(bad)
        with pytest.raises(ValueError):
            validate_model_id(bad)
        with pytest.raises(ValueError):
            validate_cli_model_id(bad)
        with pytest.raises(ValueError):
            GeminiCliDriver(default_model=bad)

    # UI-01..UI-05: index.html reads exact live JSON contract keys from server.py/worker.py
    html_text = (Path(__file__).resolve().parents[1] / "src" / "neon_studio" / "static" / "index.html").read_text(
        encoding="utf-8"
    )
    for required_key in (
        "f.estimated_cost_usd",
        "ev.cache_hits_saved",
        "q.items",
        "apiAv.api_key_set",
        "con.decision",
        "hb.status",
    ):
        assert required_key in html_text, f"Missing aligned UI contract key: {required_key}"
