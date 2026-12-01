"""Tests for server.py (loopback bind, 256-bit CSRF, CSP, zero-CDN index.html, session CRUD) and cli.py."""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from neon_studio.cli import build_parser, main, run_doctor
from neon_studio.server import STATIC_INDEX, NeonStudioServer
from neon_studio.worker import NeonStudioWorker


def _http_json(
    url: str,
    *,
    method: str = "GET",
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict, dict[str, str]]:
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


def test_server_rejects_non_loopback_bind(tmp_path: Path) -> None:
    worker = NeonStudioWorker(tmp_path, state_dir=tmp_path / "state")
    with pytest.raises(ValueError, match="loopback"):
        NeonStudioServer(worker, host="0.0.0.0", port=0)


def test_server_health_csrf_csp_sessions_ledger_and_usage(tmp_path: Path) -> None:
    ws = tmp_path / "repo"
    ws.mkdir()
    state = tmp_path / "state"

    async def mock_driver(session: dict, prompt: str, model: str, reasoning: str, web_tool: str) -> str:
        return "Natural markdown reply from Gemini 4 Neon."

    worker = NeonStudioWorker(ws, state_dir=state, driver_fn=mock_driver)
    server = NeonStudioServer(worker, host="127.0.0.1", port=0)
    server.start(background=True)
    try:
        base = server.base_url
        assert len(server.csrf_token) == 64  # 256-bit hex

        # 1. Index HTML + strict CSP + CSRF injection
        with urllib.request.urlopen(f"{base}/", timeout=5) as resp:
            html = resp.read().decode("utf-8")
            csp = resp.headers.get("Content-Security-Policy", "")
            assert resp.status == 200
            assert "default-src 'self'" in csp
            assert "frame-ancestors 'none'" in csp
            assert server.csrf_token in html

        # 2. Health endpoint
        code, health, _ = _http_json(f"{base}/api/health")
        assert code == 200
        assert health["ok"] is True
        assert health["ledger_ok"] is True

        # 3. Missing CSRF on POST must be rejected (403)
        code, err, _ = _http_json(f"{base}/api/sessions", method="POST", body={"title": "Blocked"})
        assert code == 403
        assert "CSRF" in err["error"]

        # 4. Forbidden Origin must be rejected (403)
        code, err, _ = _http_json(
            f"{base}/api/sessions",
            method="POST",
            body={"title": "Blocked"},
            headers={"X-Neon-CSRF": server.csrf_token, "Origin": "https://evil.example"},
        )
        assert code == 403

        # 5. Valid CSRF session CRUD
        csrf_hdr = {"X-Neon-CSRF": server.csrf_token}
        code, created, _ = _http_json(
            f"{base}/api/sessions",
            method="POST",
            body={"title": "Tab A", "model": "gemini-4-neon"},
            headers=csrf_hdr,
        )
        assert code == 201
        sid = created["session"]["id"]

        code, listed, _ = _http_json(f"{base}/api/sessions")
        assert code == 200
        assert any(s["id"] == sid for s in listed["sessions"])

        code, patched, _ = _http_json(
            f"{base}/api/sessions/{sid}",
            method="PATCH",
            body={"model": "gemini-4-carbon", "reasoning": "medium"},
            headers=csrf_hdr,
        )
        assert code == 200
        assert patched["session"]["model"] == "gemini-4-carbon"

        # 6. Ledger & Usage endpoints
        code, ldg, _ = _http_json(f"{base}/api/ledger")
        assert code == 200
        assert ldg["verify"]["ok"] is True

        code, usg, _ = _http_json(f"{base}/api/usage")
        assert code == 200
        assert "usage" in usg

        # 7. Delete session
        code, deleted, _ = _http_json(f"{base}/api/sessions/{sid}", method="DELETE", headers=csrf_hdr)
        assert code == 200
        assert deleted["deleted"] == sid
    finally:
        server.shutdown()


def test_index_html_has_zero_external_cdn_and_uses_safe_palette() -> None:
    html = STATIC_INDEX.read_text(encoding="utf-8")
    # Zero external script/stylesheet CDN links
    assert not re.search(r"<script[^>]+src=['\"]https?://", html, re.IGNORECASE)
    assert not re.search(r"<link[^>]+href=['\"]https?://", html, re.IGNORECASE)
    assert "fonts.googleapis.com" not in html
    assert "unpkg.com" not in html
    assert "jsdelivr.net" not in html
    # Palette & integrityharness.dev footer link
    assert "#090b0f" in html
    assert "#131822" in html
    assert "#10b981" in html
    assert "#60a5fa" in html
    assert "https://integrityharness.dev" in html


def test_cli_parser_doctor_and_verify_ledger(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    parser = build_parser()
    ns = parser.parse_args(["--root", str(tmp_path), "--port", "18955", "--max-parallel", "4", "--ro", "--no-open"])
    assert ns.port == 18955
    assert ns.max_parallel == 4
    assert ns.ro is True
    assert ns.no_open is True

    state = tmp_path / "state"
    report = run_doctor(root=tmp_path, state_dir=state)
    assert report["python"]["ok"] is True
    assert report["ledger"]["ok"] is True
    assert report["killswitch"]["halted"] is False

    rc = main(["doctor", "--root", str(tmp_path), "--state-dir", str(state), "--json"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True

    rc2 = main(["verify-ledger", "--state-dir", str(state), "--json"])
    assert rc2 == 0
    out2 = json.loads(capsys.readouterr().out)
    assert out2["ok"] is True
