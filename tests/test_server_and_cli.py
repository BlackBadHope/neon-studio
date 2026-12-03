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
        return "Natural markdown reply from Gemini 2.5 Pro."

    worker = NeonStudioWorker(ws, state_dir=state, driver_fn=mock_driver)
    server = NeonStudioServer(worker, host="127.0.0.1", port=0)
    server.start(background=True)
    try:
        base = server.base_url
        assert len(server.csrf_token) == 64  # 256-bit hex

        # 1. Index HTML + per-request CSP nonce (no 'unsafe-inline' scripts) + form-action 'self' + CSRF injection
        with urllib.request.urlopen(f"{base}/", timeout=5) as resp:
            html = resp.read().decode("utf-8")
            csp = resp.headers.get("Content-Security-Policy", "")
            assert resp.status == 200
            assert "default-src 'self'" in csp
            assert "frame-ancestors 'none'" in csp
            assert "form-action 'self'" in csp
            m_nonce = re.search(r"script-src 'self' 'nonce-([^']+)'", csp)
            assert m_nonce is not None
            assert "'unsafe-inline'" not in csp.split("script-src", 1)[1].split(";", 1)[0]
            assert f'nonce="{m_nonce.group(1)}"' in html
            assert server.csrf_token in html

        with urllib.request.urlopen(f"{base}/", timeout=5) as resp2:
            csp2 = resp2.headers.get("Content-Security-Policy", "")
            m_nonce2 = re.search(r"script-src 'self' 'nonce-([^']+)'", csp2)
            assert m_nonce2 is not None
            assert m_nonce2.group(1) != m_nonce.group(1)  # fresh per-request nonce

        # 2. Health endpoint (minimal, unauthenticated)
        code, health, _ = _http_json(f"{base}/api/health")
        assert code == 200
        assert health["ok"] is True
        assert health["ledger_ok"] is True
        assert "state" not in health  # minimal health only

        # 2b. GET /api/* routes (except /api/health) MUST require CSRF header (query-string token rejected on JSON GET & POST)
        for protected_path in ("/api/settings", "/api/sessions", "/api/ledger", "/api/go/pending", "/api/usage", "/api/hitl/pending"):
            code, err, _ = _http_json(f"{base}{protected_path}")
            assert code == 403, f"expected 403 without CSRF on {protected_path}"
            code_qs, _, _ = _http_json(f"{base}{protected_path}?token={server.csrf_token}")
            assert code_qs == 403, f"expected 403 for query-string token on {protected_path}"

        # 3. Missing CSRF on POST must be rejected (403), including with query-string token
        code, err, _ = _http_json(f"{base}/api/sessions", method="POST", body={"title": "Blocked"})
        assert code == 403
        assert "CSRF" in err["error"]
        code_post_qs, _, _ = _http_json(
            f"{base}/api/sessions?token={server.csrf_token}",
            method="POST",
            body={"title": "BlockedQS"},
        )
        assert code_post_qs == 403

        # 4. Forbidden Origin or cross-site Sec-Fetch-Site must be rejected (403)
        code, err, _ = _http_json(
            f"{base}/api/sessions",
            method="POST",
            body={"title": "Blocked"},
            headers={"X-Neon-CSRF": server.csrf_token, "Origin": "https://evil.example"},
        )
        assert code == 403

        code, err, _ = _http_json(
            f"{base}/api/settings",
            headers={"X-Neon-CSRF": server.csrf_token, "Sec-Fetch-Site": "cross-site"},
        )
        assert code == 403

        # 5. Valid CSRF session CRUD
        csrf_hdr = {"X-Neon-CSRF": server.csrf_token}
        code, created, _ = _http_json(
            f"{base}/api/sessions",
            method="POST",
            body={"title": "Tab A", "model": "gemini-2.5-pro"},
            headers=csrf_hdr,
        )
        assert code == 201
        sid = created["session"]["id"]

        code, listed, _ = _http_json(f"{base}/api/sessions", headers=csrf_hdr)
        assert code == 200
        assert any(s["id"] == sid for s in listed["sessions"])

        code, patched, _ = _http_json(
            f"{base}/api/sessions/{sid}",
            method="PATCH",
            body={"model": "gemini-2.5-flash", "reasoning": "medium"},
            headers=csrf_hdr,
        )
        assert code == 200
        assert patched["session"]["model"] == "gemini-2.5-flash"

        # 6. Ledger (including 400 on non-int limit) & Usage endpoints
        code, bad_lim, _ = _http_json(f"{base}/api/ledger?limit=notanint", headers=csrf_hdr)
        assert code == 400

        code, ldg, _ = _http_json(f"{base}/api/ledger", headers=csrf_hdr)
        assert code == 200
        assert ldg["verify"]["ok"] is True

        code, usg, _ = _http_json(f"{base}/api/usage", headers=csrf_hdr)
        assert code == 200
        assert "usage" in usg

        # 7. Delete session
        code, deleted, _ = _http_json(f"{base}/api/sessions/{sid}", method="DELETE", headers=csrf_hdr)
        assert code == 200
        assert deleted["deleted"] == sid

        # 8. CLI `neon-studio swarm` subcommand against running loopback server
        rc_sw = main(["swarm", "Check repository health", "--url", base, "--token", server.csrf_token, "--json"])
        assert rc_sw == 0
    finally:
        server.shutdown()


def test_server_upload_hardening_and_cli_helpers(tmp_path: Path) -> None:
    import base64
    import sys

    from neon_studio.cli import _redirect_null_stdio

    ws = tmp_path / "repo"
    ws.mkdir()
    state = tmp_path / "state"

    async def noop_driver(s, p, m, r, w):
        return "ok"

    worker = NeonStudioWorker(ws, state_dir=state, driver_fn=noop_driver)
    worker.max_upload_dir_bytes = 256  # tiny quota for LRU eviction test
    srv = NeonStudioServer(worker, host="127.0.0.1", port=0)
    srv.start(background=True)
    try:
        base = srv.base_url
        hdrs = {"X-Neon-CSRF": srv.csrf_token}

        # Disallowed extension (.exe) -> 400
        code, err, _ = _http_json(
            f"{base}/api/upload",
            method="POST",
            body={"filename": "bad.exe", "content_b64": base64.b64encode(b"MZ").decode()},
            headers=hdrs,
        )
        assert code == 400

        # Text upload containing secret -> blocked before storing (400)
        secret_txt = 'api_key = "real_secret_token_value_999999"\n'.encode("utf-8")
        code, err, _ = _http_json(
            f"{base}/api/upload",
            method="POST",
            body={"filename": "notes.txt", "content_b64": base64.b64encode(secret_txt).decode()},
            headers=hdrs,
        )
        assert code == 400

        # Valid uploads trigger LRU eviction when exceeding max_upload_dir_bytes
        for idx in range(3):
            payload = (f"chunk-{idx}-" + ("A" * 110)).encode("utf-8")
            code, up, _ = _http_json(
                f"{base}/api/upload",
                method="POST",
                body={"filename": f"file{idx}.txt", "content_b64": base64.b64encode(payload).decode()},
                headers=hdrs,
            )
            assert code == 201
        remaining = list((state / "uploads").iterdir())
        assert sum(p.stat().st_size for p in remaining) <= 256
    finally:
        srv.shutdown()

    # Non-loopback URL rejected by `neon-studio swarm`
    assert main(["swarm", "Test", "--url", "http://example.com:18955"]) == 2

    # _redirect_null_stdio handles pythonw.exe None stdout/stderr cleanly
    old_out, old_err = sys.stdout, sys.stderr
    try:
        sys.stdout = None  # type: ignore[assignment]
        sys.stderr = None  # type: ignore[assignment]
        _redirect_null_stdio(state)
        assert sys.stdout is not None
        assert sys.stderr is not None
        assert (state / "daemon.log").exists()
    finally:
        if sys.stdout not in (None, old_out):
            try:
                sys.stdout.close()
            except Exception:
                pass
        sys.stdout, sys.stderr = old_out, old_err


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
