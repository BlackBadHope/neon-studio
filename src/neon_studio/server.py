"""server.py — Loopback-only (127.0.0.1) HTTP/SSE server with 256-bit CSRF token, strict CSP, and zero external CDN."""
from __future__ import annotations

import json
import queue
import secrets
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from neon_studio import __version__
from neon_studio.policy import KillswitchHalted, check_killswitch
from neon_studio.worker import NeonStudioWorker

STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "connect-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)

STATIC_INDEX = Path(__file__).parent / "static" / "index.html"


class NeonStudioServer:
    """Loopback-only HTTP/SSE server wrapping a NeonStudioWorker."""

    def __init__(
        self,
        worker: NeonStudioWorker,
        *,
        host: str = "127.0.0.1",
        port: int = 18955,
    ) -> None:
        if host not in ("127.0.0.1", "localhost"):
            raise ValueError(f"Neon Studio binds strictly to loopback (127.0.0.1), refusing host={host!r}")
        self.host = "127.0.0.1"
        self.requested_port = int(port)
        self.worker = worker
        self.csrf_token = secrets.token_hex(32)  # 256-bit per-process CSRF token
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def port(self) -> int:
        if self._httpd is not None:
            return int(self._httpd.server_address[1])
        return self.requested_port

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def _allowed_hosts(self) -> set[str]:
        p = self.port
        return {f"127.0.0.1:{p}", f"localhost:{p}", "127.0.0.1", "localhost"}

    def _allowed_origins(self) -> set[str]:
        p = self.port
        return {f"http://127.0.0.1:{p}", f"http://localhost:{p}"}

    def _render_index_html(self) -> bytes:
        raw = STATIC_INDEX.read_text(encoding="utf-8")
        rendered = (
            raw.replace("__NEON_CSRF_TOKEN__", self.csrf_token)
            .replace("__NEON_WORKSPACE_ROOT__", str(self.worker.workspace_root).replace("\\", "/"))
            .replace("__NEON_DEFAULT_ROLE__", self.worker.default_role)
            .replace("__NEON_VERSION__", __version__)
        )
        return rendered.encode("utf-8")

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def _check_host(self) -> bool:
                host_hdr = (self.headers.get("Host") or "").strip().lower()
                if host_hdr and host_hdr not in outer._allowed_hosts():
                    self._send_json({"ok": False, "error": "Forbidden Host header"}, HTTPStatus.FORBIDDEN)
                    return False
                return True

            def _check_csrf_and_origin(self) -> bool:
                origin = (self.headers.get("Origin") or "").strip().lower()
                if origin and origin not in outer._allowed_origins():
                    self._send_json({"ok": False, "error": "Forbidden Origin header"}, HTTPStatus.FORBIDDEN)
                    return False
                token = (self.headers.get("X-Neon-CSRF") or "").strip()
                if not secrets.compare_digest(token, outer.csrf_token):
                    self._send_json({"ok": False, "error": "Invalid or missing CSRF token"}, HTTPStatus.FORBIDDEN)
                    return False
                return True

            def _send_security_headers(self) -> None:
                self.send_header("Content-Security-Policy", STRICT_CSP)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                self.send_header("Cache-Control", "no-store")

            def _send_json(self, obj: dict[str, Any], status: int = HTTPStatus.OK) -> None:
                body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
                self.send_response(status)
                self._send_security_headers()
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _read_json_body(self) -> dict[str, Any]:
                length = int(self.headers.get("Content-Length") or "0")
                if length <= 0:
                    return {}
                if length > 2_000_000:
                    raise ValueError("Request body exceeds 2 MB limit")
                raw = self.rfile.read(length)
                data = json.loads(raw.decode("utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("JSON body must be an object")
                return data

            # --------------------------------------------------------------- GET

            def do_GET(self) -> None:
                if not self._check_host():
                    return
                parsed = urlparse(self.path)
                path = parsed.path
                qs = parse_qs(parsed.query)

                if path in ("/", "/index.html"):
                    body = outer._render_index_html()
                    self.send_response(HTTPStatus.OK)
                    self._send_security_headers()
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                if path == "/api/health":
                    try:
                        ks = check_killswitch(outer.worker.state_dir)
                    except KillswitchHalted as exc:
                        ks = {"halted": True, "error": str(exc)}
                    chain = outer.worker.ledger.verify_chain()
                    self._send_json(
                        {
                            "ok": True,
                            "version": __version__,
                            "workspace_root": str(outer.worker.workspace_root),
                            "default_role": outer.worker.default_role,
                            "max_parallel": outer.worker.max_parallel,
                            "sessions_count": len(outer.worker.list_sessions()),
                            "pending_go": len(outer.worker.go_broker.list_pending()),
                            "ledger_ok": chain["ok"],
                            "ledger_count": chain["count"],
                            "killswitch": ks,
                        }
                    )
                    return

                if path == "/api/events":
                    token = (qs.get("token") or [""])[0] or (self.headers.get("X-Neon-CSRF") or "")
                    if not secrets.compare_digest(token, outer.csrf_token):
                        self._send_json({"ok": False, "error": "Invalid CSRF token for SSE"}, HTTPStatus.FORBIDDEN)
                        return
                    self.send_response(HTTPStatus.OK)
                    self._send_security_headers()
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Connection", "keep-alive")
                    self.end_headers()
                    q = outer.worker.subscribe()
                    try:
                        self.wfile.write(b"event: hello\ndata: {\"ok\":true}\n\n")
                        self.wfile.flush()
                        while True:
                            try:
                                evt = q.get(timeout=15.0)
                                msg = f"data: {json.dumps(evt, ensure_ascii=False)}\n\n".encode("utf-8")
                                self.wfile.write(msg)
                                self.wfile.flush()
                            except queue.Empty:
                                self.wfile.write(b": keepalive\n\n")
                                self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError, OSError):
                        pass
                    finally:
                        outer.worker.unsubscribe(q)
                    return

                if path == "/api/sessions":
                    self._send_json({"ok": True, "sessions": outer.worker.list_sessions()})
                    return

                if path.startswith("/api/sessions/"):
                    sid = path.split("/")[3]
                    sess = outer.worker.get_session(sid)
                    if sess is None:
                        self._send_json({"ok": False, "error": "Session not found"}, HTTPStatus.NOT_FOUND)
                        return
                    self._send_json({"ok": True, "session": sess})
                    return

                if path == "/api/go/pending":
                    self._send_json({"ok": True, "pending": outer.worker.go_broker.list_pending()})
                    return

                if path == "/api/ledger":
                    limit = int((qs.get("limit") or ["100"])[0])
                    self._send_json(
                        {
                            "ok": True,
                            "events": outer.worker.ledger.read_events(limit=limit),
                            "verify": outer.worker.ledger.verify_chain(),
                        }
                    )
                    return

                if path == "/api/ledger/verify":
                    res = outer.worker.ledger.verify_chain()
                    self._send_json(res, HTTPStatus.OK if res["ok"] else HTTPStatus.CONFLICT)
                    return

                if path == "/api/usage":
                    self._send_json({"ok": True, "usage": outer.worker.tokenhealth.get_summary()})
                    return

                self._send_json({"ok": False, "error": "Not found"}, HTTPStatus.NOT_FOUND)

            # --------------------------------------------------------------- POST / PATCH / DELETE

            def do_POST(self) -> None:
                if not self._check_host() or not self._check_csrf_and_origin():
                    return
                path = urlparse(self.path).path
                try:
                    body = self._read_json_body()
                except Exception as exc:
                    self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
                    return

                try:
                    if path == "/api/sessions":
                        sess = outer.worker.create_session(
                            title=str(body.get("title") or "New Session"),
                            role=body.get("role"),
                            model=str(body.get("model") or "gemini-4-neon"),
                            reasoning=str(body.get("reasoning") or "high"),
                            web_tool=str(body.get("web_tool") or "none"),
                        )
                        self._send_json({"ok": True, "session": sess}, HTTPStatus.CREATED)
                        return

                    if path.startswith("/api/sessions/") and path.endswith("/chat"):
                        sid = path.split("/")[3]
                        msg = str(body.get("message") or "").strip()
                        if not msg:
                            self._send_json({"ok": False, "error": "Empty message"}, HTTPStatus.BAD_REQUEST)
                            return
                        res = outer.worker.start_chat_turn(sid, msg)
                        self._send_json(res)
                        return

                    if path.startswith("/api/sessions/") and path.endswith("/cancel"):
                        sid = path.split("/")[3]
                        self._send_json(outer.worker.cancel_session(sid))
                        return

                    if path == "/api/swarm":
                        goal = str(body.get("goal") or "").strip()
                        if not goal:
                            self._send_json({"ok": False, "error": "Swarm goal required"}, HTTPStatus.BAD_REQUEST)
                            return
                        res = outer.worker.start_swarm(
                            goal,
                            stage0_tool=str(body.get("stage0_tool") or "none"),
                            max_rounds=int(body.get("max_rounds") or 2),
                            executor_model=str(body.get("executor_model") or "gemini-4-neon"),
                            auditor_model=str(body.get("auditor_model") or "gemini-4-carbon"),
                            reasoning=str(body.get("reasoning") or "high"),
                        )
                        self._send_json(res)
                        return

                    if path.startswith("/api/go/") and path.endswith("/decide"):
                        go_id = path.split("/")[3]
                        res = outer.worker.go_broker.decide(
                            go_id,
                            approved=bool(body.get("approved", False)),
                            scope=str(body.get("scope") or "once"),
                            reason=str(body.get("reason") or ""),
                        )
                        self._send_json(res, HTTPStatus.OK if res.get("ok") else HTTPStatus.NOT_FOUND)
                        return

                    if path == "/api/go-scope/revoke":
                        sid = str(body.get("session_id") or "")
                        self._send_json(outer.worker.go_broker.revoke_scope(sid))
                        return

                    if path == "/api/rollback":
                        backup_id = str(body.get("backup_id") or "")
                        sid = str(body.get("session_id") or "")
                        res = outer.worker.rollback_backup(backup_id, session_id=sid)
                        self._send_json(res)
                        return

                    if path == "/api/usage/refresh":
                        self._send_json({"ok": True, "usage": outer.worker.refresh_usage()})
                        return

                    if path == "/api/browser/login":
                        self._send_json(outer.worker.open_login_browser())
                        return

                    self._send_json({"ok": False, "error": "Not found"}, HTTPStatus.NOT_FOUND)
                except KeyError as exc:
                    self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.NOT_FOUND)
                except Exception as exc:
                    self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)

            def do_PATCH(self) -> None:
                if not self._check_host() or not self._check_csrf_and_origin():
                    return
                path = urlparse(self.path).path
                if path.startswith("/api/sessions/"):
                    sid = path.split("/")[3]
                    try:
                        body = self._read_json_body()
                    except Exception as exc:
                        self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
                        return
                    sess = outer.worker.update_session(sid, body)
                    if sess is None:
                        self._send_json({"ok": False, "error": "Session not found"}, HTTPStatus.NOT_FOUND)
                        return
                    self._send_json({"ok": True, "session": sess})
                    return
                self._send_json({"ok": False, "error": "Not found"}, HTTPStatus.NOT_FOUND)

            def do_DELETE(self) -> None:
                if not self._check_host() or not self._check_csrf_and_origin():
                    return
                path = urlparse(self.path).path
                if path.startswith("/api/sessions/"):
                    sid = path.split("/")[3]
                    deleted = outer.worker.delete_session(sid)
                    if not deleted:
                        self._send_json({"ok": False, "error": "Session not found"}, HTTPStatus.NOT_FOUND)
                        return
                    self._send_json({"ok": True, "deleted": sid})
                    return
                self._send_json({"ok": False, "error": "Not found"}, HTTPStatus.NOT_FOUND)

        return Handler

    def start(self, *, background: bool = False) -> None:
        self.worker.start()
        self._httpd = ThreadingHTTPServer((self.host, self.requested_port), self._make_handler())
        if background:
            self._thread = threading.Thread(target=self._httpd.serve_forever, name="neon-studio-http", daemon=True)
            self._thread.start()
        else:
            try:
                self._httpd.serve_forever()
            finally:
                self.shutdown()

    def shutdown(self) -> None:
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:
                pass
            self._httpd = None
        self.worker.stop()


if __name__ == "__main__":
    from .cli import main

    raise SystemExit(main())
