"""server.py — Loopback-only (127.0.0.1) HTTP/SSE server with 256-bit CSRF, per-request CSP nonce, and zero external CDN."""
from __future__ import annotations

import base64
import errno
import html
import inspect
import json
import queue
import secrets
import socket
import sys
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from neon_studio import __version__
from neon_studio.policy import KillswitchHalted, SecretLeakError, check_killswitch, redact_secrets
from neon_studio.worker import NeonStudioWorker

STATIC_INDEX = Path(__file__).parent / "static" / "index.html"
FAVICON_SVG = (
    b"<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'>"
    b"<rect width='32' height='32' rx='6' fill='#090b0f'/>"
    b"<text x='16' y='22' text-anchor='middle' font-family='monospace' font-weight='bold' font-size='18' fill='#10b981'>N</text>"
    b"</svg>"
)


def build_csp(nonce: str | None = None) -> str:
    """Build strict Content-Security-Policy with per-request script nonce (no 'unsafe-inline' scripts)."""
    script_src = f"'self' 'nonce-{nonce}'" if nonce else "'self'"
    return (
        "default-src 'self'; "
        f"script-src {script_src}; "
        "style-src 'self' 'unsafe-inline'; "
        "connect-src 'self'; "
        "img-src 'self' data: blob:; "
        "font-src 'self'; "
        "object-src 'none'; "
        "base-uri 'self'; "
        "form-action 'self'; "
        "frame-ancestors 'none'"
    )


STRICT_CSP = build_csp()


class _NeonHTTPServer(ThreadingHTTPServer):
    """Hardened loopback HTTP server with Windows SO_EXCLUSIVEADDRUSE and quiet client disconnect handling."""

    allow_reuse_address = sys.platform != "win32"
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        handler_cls: type[BaseHTTPRequestHandler],
        neon_server: NeonStudioServer,
    ) -> None:
        self.neon_server = neon_server
        super().__init__(server_address, handler_cls)

    def server_bind(self) -> None:
        if sys.platform == "win32" and hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            try:
                self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            except OSError:
                pass
        super().server_bind()

    def handle_error(self, request: Any, client_address: Any) -> None:
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError)):
            return
        if isinstance(exc, OSError):
            winerr = getattr(exc, "winerror", None)
            err_no = getattr(exc, "errno", None)
            if winerr in (10053, 10054) or err_no in (errno.EPIPE, errno.ECONNRESET, errno.ECONNABORTED):
                return
        super().handle_error(request, client_address)


class NeonRequestHandler(BaseHTTPRequestHandler):
    """Decomposed HTTP/SSE request handler enforcing Host, Origin, Sec-Fetch-Site, CSRF, and strict CSP."""

    protocol_version = "HTTP/1.1"

    @property
    def outer(self) -> NeonStudioServer:
        return self.server.neon_server  # type: ignore[attr-defined]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass

    def _check_host(self) -> bool:
        host_hdr = (self.headers.get("Host") or "").strip().lower()
        if not host_hdr or host_hdr not in self.outer._allowed_hosts():
            self._send_json({"ok": False, "error": "Forbidden or missing Host header"}, HTTPStatus.FORBIDDEN)
            return False
        return True

    def _check_sec_fetch_site(self) -> bool:
        sfs = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sfs and sfs not in ("same-origin", "none"):
            self._send_json({"ok": False, "error": "Forbidden Sec-Fetch-Site header"}, HTTPStatus.FORBIDDEN)
            return False
        return True

    def _check_csrf_and_origin(
        self,
        *,
        qs: dict[str, list[str]] | None = None,
        allow_query_token: bool = False,
    ) -> bool:
        origin = (self.headers.get("Origin") or "").strip().lower()
        if origin and origin not in self.outer._allowed_origins():
            self._send_json({"ok": False, "error": "Forbidden Origin header"}, HTTPStatus.FORBIDDEN)
            return False
        if not self._check_sec_fetch_site():
            return False
        token = (
            self.headers.get("X-Neon-CSRF")
            or self.headers.get("X-Neon-Studio-Token")
            or ((qs.get("token") or [""])[0] if (allow_query_token and qs is not None) else "")
            or ""
        ).strip()
        if not token or not secrets.compare_digest(token, self.outer.csrf_token):
            self._send_json({"ok": False, "error": "Invalid or missing CSRF token"}, HTTPStatus.FORBIDDEN)
            return False
        return True

    def _send_security_headers(self, *, csp_nonce: str | None = None) -> None:
        self.send_header("Content-Security-Policy", build_csp(csp_nonce))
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
        raw_len = (self.headers.get("Content-Length") or "0").strip()
        try:
            length = int(raw_len)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if length <= 0:
            return {}
        if length > 18_000_000:
            raise ValueError("Request body exceeds 18 MB limit")
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def _handle_get_index(self) -> None:
        nonce = secrets.token_urlsafe(16)
        body = self.outer._render_index_html(csp_nonce=nonce)
        self.send_response(HTTPStatus.OK)
        self._send_security_headers(csp_nonce=nonce)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle_get_favicon(self) -> None:
        self.send_response(HTTPStatus.OK)
        self._send_security_headers()
        self.send_header("Content-Type", "image/svg+xml")
        self.send_header("Content-Length", str(len(FAVICON_SVG)))
        self.end_headers()
        self.wfile.write(FAVICON_SVG)

    def _handle_get_health(self) -> None:
        try:
            ks_raw = check_killswitch(self.outer.worker.state_dir)
            ks_safe = {"halted": bool(ks_raw.get("halted", False))}
        except KillswitchHalted:
            ks_safe = {"halted": True}
        ledger = self.outer.worker.ledger
        verify_fn = getattr(ledger, "verify_chain_cached", ledger.verify_chain)
        chain = verify_fn()
        self._send_json(
            {
                "ok": True,
                "version": __version__,
                "workspace_root": str(self.outer.worker.workspace_root),
                "default_role": self.outer.worker.default_role,
                "max_parallel": self.outer.worker.max_parallel,
                "sessions_count": len(self.outer.worker.list_sessions()),
                "pending_go": len(self.outer.worker.go_broker.list_pending()),
                "ledger_ok": bool(chain.get("ok")),
                "ledger_count": int(chain.get("count") or 0),
                "killswitch": ks_safe,
            }
        )

    def _handle_get_events(self, qs: dict[str, list[str]]) -> None:
        last_seq: int | None = None
        raw_last = (self.headers.get("Last-Event-ID") or (qs.get("last_event_id") or [""])[0] or "").strip()
        if raw_last:
            try:
                parsed_seq = int(raw_last)
                if parsed_seq >= 0:
                    last_seq = parsed_seq
            except ValueError:
                last_seq = None

        self.send_response(HTTPStatus.OK)
        self._send_security_headers()
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self.end_headers()
        q, missed = self.outer.worker.subscribe_with_replay(last_seq)
        try:
            snap = json.dumps({"ok": True, "state": self.outer.worker.get_state()}, ensure_ascii=False)
            self.wfile.write(f"retry: 2000\nevent: hello\ndata: {snap}\n\n".encode("utf-8"))
            self.wfile.write(f"event: snapshot\ndata: {snap}\n\n".encode("utf-8"))
            for evt in missed:
                seq_id = evt.get("seq", 0)
                self.wfile.write(f"id: {seq_id}\ndata: {json.dumps(evt, ensure_ascii=False)}\n\n".encode("utf-8"))
            self.wfile.flush()
            last_hb = time.monotonic()
            while not self.outer._shutdown_event.is_set():
                try:
                    evt = q.get(timeout=0.5)
                    seq_id = evt.get("seq", 0)
                    msg = f"id: {seq_id}\ndata: {json.dumps(evt, ensure_ascii=False)}\n\n".encode("utf-8")
                    self.wfile.write(msg)
                    self.wfile.flush()
                    last_hb = time.monotonic()
                except queue.Empty:
                    now = time.monotonic()
                    if now - last_hb >= 10.0:
                        self.wfile.write(b": heartbeat\n\n")
                        self.wfile.flush()
                        last_hb = now
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, OSError):
            pass
        finally:
            self.outer.worker.unsubscribe(q)

    def _handle_get_ledger(self, qs: dict[str, list[str]]) -> None:
        raw_limit = (qs.get("limit") or ["100"])[0].strip()
        try:
            limit = int(raw_limit)
        except ValueError:
            self._send_json({"ok": False, "error": "Invalid limit parameter (must be integer)"}, HTTPStatus.BAD_REQUEST)
            return
        if limit < 1 or limit > 10000:
            self._send_json({"ok": False, "error": "limit must be between 1 and 10000"}, HTTPStatus.BAD_REQUEST)
            return
        ledger = self.outer.worker.ledger
        verify_fn = getattr(ledger, "verify_chain_cached", ledger.verify_chain)
        verify = verify_fn()
        events = ledger.read_events(limit=limit)
        self._send_json({"ok": True, "events": events, "verify": verify})

    def _handle_get_evidence(self, qs: dict[str, list[str]]) -> None:
        raw_limit = (qs.get("limit") or ["20"])[0].strip()
        try:
            limit = int(raw_limit)
        except ValueError:
            self._send_json({"ok": False, "error": "Invalid limit parameter (must be integer)"}, HTTPStatus.BAD_REQUEST)
            return
        if limit < 1 or limit > 10000:
            self._send_json({"ok": False, "error": "limit must be between 1 and 10000"}, HTTPStatus.BAD_REQUEST)
            return
        self._send_json({"ok": True, "evidence": self.outer.worker.get_evidence_status(limit=limit)})

    def do_GET(self) -> None:
        if not self._check_host():
            return
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            self._handle_get_index()
            return
        if path == "/favicon.ico":
            self._handle_get_favicon()
            return
        if path == "/api/health":
            self._handle_get_health()
            return

        if path.startswith("/api/"):
            # Only SSE EventSource (/api/events) may pass the token via query string (browser EventSource cannot set custom headers).
            # Every other endpoint (and all state-changing routes) strictly requires header CSRF auth.
            allow_qs_token = path == "/api/events"
            if not self._check_csrf_and_origin(qs=qs, allow_query_token=allow_qs_token):
                return
            if path == "/api/settings":
                self._send_json({"ok": True, "settings": self.outer.worker.get_settings()})
                return
            if path == "/api/events":
                self._handle_get_events(qs)
                return
            if path == "/api/hitl/pending":
                self._send_json({"ok": True, "pending": self.outer.worker.list_hitl_pending()})
                return
            if path == "/api/sessions":
                self._send_json({"ok": True, "sessions": self.outer.worker.list_sessions()})
                return
            if path.startswith("/api/sessions/"):
                parts = [p for p in path.split("/") if p]
                if len(parts) == 3:
                    sess = self.outer.worker.get_session(parts[2])
                    if sess is None:
                        self._send_json({"ok": False, "error": "Session not found"}, HTTPStatus.NOT_FOUND)
                        return
                    self._send_json({"ok": True, "session": sess})
                    return
            if path == "/api/go/pending":
                self._send_json({"ok": True, "pending": self.outer.worker.go_broker.list_pending()})
                return
            if path == "/api/ledger":
                self._handle_get_ledger(qs)
                return
            if path == "/api/ledger/verify":
                res = self.outer.worker.ledger.verify_chain()
                self._send_json(res, HTTPStatus.OK if res["ok"] else HTTPStatus.CONFLICT)
                return
            if path == "/api/usage":
                self._send_json({"ok": True, "usage": self.outer.worker.tokenhealth.get_summary()})
                return
            if path == "/api/backends":
                self._send_json({"ok": True, **self.outer.worker.get_backends_status()})
                return
            if path == "/api/killswitch":
                self._send_json({"ok": True, "killswitch": self.outer.worker.get_killswitch_status()})
                return
            if path == "/api/forensics":
                self._send_json({"ok": True, "forensics": self.outer.worker.get_forensics_report()})
                return
            if path == "/api/evidence":
                self._handle_get_evidence(qs)
                return
            if path == "/api/audit/t0":
                self._send_json({"ok": True, "audit": self.outer.worker.get_t0_audit()})
                return
            if path == "/api/audit/quarantine":
                self._send_json({"ok": True, "quarantine": self.outer.worker.get_quarantine_status()})
                return
            if path == "/api/swarm/consensus":
                self._send_json({"ok": True, "consensus": self.outer.worker.get_swarm_consensus()})
                return

        self._send_json({"ok": False, "error": "Not found"}, HTTPStatus.NOT_FOUND)

    def _handle_post_sessions(self, body: dict[str, Any]) -> None:
        sess = self.outer.worker.create_session(
            title=str(body.get("title") or "New Session"),
            role=body.get("role"),
            model=str(body["model"]) if body.get("model") else None,
            reasoning=str(body["reasoning"]) if body.get("reasoning") else None,
            web_tool=str(body.get("web_tool") or "none"),
        )
        self._send_json({"ok": True, "session": sess}, HTTPStatus.CREATED)

    def _handle_post_chat(self, sid: str, body: dict[str, Any]) -> None:
        msg = str(body.get("message") or "").strip()
        raw_atts = body.get("attachments")
        atts = [str(x) for x in raw_atts] if isinstance(raw_atts, list) else None
        if not msg and not atts:
            self._send_json({"ok": False, "error": "Empty message"}, HTTPStatus.BAD_REQUEST)
            return
        if not msg and atts:
            msg = "Inspect the attached image/file."
        wt = str(body["web_tool"]) if body.get("web_tool") is not None else None
        res = self.outer.worker.start_chat_turn(sid, msg, attachments=atts, web_tool=wt)
        self._send_json(res)

    def _handle_post_upload(self, body: dict[str, Any]) -> None:
        fname = str(body.get("filename") or "upload.png")
        b64 = str(body.get("content_b64") or "").strip()
        ctype = str(body.get("content_type") or "").strip() or None
        if not b64:
            self._send_json({"ok": False, "error": "Missing content_b64"}, HTTPStatus.BAD_REQUEST)
            return
        try:
            raw_bytes = base64.b64decode(b64, validate=True)
        except Exception:
            self._send_json({"ok": False, "error": "Invalid base64 payload"}, HTTPStatus.BAD_REQUEST)
            return
        if len(raw_bytes) > 12 * 1024 * 1024:
            self._send_json({"ok": False, "error": "File exceeds 12 MB limit"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return
        saved = self.outer.worker.save_upload(fname, raw_bytes, content_type=ctype)
        self._send_json(saved, HTTPStatus.CREATED)

    def _handle_post_swarm(self, body: dict[str, Any]) -> None:
        goal = str(body.get("goal") or "").strip()
        if not goal:
            self._send_json({"ok": False, "error": "Swarm goal required"}, HTTPStatus.BAD_REQUEST)
            return
        try:
            max_rounds = int(body.get("max_rounds") or 2)
        except (TypeError, ValueError):
            self._send_json({"ok": False, "error": "max_rounds must be an integer"}, HTTPStatus.BAD_REQUEST)
            return
        res = self.outer.worker.start_swarm(
            goal,
            stage0_tool=str(body.get("stage0_tool") or "none"),
            max_rounds=max_rounds,
            executor_model=str(body.get("executor_model") or "gemini-2.5-pro"),
            auditor_model=str(body.get("auditor_model") or "gemini-2.5-flash"),
            reasoning=str(body.get("reasoning") or "high"),
        )
        self._send_json(res)

    def _handle_post_go_decide(self, go_id: str, body: dict[str, Any]) -> None:
        decide_fn = self.outer.worker.go_broker.decide
        kwargs: dict[str, Any] = {
            "approved": bool(body.get("approved", False)),
            "scope": str(body.get("scope") or "once"),
            "reason": str(body.get("reason") or ""),
        }
        try:
            sig = inspect.signature(decide_fn)
            if "ttl_seconds" in sig.parameters and body.get("ttl_seconds") is not None:
                kwargs["ttl_seconds"] = float(body["ttl_seconds"])
            if "path_prefix" in sig.parameters and body.get("path_prefix") is not None:
                kwargs["path_prefix"] = str(body["path_prefix"])
        except Exception:
            pass
        res = decide_fn(go_id, **kwargs)
        self._send_json(res, HTTPStatus.OK if res.get("ok") else HTTPStatus.NOT_FOUND)

    def _handle_post_killswitch(self, body: dict[str, Any]) -> None:
        raw_action = body.get("action")
        if not isinstance(raw_action, str):
            self._send_json({"ok": False, "error": "action must be 'trip' or 'reset'"}, HTTPStatus.BAD_REQUEST)
            return
        action = raw_action.strip().lower()
        reason = str(body.get("reason") or "").strip()
        if action == "trip":
            raw_mode = body.get("mode", "KILL")
            if not isinstance(raw_mode, str):
                self._send_json(
                    {"ok": False, "error": "mode must be 'KILL', 'LOCKDOWN', or 'READ_ONLY'"},
                    HTTPStatus.BAD_REQUEST,
                )
                return
            mode = raw_mode.strip().upper()
            if mode not in ("KILL", "LOCKDOWN", "READ_ONLY"):
                self._send_json(
                    {"ok": False, "error": "Invalid killswitch mode (must be KILL, LOCKDOWN, or READ_ONLY)"},
                    HTTPStatus.BAD_REQUEST,
                )
                return
            ks = self.outer.worker.trip_killswitch(
                mode=mode,
                reason=reason or "Manual PANIC",
                actor="studio-ui",
            )
            self._send_json({"ok": True, "killswitch": ks})
            return
        if action == "reset":
            ks = self.outer.worker.reset_killswitch(
                actor="studio-ui",
                reason=reason or "Cleared via Studio UI",
            )
            self._send_json({"ok": True, "killswitch": ks})
            return
        self._send_json({"ok": False, "error": "action must be 'trip' or 'reset'"}, HTTPStatus.BAD_REQUEST)

    def _handle_post_quarantine(self, body: dict[str, Any]) -> None:
        raw_action = body.get("action")
        if not isinstance(raw_action, str):
            self._send_json({"ok": False, "error": "action must be 'add' or 'remove'"}, HTTPStatus.BAD_REQUEST)
            return
        action = raw_action.strip().lower()
        if action not in ("add", "remove"):
            self._send_json({"ok": False, "error": "action must be 'add' or 'remove'"}, HTTPStatus.BAD_REQUEST)
            return
        raw_paths = body.get("paths")
        if (
            not isinstance(raw_paths, list)
            or not raw_paths
            or not all(isinstance(p, str) and p.strip() for p in raw_paths)
        ):
            self._send_json(
                {"ok": False, "error": "paths must be a non-empty list of path strings"},
                HTTPStatus.BAD_REQUEST,
            )
            return
        paths = [p.strip() for p in raw_paths]
        reason = str(body.get("reason") or "")
        cascade = bool(body.get("cascade", False))
        res = self.outer.worker.update_quarantine(action, paths, reason=reason, cascade=cascade)
        self._send_json({"ok": True, "quarantine": res})

    def _dispatch_post(self, path: str, body: dict[str, Any]) -> None:
        if path == "/api/sessions":
            self._handle_post_sessions(body)
            return
        if path.startswith("/api/sessions/") and path.endswith("/chat"):
            self._handle_post_chat(path.split("/")[3], body)
            return
        if path.startswith("/api/sessions/") and path.endswith("/cancel"):
            self._send_json(self.outer.worker.cancel_session(path.split("/")[3]))
            return
        if path == "/api/upload":
            self._handle_post_upload(body)
            return
        if path == "/api/settings":
            self._send_json({"ok": True, "settings": self.outer.worker.update_settings(body)})
            return
        if path == "/api/swarm":
            self._handle_post_swarm(body)
            return
        if path.startswith("/api/go/") and path.endswith("/decide"):
            self._handle_post_go_decide(path.split("/")[3], body)
            return
        if path == "/api/go-scope/revoke":
            sid = str(body.get("session_id") or "")
            self._send_json(self.outer.worker.go_broker.revoke_scope(sid))
            return
        if path == "/api/rollback":
            backup_id = str(body.get("backup_id") or "")
            sid = str(body.get("session_id") or "")
            self._send_json(self.outer.worker.rollback_backup(backup_id, session_id=sid))
            return
        if path.startswith("/api/hitl/") and path.endswith("/submit"):
            turn_id = path.split("/")[3]
            resp_text = str(body.get("response_text") or "").strip()
            if not resp_text:
                self._send_json({"ok": False, "error": "response_text is required"}, HTTPStatus.BAD_REQUEST)
                return
            self._send_json(self.outer.worker.submit_hitl_response(turn_id, resp_text))
            return
        if path.startswith("/api/hitl/") and path.endswith("/cancel"):
            turn_id = path.split("/")[3]
            reason = str(body.get("reason") or "Cancelled via Studio UI")
            res = self.outer.worker.cancel_hitl_turn(turn_id, reason=reason)
            self._send_json(res, HTTPStatus.OK if res.get("ok") else HTTPStatus.NOT_FOUND)
            return
        if path == "/api/killswitch":
            self._handle_post_killswitch(body)
            return
        if path == "/api/evidence/clear":
            self._send_json({"ok": True, "result": self.outer.worker.clear_evidence_cache()})
            return
        if path == "/api/audit/quarantine":
            self._handle_post_quarantine(body)
            return
        self._send_json({"ok": False, "error": "Not found"}, HTTPStatus.NOT_FOUND)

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
            self._dispatch_post(path, body)
        except KeyError as exc:
            self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.NOT_FOUND)
        except SecretLeakError as exc:
            self._send_json({"ok": False, "error": redact_secrets(str(exc))}, HTTPStatus.BAD_REQUEST)
        except Exception as exc:
            self._send_json({"ok": False, "error": redact_secrets(str(exc))}, HTTPStatus.BAD_REQUEST)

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
            sess = self.outer.worker.update_session(sid, body)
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
            deleted = self.outer.worker.delete_session(sid)
            if not deleted:
                self._send_json({"ok": False, "error": "Session not found"}, HTTPStatus.NOT_FOUND)
                return
            self._send_json({"ok": True, "deleted": sid})
            return
        self._send_json({"ok": False, "error": "Not found"}, HTTPStatus.NOT_FOUND)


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
        self._httpd: _NeonHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._shutdown_event = threading.Event()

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

    def _render_index_html(self, *, csp_nonce: str | None = None) -> bytes:
        nonce = csp_nonce or secrets.token_urlsafe(16)
        raw = STATIC_INDEX.read_text(encoding="utf-8")
        safe_ws = html.escape(str(self.worker.workspace_root).replace("\\", "/"), quote=True)
        safe_role = html.escape(str(self.worker.default_role), quote=True)
        safe_ver = html.escape(str(__version__), quote=True)
        if "__CSP_NONCE__" in raw:
            raw = raw.replace("__CSP_NONCE__", nonce)
        elif "<script>" in raw:
            raw = raw.replace("<script>", f'<script nonce="{nonce}">', 1)
        rendered = (
            raw.replace("__NEON_CSRF_TOKEN__", self.csrf_token)
            .replace("__NEON_WORKSPACE_ROOT__", safe_ws)
            .replace("__NEON_DEFAULT_ROLE__", safe_role)
            .replace("__NEON_VERSION__", safe_ver)
        )
        return rendered.encode("utf-8")

    def _make_handler(self) -> type[BaseHTTPRequestHandler]:
        return NeonRequestHandler

    def start(self, *, background: bool = False) -> None:
        self._shutdown_event.clear()
        self.worker.start()
        self._httpd = _NeonHTTPServer((self.host, self.requested_port), self._make_handler(), self)
        if background:
            self._thread = threading.Thread(target=self._httpd.serve_forever, name="neon-studio-http", daemon=True)
            self._thread.start()
        else:
            try:
                self._httpd.serve_forever()
            finally:
                self.shutdown()

    def shutdown(self) -> None:
        self._shutdown_event.set()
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
