"""tools_engine.py — Atomic CAS file ops, automatic .bak backups & 1-click rollback, cross-platform shell, and GO approval broker."""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import uuid
from pathlib import Path
from typing import Any, Callable

from neon_studio.ledger import P0AuditLedger
from neon_studio.policy import (
    CommandPolicyError,
    PathJailError,
    PolicyError,
    SecretLeakError,
    assert_no_secrets,
    check_killswitch,
    classify_shell_command,
    default_state_dir,
    hidden_subprocess_kwargs,
    redact_secrets,
    resolve_workspace_path,
    strip_ansi_and_c0,
    utc_now,
)
from neon_studio.protocol import payload_sha256

VALID_GO_SCOPES = ("once", "turn_files", "session_files", "session_all")
RO_TOOLS = frozenset({"read_file", "list_dir", "search_text", "file_sha256"})
FILE_MUTATING_TOOLS = frozenset({"create_file", "patch_file", "write_file", "delete_file"})


class CasConflictError(PolicyError):
    """Raised when expected_sha256 does not match the current file on disk."""


class GoDeniedError(PolicyError):
    """Raised when a GO approval request is denied, cancelled, or times out."""


class RolePermissionError(PolicyError):
    """Raised when a Read-Only auditor attempts a mutating operation."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class GoApprovalBroker:
    """Interactive GO approval broker with scoped grants, instant 1-click revoke, and per-session cancel."""

    def __init__(self, on_event: Callable[[dict[str, Any]], None] | None = None) -> None:
        self._lock = threading.Lock()
        self._pending: dict[str, dict[str, Any]] = {}
        self._events: dict[str, threading.Event] = {}
        self._decisions: dict[str, dict[str, Any]] = {}
        # session_id -> {"session_all": bool, "session_files": bool, "turn_files": set[str]}
        self._scopes: dict[str, dict[str, Any]] = {}
        self._on_event = on_event

    def _emit(self, evt: dict[str, Any]) -> None:
        if self._on_event is not None:
            try:
                self._on_event(evt)
            except Exception:
                pass

    def _scope_covers(self, session_id: str, turn_id: str, category: str) -> str | None:
        entry = self._scopes.get(session_id)
        if not entry:
            return None
        if entry.get("session_all"):
            return "session_all"
        if category == "file":
            if entry.get("session_files"):
                return "session_files"
            if turn_id and turn_id in entry.get("turn_files", set()):
                return "turn_files"
        return None

    def get_active_scopes(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            entry = self._scopes.get(session_id) or {}
            return {
                "session_all": bool(entry.get("session_all", False)),
                "session_files": bool(entry.get("session_files", False)),
                "turn_files": sorted(entry.get("turn_files", set())),
            }

    def revoke_scope(self, session_id: str) -> dict[str, Any]:
        """Immediately revoke all active scoped GO grants for a session."""
        with self._lock:
            had = session_id in self._scopes
            self._scopes.pop(session_id, None)
        self._emit({"type": "go_scope_revoked", "session_id": session_id, "ts_utc": utc_now()})
        return {"ok": True, "session_id": session_id, "revoked": had}

    def cancel_session(self, session_id: str) -> int:
        """Deny and unblock all pending GO requests for a session."""
        cancelled = 0
        with self._lock:
            for go_id, req in list(self._pending.items()):
                if req.get("session_id") == session_id:
                    self._decisions[go_id] = {
                        "approved": False,
                        "scope": "once",
                        "reason": "Session cancelled",
                    }
                    ev = self._events.get(go_id)
                    if ev:
                        ev.set()
                    self._pending.pop(go_id, None)
                    cancelled += 1
        return cancelled

    def list_pending(self, session_id: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._pending.values())
        if session_id:
            return [x for x in items if x.get("session_id") == session_id]
        return items

    def decide(self, go_id: str, *, approved: bool, scope: str = "once", reason: str = "") -> dict[str, Any]:
        if scope not in VALID_GO_SCOPES:
            raise ValueError(f"Invalid GO scope: {scope!r}. Must be one of {VALID_GO_SCOPES}.")
        with self._lock:
            req = self._pending.pop(go_id, None)
            if req is None:
                return {"ok": False, "error": f"Pending GO request {go_id!r} not found"}
            if approved and scope != "once":
                sid = req["session_id"]
                slot = self._scopes.setdefault(
                    sid, {"session_all": False, "session_files": False, "turn_files": set()}
                )
                if scope == "session_all":
                    slot["session_all"] = True
                elif scope == "session_files":
                    slot["session_files"] = True
                elif scope == "turn_files" and req.get("turn_id"):
                    slot["turn_files"].add(req["turn_id"])

            decision = {"approved": bool(approved), "scope": scope, "reason": reason, "go_id": go_id}
            self._decisions[go_id] = decision
            ev = self._events.get(go_id)
            if ev:
                ev.set()

        self._emit(
            {
                "type": "go_decided",
                "go_id": go_id,
                "session_id": req["session_id"],
                "approved": bool(approved),
                "scope": scope,
                "ts_utc": utc_now(),
            }
        )
        return {"ok": True, **decision}

    def request_approval(
        self,
        *,
        session_id: str,
        turn_id: str,
        tool: str,
        target: str,
        category: str,
        preview: str = "",
        timeout_s: float = 120.0,
    ) -> dict[str, Any]:
        """Block until the user approves/denies or timeout expires (fail-closed)."""
        with self._lock:
            matched_scope = self._scope_covers(session_id, turn_id, category)
            if matched_scope:
                go_id = f"go-auto-{uuid.uuid4().hex[:10]}"
                return {"approved": True, "go_id": go_id, "scope": matched_scope, "auto": True}

            go_id = f"go-{uuid.uuid4().hex[:12]}"
            req = {
                "go_id": go_id,
                "session_id": session_id,
                "turn_id": turn_id,
                "tool": tool,
                "target": target,
                "category": category,
                "preview": redact_secrets(preview)[:6000],
                "ts_utc": utc_now(),
            }
            ev = threading.Event()
            self._pending[go_id] = req
            self._events[go_id] = ev

        self._emit({"type": "go_requested", **req})

        signaled = ev.wait(timeout=max(0.05, float(timeout_s)))
        with self._lock:
            self._pending.pop(go_id, None)
            self._events.pop(go_id, None)
            decision = self._decisions.pop(go_id, None)

        if not signaled or decision is None:
            self._emit({"type": "go_timeout", "go_id": go_id, "session_id": session_id, "ts_utc": utc_now()})
            raise GoDeniedError(f"GO approval {go_id} timed out after {timeout_s}s (fail-closed).")
        if not decision.get("approved"):
            raise GoDeniedError(f"GO approval {go_id} denied: {decision.get('reason') or 'user denied'}")
        return {"approved": True, "go_id": go_id, "scope": decision.get("scope", "once"), "auto": False}


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".neon_tmp_", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass
        raise


def _detect_shell_argv(command: str) -> list[str]:
    if sys.platform == "win32":
        exe = shutil.which("pwsh") or shutil.which("powershell")
        if exe:
            return [exe, "-NoProfile", "-NonInteractive", "-Command", command]
        return ["cmd.exe", "/c", command]
    exe = shutil.which("bash") or shutil.which("sh") or "/bin/sh"
    return [exe, "-c", command]


class ToolsEngine:
    """Role-scoped local workspace tool engine with CAS locking, backups, rollback, and P0 audit logging."""

    def __init__(
        self,
        workspace_root: Path | str,
        *,
        state_dir: Path | str | None = None,
        ledger: P0AuditLedger | None = None,
        go_broker: GoApprovalBroker | None = None,
        role: str = "executor",
        auto_go_ro: bool = True,
        go_timeout_s: float = 120.0,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.state_dir = Path(state_dir).resolve() if state_dir is not None else default_state_dir()
        self.backup_dir = self.state_dir / "backups"
        self.ledger = ledger if ledger is not None else P0AuditLedger(state_dir=self.state_dir)
        self.go_broker = go_broker if go_broker is not None else GoApprovalBroker()
        self.role = role.lower()
        self.auto_go_ro = auto_go_ro
        self.go_timeout_s = go_timeout_s
        self._idempotency_lock = threading.Lock()
        self._idempotency: dict[str, tuple[str, dict[str, Any]]] = {}

    def _require_executor(self, tool: str) -> None:
        if self.role in ("auditor", "ro", "readonly"):
            raise RolePermissionError(f"Tool {tool!r} is disabled in Read-Only Auditor mode.")

    def _save_backup(self, target: Path, *, action: str, existed: bool) -> dict[str, Any]:
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        backup_id = f"bak-{uuid.uuid4().hex[:12]}"
        bak_path = self.backup_dir / f"{backup_id}.bak"
        meta_path = self.backup_dir / f"{backup_id}.meta.json"
        before_sha = ""
        if existed and target.exists():
            raw = target.read_bytes()
            before_sha = sha256_bytes(raw)
            bak_path.write_bytes(raw)
        meta = {
            "backup_id": backup_id,
            "original_path": str(target),
            "workspace_root": str(self.workspace_root),
            "action": action,
            "existed": existed,
            "before_sha256": before_sha,
            "bak_path": str(bak_path) if existed else "",
            "ts_utc": utc_now(),
        }
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return meta

    def rollback_backup(self, backup_id: str, *, session_id: str = "") -> dict[str, Any]:
        """1-click rollback restoring the exact preimage saved in ~/.neon-studio/backups/."""
        check_killswitch(self.state_dir)
        self._require_executor("rollback_backup")
        if not re.fullmatch(r"bak-[a-f0-9]{12}", backup_id):
            raise ValueError(f"Invalid backup_id: {backup_id!r}")
        meta_path = self.backup_dir / f"{backup_id}.meta.json"
        if not meta_path.exists():
            raise FileNotFoundError(f"Backup metadata not found for {backup_id!r}")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        target = resolve_workspace_path(meta["original_path"], self.workspace_root, allow_missing=True)
        before_rb_sha = sha256_file(target) if target.exists() else ""

        if meta.get("existed"):
            bak_path = Path(meta["bak_path"])
            if not bak_path.exists():
                raise FileNotFoundError(f"Backup payload missing for {backup_id!r}")
            raw = bak_path.read_bytes()
            _atomic_write_bytes(target, raw)
            after_rb_sha = sha256_bytes(raw)
            action_taken = "restored"
        else:
            if target.exists():
                target.unlink()
            after_rb_sha = ""
            action_taken = "removed_created_file"

        self.ledger.append_event(
            event_type="rollback",
            action=f"rollback:{action_taken}",
            target=str(target),
            session_id=session_id,
            before_sha256=before_rb_sha,
            after_sha256=after_rb_sha,
            rollback=backup_id,
            status="ok",
        )
        return {
            "ok": True,
            "backup_id": backup_id,
            "action": action_taken,
            "path": str(target),
            "after_sha256": after_rb_sha,
        }

    # ----------------------------------------------------------------------- Read-Only Tools

    def read_file(self, path: str, *, start_line: int = 1, end_line: int = 200) -> dict[str, Any]:
        resolved = resolve_workspace_path(path, self.workspace_root, allow_missing=False)
        if resolved.is_dir():
            raise PathJailError(f"Cannot read directory as file: {path!r}")
        raw_bytes = resolved.read_bytes()
        digest = sha256_bytes(raw_bytes)
        text = raw_bytes.decode("utf-8", errors="replace")
        # Scan BEFORE slicing/truncation (fail-closed)
        assert_no_secrets(text, context=f"read_file:{path}")
        lines = text.splitlines()
        s = max(1, int(start_line))
        e = min(len(lines), max(s, int(end_line)))
        sliced = "\n".join(lines[s - 1 : e])
        return {
            "path": str(resolved.relative_to(self.workspace_root)),
            "sha256": digest,
            "total_lines": len(lines),
            "start_line": s,
            "end_line": e,
            "content": sliced,
        }

    def list_dir(self, path: str = ".", *, max_entries: int = 100) -> dict[str, Any]:
        resolved = resolve_workspace_path(path, self.workspace_root, allow_missing=False)
        if not resolved.is_dir():
            raise PathJailError(f"Not a directory: {path!r}")
        entries: list[dict[str, Any]] = []
        for child in sorted(resolved.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
            if child.name in (".git", "__pycache__", ".venv", "node_modules"):
                continue
            try:
                resolve_workspace_path(child, self.workspace_root, allow_missing=False)
            except PathJailError:
                continue
            entries.append(
                {
                    "name": child.name,
                    "type": "dir" if child.is_dir() else "file",
                    "size": child.stat().st_size if child.is_file() else 0,
                }
            )
            if len(entries) >= max(1, int(max_entries)):
                break
        return {
            "path": str(resolved.relative_to(self.workspace_root)),
            "entries": entries,
        }

    def search_text(self, pattern: str, *, path: str = ".", max_hits: int = 50) -> dict[str, Any]:
        resolved = resolve_workspace_path(path, self.workspace_root, allow_missing=False)
        regex = re.compile(pattern, re.IGNORECASE)
        hits: list[dict[str, Any]] = []
        files = [resolved] if resolved.is_file() else list(resolved.rglob("*"))
        for f in files:
            if not f.is_file():
                continue
            if any(part in (".git", "__pycache__", "node_modules", ".venv") for part in f.parts):
                continue
            try:
                resolve_workspace_path(f, self.workspace_root, allow_missing=False)
                raw = f.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            for idx, line in enumerate(raw.splitlines(), start=1):
                if regex.search(line):
                    hits.append(
                        {
                            "path": str(f.relative_to(self.workspace_root)),
                            "line": idx,
                            "text": redact_secrets(line[:240]),
                        }
                    )
                    if len(hits) >= max(1, int(max_hits)):
                        return {"pattern": pattern, "hits": hits, "truncated": True}
        return {"pattern": pattern, "hits": hits, "truncated": False}

    def file_sha256(self, path: str) -> dict[str, Any]:
        resolved = resolve_workspace_path(path, self.workspace_root, allow_missing=False)
        if not resolved.is_file():
            raise PathJailError(f"Not a regular file: {path!r}")
        return {
            "path": str(resolved.relative_to(self.workspace_root)),
            "sha256": sha256_file(resolved),
            "size": resolved.stat().st_size,
        }

    # ----------------------------------------------------------------------- Mutating Tools (GO + CAS + Backup + P0 Ledger)

    def create_file(
        self,
        path: str,
        content: str,
        *,
        session_id: str = "",
        turn_id: str = "",
    ) -> dict[str, Any]:
        self._require_executor("create_file")
        check_killswitch(self.state_dir)
        assert_no_secrets(content, context=f"create_file:{path}")
        resolved = resolve_workspace_path(path, self.workspace_root, allow_missing=True)
        if resolved.exists():
            raise CasConflictError(f"File already exists: {path!r}. Use patch_file or write_file with expected_sha256.")

        preview = f"CREATE {resolved.relative_to(self.workspace_root)} ({len(content.encode('utf-8'))} bytes)\n\n{content[:1500]}"
        go = self.go_broker.request_approval(
            session_id=session_id,
            turn_id=turn_id,
            tool="create_file",
            target=str(resolved.relative_to(self.workspace_root)),
            category="file",
            preview=preview,
            timeout_s=self.go_timeout_s,
        )
        bak = self._save_backup(resolved, action="create_file", existed=False)
        data = content.encode("utf-8")
        _atomic_write_bytes(resolved, data)
        after_sha = sha256_bytes(data)

        self.ledger.append_event(
            event_type="mutation",
            action="create_file",
            target=str(resolved.relative_to(self.workspace_root)),
            session_id=session_id,
            before_sha256="",
            after_sha256=after_sha,
            rollback=bak["backup_id"],
            go_id=go["go_id"],
            status="ok",
        )
        return {
            "path": str(resolved.relative_to(self.workspace_root)),
            "sha256": after_sha,
            "backup_id": bak["backup_id"],
            "go_id": go["go_id"],
        }

    def patch_file(
        self,
        path: str,
        old_text: str,
        new_text: str,
        expected_sha256: str,
        *,
        session_id: str = "",
        turn_id: str = "",
    ) -> dict[str, Any]:
        self._require_executor("patch_file")
        check_killswitch(self.state_dir)
        assert_no_secrets(new_text, context=f"patch_file:{path}")
        resolved = resolve_workspace_path(path, self.workspace_root, allow_missing=False)
        raw_bytes = resolved.read_bytes()
        actual_sha = sha256_bytes(raw_bytes)
        if actual_sha != (expected_sha256 or "").strip().lower():
            raise CasConflictError(
                f"CAS mismatch on {path!r}: expected {expected_sha256!r}, actual {actual_sha!r}."
            )
        current_text = raw_bytes.decode("utf-8")
        if old_text not in current_text:
            raise ValueError(f"Target snippet not found in {path!r}.")
        updated_text = current_text.replace(old_text, new_text, 1)
        diff = "".join(
            difflib.unified_diff(
                current_text.splitlines(keepends=True),
                updated_text.splitlines(keepends=True),
                fromfile=f"a/{resolved.relative_to(self.workspace_root)}",
                tofile=f"b/{resolved.relative_to(self.workspace_root)}",
            )
        )

        go = self.go_broker.request_approval(
            session_id=session_id,
            turn_id=turn_id,
            tool="patch_file",
            target=str(resolved.relative_to(self.workspace_root)),
            category="file",
            preview=diff,
            timeout_s=self.go_timeout_s,
        )
        # Re-verify CAS after waiting for user GO
        if sha256_file(resolved) != actual_sha:
            raise CasConflictError(f"File {path!r} changed on disk while awaiting GO approval.")

        bak = self._save_backup(resolved, action="patch_file", existed=True)
        new_bytes = updated_text.encode("utf-8")
        _atomic_write_bytes(resolved, new_bytes)
        after_sha = sha256_bytes(new_bytes)

        self.ledger.append_event(
            event_type="mutation",
            action="patch_file",
            target=str(resolved.relative_to(self.workspace_root)),
            session_id=session_id,
            before_sha256=actual_sha,
            after_sha256=after_sha,
            rollback=bak["backup_id"],
            go_id=go["go_id"],
            status="ok",
        )
        return {
            "path": str(resolved.relative_to(self.workspace_root)),
            "before_sha256": actual_sha,
            "sha256": after_sha,
            "backup_id": bak["backup_id"],
            "go_id": go["go_id"],
            "diff": diff,
        }

    def write_file(
        self,
        path: str,
        content: str,
        expected_sha256: str | None = None,
        *,
        session_id: str = "",
        turn_id: str = "",
    ) -> dict[str, Any]:
        self._require_executor("write_file")
        check_killswitch(self.state_dir)
        assert_no_secrets(content, context=f"write_file:{path}")
        resolved = resolve_workspace_path(path, self.workspace_root, allow_missing=True)
        existed = resolved.exists()
        before_sha = ""
        current_text = ""
        if existed:
            raw_bytes = resolved.read_bytes()
            before_sha = sha256_bytes(raw_bytes)
            if not expected_sha256 or before_sha != expected_sha256.strip().lower():
                raise CasConflictError(
                    f"CAS mismatch on overwrite of {path!r}: expected {expected_sha256!r}, actual {before_sha!r}."
                )
            current_text = raw_bytes.decode("utf-8", errors="replace")

        diff = "".join(
            difflib.unified_diff(
                current_text.splitlines(keepends=True),
                content.splitlines(keepends=True),
                fromfile=f"a/{resolved.relative_to(self.workspace_root)}",
                tofile=f"b/{resolved.relative_to(self.workspace_root)}",
            )
        )
        go = self.go_broker.request_approval(
            session_id=session_id,
            turn_id=turn_id,
            tool="write_file",
            target=str(resolved.relative_to(self.workspace_root)),
            category="file",
            preview=diff or f"WRITE {path}",
            timeout_s=self.go_timeout_s,
        )
        if existed and sha256_file(resolved) != before_sha:
            raise CasConflictError(f"File {path!r} changed on disk while awaiting GO approval.")

        bak = self._save_backup(resolved, action="write_file", existed=existed)
        data = content.encode("utf-8")
        _atomic_write_bytes(resolved, data)
        after_sha = sha256_bytes(data)

        self.ledger.append_event(
            event_type="mutation",
            action="write_file",
            target=str(resolved.relative_to(self.workspace_root)),
            session_id=session_id,
            before_sha256=before_sha,
            after_sha256=after_sha,
            rollback=bak["backup_id"],
            go_id=go["go_id"],
            status="ok",
        )
        return {
            "path": str(resolved.relative_to(self.workspace_root)),
            "before_sha256": before_sha,
            "sha256": after_sha,
            "backup_id": bak["backup_id"],
            "go_id": go["go_id"],
        }

    def delete_file(
        self,
        path: str,
        expected_sha256: str,
        *,
        session_id: str = "",
        turn_id: str = "",
    ) -> dict[str, Any]:
        """Real atomic file deletion with CAS check, GO approval, .bak backup, and 1-click rollback."""
        self._require_executor("delete_file")
        check_killswitch(self.state_dir)
        resolved = resolve_workspace_path(path, self.workspace_root, allow_missing=False)
        if resolved.is_dir():
            raise PathJailError(f"Refusing to delete directory via delete_file: {path!r}")
        actual_sha = sha256_file(resolved)
        if actual_sha != (expected_sha256 or "").strip().lower():
            raise CasConflictError(
                f"CAS mismatch on delete_file {path!r}: expected {expected_sha256!r}, actual {actual_sha!r}."
            )
        rel = str(resolved.relative_to(self.workspace_root))
        go = self.go_broker.request_approval(
            session_id=session_id,
            turn_id=turn_id,
            tool="delete_file",
            target=rel,
            category="file",
            preview=f"DELETE {rel}\nSHA-256: {actual_sha}\n(Automatic .bak backup will be saved for 1-click rollback.)",
            timeout_s=self.go_timeout_s,
        )
        if sha256_file(resolved) != actual_sha:
            raise CasConflictError(f"File {path!r} changed on disk while awaiting GO approval.")

        bak = self._save_backup(resolved, action="delete_file", existed=True)
        resolved.unlink()

        self.ledger.append_event(
            event_type="mutation",
            action="delete_file",
            target=rel,
            session_id=session_id,
            before_sha256=actual_sha,
            after_sha256="",
            rollback=bak["backup_id"],
            go_id=go["go_id"],
            status="ok",
        )
        return {
            "path": rel,
            "deleted": True,
            "before_sha256": actual_sha,
            "backup_id": bak["backup_id"],
            "go_id": go["go_id"],
        }

    def run_shell(
        self,
        command: str,
        *,
        timeout_s: int = 30,
        session_id: str = "",
        turn_id: str = "",
    ) -> dict[str, Any]:
        """Cross-platform shell execution with ro/mutating/denied policy and secret scrubbing before truncation."""
        check_killswitch(self.state_dir)
        classification = classify_shell_command(command)
        if classification == "denied":
            raise CommandPolicyError(f"Shell command denied by security policy: {redact_secrets(command)!r}")
        if classification == "mutating":
            self._require_executor("run_shell(mutating)")

        go_id = ""
        if classification == "mutating" or not self.auto_go_ro:
            go = self.go_broker.request_approval(
                session_id=session_id,
                turn_id=turn_id,
                tool="run_shell",
                target=command[:120],
                category="shell",
                preview=f"SHELL ({classification}):\n{command}",
                timeout_s=self.go_timeout_s,
            )
            go_id = go["go_id"]

        argv = _detect_shell_argv(command)
        proc = subprocess.run(
            argv,
            cwd=str(self.workspace_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=max(1, min(int(timeout_s), 300)),
            **hidden_subprocess_kwargs(),
        )
        clean_out = strip_ansi_and_c0(proc.stdout or "")
        clean_err = strip_ansi_and_c0(proc.stderr or "")
        # Fail-closed secret scan BEFORE truncation
        assert_no_secrets(clean_out, context="run_shell:stdout")
        assert_no_secrets(clean_err, context="run_shell:stderr")

        if classification == "mutating":
            self.ledger.append_event(
                event_type="shell",
                action="run_shell",
                target=command[:200],
                session_id=session_id,
                go_id=go_id,
                status="ok" if proc.returncode == 0 else f"exit:{proc.returncode}",
            )

        return {
            "command": command,
            "classification": classification,
            "returncode": proc.returncode,
            "stdout": clean_out[:8000],
            "stderr": clean_err[:4000],
            "go_id": go_id,
        }

    # ----------------------------------------------------------------------- Unified Dispatch

    def execute_tool_call(
        self,
        call: dict[str, Any],
        *,
        session_id: str = "",
        turn_id: str = "",
    ) -> dict[str, Any]:
        call_id = str(call.get("id") or "unknown")
        tool = str(call.get("tool") or "")
        args = call.get("args") or {}
        p_sha = str(call.get("payload_sha256") or payload_sha256({"id": call_id, "tool": tool, "args": args}))

        with self._idempotency_lock:
            existing = self._idempotency.get(call_id)
        if existing is not None:
            prev_sha, prev_resp = existing
            if prev_sha == p_sha:
                return {**prev_resp, "idempotent_replay": True}
            return {
                "id": call_id,
                "ok": False,
                "role": self.role,
                "tool": tool,
                "error": f"idempotency_conflict: duplicate tool call id {call_id!r} with differing payload",
            }

        try:
            if tool == "read_file":
                res = self.read_file(**args)
            elif tool == "list_dir":
                res = self.list_dir(**args)
            elif tool == "search_text":
                res = self.search_text(**args)
            elif tool == "file_sha256":
                res = self.file_sha256(**args)
            elif tool == "create_file":
                res = self.create_file(session_id=session_id, turn_id=turn_id, **args)
            elif tool == "patch_file":
                res = self.patch_file(session_id=session_id, turn_id=turn_id, **args)
            elif tool == "write_file":
                res = self.write_file(session_id=session_id, turn_id=turn_id, **args)
            elif tool == "delete_file":
                res = self.delete_file(session_id=session_id, turn_id=turn_id, **args)
            elif tool == "run_shell":
                res = self.run_shell(session_id=session_id, turn_id=turn_id, **args)
            else:
                raise ValueError(f"Unknown tool: {tool!r}")
            out = {"id": call_id, "ok": True, "role": self.role, "tool": tool, "result": res}
        except Exception as exc:
            out = {
                "id": call_id,
                "ok": False,
                "role": self.role,
                "tool": tool,
                "error": redact_secrets(str(exc)),
            }

        with self._idempotency_lock:
            self._idempotency[call_id] = (p_sha, out)
        return out
