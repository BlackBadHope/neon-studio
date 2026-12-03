"""tools_engine.py — Atomic CAS file ops, automatic .bak backups & 1-click rollback, cross-platform shell, and GO approval broker."""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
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
import time
import uuid
from pathlib import Path
from typing import Any, Callable, Iterator

from neon_studio.ledger import P0AuditLedger, acquire_os_file_lock, scrub_nested_secrets
from neon_studio.policy import (
    CommandPolicyError,
    PathJailError,
    PolicyError,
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
from neon_studio.protocol import payload_sha256, truncate_text_or_json

VALID_GO_SCOPES = ("once", "turn_files", "session_files", "session_all")
RO_TOOLS = frozenset({"read_file", "list_dir", "search_text", "file_sha256"})
FILE_MUTATING_TOOLS = frozenset({"create_file", "patch_file", "write_file", "delete_file", "rename_file"})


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


def _normalize_scope_path(raw: str) -> str:
    norm = (raw or "").strip().replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.strip("/")


def _format_go_preview(header: str, body: str, *, max_chars: int = 4000, max_lines: int = 120) -> str:
    safe_body = redact_secrets(body or "")
    total_bytes = len(safe_body.encode("utf-8"))
    lines = safe_body.splitlines()
    total_lines = len(lines)
    truncated = False

    shown_text = safe_body
    if total_lines > max_lines:
        shown_text = "\n".join(lines[:max_lines])
        truncated = True
    if len(shown_text) > max_chars:
        shown_text = shown_text[:max_chars]
        truncated = True

    if truncated:
        shown_lines = len(shown_text.splitlines())
        banner = (
            f"\n\n[WARNING: PREVIEW TRUNCATED — showing {shown_lines}/{total_lines} lines, "
            f"{len(shown_text)}/{len(safe_body)} chars ({total_bytes} bytes total). "
            "Review full content before approving.]"
        )
        return f"{header}\n\n{shown_text}{banner}"
    return f"{header}\n\n{shown_text}" if shown_text else header


class GoApprovalBroker:
    """Interactive GO approval broker with TTL/prefix-scoped grants, 1-click revoke, and per-session cancel."""

    def __init__(
        self,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        *,
        session_files_ttl_s: float = 900.0,
    ) -> None:
        self._lock = threading.Lock()
        self._pending: dict[str, dict[str, Any]] = {}
        self._events: dict[str, threading.Event] = {}
        self._decisions: dict[str, dict[str, Any]] = {}
        # session_id -> {"session_all": bool, "session_files_grants": list[dict], "turn_files": set[str]}
        self._scopes: dict[str, dict[str, Any]] = {}
        self._on_event = on_event
        self.session_files_ttl_s = max(0.01, float(session_files_ttl_s))

    def _emit(self, evt: dict[str, Any]) -> None:
        if self._on_event is not None:
            try:
                self._on_event(evt)
            except Exception:
                pass

    def _prune_expired_grants_locked(self, entry: dict[str, Any], now: float) -> list[dict[str, Any]]:
        grants = entry.get("session_files_grants") or []
        active = [g for g in grants if float(g.get("expires_at", 0.0)) > now]
        entry["session_files_grants"] = active
        return active

    @staticmethod
    def _prefix_matches(target: str, prefix: str) -> bool:
        if not prefix:
            return True
        norm_t = _normalize_scope_path(target)
        norm_p = _normalize_scope_path(prefix)
        if not norm_p:
            return True
        return norm_t == norm_p or norm_t.startswith(norm_p + "/")

    def _scope_covers(
        self,
        session_id: str,
        turn_id: str,
        category: str,
        targets: list[str] | None = None,
    ) -> str | None:
        entry = self._scopes.get(session_id)
        if not entry:
            return None
        now = time.monotonic()
        active_grants = self._prune_expired_grants_locked(entry, now)
        if entry.get("session_all"):
            return "session_all"
        if category == "file":
            check_targets = [t for t in (targets or []) if t]
            for grant in active_grants:
                pref = str(grant.get("path_prefix") or "")
                if not pref or (check_targets and all(self._prefix_matches(t, pref) for t in check_targets)):
                    return "session_files"
            if turn_id and turn_id in entry.get("turn_files", set()):
                return "turn_files"
        return None

    def get_active_scopes(self, session_id: str) -> dict[str, Any]:
        with self._lock:
            entry = self._scopes.get(session_id) or {}
            now = time.monotonic()
            active_grants = self._prune_expired_grants_locked(entry, now) if entry else []
            max_exp = max((float(g["expires_at"]) for g in active_grants), default=0.0)
            return {
                "session_all": bool(entry.get("session_all", False)),
                "session_files": bool(active_grants),
                "session_files_ttl_remaining_s": max(0.0, round(max_exp - now, 2)) if active_grants else 0.0,
                "session_files_prefixes": sorted({str(g.get("path_prefix") or "") for g in active_grants if g.get("path_prefix")}),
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

    def decide(
        self,
        go_id: str,
        *,
        approved: bool,
        scope: str = "once",
        reason: str = "",
        ttl_seconds: float | None = None,
        path_prefix: str | None = None,
    ) -> dict[str, Any]:
        if scope not in VALID_GO_SCOPES:
            raise ValueError(f"Invalid GO scope: {scope!r}. Must be one of {VALID_GO_SCOPES}.")
        with self._lock:
            req = self._pending.pop(go_id, None)
            if req is None:
                return {"ok": False, "error": f"Pending GO request {go_id!r} not found"}
            if approved and scope != "once":
                sid = req["session_id"]
                slot = self._scopes.setdefault(
                    sid, {"session_all": False, "session_files_grants": [], "turn_files": set()}
                )
                if scope == "session_all":
                    slot["session_all"] = True
                elif scope == "session_files":
                    ttl = self.session_files_ttl_s if ttl_seconds is None else max(0.01, float(ttl_seconds))
                    norm_prefix = _normalize_scope_path(path_prefix or "")
                    slot["session_files_grants"].append(
                        {"expires_at": time.monotonic() + ttl, "path_prefix": norm_prefix}
                    )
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
        extra_targets: list[str] | None = None,
    ) -> dict[str, Any]:
        """Block until the user approves/denies or timeout expires (fail-closed)."""
        all_targets = [target] + list(extra_targets or [])
        with self._lock:
            matched_scope = self._scope_covers(session_id, turn_id, category, targets=all_targets)
            if matched_scope:
                go_id = f"go-auto-{uuid.uuid4().hex[:10]}"
                return {"approved": True, "go_id": go_id, "scope": matched_scope, "auto": True}

            safe_preview = redact_secrets(preview or "")
            total_bytes = len(safe_preview.encode("utf-8"))
            total_lines = len(safe_preview.splitlines())
            preview_truncated = "[WARNING: PREVIEW TRUNCATED" in safe_preview
            if len(safe_preview) > 6000:
                preview_truncated = True
                safe_preview = (
                    safe_preview[:5750]
                    + f"\n\n[WARNING: PREVIEW TRUNCATED — showing 5750/{len(safe_preview)} chars, "
                    f"{total_lines} lines, {total_bytes} bytes total.]"
                )

            go_id = f"go-{uuid.uuid4().hex[:12]}"
            req = {
                "go_id": go_id,
                "session_id": session_id,
                "turn_id": turn_id,
                "tool": tool,
                "target": target,
                "category": category,
                "preview": safe_preview,
                "preview_truncated": preview_truncated,
                "preview_total_bytes": total_bytes,
                "preview_total_lines": total_lines,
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


def _atomic_create_exclusive(target: Path, data: bytes) -> None:
    """Create a brand-new file atomically using O_CREAT|O_EXCL so concurrent creators cannot be overwritten."""
    target.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    try:
        fd = os.open(str(target), flags, 0o600)
    except FileExistsError as exc:
        raise CasConflictError(f"File created concurrently before write: {target.name!r}") from exc
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
    except Exception:
        try:
            target.unlink(missing_ok=True)
        except Exception:
            pass
        raise


_MAX_SEARCH_PATTERN_LEN = 256
_MAX_SEARCH_FILE_BYTES = 2 * 1024 * 1024
_BACKREF_RE = re.compile(r"(?<!\\)\\[1-9]")
_LARGE_REPEAT_RE = re.compile(r"\{(\d+)(?:,(\d*))?\}")
_OVERLAPPING_WILDCARD_RE = re.compile(r"(?:\.\*|\.\+)")


def _compile_safe_search_regex(pattern: str) -> re.Pattern[str]:
    """Compile a search regex with fail-closed ReDoS guards."""
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("Search pattern must be a non-empty string.")
    if len(pattern) > _MAX_SEARCH_PATTERN_LEN:
        raise ValueError(f"Search pattern too long ({len(pattern)} > {_MAX_SEARCH_PATTERN_LEN} chars).")
    if _BACKREF_RE.search(pattern):
        raise ValueError("Backreferences are disallowed in search_text regexes (ReDoS guard).")
    if len(_OVERLAPPING_WILDCARD_RE.findall(pattern)) >= 3:
        raise ValueError("Excessive overlapping wildcards in search_text regex (ReDoS guard).")
    for m in _LARGE_REPEAT_RE.finditer(pattern):
        lo = int(m.group(1))
        hi = int(m.group(2)) if m.group(2) else lo
        if lo > 50 or hi > 50:
            raise ValueError("Repetition bound exceeds safe limit (50) in search_text regex (ReDoS guard).")

    # Detect nested quantifiers or quantified alternations such as (a+)+, ([a-z]+)*, (a|aa)+
    stack: list[bool] = []
    max_depth = 0
    in_char_class = False
    i = 0
    n = len(pattern)
    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if in_char_class:
            if ch == "]":
                in_char_class = False
            i += 1
            continue
        if ch == "[":
            in_char_class = True
        elif ch == "(":
            stack.append(False)
            if len(stack) > max_depth:
                max_depth = len(stack)
                if max_depth > 4:
                    raise ValueError("Regex group nesting depth exceeds limit (4) (ReDoS guard).")
        elif ch == ")":
            if stack:
                had_risky_inner = stack.pop()
                nxt = pattern[i + 1] if i + 1 < n else ""
                if had_risky_inner and nxt in ("+", "*", "{"):
                    raise ValueError("Nested quantifier or quantified alternation blocked (ReDoS guard).")
                if stack and (had_risky_inner or nxt in ("+", "*", "{")):
                    stack[-1] = True
        elif ch in ("+", "*", "{", "|"):
            if stack:
                stack[-1] = True
        i += 1

    return re.compile(pattern, re.IGNORECASE)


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
        evidence_gate: Any | None = None,
        quarantine: Any | None = None,
        external_killswitch_dir: Path | None = None,
    ) -> None:
        from neon_studio.pack.audit import PedigreeQuarantine
        from neon_studio.pack.evidence import EvidenceGate

        self.workspace_root = Path(workspace_root).resolve()
        self.state_dir = Path(state_dir).resolve() if state_dir is not None else default_state_dir()
        self.backup_dir = self.state_dir / "backups"
        self.ledger = ledger if ledger is not None else P0AuditLedger(state_dir=self.state_dir)
        self.go_broker = go_broker if go_broker is not None else GoApprovalBroker()
        self.role = role.lower()
        self.auto_go_ro = auto_go_ro
        self.go_timeout_s = go_timeout_s
        self.evidence_gate = (
            evidence_gate if evidence_gate is not None else EvidenceGate(self.workspace_root, self.state_dir)
        )
        self.quarantine = (
            quarantine if quarantine is not None else PedigreeQuarantine(self.state_dir)
        )
        self.external_killswitch_dir = external_killswitch_dir
        self._path_locks_guard = threading.Lock()
        self._path_locks: dict[str, threading.Lock] = {}
        self._idempotency_lock = threading.Lock()
        self.idempotency_path = self.state_dir / "idempotency.jsonl"
        self._idempotency_lock_file = self.state_dir / ".idempotency.jsonl.lock"
        self._idempotency: dict[str, tuple[str, dict[str, Any]]] = {}
        self._load_idempotency_store()

    def _load_idempotency_store(self) -> None:
        if not self.idempotency_path.exists():
            return
        try:
            with self.idempotency_path.open("r", encoding="utf-8") as fh:
                for raw in fh:
                    line = raw.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                        cid = str(rec.get("id") or "")
                        psha = str(rec.get("payload_sha256") or "")
                        resp = rec.get("response")
                        if cid and psha and isinstance(resp, dict):
                            self._idempotency[cid] = (psha, resp)
                    except Exception:
                        continue
        except Exception:
            pass

    def _persist_idempotency(self, call_id: str, payload_hash: str, response: dict[str, Any]) -> None:
        safe_resp = scrub_nested_secrets(response)
        entry = {
            "id": call_id,
            "payload_sha256": payload_hash,
            "response": safe_resp,
            "ts_utc": utc_now(),
        }
        with self._idempotency_lock:
            self._idempotency[call_id] = (payload_hash, response)
            self.idempotency_path.parent.mkdir(parents=True, exist_ok=True)
            with acquire_os_file_lock(self._idempotency_lock_file):
                with self.idempotency_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())

    def _get_path_lock(self, resolved: Path) -> threading.Lock:
        key = os.path.normcase(str(resolved))
        with self._path_locks_guard:
            lock = self._path_locks.get(key)
            if lock is None:
                lock = threading.Lock()
                self._path_locks[key] = lock
            return lock

    @contextmanager
    def _acquire_path_locks(self, *paths: Path) -> Iterator[None]:
        keys_and_paths = sorted({os.path.normcase(str(p)): p for p in paths}.items(), key=lambda kv: kv[0])
        with ExitStack() as stack:
            for _, p in keys_and_paths:
                stack.enter_context(self._get_path_lock(p))
            yield

    def _require_executor(self, tool: str) -> None:
        if self.role in ("auditor", "ro", "readonly"):
            raise RolePermissionError(f"Tool {tool!r} is disabled in Read-Only Auditor mode.")

    def _normalize_quarantine_rel(self, rel_path: str) -> str:
        raw = str(rel_path or "").strip()
        if not raw:
            return ""
        try:
            cand = Path(raw)
            if cand.is_absolute():
                raw = str(cand.resolve().relative_to(self.workspace_root))
        except Exception:
            pass
        return raw.replace("\\", "/").lstrip("./")

    def _check_mutation_gates(
        self,
        tool: str,
        rel_path: str | None = None,
        *,
        extra_paths: list[str] | None = None,
    ) -> None:
        self._require_executor(tool)
        check_killswitch(self.state_dir, action="write", external_dir=self.external_killswitch_dir)
        self.ledger.check_not_halted()
        if self.quarantine is not None:
            for candidate in [rel_path, *(extra_paths or [])]:
                norm = self._normalize_quarantine_rel(candidate or "")
                if not norm:
                    continue
                is_q, reason = self.quarantine.is_quarantined(norm)
                if is_q:
                    from neon_studio.policy import PolicyError

                    raise PolicyError(f"Path {norm} is quarantined by PedigreeQuarantine: {reason}")

    def _save_backup(
        self,
        target: Path,
        *,
        action: str,
        existed: bool,
        renamed_to: Path | None = None,
    ) -> dict[str, Any]:
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        backup_id = f"bak-{uuid.uuid4().hex[:12]}"
        bak_path = self.backup_dir / f"{backup_id}.bak"
        meta_path = self.backup_dir / f"{backup_id}.meta.json"
        before_sha = ""
        if existed and target.exists():
            raw = target.read_bytes()
            before_sha = sha256_bytes(raw)
            bak_path.write_bytes(raw)
        meta: dict[str, Any] = {
            "backup_id": backup_id,
            "original_path": str(target),
            "workspace_root": str(self.workspace_root),
            "action": action,
            "existed": existed,
            "before_sha256": before_sha,
            "bak_path": str(bak_path) if existed else "",
            "ts_utc": utc_now(),
        }
        if renamed_to is not None:
            meta["renamed_to"] = str(renamed_to)
        meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return meta

    def rollback_backup(self, backup_id: str, *, session_id: str = "") -> dict[str, Any]:
        """1-click rollback restoring the exact preimage saved in ~/.neon-studio/backups/."""
        self._check_mutation_gates("rollback_backup")
        if not re.fullmatch(r"bak-[a-f0-9]{12}", backup_id):
            raise ValueError(f"Invalid backup_id: {backup_id!r}")
        bak_root = self.backup_dir.resolve()
        meta_path = (self.backup_dir / f"{backup_id}.meta.json").resolve()
        try:
            meta_path.relative_to(bak_root)
        except ValueError as exc:
            raise PathJailError(f"Backup metadata escapes backup_dir: {backup_id!r}") from exc
        if meta_path.is_symlink() or not meta_path.exists():
            raise FileNotFoundError(f"Backup metadata not found for {backup_id!r}")
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        target = resolve_workspace_path(meta["original_path"], self.workspace_root, allow_missing=True)
        renamed_target = (
            resolve_workspace_path(meta["renamed_to"], self.workspace_root, allow_missing=True)
            if meta.get("renamed_to")
            else None
        )

        lock_paths = (target, renamed_target) if renamed_target is not None else (target,)
        with self._acquire_path_locks(*lock_paths):
            before_rb_sha = sha256_file(target) if target.exists() else ""
            if meta.get("existed"):
                raw_bak = str(meta.get("bak_path") or "")
                if not raw_bak:
                    raise FileNotFoundError(f"Backup payload path missing in metadata for {backup_id!r}")
                bak_path = Path(raw_bak).resolve()
                try:
                    bak_path.relative_to(bak_root)
                except ValueError as exc:
                    raise PathJailError(
                        f"Backup payload path escapes backup directory: {raw_bak!r}"
                    ) from exc
                if bak_path.is_symlink() or (hasattr(bak_path, "is_junction") and bak_path.is_junction()):
                    raise PathJailError(f"Symlinked/junctioned backup payload forbidden: {raw_bak!r}")
                if not bak_path.exists():
                    raise FileNotFoundError(f"Backup payload missing for {backup_id!r}")
                raw = bak_path.read_bytes()
                _atomic_write_bytes(target, raw)
                if renamed_target is not None and renamed_target.exists() and renamed_target != target:
                    renamed_target.unlink()
                after_rb_sha = sha256_bytes(raw)
                action_taken = "restored_rename" if renamed_target is not None else "restored"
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
        check_killswitch(self.state_dir, action="read", external_dir=self.external_killswitch_dir)
        resolved = resolve_workspace_path(path, self.workspace_root, allow_missing=False)
        if resolved.is_dir():
            raise PathJailError(f"Cannot read directory as file: {path!r}")
        raw_bytes = resolved.read_bytes()
        digest = sha256_bytes(raw_bytes)
        text = raw_bytes.decode("utf-8", errors="replace")
        # Scan FULL file BEFORE slicing/truncation (fail-closed)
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
        check_killswitch(self.state_dir, action="read", external_dir=self.external_killswitch_dir)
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
        check_killswitch(self.state_dir, action="read", external_dir=self.external_killswitch_dir)
        resolved = resolve_workspace_path(path, self.workspace_root, allow_missing=False)
        regex = _compile_safe_search_regex(pattern)
        hits: list[dict[str, Any]] = []
        files = [resolved] if resolved.is_file() else list(resolved.rglob("*"))
        for f in files:
            if not f.is_file():
                continue
            if any(part in (".git", "__pycache__", "node_modules", ".venv") for part in f.parts):
                continue
            try:
                resolve_workspace_path(f, self.workspace_root, allow_missing=False)
                if f.stat().st_size > _MAX_SEARCH_FILE_BYTES:
                    continue
                raw = f.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            for idx, line in enumerate(raw.splitlines(), start=1):
                if regex.search(line[:4096]):
                    # Redact BEFORE truncating so secrets straddling char 240 are never leaked
                    safe_line = redact_secrets(line)[:240]
                    hits.append(
                        {
                            "path": str(f.relative_to(self.workspace_root)),
                            "line": idx,
                            "text": safe_line,
                        }
                    )
                    if len(hits) >= max(1, int(max_hits)):
                        return {"pattern": pattern, "hits": hits, "truncated": True}
        return {"pattern": pattern, "hits": hits, "truncated": False}

    def file_sha256(self, path: str) -> dict[str, Any]:
        check_killswitch(self.state_dir, action="read", external_dir=self.external_killswitch_dir)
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
        self._check_mutation_gates("create_file", rel_path=path)
        assert_no_secrets(content, context=f"create_file:{path}")
        resolved = resolve_workspace_path(path, self.workspace_root, allow_missing=True)
        if resolved.exists():
            raise CasConflictError(f"File already exists: {path!r}. Use patch_file or write_file with expected_sha256.")

        rel = str(resolved.relative_to(self.workspace_root))
        data = content.encode("utf-8")
        preview = _format_go_preview(
            f"CREATE {rel} ({len(data)} bytes, {len(content.splitlines())} lines)",
            content,
            max_chars=1500,
            max_lines=80,
        )
        go = self.go_broker.request_approval(
            session_id=session_id,
            turn_id=turn_id,
            tool="create_file",
            target=rel,
            category="file",
            preview=preview,
            timeout_s=self.go_timeout_s,
        )

        with self._acquire_path_locks(resolved):
            self._check_mutation_gates("create_file", rel_path=path)
            resolved_after = resolve_workspace_path(path, self.workspace_root, allow_missing=True)
            if resolved_after != resolved:
                raise PathJailError(f"Path target changed while awaiting GO approval: {path!r}")
            if resolved_after.exists():
                raise CasConflictError(f"File {path!r} was created concurrently while awaiting GO approval.")
            bak = self._save_backup(resolved_after, action="create_file", existed=False)
            _atomic_create_exclusive(resolved_after, data)
            after_sha = sha256_bytes(data)

        self.ledger.append_event(
            event_type="mutation",
            action="create_file",
            target=rel,
            session_id=session_id,
            before_sha256="",
            after_sha256=after_sha,
            rollback=bak["backup_id"],
            go_id=go["go_id"],
            status="ok",
        )
        return {
            "path": rel,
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
        self._check_mutation_gates("patch_file", rel_path=path)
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
        rel = str(resolved.relative_to(self.workspace_root))
        diff = "".join(
            difflib.unified_diff(
                current_text.splitlines(keepends=True),
                updated_text.splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
        )
        preview = _format_go_preview(f"PATCH {rel}", diff)

        go = self.go_broker.request_approval(
            session_id=session_id,
            turn_id=turn_id,
            tool="patch_file",
            target=rel,
            category="file",
            preview=preview,
            timeout_s=self.go_timeout_s,
        )
        with self._acquire_path_locks(resolved):
            self._check_mutation_gates("patch_file", rel_path=path)
            resolved_after = resolve_workspace_path(path, self.workspace_root, allow_missing=False)
            if resolved_after != resolved:
                raise PathJailError(f"Path target changed while awaiting GO approval: {path!r}")
            if sha256_file(resolved_after) != actual_sha:
                raise CasConflictError(f"File {path!r} changed on disk while awaiting GO approval.")
            bak = self._save_backup(resolved_after, action="patch_file", existed=True)
            new_bytes = updated_text.encode("utf-8")
            _atomic_write_bytes(resolved_after, new_bytes)
            after_sha = sha256_bytes(new_bytes)

        self.ledger.append_event(
            event_type="mutation",
            action="patch_file",
            target=rel,
            session_id=session_id,
            before_sha256=actual_sha,
            after_sha256=after_sha,
            rollback=bak["backup_id"],
            go_id=go["go_id"],
            status="ok",
        )
        return {
            "path": rel,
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
        self._check_mutation_gates("write_file", rel_path=path)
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

        rel = str(resolved.relative_to(self.workspace_root))
        diff = "".join(
            difflib.unified_diff(
                current_text.splitlines(keepends=True),
                content.splitlines(keepends=True),
                fromfile=f"a/{rel}",
                tofile=f"b/{rel}",
            )
        )
        preview = _format_go_preview(
            f"WRITE {rel} ({len(content.encode('utf-8'))} bytes, {len(content.splitlines())} lines)",
            diff or content,
        )
        go = self.go_broker.request_approval(
            session_id=session_id,
            turn_id=turn_id,
            tool="write_file",
            target=rel,
            category="file",
            preview=preview,
            timeout_s=self.go_timeout_s,
        )
        data = content.encode("utf-8")
        with self._acquire_path_locks(resolved):
            self._check_mutation_gates("write_file", rel_path=path)
            resolved_after = resolve_workspace_path(path, self.workspace_root, allow_missing=not existed)
            if resolved_after != resolved:
                raise PathJailError(f"Path target changed while awaiting GO approval: {path!r}")
            if existed:
                if not resolved_after.exists() or sha256_file(resolved_after) != before_sha:
                    raise CasConflictError(f"File {path!r} changed on disk while awaiting GO approval.")
                bak = self._save_backup(resolved_after, action="write_file", existed=True)
                _atomic_write_bytes(resolved_after, data)
            else:
                if resolved_after.exists():
                    raise CasConflictError(f"File {path!r} was created concurrently while awaiting GO approval.")
                bak = self._save_backup(resolved_after, action="write_file", existed=False)
                _atomic_create_exclusive(resolved_after, data)
            after_sha = sha256_bytes(data)

        self.ledger.append_event(
            event_type="mutation",
            action="write_file",
            target=rel,
            session_id=session_id,
            before_sha256=before_sha,
            after_sha256=after_sha,
            rollback=bak["backup_id"],
            go_id=go["go_id"],
            status="ok",
        )
        return {
            "path": rel,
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
        self._check_mutation_gates("delete_file", rel_path=path)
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
        with self._acquire_path_locks(resolved):
            self._check_mutation_gates("delete_file", rel_path=path)
            resolved_after = resolve_workspace_path(path, self.workspace_root, allow_missing=False)
            if resolved_after != resolved or resolved_after.is_dir():
                raise PathJailError(f"Path target changed while awaiting GO approval: {path!r}")
            if sha256_file(resolved_after) != actual_sha:
                raise CasConflictError(f"File {path!r} changed on disk while awaiting GO approval.")
            bak = self._save_backup(resolved_after, action="delete_file", existed=True)
            resolved_after.unlink()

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

    def rename_file(
        self,
        src_path: str,
        dst_path: str,
        expected_sha256: str,
        *,
        session_id: str = "",
        turn_id: str = "",
    ) -> dict[str, Any]:
        """First-class workspace file rename with path jail, CAS, GO approval, .bak backup, and P0 ledger."""
        self._check_mutation_gates("rename_file", rel_path=src_path, extra_paths=[dst_path])
        src = resolve_workspace_path(src_path, self.workspace_root, allow_missing=False)
        dst = resolve_workspace_path(dst_path, self.workspace_root, allow_missing=True)
        if src.is_dir():
            raise PathJailError(f"Refusing to rename directory via rename_file: {src_path!r}")
        if src == dst:
            raise ValueError("Source and destination paths must differ.")
        if dst.exists():
            raise CasConflictError(f"Destination already exists: {dst_path!r}")
        actual_sha = sha256_file(src)
        if actual_sha != (expected_sha256 or "").strip().lower():
            raise CasConflictError(
                f"CAS mismatch on rename_file {src_path!r}: expected {expected_sha256!r}, actual {actual_sha!r}."
            )
        src_rel = str(src.relative_to(self.workspace_root))
        dst_rel = str(dst.relative_to(self.workspace_root))
        go = self.go_broker.request_approval(
            session_id=session_id,
            turn_id=turn_id,
            tool="rename_file",
            target=src_rel,
            extra_targets=[dst_rel],
            category="file",
            preview=f"RENAME {src_rel} -> {dst_rel}\nSHA-256: {actual_sha}\n(Automatic .bak backup saved for 1-click rollback.)",
            timeout_s=self.go_timeout_s,
        )
        with self._acquire_path_locks(src, dst):
            self._check_mutation_gates("rename_file", rel_path=src_path, extra_paths=[dst_path])
            src_after = resolve_workspace_path(src_path, self.workspace_root, allow_missing=False)
            dst_after = resolve_workspace_path(dst_path, self.workspace_root, allow_missing=True)
            if src_after != src or dst_after != dst or src_after.is_dir():
                raise PathJailError(f"Path targets changed while awaiting GO approval: {src_path!r} -> {dst_path!r}")
            if dst_after.exists():
                raise CasConflictError(f"Destination {dst_path!r} was created while awaiting GO approval.")
            if sha256_file(src_after) != actual_sha:
                raise CasConflictError(f"Source file {src_path!r} changed on disk while awaiting GO approval.")
            bak = self._save_backup(src_after, action="rename_file", existed=True, renamed_to=dst_after)
            dst_after.parent.mkdir(parents=True, exist_ok=True)
            os.rename(src_after, dst_after)

        self.ledger.append_event(
            event_type="mutation",
            action="rename_file",
            target=f"{src_rel} -> {dst_rel}",
            session_id=session_id,
            before_sha256=actual_sha,
            after_sha256=actual_sha,
            rollback=bak["backup_id"],
            go_id=go["go_id"],
            status="ok",
        )
        return {
            "src_path": src_rel,
            "dst_path": dst_rel,
            "sha256": actual_sha,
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
        check_killswitch(self.state_dir, action="read", external_dir=self.external_killswitch_dir)
        classification = classify_shell_command(command)
        if classification == "denied":
            raise CommandPolicyError(f"Shell command denied by security policy: {redact_secrets(command)!r}")
        if classification == "mutating":
            self._check_mutation_gates("run_shell(mutating)")

        go_id = ""
        if classification == "mutating" or not self.auto_go_ro:
            preview = _format_go_preview(f"SHELL ({classification}):", command)
            go = self.go_broker.request_approval(
                session_id=session_id,
                turn_id=turn_id,
                tool="run_shell",
                target=command[:120],
                category="shell",
                preview=preview,
                timeout_s=self.go_timeout_s,
            )
            go_id = go["go_id"]
            check_killswitch(
                self.state_dir,
                action="write" if classification == "mutating" else "read",
                external_dir=self.external_killswitch_dir,
            )
            if classification == "mutating":
                self.ledger.check_not_halted()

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
            "stdout": truncate_text_or_json(clean_out, max_chars=8000),
            "stderr": truncate_text_or_json(clean_err, max_chars=4000),
            "go_id": go_id,
        }

    @staticmethod
    def _is_safe_evidence_argv(argv: list[str]) -> bool:
        """Allowlist safe read-only / test / lint / typecheck argv commands (zero shell metacharacters)."""
        if not argv:
            return False
        forbidden_chars = set(";|&><`$\n\r\x00")
        for tok in argv:
            if not isinstance(tok, str) or not tok or any(ch in forbidden_chars for ch in tok):
                return False
            if ".." in tok.replace("\\", "/").split("/"):
                return False
        prog = Path(argv[0]).name.lower()
        if prog.endswith(".exe"):
            prog = prog[:-4]
        if prog in ("pytest", "ruff", "mypy", "flake8", "pyright", "vitest", "jest", "eslint", "tsc"):
            return True
        if prog in ("python", "python3", "py") or prog.startswith("python3."):
            if len(argv) >= 3 and argv[1] == "-m" and argv[2].lower() in {
                "pytest",
                "unittest",
                "ruff",
                "mypy",
                "flake8",
                "py_compile",
                "compileall",
            }:
                return True
            if len(argv) == 2 and argv[1] in ("--version", "-V"):
                return True
            return False
        if prog in ("npm", "pnpm", "yarn") and len(argv) >= 2 and argv[1].lower() in {"test", "run"}:
            return True
        if prog == "cargo" and len(argv) >= 2 and argv[1].lower() in {"test", "check", "clippy"}:
            return True
        if prog == "go" and len(argv) >= 2 and argv[1].lower() in {"test", "vet"}:
            return True
        return False

    def run_evidence(
        self,
        command: str | list[str],
        *,
        paths: list[str] | None = None,
        force: bool = False,
        timeout_s: int = 120,
        session_id: str = "",
        turn_id: str = "",
    ) -> dict[str, Any]:
        """Run a validated RO/test verification command through EvidenceGate with cached-PASS reuse."""
        import shlex as _shlex
        from neon_studio.pack.audit import redact_failtail

        check_killswitch(self.state_dir, action="read", external_dir=self.external_killswitch_dir)

        if isinstance(command, list):
            if not command or not all(isinstance(tok, str) and tok.strip() for tok in command):
                raise CommandPolicyError("Evidence command list must be a non-empty list of strings.")
            argv = [str(tok) for tok in command]
            cmd_str = _shlex.join(argv)
        elif isinstance(command, str):
            cmd_str = command.strip()
            if not cmd_str:
                raise CommandPolicyError("Evidence command must not be empty.")
            try:
                argv = _shlex.split(cmd_str, posix=(os.name != "nt"))
            except ValueError as exc:
                raise CommandPolicyError(f"Malformed evidence command: {exc}") from exc
        else:
            raise CommandPolicyError(f"Unsupported command type: {type(command).__name__}")

        classification = classify_shell_command(cmd_str)
        if classification == "denied":
            raise CommandPolicyError(f"Evidence command denied by security policy: {redact_secrets(cmd_str)!r}")
        if classification != "ro" and not self._is_safe_evidence_argv(argv):
            raise CommandPolicyError(
                f"Evidence command must be read-only or an allowlisted test/lint runner: {redact_secrets(cmd_str)!r}"
            )

        safe_paths: list[str] | None = None
        if paths is not None:
            safe_paths = []
            for p in paths:
                resolved = resolve_workspace_path(str(p), self.workspace_root, allow_missing=True)
                safe_paths.append(str(resolved.relative_to(self.workspace_root)).replace("\\", "/"))

        rec = self.evidence_gate.run_evidence(
            argv,
            paths=safe_paths,
            force=bool(force),
            timeout_s=max(1.0, min(float(timeout_s), 300.0)),
        )
        out = dict(rec)
        if out.get("failtail"):
            out["failtail"] = redact_failtail(str(out["failtail"]))
        return out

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

        ks_action = (
            "read"
            if tool in ("read_file", "list_dir", "search_text", "file_sha256", "run_evidence", "run_shell")
            else "write"
        )
        try:
            check_killswitch(self.state_dir, action=ks_action, external_dir=self.external_killswitch_dir)
        except Exception as exc:
            return {
                "id": call_id,
                "ok": False,
                "role": self.role,
                "tool": tool,
                "error": redact_secrets(str(exc)),
            }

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
            elif tool == "rename_file":
                norm_args = dict(args)
                if "src_path" not in norm_args:
                    for alias in ("old_path", "path", "src"):
                        if alias in norm_args:
                            norm_args["src_path"] = norm_args.pop(alias)
                            break
                if "dst_path" not in norm_args:
                    for alias in ("new_path", "dst", "dest_path"):
                        if alias in norm_args:
                            norm_args["dst_path"] = norm_args.pop(alias)
                            break
                res = self.rename_file(session_id=session_id, turn_id=turn_id, **norm_args)
            elif tool == "run_shell":
                res = self.run_shell(session_id=session_id, turn_id=turn_id, **args)
            elif tool == "run_evidence":
                res = self.run_evidence(session_id=session_id, turn_id=turn_id, **args)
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

        self._persist_idempotency(call_id, p_sha, out)
        return out
