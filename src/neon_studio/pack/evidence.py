"""evidence.py — Deterministic workspace-fingerprinted Evidence Gate with digest-bound PASS caching.

Pure Python 3.10+ stdlib only. Avoids re-running unchanged passing test suites while
recording secret-redacted failtails and SHA-256 digests in an append-only JSONL ledger.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import shlex
import subprocess
import sys
import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

from neon_studio.ledger import acquire_os_file_lock
from neon_studio.policy import (
    default_state_dir,
    hidden_subprocess_kwargs,
    redact_secrets,
    strip_ansi_and_c0,
    utc_now,
)
from neon_studio.protocol import truncate_text_or_json

SCHEMA_VERSION = "neon-evidence/v1"

DEFAULT_IGNORE_DIRS = frozenset(
    {
        ".git",
        "__pycache__",
        ".venv",
        "venv",
        "node_modules",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".tox",
        "dist",
        "build",
    }
)

DEFAULT_MAX_FILES = 5000
DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024

EvidenceRunner = Callable[[list[str], Path, float], Any]


def _redact_tail(text: str, *, max_lines: int = 40, max_chars: int = 4000) -> str:
    cleaned = redact_secrets(strip_ansi_and_c0(text or ""))
    if not cleaned:
        return ""
    stripped = cleaned.strip()
    if stripped and stripped[0] in ("{", "["):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, (dict, list)):
                return truncate_text_or_json(stripped, max_chars=max_chars)
        except Exception:
            pass
    lines = cleaned.splitlines()
    if len(lines) > max_lines:
        lines = lines[-max_lines:]
    tail = "\n".join(lines)
    if len(tail) > max_chars:
        tail = tail[-max_chars:]
    return tail


def parse_test_counts(output: str) -> dict[str, int | None]:
    """Parse test counts from pytest, unittest, vitest, and go test output."""
    text = strip_ansi_and_c0(output or "")
    passed: int | None = None
    failed: int | None = None
    skipped: int | None = None
    total: int | None = None

    # pytest / vitest style: "12 passed", "2 failed", "1 skipped"
    m_passed = re.search(r"\b(\d+)\s+passed\b", text, re.IGNORECASE)
    if m_passed:
        passed = int(m_passed.group(1))
    m_failed = re.search(r"\b(\d+)\s+failed\b", text, re.IGNORECASE)
    if m_failed:
        failed = int(m_failed.group(1))
    m_skipped = re.search(r"\b(\d+)\s+skipped\b", text, re.IGNORECASE)
    if m_skipped:
        skipped = int(m_skipped.group(1))

    # unittest style: "Ran 15 tests in 0.04s"
    m_ran = re.search(r"\bRan\s+(\d+)\s+tests?\b", text, re.IGNORECASE)
    if m_ran:
        total = int(m_ran.group(1))
        if passed is None and failed is None:
            if re.search(r"\bOK\b", text):
                passed = total
                failed = 0
            else:
                m_ufail = re.search(r"failures=(\d+)", text, re.IGNORECASE)
                m_uerr = re.search(r"errors=(\d+)", text, re.IGNORECASE)
                f_cnt = int(m_ufail.group(1)) if m_ufail else 0
                e_cnt = int(m_uerr.group(1)) if m_uerr else 0
                if f_cnt or e_cnt:
                    failed = f_cnt + e_cnt
                    passed = max(0, total - failed)

    # go test style: "--- PASS: TestFoo" / "--- FAIL: TestBar"
    if passed is None and failed is None:
        go_pass = len(re.findall(r"---\s+PASS:", text))
        go_fail = len(re.findall(r"---\s+FAIL:", text))
        if go_pass or go_fail:
            passed = go_pass
            failed = go_fail

    if total is None and (passed is not None or failed is not None or skipped is not None):
        total = (passed or 0) + (failed or 0) + (skipped or 0)

    return {
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "total": total,
    }


def _normalize_command(command: list[str] | str) -> tuple[list[str], str, str]:
    if isinstance(command, str):
        raw = command.strip()
        if not raw:
            raise ValueError("Evidence command must be non-empty.")
        argv = shlex.split(raw, posix=(os.name != "nt"))
    elif isinstance(command, (list, tuple)):
        argv = [str(part) for part in command if str(part)]
    else:
        raise TypeError("command must be a list[str] or str.")

    if not argv:
        raise ValueError("Evidence command must be non-empty.")
    command_key = json.dumps(argv, ensure_ascii=False, separators=(",", ":"))
    command_display = " ".join(argv)
    return argv, command_key, command_display


def _iter_workspace_files(
    root: Path,
    paths: list[str] | None,
    *,
    ignore_dirs: frozenset[str],
    max_files: int,
) -> tuple[list[tuple[str, Path | None]], bool]:
    collected: dict[str, Path | None] = {}
    truncated = False

    def _walk_dir(base_dir: Path) -> None:
        nonlocal truncated
        for cur_root, dirs, files in os.walk(base_dir):
            dirs[:] = sorted(d for d in dirs if d not in ignore_dirs)
            for fname in sorted(files):
                if len(collected) >= max_files:
                    truncated = True
                    return
                fpath = Path(cur_root) / fname
                try:
                    rel = fpath.resolve().relative_to(root).as_posix()
                except ValueError:
                    rel = fpath.as_posix()
                collected[rel] = fpath

    if paths:
        for raw_p in paths:
            p = Path(raw_p)
            target = p.resolve() if p.is_absolute() else (root / p).resolve()
            try:
                rel_key = target.relative_to(root).as_posix()
            except ValueError:
                rel_key = str(raw_p).replace("\\", "/")
            if not target.exists():
                collected[rel_key] = None
            elif target.is_dir():
                _walk_dir(target)
                if truncated:
                    break
            elif target.is_file():
                if len(collected) >= max_files:
                    truncated = True
                    break
                collected[rel_key] = target
    else:
        if root.is_dir():
            _walk_dir(root)

    return sorted(collected.items(), key=lambda kv: kv[0]), truncated


def _hash_file_bounded(path: Path, max_bytes: int) -> str:
    h = hashlib.sha256()
    remaining = max_bytes
    with path.open("rb") as fh:
        while remaining > 0:
            chunk = fh.read(min(65536, remaining))
            if not chunk:
                break
            h.update(chunk)
            remaining -= len(chunk)
    return h.hexdigest()


class EvidenceGate:
    """Digest-bound evidence runner & PASS cache backed by an atomic JSONL ledger."""

    def __init__(
        self,
        workspace_root: Path | str,
        state_dir: Path | str | None = None,
        *,
        ignore_dirs: frozenset[str] = DEFAULT_IGNORE_DIRS,
        max_files: int = DEFAULT_MAX_FILES,
    ) -> None:
        self.workspace_root = Path(workspace_root).expanduser().resolve()
        self.state_dir = (
            Path(state_dir).expanduser().resolve()
            if state_dir is not None
            else default_state_dir()
        )
        self.ledger_path = self.state_dir / "evidence_ledger.jsonl"
        self._lock_path = self.state_dir / ".evidence_ledger.lock"
        self.ignore_dirs = ignore_dirs
        self.max_files = max(1, int(max_files))

    def env_fingerprint(self) -> str:
        """Return a deterministic SHA-256 fingerprint of the execution runtime environment."""
        payload = {
            "python": platform.python_version(),
            "platform": sys.platform,
            "machine": platform.machine(),
            "executable_name": Path(sys.executable).name.lower(),
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def workspace_fingerprint(self, paths: list[str] | None = None) -> str:
        """Compute deterministic SHA-256 over tracked/specified workspace files."""
        entries, truncated = _iter_workspace_files(
            self.workspace_root,
            paths,
            ignore_dirs=self.ignore_dirs,
            max_files=self.max_files,
        )
        hasher = hashlib.sha256()
        hasher.update(f"truncated={int(truncated)}\n".encode("utf-8"))
        for rel, fpath in entries:
            if fpath is None:
                hasher.update(f"MISSING:{rel}\n".encode("utf-8"))
                continue
            try:
                st = fpath.stat()
                digest = _hash_file_bounded(fpath, DEFAULT_MAX_FILE_BYTES)
                hasher.update(f"FILE:{rel}:{st.st_size}:{digest}\n".encode("utf-8"))
            except OSError as exc:
                hasher.update(f"ERROR:{rel}:{type(exc).__name__}\n".encode("utf-8"))
        return hasher.hexdigest()

    def _load_records(self) -> list[dict[str, Any]]:
        if not self.ledger_path.exists():
            return []
        records: list[dict[str, Any]] = []
        try:
            text = self.ledger_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                records.append(row)
        return records

    def _append_record(self, record: dict[str, Any]) -> None:
        self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
        with acquire_os_file_lock(self._lock_path):
            with self.ledger_path.open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
                os.fsync(fh.fileno())

    def find_cached_pass(
        self,
        command: list[str] | str,
        *,
        paths: list[str] | None = None,
        max_age_s: float = 3600.0,
    ) -> dict[str, Any] | None:
        """Return latest matching PASS record if command + workspace + env fingerprints match within max_age_s."""
        _, cmd_key, _ = _normalize_command(command)
        ws_fp = self.workspace_fingerprint(paths=paths)
        env_fp = self.env_fingerprint()
        now = time.time()
        limit_age = max(0.0, float(max_age_s))

        for record in reversed(self._load_records()):
            if record.get("cached") is True:
                continue
            if record.get("passed") is not True:
                continue
            if record.get("command_key") != cmd_key:
                continue
            if record.get("workspace_fingerprint") != ws_fp:
                continue
            if record.get("env_fingerprint") != env_fp:
                continue
            ts_epoch = record.get("completed_epoch")
            if not isinstance(ts_epoch, (int, float)):
                continue
            if (now - float(ts_epoch)) > limit_age:
                continue
            return record
        return None

    def run_evidence(
        self,
        command: list[str] | str,
        *,
        paths: list[str] | None = None,
        force: bool = False,
        timeout_s: float = 120.0,
        max_age_s: float = 3600.0,
        runner: EvidenceRunner | None = None,
    ) -> dict[str, Any]:
        """Run verification command or reuse a digest-bound cached PASS without re-executing."""
        argv, cmd_key, cmd_display = _normalize_command(command)
        ws_fp = self.workspace_fingerprint(paths=paths)
        env_fp = self.env_fingerprint()

        if not force:
            cached = self.find_cached_pass(argv, paths=paths, max_age_s=max_age_s)
            if cached is not None:
                hit_record = {
                    "schema_version": SCHEMA_VERSION,
                    "record_id": uuid.uuid4().hex,
                    "ts_utc": utc_now(),
                    "completed_epoch": time.time(),
                    "command": cmd_display,
                    "command_key": cmd_key,
                    "workspace_fingerprint": ws_fp,
                    "env_fingerprint": env_fp,
                    "cached": True,
                    "saved_run": True,
                    "passed": True,
                    "exit_code": 0,
                    "duration_s": 0.0,
                    "cached_record_id": cached.get("record_id"),
                    "test_counts": cached.get("test_counts") or {},
                    "output_digest": cached.get("output_digest") or "",
                    "failtail": "",
                }
                self._append_record(hit_record)
                return hit_record

        t0 = time.monotonic()
        timed_out = False
        exit_code = 1
        stdout = ""
        stderr = ""

        if runner is not None:
            res = runner(argv, self.workspace_root, float(timeout_s))
            if isinstance(res, dict):
                exit_code = int(res.get("exit_code", res.get("returncode", 1)))
                stdout = str(res.get("stdout") or "")
                stderr = str(res.get("stderr") or "")
                timed_out = bool(res.get("timed_out", False))
            elif isinstance(res, tuple) and len(res) >= 3:
                exit_code = int(res[0])
                stdout = str(res[1] or "")
                stderr = str(res[2] or "")
            else:
                exit_code = int(getattr(res, "returncode", 1))
                stdout = str(getattr(res, "stdout", "") or "")
                stderr = str(getattr(res, "stderr", "") or "")
        else:
            try:
                proc = subprocess.run(
                    argv,
                    cwd=str(self.workspace_root),
                    capture_output=True,
                    text=True,
                    timeout=max(1.0, float(timeout_s)),
                    shell=False,
                    **hidden_subprocess_kwargs(),
                )
                exit_code = int(proc.returncode)
                stdout = proc.stdout or ""
                stderr = proc.stderr or ""
            except subprocess.TimeoutExpired as exc:
                timed_out = True
                exit_code = 124
                stdout = (exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else str(exc.stdout or ""))
                stderr = (exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else str(exc.stderr or ""))
                stderr = f"{stderr}\nCommand timed out after {timeout_s}s.".strip()

        duration_s = round(max(0.0, time.monotonic() - t0), 4)
        combined = f"{stdout}\n{stderr}".strip()
        redacted_combined = redact_secrets(strip_ansi_and_c0(combined))
        output_digest = hashlib.sha256(redacted_combined.encode("utf-8")).hexdigest()
        failtail = "" if exit_code == 0 else _redact_tail(combined)
        counts = parse_test_counts(combined)

        record = {
            "schema_version": SCHEMA_VERSION,
            "record_id": uuid.uuid4().hex,
            "ts_utc": utc_now(),
            "completed_epoch": time.time(),
            "command": cmd_display,
            "command_key": cmd_key,
            "workspace_fingerprint": ws_fp,
            "env_fingerprint": env_fp,
            "cached": False,
            "saved_run": False,
            "passed": exit_code == 0 and not timed_out,
            "timed_out": timed_out,
            "exit_code": exit_code,
            "duration_s": duration_s,
            "test_counts": counts,
            "output_digest": output_digest,
            "failtail": failtail,
        }
        self._append_record(record)
        return record

    def status(self, limit: int = 20) -> dict[str, Any]:
        """Summarize ledger entries, cache hits saved, and recent records."""
        records = self._load_records()
        cache_hits = sum(1 for r in records if r.get("cached") is True or r.get("saved_run") is True)
        executed = [r for r in records if r.get("cached") is not True]
        passed = sum(1 for r in executed if r.get("passed") is True)
        failed = len(executed) - passed
        cap = max(0, int(limit))
        recent = records[-cap:] if cap else []
        return {
            "total_entries": len(records),
            "executed_runs": len(executed),
            "passed_runs": passed,
            "failed_runs": failed,
            "cache_hits_saved": cache_hits,
            "ledger_path": str(self.ledger_path),
            "recent": recent,
        }

    def clear(self) -> dict[str, Any]:
        """Clear all stored evidence records atomically under an OS file lock."""
        with acquire_os_file_lock(self._lock_path):
            removed = len(self._load_records())
            if self.ledger_path.exists():
                self.ledger_path.unlink()
        return {
            "cleared": True,
            "removed_entries": removed,
            "ledger_path": str(self.ledger_path),
        }


__all__ = [
    "EvidenceGate",
    "parse_test_counts",
    "DEFAULT_IGNORE_DIRS",
]
