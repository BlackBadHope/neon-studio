"""ledger.py — Standalone tamper-evident SHA-256 hash-chained local P0 audit log + opt-in Cloud Witness."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import json
import os
import sys
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Iterator

from neon_studio import __version__
from neon_studio.policy import P0HaltError, default_state_dir, redact_secrets, utc_now

GENESIS_HASH = "0" * 64
DEFAULT_CLOUD_WITNESS_URL = "https://integrityharness.dev/api/v1/witness/notarize"
DEFAULT_CLOUD_WITNESS_V2_URL = "https://integrityharness.dev/api/v2/witness/notarize"


def _canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def compute_entry_hash(entry_without_hash: dict[str, Any]) -> str:
    raw = _canonical_json(entry_without_hash).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def scrub_nested_secrets(val: Any) -> Any:
    """Recursively scrub secrets from nested dicts, lists, tuples, and strings."""
    if isinstance(val, str):
        return redact_secrets(val)
    if isinstance(val, dict):
        return {str(k): scrub_nested_secrets(v) for k, v in val.items()}
    if isinstance(val, list):
        return [scrub_nested_secrets(item) for item in val]
    if isinstance(val, tuple):
        return [scrub_nested_secrets(item) for item in val]
    return val


def _validate_https_url(url: str) -> str:
    cleaned = (url or "").strip()
    if not cleaned:
        return ""
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme.lower() != "https" or not parsed.netloc:
        raise ValueError(f"INTEGRITY_CLOUD_URL must use https:// with a valid host (got {cleaned!r}).")
    return cleaned


@contextmanager
def acquire_os_file_lock(lock_path: Path, *, timeout_s: float = 15.0) -> Iterator[None]:
    """Acquire an exclusive cross-process OS file lock (msvcrt on Windows, fcntl on POSIX)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = lock_path.open("a+b")
    locked = False
    try:
        if sys.platform == "win32":
            import msvcrt

            deadline = time.monotonic() + max(0.5, timeout_s)
            while True:
                try:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    locked = True
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError(f"Timed out acquiring file lock {lock_path}")
                    time.sleep(0.005)
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            locked = True
        yield
    finally:
        if locked:
            try:
                if sys.platform == "win32":
                    import msvcrt

                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        fh.close()


class P0AuditLedger:
    """Append-only SHA-256 hash-chained JSONL audit log stored locally (~/.neon-studio/p0_ledger.jsonl).

    Zero network calls by default. Optional Cloud Witness notarization activates ONLY if the user
    explicitly configures both HTTPS INTEGRITY_CLOUD_URL and INTEGRITY_API_KEY.
    """

    def __init__(
        self,
        ledger_path: Path | str | None = None,
        *,
        state_dir: Path | str | None = None,
        cloud_url: str | None = None,
        api_key: str | None = None,
        witness_api_version: str | None = None,
    ) -> None:
        base = Path(state_dir) if state_dir is not None else default_state_dir()
        self.state_dir = base
        self.path = Path(ledger_path) if ledger_path is not None else (base / "p0_ledger.jsonl")
        self.halt_lock_path = self.path.parent / "p0_halt.lock"
        self._lock_file_path = self.path.parent / f".{self.path.name}.lock"
        self._lock = threading.Lock()
        self._verify_cache_key: tuple[int, int] | None = None
        self._verify_cache_val: dict[str, Any] | None = None

        raw_cloud_url = (
            cloud_url if cloud_url is not None else os.environ.get("INTEGRITY_CLOUD_URL", "").strip()
        )
        self.cloud_url = _validate_https_url(raw_cloud_url)
        self.api_key = (
            api_key if api_key is not None else os.environ.get("INTEGRITY_API_KEY", "").strip()
        )
        self.witness_api_version = self._resolve_witness_api_version(witness_api_version, self.cloud_url)

    @staticmethod
    def _resolve_witness_api_version(explicit: str | None, cloud_url: str) -> str:
        if explicit is not None and str(explicit).strip():
            norm = str(explicit).strip().lower()
            if norm in ("v1", "1"):
                return "v1"
            if norm in ("v2", "2"):
                return "v2"
            raise ValueError(f"Unsupported witness_api_version {explicit!r}; expected 'v1' or 'v2'.")
        if cloud_url:
            path = urllib.parse.urlparse(cloud_url).path.lower()
            if "/api/v2/" in path or path.endswith("/api/v2"):
                return "v2"
        return "v1"

    @property
    def cloud_witness_enabled(self) -> bool:
        return bool(self.cloud_url and self.api_key)

    def is_halted(self) -> bool:
        return self.halt_lock_path.exists()

    def get_halt_info(self) -> dict[str, Any] | None:
        if not self.halt_lock_path.exists():
            return None
        try:
            data = json.loads(self.halt_lock_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
        return {"ts_utc": "", "reason": "p0_halt.lock present (unparseable)", "errors": []}

    def write_halt_lock(self, reason: str, *, errors: list[str] | None = None) -> Path:
        self.halt_lock_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"ts_utc": utc_now(), "reason": str(reason), "errors": list(errors or [])}
        tmp = self.halt_lock_path.parent / f".p0_halt_{os.getpid()}_{threading.get_ident()}.tmp"
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp, self.halt_lock_path)
        return self.halt_lock_path

    def check_not_halted(self) -> None:
        if self.halt_lock_path.exists():
            info = self.get_halt_info() or {}
            reason = info.get("reason") or (
                "; ".join(info.get("errors", [])[:2]) if info.get("errors") else "P0 integrity halt active"
            )
            raise P0HaltError(f"P0 halt lock active ({self.halt_lock_path}): {reason}")

    def _read_tail_state(self) -> tuple[int, str]:
        """O(1) reverse EOF seek to read only the last non-empty JSONL record."""
        if not self.path.exists():
            return 0, GENESIS_HASH
        with self.path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            if size == 0:
                return 0, GENESIS_HASH
            chunk_size = 8192
            pos = size
            buf = b""
            while pos > 0:
                read_len = min(chunk_size, pos)
                pos -= read_len
                fh.seek(pos)
                buf = fh.read(read_len) + buf
                stripped = buf.rstrip(b" \t\r\n")
                if not stripped:
                    buf = b""
                    continue
                nl_idx = stripped.rfind(b"\n")
                if nl_idx != -1:
                    last_line = stripped[nl_idx + 1 :].strip()
                    rec = json.loads(last_line.decode("utf-8"))
                    return int(rec["seq"]), str(rec["entry_hash"])
            stripped = buf.strip()
            if not stripped:
                return 0, GENESIS_HASH
            rec = json.loads(stripped.decode("utf-8"))
            return int(rec["seq"]), str(rec["entry_hash"])

    def append_event(
        self,
        *,
        event_type: str,
        action: str,
        target: str = "",
        actor: str = "neon-studio",
        session_id: str = "",
        before_sha256: str = "",
        after_sha256: str = "",
        rollback: str = "",
        go_id: str = "",
        status: str = "ok",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append a single tamper-evident record to the local P0 ledger under thread + OS file locks."""
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with acquire_os_file_lock(self._lock_file_path):
                pre_stat_key: tuple[int, int] | None = None
                if self.path.exists():
                    st_pre = self.path.stat()
                    pre_stat_key = (st_pre.st_size, st_pre.st_mtime_ns)

                prev_seq, prev_hash = self._read_tail_state()

                safe_details: dict[str, Any] = scrub_nested_secrets(details) if details else {}

                payload: dict[str, Any] = {
                    "seq": prev_seq + 1,
                    "ts_utc": utc_now(),
                    "event_type": str(event_type),
                    "actor": str(actor),
                    "session_id": str(session_id),
                    "action": str(action),
                    "target": redact_secrets(str(target)),
                    "before_sha256": str(before_sha256),
                    "after_sha256": str(after_sha256),
                    "rollback": redact_secrets(str(rollback)),
                    "go_id": str(go_id),
                    "status": str(status),
                    "details": safe_details,
                    "prev_hash": prev_hash,
                }
                entry_hash = compute_entry_hash(payload)
                record = dict(payload)
                record["entry_hash"] = entry_hash

                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(_canonical_json(record) + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())

                # Incrementally advance verify_chain_cached() if the prior cache matched pre-append state
                st_post = self.path.stat()
                post_stat_key = (st_post.st_size, st_post.st_mtime_ns)
                if (
                    self._verify_cache_val is not None
                    and self._verify_cache_val.get("ok")
                    and (
                        (pre_stat_key is None and prev_seq == 0 and self._verify_cache_val.get("count") == 0)
                        or (
                            pre_stat_key is not None
                            and self._verify_cache_key == pre_stat_key
                            and self._verify_cache_val.get("head_hash") == prev_hash
                        )
                    )
                ):
                    self._verify_cache_key = post_stat_key
                    self._verify_cache_val = {
                        "ok": True,
                        "count": prev_seq + 1,
                        "head_hash": entry_hash,
                        "path": str(self.path),
                        "errors": [],
                    }
                else:
                    self._verify_cache_key = None
                    self._verify_cache_val = None

        if self.cloud_witness_enabled:
            witness_res = self._notarize_cloud_witness(record)
            record["cloud_witness"] = witness_res

        return record

    def _notarize_cloud_witness(self, record: dict[str, Any]) -> dict[str, Any]:
        """Send ONLY cryptographic hash metadata (never file contents) to opt-in HTTPS Cloud Witness."""
        default_url = (
            DEFAULT_CLOUD_WITNESS_V2_URL if self.witness_api_version == "v2" else DEFAULT_CLOUD_WITNESS_URL
        )
        url = _validate_https_url(self.cloud_url or default_url)
        if self.witness_api_version == "v2":
            payload: dict[str, Any] = {
                "schema_version": "integrity-witness/v2",
                "client": f"neon-studio/{__version__}",
                "seq": record["seq"],
                "ts_utc": record["ts_utc"],
                "event_type": record["event_type"],
                "prev_hash": record["prev_hash"],
                "entry_hash": record["entry_hash"],
                "before_sha256": record.get("before_sha256", ""),
                "after_sha256": record.get("after_sha256", ""),
                "status": record.get("status", ""),
            }
        else:
            payload = {
                "seq": record["seq"],
                "ts_utc": record["ts_utc"],
                "event_type": record["event_type"],
                "prev_hash": record["prev_hash"],
                "entry_hash": record["entry_hash"],
            }
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
                "User-Agent": f"neon-studio/{__version__}",
                "X-Integrity-Witness-Version": self.witness_api_version,
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return {
                    "ok": 200 <= resp.status < 300,
                    "status": resp.status,
                    "api_version": self.witness_api_version,
                }
        except Exception as exc:
            return {"ok": False, "error": str(exc), "api_version": self.witness_api_version}

    def read_events(self, *, limit: int = 100) -> list[dict[str, Any]]:
        """Read the most recent ledger events."""
        if not self.path.exists():
            return []
        events: list[dict[str, Any]] = []
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except Exception:
                    events.append({"corrupted_line": line[:120]})
        if limit > 0:
            return events[-limit:]
        return events

    def verify_chain(self, *, write_halt_lock_on_error: bool = False) -> dict[str, Any]:
        """Verify the entire SHA-256 hash chain from genesis to head."""
        if not self.path.exists():
            return {
                "ok": True,
                "count": 0,
                "head_hash": GENESIS_HASH,
                "path": str(self.path),
                "errors": [],
            }

        expected_prev = GENESIS_HASH
        expected_seq = 1
        errors: list[str] = []
        count = 0

        with self.path.open("r", encoding="utf-8") as fh:
            for lineno, raw_line in enumerate(fh, start=1):
                line = raw_line.strip()
                if not line:
                    continue
                count += 1
                try:
                    rec = json.loads(line)
                except Exception as exc:
                    errors.append(f"Line {lineno}: invalid JSON ({exc})")
                    continue
                if not isinstance(rec, dict):
                    errors.append(f"Line {lineno}: record is not a JSON object")
                    continue

                if rec.get("seq") != expected_seq:
                    errors.append(
                        f"Line {lineno}: seq mismatch (expected {expected_seq}, got {rec.get('seq')})"
                    )
                if rec.get("prev_hash") != expected_prev:
                    errors.append(
                        f"Line {lineno}: prev_hash mismatch (expected {expected_prev[:12]}..., got {str(rec.get('prev_hash'))[:12]}...)"
                    )

                recorded_hash = rec.get("entry_hash")
                without_hash = {k: v for k, v in rec.items() if k != "entry_hash"}
                recomputed = compute_entry_hash(without_hash)
                if recorded_hash != recomputed:
                    errors.append(
                        f"Line {lineno}: entry_hash mismatch (tampered record at seq {rec.get('seq')})"
                    )

                expected_prev = str(recorded_hash or recomputed)
                expected_seq += 1

        ok = len(errors) == 0
        if not ok and write_halt_lock_on_error:
            self.write_halt_lock("P0 ledger hash-chain verification failed", errors=errors)

        return {
            "ok": ok,
            "count": count,
            "head_hash": expected_prev,
            "path": str(self.path),
            "errors": errors,
        }

    def verify_chain_cached(self, *, write_halt_lock_on_error: bool = False) -> dict[str, Any]:
        """O(1) cached hash-chain verification keyed on (file_size, mtime_ns) for /api/health."""
        with self._lock:
            if not self.path.exists():
                self._verify_cache_key = None
                self._verify_cache_val = {
                    "ok": True,
                    "count": 0,
                    "head_hash": GENESIS_HASH,
                    "path": str(self.path),
                    "errors": [],
                }
                return dict(self._verify_cache_val)

            st_before = self.path.stat()
            key = (st_before.st_size, st_before.st_mtime_ns)
            if self._verify_cache_key == key and self._verify_cache_val is not None:
                if write_halt_lock_on_error and not self._verify_cache_val["ok"] and not self.halt_lock_path.exists():
                    self.write_halt_lock(
                        "P0 ledger hash-chain verification failed",
                        errors=list(self._verify_cache_val.get("errors", [])),
                    )
                return dict(self._verify_cache_val)

            res = self.verify_chain(write_halt_lock_on_error=write_halt_lock_on_error)
            st_after = self.path.stat()
            if (st_after.st_size, st_after.st_mtime_ns) == key:
                self._verify_cache_key = key
                self._verify_cache_val = dict(res)
            else:
                self._verify_cache_key = None
                self._verify_cache_val = None
            return dict(res)
