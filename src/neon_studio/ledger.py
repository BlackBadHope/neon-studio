"""ledger.py — Standalone tamper-evident SHA-256 hash-chained local P0 audit log + opt-in Cloud Witness."""
from __future__ import annotations

import hashlib
import json
import os
import threading
import urllib.request
from pathlib import Path
from typing import Any

from neon_studio.policy import default_state_dir, redact_secrets, utc_now

GENESIS_HASH = "0" * 64
DEFAULT_CLOUD_WITNESS_URL = "https://integrityharness.dev/api/v1/witness/notarize"


def _canonical_json(obj: dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def compute_entry_hash(entry_without_hash: dict[str, Any]) -> str:
    raw = _canonical_json(entry_without_hash).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


class P0AuditLedger:
    """Append-only SHA-256 hash-chained JSONL audit log stored locally (~/.neon-studio/p0_ledger.jsonl).

    Zero network calls by default. Optional Cloud Witness notarization activates ONLY if the user
    explicitly configures both INTEGRITY_CLOUD_URL and INTEGRITY_API_KEY.
    """

    def __init__(
        self,
        ledger_path: Path | str | None = None,
        *,
        state_dir: Path | str | None = None,
        cloud_url: str | None = None,
        api_key: str | None = None,
    ) -> None:
        base = Path(state_dir) if state_dir is not None else default_state_dir()
        self.state_dir = base
        self.path = Path(ledger_path) if ledger_path is not None else (base / "p0_ledger.jsonl")
        self.halt_lock_path = self.path.parent / "p0_halt.lock"
        self._lock = threading.Lock()

        # Opt-in Cloud Witness: strictly disabled unless BOTH URL and API key are provided.
        self.cloud_url = (
            cloud_url if cloud_url is not None else os.environ.get("INTEGRITY_CLOUD_URL", "").strip()
        )
        self.api_key = (
            api_key if api_key is not None else os.environ.get("INTEGRITY_API_KEY", "").strip()
        )

    @property
    def cloud_witness_enabled(self) -> bool:
        return bool(self.cloud_url and self.api_key)

    def _read_tail_state(self) -> tuple[int, str]:
        if not self.path.exists():
            return 0, GENESIS_HASH
        seq = 0
        last_hash = GENESIS_HASH
        with self.path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                rec = json.loads(line)
                seq = int(rec["seq"])
                last_hash = str(rec["entry_hash"])
        return seq, last_hash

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
        """Append a single tamper-evident record to the local P0 ledger."""
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            prev_seq, prev_hash = self._read_tail_state()

            safe_details: dict[str, Any] = {}
            if details:
                for k, v in details.items():
                    safe_details[str(k)] = redact_secrets(v) if isinstance(v, str) else v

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

        if self.cloud_witness_enabled:
            witness_res = self._notarize_cloud_witness(record)
            record["cloud_witness"] = witness_res

        return record

    def _notarize_cloud_witness(self, record: dict[str, Any]) -> dict[str, Any]:
        """Send ONLY cryptographic hash metadata (never file contents) to opt-in Cloud Witness."""
        url = self.cloud_url or DEFAULT_CLOUD_WITNESS_URL
        body = json.dumps(
            {
                "seq": record["seq"],
                "ts_utc": record["ts_utc"],
                "event_type": record["event_type"],
                "prev_hash": record["prev_hash"],
                "entry_hash": record["entry_hash"],
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
                "User-Agent": "neon-studio/0.1.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return {"ok": 200 <= resp.status < 300, "status": resp.status}
        except Exception as exc:
            return {"ok": False, "error": str(exc)}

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
            self.halt_lock_path.parent.mkdir(parents=True, exist_ok=True)
            self.halt_lock_path.write_text(
                json.dumps({"ts_utc": utc_now(), "errors": errors}, indent=2),
                encoding="utf-8",
            )

        return {
            "ok": ok,
            "count": count,
            "head_hash": expected_prev,
            "path": str(self.path),
            "errors": errors,
        }
