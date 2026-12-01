"""tokenhealth.py — Local-only /usage & per-session JSONL telemetry in ~/.neon-studio/tokenhealth/."""
from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any

from neon_studio.policy import default_state_dir, utc_now


class TokenHealthTracker:
    """Tracks local Web Gemini /usage snapshots and per-turn telemetry (100% local, zero external shipping)."""

    def __init__(
        self,
        *,
        state_dir: Path | str | None = None,
        warn_thresholds: tuple[int, ...] = (75, 90, 98),
    ) -> None:
        base = Path(state_dir) if state_dir is not None else default_state_dir()
        self.dir = base / "tokenhealth"
        self.usage_log = self.dir / "usage_history.jsonl"
        self.turns_log = self.dir / "turns_telemetry.jsonl"
        self.warn_thresholds = tuple(sorted(set(warn_thresholds)))
        self._lock = threading.Lock()
        self._last_usage: dict[str, Any] = {
            "ok": False,
            "plan": "ULTRA",
            "current_pct": None,
            "current_reset": "",
            "weekly_pct": None,
            "weekly_reset": "",
            "updated_utc": "",
        }
        self._notified_buckets: set[tuple[str, int]] = set()

    def _append_jsonl(self, path: Path, record: dict[str, Any]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    def record_usage(self, snapshot: dict[str, Any]) -> dict[str, Any]:
        """Persist a /usage snapshot and return any newly crossed threshold alerts."""
        alerts: list[dict[str, Any]] = []
        now_ts = time.time()
        entry = {
            "ts_utc": snapshot.get("updated_utc") or utc_now(),
            "ts_epoch": round(now_ts, 3),
            "ok": bool(snapshot.get("ok")),
            "plan": snapshot.get("plan") or "ULTRA",
            "current_pct": snapshot.get("current_pct"),
            "current_reset": snapshot.get("current_reset") or "",
            "weekly_pct": snapshot.get("weekly_pct"),
            "weekly_reset": snapshot.get("weekly_reset") or "",
        }
        with self._lock:
            self._last_usage = dict(entry)
            self._append_jsonl(self.usage_log, entry)

            for bucket_name, pct in (("5h", entry["current_pct"]), ("weekly", entry["weekly_pct"])):
                if not isinstance(pct, int):
                    continue
                for thr in self.warn_thresholds:
                    key = (bucket_name, thr)
                    if pct >= thr and key not in self._notified_buckets:
                        self._notified_buckets.add(key)
                        alerts.append(
                            {
                                "bucket": bucket_name,
                                "threshold_pct": thr,
                                "current_pct": pct,
                                "ts_utc": entry["ts_utc"],
                            }
                        )
                    elif pct < max(0, thr - 5) and key in self._notified_buckets:
                        self._notified_buckets.discard(key)

        return {"snapshot": entry, "alerts": alerts}

    def record_turn(
        self,
        *,
        session_id: str,
        model: str,
        reasoning: str,
        role: str,
        prompt_chars: int,
        reply_chars: int,
        tool_calls_count: int,
        duration_s: float,
        status: str = "ok",
    ) -> dict[str, Any]:
        rec = {
            "ts_utc": utc_now(),
            "session_id": session_id,
            "model": model,
            "reasoning": reasoning,
            "role": role,
            "prompt_chars": int(prompt_chars),
            "reply_chars": int(reply_chars),
            "tool_calls_count": int(tool_calls_count),
            "duration_s": round(float(duration_s), 3),
            "status": status,
        }
        with self._lock:
            self._append_jsonl(self.turns_log, rec)
        return rec

    def estimate_burn_rate_per_hour(self) -> float | None:
        """Estimate 5h quota % burn rate per hour from recent usage_history.jsonl points."""
        if not self.usage_log.exists():
            return None
        points: list[tuple[float, int]] = []
        with self.usage_log.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                    if isinstance(rec.get("current_pct"), int) and isinstance(rec.get("ts_epoch"), (int, float)):
                        points.append((float(rec["ts_epoch"]), int(rec["current_pct"])))
                except Exception:
                    continue
        if len(points) < 2:
            return None
        t0, p0 = points[0]
        t1, p1 = points[-1]
        dt_hours = (t1 - t0) / 3600.0
        if dt_hours <= 0.0001 or p1 < p0:
            return 0.0
        return round((p1 - p0) / dt_hours, 2)

    def get_summary(self) -> dict[str, Any]:
        with self._lock:
            snap = dict(self._last_usage)
        snap["burn_rate_pct_per_hour"] = self.estimate_burn_rate_per_hour()
        return snap
