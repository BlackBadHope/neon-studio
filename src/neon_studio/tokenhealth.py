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
        warn_thresholds: tuple[int, ...] = (85, 90, 98),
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
                if not isinstance(pct, (int, float)) or isinstance(pct, bool):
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

    def estimate_burn_rate_per_hour(self, *, window_seconds: float = 3600.0) -> float | None:
        """Estimate 5h quota % burn rate per hour over the most recent monotonic sliding window."""
        if not self.usage_log.exists():
            return None
        points: list[tuple[float, float]] = []
        with self.usage_log.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                    pct = rec.get("current_pct")
                    ts = rec.get("ts_epoch")
                    if (
                        isinstance(pct, (int, float))
                        and not isinstance(pct, bool)
                        and isinstance(ts, (int, float))
                        and not isinstance(ts, bool)
                    ):
                        points.append((float(ts), float(pct)))
                except Exception:
                    continue
        if len(points) < 2:
            return None

        # Walk backward to isolate the current monotonic non-decreasing segment (handles 5h quota resets)
        seg_start = len(points) - 1
        for i in range(len(points) - 1, 0, -1):
            if points[i][1] < points[i - 1][1]:
                break
            seg_start = i - 1
        segment = points[seg_start:]
        if len(segment) < 2:
            return 0.0

        latest_t = segment[-1][0]
        cutoff = latest_t - max(60.0, float(window_seconds))
        windowed = [pt for pt in segment if pt[0] >= cutoff]
        if len(windowed) >= 2:
            t0, p0 = windowed[0]
            t1, p1 = windowed[-1]
        else:
            t0, p0 = segment[0]
            t1, p1 = segment[-1]

        dt_hours = (t1 - t0) / 3600.0
        if dt_hours <= 0.0001 or p1 < p0:
            return 0.0
        return round((p1 - p0) / dt_hours, 2)

    def is_auto_brake_active(self, threshold_pct: float = 85.0) -> dict[str, Any]:
        """Return whether the quota auto-brake is active for the given threshold (default 85%)."""
        thr = float(threshold_pct)
        with self._lock:
            cur = self._last_usage.get("current_pct")
            wk = self._last_usage.get("weekly_pct")

        cur_ok = isinstance(cur, (int, float)) and not isinstance(cur, bool)
        wk_ok = isinstance(wk, (int, float)) and not isinstance(wk, bool)
        if not cur_ok and not wk_ok:
            return {
                "active": False,
                "pct": 0.0,
                "threshold": thr,
                "reason": "No usage data recorded yet.",
            }

        cur_f = float(cur) if cur_ok else -1.0
        wk_f = float(wk) if wk_ok else -1.0
        max_pct = max(v for v in (cur_f, wk_f) if v >= 0.0)

        if cur_ok and cur_f >= thr and wk_ok and wk_f >= thr:
            return {
                "active": True,
                "pct": max_pct,
                "threshold": thr,
                "reason": f"5h ({cur_f:.0f}%) and weekly ({wk_f:.0f}%) quota reached auto-brake threshold ({thr:.0f}%).",
            }
        if cur_ok and cur_f >= thr:
            return {
                "active": True,
                "pct": cur_f,
                "threshold": thr,
                "reason": f"5h quota usage ({cur_f:.0f}%) reached auto-brake threshold ({thr:.0f}%).",
            }
        if wk_ok and wk_f >= thr:
            return {
                "active": True,
                "pct": wk_f,
                "threshold": thr,
                "reason": f"Weekly quota usage ({wk_f:.0f}%) reached auto-brake threshold ({thr:.0f}%).",
            }
        return {
            "active": False,
            "pct": max_pct,
            "threshold": thr,
            "reason": f"Usage ({max_pct:.0f}%) is below auto-brake threshold ({thr:.0f}%).",
        }

    def get_summary(self) -> dict[str, Any]:
        with self._lock:
            snap = dict(self._last_usage)
        snap["burn_rate_pct_per_hour"] = self.estimate_burn_rate_per_hour()
        snap["auto_brake"] = self.is_auto_brake_active()
        return snap
