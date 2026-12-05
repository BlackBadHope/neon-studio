"""pacer.py — Adaptive AIMD Rate-Limiter and Duplicate Tool-Call Loop Guard.

100% stdlib, zero external dependencies:
1. ApiAimdPacer — Additive-Increase / Multiplicative-Decrease rate limiter
   with circuit-breaker cooldown for Official Gemini API / CLI backends.
2. DuplicateToolCallGuard — Detects repeated identical tool-call batches
   and halts runaway agent loops cleanly before burning quota.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import deque
from typing import Any, Sequence


class ApiAimdPacer:
    """Thread-safe AIMD pacer with sliding-window telemetry and 429 circuit breaker."""

    def __init__(
        self,
        *,
        initial_rpm: float = 30.0,
        min_rpm: float = 4.0,
        max_rpm: float = 120.0,
        additive_step: float = 1.0,
        backoff_factor: float = 0.5,
        breaker_threshold: int = 3,
        breaker_cooldown_s: float = 30.0,
        clock: Any = time.monotonic,
    ) -> None:
        self._clock = clock
        self._lock = threading.RLock()
        self.min_rpm = max(1.0, float(min_rpm))
        self.max_rpm = max(self.min_rpm, float(max_rpm))
        self.current_rpm = max(self.min_rpm, min(float(initial_rpm), self.max_rpm))
        self.additive_step = max(0.1, float(additive_step))
        self.backoff_factor = max(0.1, min(0.95, float(backoff_factor)))
        self.breaker_threshold = max(1, int(breaker_threshold))
        self.breaker_cooldown_s = max(1.0, float(breaker_cooldown_s))

        self._consecutive_429 = 0
        self._circuit_open_until = 0.0
        self._recent_timestamps: deque[float] = deque()
        self._ok_count = 0
        self._throttle_count = 0

    def _prune_window_locked(self, now: float) -> None:
        cutoff = now - 60.0
        while self._recent_timestamps and self._recent_timestamps[0] < cutoff:
            self._recent_timestamps.popleft()

    def recommended_delay_s(self) -> float:
        """Return seconds to wait before the next request (0.0 if ready immediately)."""
        with self._lock:
            now = float(self._clock())
            self._prune_window_locked(now)
            if now < self._circuit_open_until:
                return round(self._circuit_open_until - now, 3)
            min_interval = 60.0 / self.current_rpm
            if self._recent_timestamps:
                elapsed = now - self._recent_timestamps[-1]
                if elapsed < min_interval:
                    return round(min_interval - elapsed, 3)
            return 0.0

    def record_dispatch(self) -> None:
        with self._lock:
            now = float(self._clock())
            self._prune_window_locked(now)
            self._recent_timestamps.append(now)

    def record_success(self) -> None:
        with self._lock:
            self._ok_count += 1
            self._consecutive_429 = 0
            self.current_rpm = min(self.max_rpm, self.current_rpm + self.additive_step)

    def record_rate_limit(self, *, retry_after_s: float | None = None) -> float:
        """Back off multiplicatively on HTTP 429 / quota pressure; returns cooldown seconds."""
        with self._lock:
            now = float(self._clock())
            self._throttle_count += 1
            self._consecutive_429 += 1
            self.current_rpm = max(self.min_rpm, self.current_rpm * self.backoff_factor)
            cooldown = float(retry_after_s) if retry_after_s is not None and retry_after_s > 0 else 0.0
            if self._consecutive_429 >= self.breaker_threshold:
                cooldown = max(cooldown, self.breaker_cooldown_s)
            if cooldown > 0:
                self._circuit_open_until = max(self._circuit_open_until, now + cooldown)
            return round(cooldown, 3)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            now = float(self._clock())
            self._prune_window_locked(now)
            return {
                "current_rpm": round(self.current_rpm, 2),
                "window_requests_60s": len(self._recent_timestamps),
                "ok_count": self._ok_count,
                "throttle_count": self._throttle_count,
                "consecutive_429": self._consecutive_429,
                "circuit_open": now < self._circuit_open_until,
                "circuit_remaining_s": round(max(0.0, self._circuit_open_until - now), 2),
            }


class DuplicateToolCallGuard:
    """Detects repeated identical tool-call batches and stops runaway agent loops."""

    def __init__(self, *, max_identical_streak: int = 2) -> None:
        self.max_identical_streak = max(1, int(max_identical_streak))
        self._last_sig: str = ""
        self._streak: int = 0
        self._seen_call_ids: set[str] = set()

    @staticmethod
    def batch_signature(calls: Sequence[dict[str, Any]]) -> str:
        canonical = [
            {
                "tool": str(c.get("tool") or ""),
                "args": c.get("args") if isinstance(c.get("args"), dict) else {},
            }
            for c in calls
        ]
        raw = json.dumps(canonical, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def check_batch(self, calls: Sequence[dict[str, Any]]) -> dict[str, Any]:
        """Inspect an incoming tool-call batch; returns {'allow': bool, 'reason': str, ...}."""
        if not calls:
            return {"allow": True, "reason": "empty", "streak": 0, "signature": ""}

        ids = [str(c.get("id") or "").strip() for c in calls if str(c.get("id") or "").strip()]
        all_ids_seen = bool(ids) and all(cid in self._seen_call_ids for cid in ids)
        sig = self.batch_signature(calls)

        if all_ids_seen:
            return {
                "allow": False,
                "reason": "all_call_ids_already_seen",
                "streak": self._streak + 1,
                "signature": sig,
            }

        if sig == self._last_sig:
            self._streak += 1
        else:
            self._last_sig = sig
            self._streak = 1

        for cid in ids:
            self._seen_call_ids.add(cid)

        if self._streak > self.max_identical_streak:
            return {
                "allow": False,
                "reason": f"duplicate_tool_batch_streak_exceeded ({self._streak} > {self.max_identical_streak})",
                "streak": self._streak,
                "signature": sig,
            }

        return {
            "allow": True,
            "reason": "ok",
            "streak": self._streak,
            "signature": sig,
        }

    def reset(self) -> None:
        self._last_sig = ""
        self._streak = 0
        self._seen_call_ids.clear()
