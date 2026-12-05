"""leases.py — Thread-safe TTL Advisory Lease Registry for Neon Studio.

Prevents batch/fleet workers and maintenance jobs from colliding with
interactive developer sessions without introducing hard deadlocks.
"""
from __future__ import annotations

import threading
import time
import uuid
from dataclasses import asdict, dataclass
from typing import Any

VALID_LEASE_KINDS: frozenset[str] = frozenset({"interactive", "fleet", "maintenance"})
DEFAULT_LEASE_TTL_S: float = 120.0
MAX_LEASE_TTL_S: float = 3600.0


@dataclass
class AdvisoryLease:
    lease_id: str
    kind: str
    holder: str
    scope: str
    acquired_at: float
    expires_at: float
    note: str = ""

    def to_dict(self, now: float | None = None) -> dict[str, Any]:
        cur = time.monotonic() if now is None else now
        data = asdict(self)
        data["remaining_s"] = round(max(0.0, self.expires_at - cur), 2)
        return data


class AdvisoryLeaseRegistry:
    """In-memory TTL advisory lease registry for coordinating concurrent workers."""

    def __init__(self, *, clock: Any = time.monotonic) -> None:
        self._clock = clock
        self._lock = threading.RLock()
        self._leases: dict[str, AdvisoryLease] = {}

    def _prune_locked(self, now: float) -> int:
        expired = [lid for lid, lease in self._leases.items() if lease.expires_at <= now]
        for lid in expired:
            self._leases.pop(lid, None)
        return len(expired)

    def prune_expired(self) -> int:
        with self._lock:
            return self._prune_locked(float(self._clock()))

    def acquire(
        self,
        *,
        kind: str,
        holder: str,
        scope: str = "workspace",
        ttl_s: float = DEFAULT_LEASE_TTL_S,
        note: str = "",
    ) -> dict[str, Any]:
        norm_kind = str(kind or "").strip().lower()
        if norm_kind not in VALID_LEASE_KINDS:
            raise ValueError(f"Invalid lease kind '{kind}'; expected one of {sorted(VALID_LEASE_KINDS)}")
        norm_holder = str(holder or "").strip()
        if not norm_holder:
            raise ValueError("Lease holder must be non-empty")
        clamped_ttl = max(1.0, min(float(ttl_s), MAX_LEASE_TTL_S))

        with self._lock:
            now = float(self._clock())
            self._prune_locked(now)
            conflicts = self._find_conflicts_locked(kind=norm_kind, holder=norm_holder, scope=scope, now=now)
            lease_id = f"lease-{uuid.uuid4().hex[:10]}"
            lease = AdvisoryLease(
                lease_id=lease_id,
                kind=norm_kind,
                holder=norm_holder,
                scope=str(scope or "workspace").strip() or "workspace",
                acquired_at=now,
                expires_at=now + clamped_ttl,
                note=str(note or "")[:240],
            )
            self._leases[lease_id] = lease
            return {
                "ok": True,
                "lease": lease.to_dict(now=now),
                "conflicts": conflicts,
            }

    def renew(self, lease_id: str, *, ttl_s: float = DEFAULT_LEASE_TTL_S) -> dict[str, Any]:
        clamped_ttl = max(1.0, min(float(ttl_s), MAX_LEASE_TTL_S))
        with self._lock:
            now = float(self._clock())
            self._prune_locked(now)
            lease = self._leases.get(lease_id)
            if lease is None:
                return {"ok": False, "error": "lease_not_found"}
            lease.expires_at = now + clamped_ttl
            return {"ok": True, "lease": lease.to_dict(now=now)}

    def release(self, lease_id: str) -> bool:
        with self._lock:
            return self._leases.pop(lease_id, None) is not None

    def active_leases(self, *, kind: str | None = None, scope: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            now = float(self._clock())
            self._prune_locked(now)
            out: list[dict[str, Any]] = []
            for lease in self._leases.values():
                if kind and lease.kind != kind:
                    continue
                if scope and lease.scope != scope:
                    continue
                out.append(lease.to_dict(now=now))
            return out

    def _find_conflicts_locked(
        self,
        *,
        kind: str,
        holder: str,
        scope: str,
        now: float,
    ) -> list[dict[str, Any]]:
        conflicts: list[dict[str, Any]] = []
        for existing in self._leases.values():
            if existing.holder == holder:
                continue
            if existing.scope != scope and existing.scope != "workspace" and scope != "workspace":
                continue
            if "maintenance" in (kind, existing.kind) or {kind, existing.kind} == {"interactive", "fleet"}:
                conflicts.append(existing.to_dict(now=now))
        return conflicts

    def check_conflict(self, *, kind: str, holder: str, scope: str = "workspace") -> list[dict[str, Any]]:
        norm_kind = str(kind or "").strip().lower()
        with self._lock:
            now = float(self._clock())
            self._prune_locked(now)
            return self._find_conflicts_locked(kind=norm_kind, holder=holder, scope=scope, now=now)
