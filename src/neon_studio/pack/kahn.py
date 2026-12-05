"""neon_studio.pack.kahn — Synchronous Kahn Swarm Core (pure Python stdlib).

Provides confluent control-plane orchestration primitives for multi-worker LLM fleets:
- Single-Authority BoundedChannel with deterministic backpressure
- Lease-based monotonic QuorumWaveBarrier (pausable for HITL approvals / compaction)
- TTL- and session-aware DelayFby (1-tick state delay) and static GraphValidator
- Graceful-reset SubgraphAutomaton (<=1 WAVE_SUPERSEDED per displaced wave)
- PrioritySnapshot (<=10 KB UTF-8 JSON; P0 invariants never truncated)
- Strict DupGuard keyed by (session_id, generation, dispatch_nonce)
- Engine mode toggle (.kahn_kill > CLI > ENV > settings > legacy) with manual latch
- Sanitized TraceWriter (pre-write policy gate) and air-gapped FaultInjectingSink
"""
from __future__ import annotations

from collections import deque
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
import os
from pathlib import Path
import random
import time
from typing import Any, Callable

from neon_studio.policy import assert_no_secrets

MAX_SNAPSHOT_BYTES = 10_000
VALID_MODES = frozenset({"legacy", "shadow", "kahn"})
TRACE_ALLOWLIST = frozenset({
    "tick_id",
    "wave_id",
    "node_id",
    "generation",
    "status",
    "latency_ms",
    "error_code",
    "payload_sha256",
    "payload_len",
    "traffic_class",
    "redacted_fields",
})


class TrafficClass(str, Enum):
    PROD = "PROD"
    SHADOW = "SHADOW"


class SnapshotP0OverflowError(RuntimeError):
    """Raised fail-closed when P0 core exceeds MAX_SNAPSHOT_BYTES."""


class StaleGenerationError(RuntimeError):
    """Raised when a request arrives with generation < current_generation."""


class BarrierPauseLeaseExpired(RuntimeError):
    """Raised when a WAIT_GO or COMPACTING pause lease expires without renewal."""


class WaveSupersededError(RuntimeError):
    """Raised when a wave envelope does not match the active wave_id."""


class DupGuardRejectedError(RuntimeError):
    """Raised when a duplicate or missing-nonce mutating call is rejected."""


class GraphCycleError(ValueError):
    """Raised by GraphValidator when a cycle lacks an explicit DelayFby node."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_p0_sha256(p0_core: dict[str, Any]) -> str:
    clean = {k: v for k, v in p0_core.items() if k != "p0_sha256"}
    return hashlib.sha256(canonical_json_bytes(clean)).hexdigest()


@dataclass(frozen=True)
class SessionContract:
    session_id: str
    generation: int
    ttl_s: float
    capacity_authority: int
    traffic_class: TrafficClass = TrafficClass.PROD
    allow_mutations: bool = False
    is_compacting: bool = False

    def __post_init__(self) -> None:
        if self.capacity_authority < 1:
            raise ValueError("capacity_authority must be >= 1")
        if self.traffic_class == TrafficClass.SHADOW and self.allow_mutations:
            raise ValueError("SHADOW traffic_class forbids allow_mutations=True")


@dataclass(frozen=True)
class TickEnvelope:
    session_id: str
    wave_id: str
    node_id: str
    generation: int
    dispatch_nonce: str
    mono_ts: float
    payload: dict[str, Any]
    traffic_class: TrafficClass = TrafficClass.PROD
    synthetic_fault: bool = False
    is_mutating: bool = False


@dataclass(frozen=True)
class PrioritySnapshot:
    """Priority-budget snapshot serializer (<=10 KB UTF-8 bytes, P0 never truncated)."""
    p0_core: dict[str, Any]
    p1_context: dict[str, Any] = field(default_factory=dict)
    p2_tail: dict[str, Any] = field(default_factory=dict)
    max_bytes: int = MAX_SNAPSHOT_BYTES

    def serialize(self) -> tuple[bytes, str, list[str]]:
        p0_sha = compute_p0_sha256(self.p0_core)
        base_p0 = dict(self.p0_core)
        base_p0["p0_sha256"] = p0_sha

        p0_only = canonical_json_bytes({"p0": base_p0, "p1": {}, "p2": {}, "truncated_fields": []})
        if len(p0_only) > self.max_bytes:
            raise SnapshotP0OverflowError(
                f"P0 core ({len(p0_only)}B) exceeds max_bytes ({self.max_bytes}B); p0_sha256={p0_sha}"
            )

        p0_p1 = canonical_json_bytes(
            {"p0": base_p0, "p1": dict(self.p1_context), "p2": {}, "truncated_fields": []}
        )
        if len(p0_p1) > self.max_bytes:
            raise SnapshotP0OverflowError(
                f"P0+P1 ({len(p0_p1)}B) exceeds max_bytes ({self.max_bytes}B); p0_sha256={p0_sha}"
            )

        truncated: list[str] = []
        p2_kept: dict[str, Any] = {}
        for k in sorted(self.p2_tail.keys()):
            cand_p2 = dict(p2_kept)
            cand_p2[k] = self.p2_tail[k]
            cand_env = {
                "p0": base_p0,
                "p1": dict(self.p1_context),
                "p2": cand_p2,
                "truncated_fields": truncated,
            }
            if len(canonical_json_bytes(cand_env)) <= self.max_bytes:
                p2_kept[k] = self.p2_tail[k]
            else:
                truncated.append(k)

        final_env = {
            "p0": base_p0,
            "p1": dict(self.p1_context),
            "p2": p2_kept,
            "truncated_fields": truncated,
        }
        raw = canonical_json_bytes(final_env)
        if len(raw) > self.max_bytes:
            final_env["p2"] = {}
            final_env["truncated_fields"] = sorted(self.p2_tail.keys())
            raw = canonical_json_bytes(final_env)
            if len(raw) > self.max_bytes:
                raise SnapshotP0OverflowError(
                    f"Serialized snapshot ({len(raw)}B) exceeds max_bytes ({self.max_bytes}B)"
                )
        return raw, p0_sha, list(final_env["truncated_fields"])


class BoundedChannel:
    """Single-Authority FIFO channel."""

    def __init__(self, contract: SessionContract) -> None:
        self._cap = contract.capacity_authority
        self._buf: deque[TickEnvelope] = deque()

    @property
    def capacity(self) -> int:
        return self._cap

    def set_capacity_authority(self, new_cap: int) -> None:
        if new_cap < 1:
            raise ValueError("capacity must be >= 1")
        self._cap = int(new_cap)

    def __len__(self) -> int:
        return len(self._buf)

    def try_put(self, item: TickEnvelope) -> bool:
        if len(self._buf) >= self._cap:
            return False
        self._buf.append(item)
        return True

    def get(self) -> TickEnvelope | None:
        return self._buf.popleft() if self._buf else None

    def clear(self) -> int:
        n = len(self._buf)
        self._buf.clear()
        return n


class QuorumWaveBarrier:
    """Lease-based monotonic quorum barrier with WAIT_GO/COMPACTING pause support."""

    def __init__(
        self,
        *,
        wave_id: str,
        generation: int,
        quorum: int,
        active_budget_s: float = 90.0,
        wait_go_cap_s: float = 600.0,
        compacting_cap_s: float = 120.0,
        lease_ttl_s: float = 25.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.wave_id = wave_id
        self.generation = int(generation)
        self.quorum = max(1, int(quorum))
        self.active_budget_s = float(active_budget_s)
        self.wait_go_cap_s = float(wait_go_cap_s)
        self.compacting_cap_s = float(compacting_cap_s)
        self.lease_ttl_s = float(lease_ttl_s)
        self._clock = clock
        self._last_ts = self._clock()
        self._active_elapsed = 0.0
        self._pause_state: str | None = None
        self._pause_started = 0.0
        self._lease_renewed = 0.0
        self._completed: dict[str, dict[str, Any]] = {}

    def _advance(self) -> None:
        now = self._clock()
        dt = max(0.0, now - self._last_ts)
        self._last_ts = now
        if self._pause_state is None:
            self._active_elapsed += dt
            return
        if (now - self._lease_renewed) > self.lease_ttl_s:
            st = self._pause_state
            self._pause_state = None
            raise BarrierPauseLeaseExpired(f"Pause lease expired in state {st}")
        cap = self.wait_go_cap_s if self._pause_state == "WAIT_GO" else self.compacting_cap_s
        if (now - self._pause_started) > cap:
            st = self._pause_state
            self._pause_state = None
            raise BarrierPauseLeaseExpired(f"Pause cap ({cap}s) exceeded in state {st}")

    def enter_pause(self, state: str) -> None:
        if state not in ("WAIT_GO", "COMPACTING"):
            raise ValueError(f"Unsupported pause state: {state}")
        self._advance()
        now = self._clock()
        self._pause_state = state
        self._pause_started = now
        self._lease_renewed = now

    def renew_pause_lease(self) -> None:
        if self._pause_state is not None:
            self._lease_renewed = self._clock()

    def exit_pause(self) -> None:
        self._advance()
        self._pause_state = None

    def record_result(self, env: TickEnvelope) -> None:
        if env.generation < self.generation:
            raise StaleGenerationError(
                f"Rejected stale generation {env.generation} < {self.generation}"
            )
        if env.wave_id != self.wave_id:
            raise WaveSupersededError(f"Wave mismatch {env.wave_id} != {self.wave_id}")
        self._advance()
        self._completed[env.node_id] = dict(env.payload)

    def is_quorum_reached(self) -> bool:
        self._advance()
        return len(self._completed) >= self.quorum

    def is_active_budget_exceeded(self) -> bool:
        self._advance()
        return self._active_elapsed > self.active_budget_s

    def ordered_results(self) -> list[tuple[str, dict[str, Any]]]:
        return [(k, self._completed[k]) for k in sorted(self._completed.keys())]


class DelayFby:
    """TTL- and session-aware 1-tick delay operator."""

    def __init__(self, ttl_s: float = 120.0, clock: Callable[[], float] = time.monotonic) -> None:
        self.ttl_s = float(ttl_s)
        self._clock = clock
        self._session_id: str | None = None
        self._stored_at: float = 0.0
        self._value: dict[str, Any] | None = None

    def put(self, session_id: str, value: dict[str, Any]) -> None:
        self._session_id = session_id
        self._stored_at = self._clock()
        self._value = dict(value)

    def get(self, session_id: str) -> tuple[dict[str, Any] | None, bool]:
        if self._value is None:
            return None, False
        if self._session_id != session_id:
            self._value = None
            return None, True
        if (self._clock() - self._stored_at) > self.ttl_s:
            self._value = None
            return None, True
        return dict(self._value), False


class SubgraphAutomaton:
    """Graceful-reset automaton emitting <=1 WAVE_SUPERSEDED per displaced wave."""

    def __init__(self, generation: int = 0) -> None:
        self.generation = int(generation)
        self.state = "RUNNING"
        self.reset_pending = False
        self._superseded_waves: set[str] = set()
        self.events: list[str] = []

    def request_graceful_reset(self, *, active_go: bool, wave_id: str) -> str | None:
        if active_go:
            self.reset_pending = True
            self.state = "RESET_PENDING"
            return None
        return self.complete_reset(wave_id=wave_id)

    def complete_reset(self, *, wave_id: str) -> str | None:
        self.reset_pending = False
        self.generation += 1
        self.state = "RUNNING"
        if wave_id not in self._superseded_waves:
            self._superseded_waves.add(wave_id)
            self.events.append(f"WAVE_SUPERSEDED:{wave_id}:gen={self.generation}")
            return "WAVE_SUPERSEDED"
        return None


class DupGuard:
    """(session_id, generation, dispatch_nonce) dedup with fail-closed mutating enforcement."""

    def __init__(self) -> None:
        self._seen: set[tuple[str, int, str]] = set()
        self.legacy_fallback_total = 0

    def check_and_record(self, env: TickEnvelope, *, current_generation: int) -> None:
        if env.generation < current_generation:
            raise StaleGenerationError(f"STALE_GENERATION: {env.generation} < {current_generation}")
        nonce = (env.dispatch_nonce or "").strip()
        if not nonce:
            if env.is_mutating:
                raise DupGuardRejectedError("Mutating operation requires non-empty dispatch_nonce")
            self.legacy_fallback_total += 1
            nonce = "legacy:" + hashlib.sha256(canonical_json_bytes(env.payload)).hexdigest()

        key = (env.session_id, env.generation, nonce)
        if key in self._seen:
            raise DupGuardRejectedError(f"Duplicate dispatch rejected: {key}")
        self._seen.add(key)


class GraphValidator:
    """Static DAG validator rejecting any cycle not broken by a DelayFby node."""

    @staticmethod
    def validate(edges: list[tuple[str, str]], delay_nodes: set[str] | None = None) -> None:
        delays = delay_nodes or set()
        adj: dict[str, list[str]] = {}
        nodes: set[str] = set()
        for src, dst in edges:
            nodes.add(src)
            nodes.add(dst)
            if src in delays or dst in delays:
                continue
            adj.setdefault(src, []).append(dst)

        state: dict[str, int] = {}

        def _dfs(u: str) -> None:
            state[u] = 1
            for v in adj.get(u, ()):
                st = state.get(v, 0)
                if st == 1:
                    raise GraphCycleError(f"Cycle detected without DelayFby involving {u} -> {v}")
                if st == 0:
                    _dfs(v)
            state[u] = 2

        for n in sorted(nodes):
            if state.get(n, 0) == 0:
                _dfs(n)


def _norm_mode(val: Any) -> str | None:
    if not isinstance(val, str):
        return None
    low = val.strip().lower()
    if low in ("off", "legacy"):
        return "legacy"
    if low in VALID_MODES:
        return low
    return None


def resolve_engine_mode(
    *,
    cli_mode: str | None = None,
    kill_file: Path | None = None,
    settings_file: Path | None = None,
    env: dict[str, str] | None = None,
) -> str:
    """Resolve swarm engine mode: .kahn_kill > CLI > ENV > settings > legacy."""
    try:
        if kill_file is not None and Path(kill_file).exists():
            return "legacy"
    except OSError:
        return "legacy"

    m = _norm_mode(cli_mode)
    if m is not None:
        return m

    env_map = os.environ if env is None else env
    for k in ("NEON_SWARM_ENGINE", "KAHN_SWARM_MODE"):
        m = _norm_mode(env_map.get(k))
        if m is not None:
            return m

    try:
        if settings_file is not None and Path(settings_file).is_file():
            data = json.loads(Path(settings_file).read_text(encoding="utf-8"))
            if isinstance(data, dict):
                m = _norm_mode(data.get("kahn_swarm_mode") or data.get("swarm_engine"))
                if m is not None:
                    return m
    except Exception:
        return "legacy"

    return "legacy"


def latch_kill_switch(reason: str, *, kill_file: Path, task_id: str = "") -> Path:
    """Atomically write .kahn_kill latch (manual removal required; no auto-reopen)."""
    kf = Path(kill_file)
    kf.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "latched_utc": _utc_now(),
        "reason": str(reason)[:300],
        "task_id": str(task_id)[:80],
        "pid": os.getpid(),
    }
    kf.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return kf


class TraceWriter:
    """Allowlisted JSONL tick trace writer with fail-closed policy.py pre-write gate."""

    def __init__(self, trace_path: Path) -> None:
        self.trace_path = Path(trace_path)
        self.trace_path.parent.mkdir(parents=True, exist_ok=True)
        self.redacted_total = 0

    def write_record(self, record: dict[str, Any]) -> dict[str, Any]:
        filtered = {k: v for k, v in record.items() if k in TRACE_ALLOWLIST}
        line = json.dumps(filtered, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        try:
            assert_no_secrets(line, context="neon_studio.pack.kahn.TraceWriter")
        except Exception:
            safe: dict[str, Any] = {}
            redacted = 0
            for k, v in filtered.items():
                if isinstance(v, str) and k not in ("status", "traffic_class", "payload_sha256"):
                    safe[k] = "<REDACTED_BY_POLICY>"
                    redacted += 1
                else:
                    safe[k] = v
            safe["redacted_fields"] = redacted
            self.redacted_total += redacted
            line = json.dumps(safe, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            assert_no_secrets(line, context="neon_studio.pack.kahn.TraceWriter")
            filtered = safe

        with self.trace_path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
        return filtered


class LiveWindowGuard:
    """PROD metrics guard that drops any SHADOW or synthetic_fault event."""

    def __init__(self) -> None:
        self.prod_events = 0
        self.prod_errors = 0
        self.dropped_shadow = 0

    def observe(self, env: TickEnvelope, *, is_error: bool = False) -> bool:
        if env.traffic_class != TrafficClass.PROD or env.synthetic_fault:
            self.dropped_shadow += 1
            return False
        self.prod_events += 1
        if is_error:
            self.prod_errors += 1
        return True


@dataclass
class FaultInjectingSink:
    """Shadow-only fault-injection sink (runtime PermissionError on PROD envelopes)."""
    seed: int = 42
    timeout_rate: float = 0.15
    rate_429: float = 0.08

    def __post_init__(self) -> None:
        self._rng = random.Random(self.seed)
        self.runs = 0
        self.synthetic_timeouts = 0
        self.synthetic_429 = 0

    def execute(self, env: TickEnvelope) -> dict[str, Any]:
        if env.traffic_class != TrafficClass.SHADOW or not env.synthetic_fault:
            raise PermissionError("FaultInjectingSink refused non-shadow envelope")
        self.runs += 1
        roll = self._rng.random()
        if roll < self.timeout_rate:
            self.synthetic_timeouts += 1
            return {"ok": False, "error_code": "SYNTHETIC_TIMEOUT", "simulated_s": 95.0}
        if roll < (self.timeout_rate + self.rate_429):
            self.synthetic_429 += 1
            return {"ok": False, "error_code": "SYNTHETIC_429", "simulated_s": 12.0}
        return {"ok": True, "error_code": "", "simulated_s": round(self._rng.uniform(0.5, 18.0), 2)}


def write_audit_bundle(
    base_dir: Path,
    *,
    run_id: str,
    mode: str,
    reason: str,
    p0_sha256: str,
    diff_legacy_vs_kahn: dict[str, Any],
    metrics: dict[str, Any],
    replay_fixture: dict[str, Any],
) -> Path:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = Path(base_dir) / f"{ts}_{run_id}"
    out_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "run_id": run_id,
        "created_utc": ts,
        "mode": mode,
        "reason": reason,
        "p0_sha256": p0_sha256,
        "policy_clean": True,
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "diff_legacy_vs_kahn.json").write_text(
        json.dumps(diff_legacy_vs_kahn, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (out_dir / "metrics.json").write_text(json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8")
    (out_dir / "replay_fixture.json").write_text(
        json.dumps(replay_fixture, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return out_dir


def run_kahn_batch(
    tasks: list[dict[str, Any]],
    worker_fn: Callable[[int, dict[str, Any]], dict[str, Any]],
    *,
    run_tag: str,
    max_workers: int,
    audit_base_dir: Path,
    kill_file: Path,
    breaker_threshold: int = 3,
    active_budget_s: float = 90.0,
) -> tuple[list[dict[str, Any]], bool]:
    """Execute a batch under Kahn control-plane ordering with auto-latch circuit-breaker."""
    if resolve_engine_mode(cli_mode="kahn", kill_file=kill_file) != "kahn":
        raise RuntimeError("Kahn runner blocked: .kahn_kill is active")

    contract = SessionContract(
        session_id=f"kahn-{run_tag}",
        generation=1,
        ttl_s=max(120.0, active_budget_s * 2.0),
        capacity_authority=max(1, int(max_workers)),
        traffic_class=TrafficClass.PROD,
        allow_mutations=False,
    )
    channel = BoundedChannel(contract)
    barrier = QuorumWaveBarrier(
        wave_id=run_tag,
        generation=1,
        quorum=len(tasks),
        active_budget_s=max(active_budget_s, 300.0),
    )
    tracer = TraceWriter(Path(audit_base_dir) / f"{run_tag}_trace.sanitized.jsonl")
    consec_fails = 0
    breaker_tripped = False
    breaker_reason = ""

    try:
        with ThreadPoolExecutor(max_workers=contract.capacity_authority) as pool:
            futs = [pool.submit(worker_fn, i + 1, t) for i, t in enumerate(tasks)]
            for idx, fut in enumerate(as_completed(futs), start=1):
                res = fut.result()
                wid = str(res.get("id") or f"w{idx}")
                ok = bool(res.get("ok"))
                env = TickEnvelope(
                    session_id=contract.session_id,
                    wave_id=run_tag,
                    node_id=wid,
                    generation=1,
                    dispatch_nonce=f"{run_tag}-{wid}",
                    mono_ts=time.monotonic(),
                    payload=res,
                    traffic_class=TrafficClass.PROD,
                )
                if channel.try_put(env):
                    channel.get()
                barrier.record_result(env)
                tracer.write_record(
                    {
                        "tick_id": idx,
                        "wave_id": run_tag,
                        "node_id": wid,
                        "generation": 1,
                        "status": "ok" if ok else "fail",
                        "latency_ms": int(round(float(res.get("elapsed_s") or 0.0) * 1000.0)),
                        "error_code": "" if ok else str(res.get("error") or "err")[:60],
                        "payload_sha256": str(res.get("sha256") or ""),
                        "payload_len": int(res.get("chars") or 0),
                        "traffic_class": "PROD",
                    }
                )
                if ok:
                    consec_fails = 0
                else:
                    consec_fails += 1
                    if consec_fails >= breaker_threshold and not breaker_tripped:
                        breaker_tripped = True
                        breaker_reason = f"kahn_breaker:{consec_fails}_consec_fails"
                        latch_kill_switch(breaker_reason, kill_file=kill_file, task_id=wid)
    except Exception as exc:
        breaker_tripped = True
        latch_kill_switch(f"kahn_unhandled:{type(exc).__name__}", kill_file=kill_file, task_id=run_tag)
        raise

    ordered = [payload for _, payload in barrier.ordered_results()]
    p0_sha = hashlib.sha256(canonical_json_bytes([r.get("id") for r in ordered])).hexdigest()
    write_audit_bundle(
        audit_base_dir,
        run_id=run_tag,
        mode="kahn",
        reason=breaker_reason if breaker_tripped else "kahn_run_ok",
        p0_sha256=p0_sha,
        diff_legacy_vs_kahn={"total": len(ordered), "ok": sum(1 for r in ordered if r.get("ok")), "breaker_tripped": breaker_tripped},
        metrics={"workers": contract.capacity_authority, "consec_fails": consec_fails},
        replay_fixture={"ordered_ids": [r.get("id") for r in ordered]},
    )
    return ordered, breaker_tripped
