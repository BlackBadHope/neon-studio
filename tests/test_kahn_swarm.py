"""Zero-mock unit tests for neon_studio.pack.kahn."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import random

import pytest

from neon_studio.pack.kahn import (
    BarrierPauseLeaseExpired,
    BoundedChannel,
    DelayFby,
    DupGuard,
    DupGuardRejectedError,
    FaultInjectingSink,
    GraphCycleError,
    GraphValidator,
    LiveWindowGuard,
    PrioritySnapshot,
    QuorumWaveBarrier,
    SessionContract,
    SnapshotP0OverflowError,
    StaleGenerationError,
    SubgraphAutomaton,
    TickEnvelope,
    TraceWriter,
    TrafficClass,
    canonical_json_bytes,
    latch_kill_switch,
    resolve_engine_mode,
    run_kahn_batch,
)


class _FakeClock:
    def __init__(self, start: float = 100.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, s: float) -> None:
        self.now += s


def test_jitter_confluent_ordering() -> None:
    digests: list[str] = []
    for seed in (1, 7, 42, 99):
        rng = random.Random(seed)
        clk = _FakeClock()
        b = QuorumWaveBarrier(wave_id="w1", generation=1, quorum=20, clock=clk)
        arrivals = sorted((rng.uniform(0.01, 30.0), f"n-{i:02d}") for i in range(20))
        prev = 0.0
        for t_arr, nid in arrivals:
            clk.advance(t_arr - prev)
            prev = t_arr
            b.record_result(TickEnvelope("s1", "w1", nid, 1, f"nc-{nid}", clk(), {"n": nid}))
        assert b.is_quorum_reached()
        digests.append(hashlib.sha256(canonical_json_bytes(b.ordered_results())).hexdigest())
    assert len(set(digests)) == 1


def test_barrier_pause_lease_and_fencing() -> None:
    clk = _FakeClock()
    b = QuorumWaveBarrier(wave_id="w1", generation=2, quorum=2, active_budget_s=90.0, lease_ttl_s=25.0, clock=clk)
    clk.advance(15.0)
    b.enter_pause("WAIT_GO")
    for _ in range(15):
        clk.advance(10.0)
        b.renew_pause_lease()
    b.exit_pause()
    assert not b.is_active_budget_exceeded()

    with pytest.raises(StaleGenerationError):
        b.record_result(TickEnvelope("s1", "w1", "n1", 1, "d1", clk(), {}))

    b.enter_pause("COMPACTING")
    clk.advance(30.0)
    with pytest.raises(BarrierPauseLeaseExpired):
        b.is_quorum_reached()


def test_priority_snapshot_p0_preserved_and_overflow() -> None:
    snap = PrioritySnapshot(
        p0_core={"session_id": "s1", "generation": 2, "active_files": {"a.py": "abc"}},
        p1_context={"step": 5},
        p2_tail={"huge": "X" * 20_000},
        max_bytes=10_000,
    )
    raw, p0_sha, trunc = snap.serialize()
    assert len(raw) <= 10_000
    doc = json.loads(raw.decode("utf-8"))
    assert doc["p0"]["p0_sha256"] == p0_sha
    assert "huge" in trunc

    with pytest.raises(SnapshotP0OverflowError):
        PrioritySnapshot(p0_core={"blob": "Z" * 12_000}, max_bytes=10_000).serialize()


def test_dup_guard_and_shadow_air_gap() -> None:
    dg = DupGuard()
    with pytest.raises(DupGuardRejectedError):
        dg.check_and_record(TickEnvelope("s1", "w1", "n1", 1, "", 1.0, {}, is_mutating=True), current_generation=1)
    dg.check_and_record(TickEnvelope("s1", "w1", "n2", 1, "u1", 2.0, {}, is_mutating=True), current_generation=1)
    with pytest.raises(DupGuardRejectedError):
        dg.check_and_record(TickEnvelope("s1", "w1", "n2", 1, "u1", 3.0, {}, is_mutating=True), current_generation=1)

    live = LiveWindowGuard()
    sink = FaultInjectingSink(seed=7, timeout_rate=0.5, rate_429=0.3)
    for i in range(20):
        assert live.observe(TickEnvelope("s1", "w1", f"p{i}", 1, f"pn{i}", float(i), {}, TrafficClass.PROD)) is True
        sh = TickEnvelope("s1", "w1", f"s{i}", 1, f"sn{i}", float(i), {}, TrafficClass.SHADOW, True)
        res = sink.execute(sh)
        assert live.observe(sh, is_error=not res["ok"]) is False
    assert live.prod_events == 20 and live.prod_errors == 0 and live.dropped_shadow == 20
    with pytest.raises(PermissionError):
        sink.execute(TickEnvelope("s1", "w1", "p0", 1, "pn0", 1.0, {}, TrafficClass.PROD, False))


def test_runner_auto_latch_kill_switch_and_primitives(tmp_path: Path) -> None:
    kf = tmp_path / ".kahn_kill"
    audit_dir = tmp_path / "bundles"
    tasks = [{"id": "T1"}, {"id": "T2"}, {"id": "T3"}]
    ordered, tripped = run_kahn_batch(
        tasks,
        lambda i, t: {"id": t["id"], "ok": False, "error": "timeout", "elapsed_s": 1.0},
        run_tag="r1",
        max_workers=2,
        audit_base_dir=audit_dir,
        kill_file=kf,
        breaker_threshold=3,
    )
    assert tripped is True and len(ordered) == 3 and kf.is_file()
    assert resolve_engine_mode(cli_mode="kahn", kill_file=kf) == "legacy"
    with pytest.raises(RuntimeError):
        run_kahn_batch([{"id": "T4"}], lambda i, t: {"id": "T4", "ok": True}, run_tag="r2", max_workers=1, audit_base_dir=audit_dir, kill_file=kf)
    kf.unlink()
    assert resolve_engine_mode(cli_mode="kahn", kill_file=kf) == "kahn"

    with pytest.raises(GraphCycleError):
        GraphValidator.validate([("a", "b"), ("b", "a")])
    GraphValidator.validate([("a", "b"), ("b", "d1"), ("d1", "a")], delay_nodes={"d1"})

    auto = SubgraphAutomaton(generation=1)
    assert auto.request_graceful_reset(active_go=True, wave_id="w1") is None
    assert auto.complete_reset(wave_id="w1") == "WAVE_SUPERSEDED"
    assert auto.complete_reset(wave_id="w1") is None

    clk = _FakeClock()
    d = DelayFby(ttl_s=10.0, clock=clk)
    d.put("s1", {"v": 1})
    clk.advance(15.0)
    assert d.get("s1") == (None, True)

    ch = BoundedChannel(SessionContract("s1", 1, 60.0, 1))
    assert ch.try_put(TickEnvelope("s1", "w1", "n1", 1, "u1", 1.0, {})) is True
    assert ch.try_put(TickEnvelope("s1", "w1", "n2", 1, "u2", 2.0, {})) is False

    tw = TraceWriter(tmp_path / "trace.jsonl")
    rec = tw.write_record({"tick_id": 1, "node_id": "n1", "status": "ok", "extra": "drop"})
    assert "extra" not in rec
    latch_kill_switch("manual", kill_file=kf)
    assert kf.is_file()
