"""Unit tests for Neon Studio Pack Wave 1: Token Forensics & Orthogonal Consensus / Heartbeat."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from neon_studio.pack.consensus import (
    Observation,
    SwarmHeartbeat,
    evaluate_consensus,
    parse_auditor_verdict,
)
from neon_studio.pack.forensics import (
    MODEL_PRICING_PER_1M,
    TurnUsage,
    analyze_paths,
    analyze_turns,
    estimate_turn_cost,
    format_forensics_markdown,
    parse_jsonl_transcript,
    resolve_pricing,
)


# ---------------------------------------------------------------------------
# 1. Forensics: pricing, cost, parsing, anomalies, markdown
# ---------------------------------------------------------------------------


def test_resolve_pricing_models_and_precedence() -> None:
    assert resolve_pricing("gemini-4-neon-high") == MODEL_PRICING_PER_1M["gemini-4-neon"]
    assert resolve_pricing("gemini-4-hydrogen") == MODEL_PRICING_PER_1M["gemini-4-hydrogen"]
    assert resolve_pricing("gemini-4-carbon") == MODEL_PRICING_PER_1M["gemini-4-carbon"]
    assert resolve_pricing("gemini-4-argon") == MODEL_PRICING_PER_1M["gemini-4-argon"]
    assert resolve_pricing("gemini-3.8-flash") == MODEL_PRICING_PER_1M["gemini-3.8-flash"]
    assert resolve_pricing("gemini-3.7-flash") == MODEL_PRICING_PER_1M["gemini-3.7-flash"]
    assert resolve_pricing("gemini-2.5-pro") == MODEL_PRICING_PER_1M["gemini-2.5-pro"]
    # Longest key must win: flash-lite before flash, gpt-4o-mini before gpt-4o
    assert resolve_pricing("gemini-2.5-flash-lite") == MODEL_PRICING_PER_1M["gemini-2.5-flash-lite"]
    assert resolve_pricing("gemini-2.5-flash") == MODEL_PRICING_PER_1M["gemini-2.5-flash"]
    assert resolve_pricing("gpt-4o-mini-2025") == MODEL_PRICING_PER_1M["gpt-4o-mini"]
    assert resolve_pricing("claude-sonnet-4-5") == MODEL_PRICING_PER_1M["claude-sonnet"]
    assert resolve_pricing("some-unknown-model") == MODEL_PRICING_PER_1M["default"]


def test_estimate_turn_cost_includes_cached_and_thinking() -> None:
    turn = TurnUsage(
        turn_index=1,
        model="gemini-4-neon",
        input_tokens=1_000_000,
        output_tokens=100_000,
        cached_tokens=1_000_000,
        thinking_tokens=100_000,
    )
    # 1M * 2.50 + (0.1M + 0.1M) * 15.00 + 1M * 0.25 = 2.50 + 3.00 + 0.25 = 5.75
    assert estimate_turn_cost(turn) == pytest.approx(5.75, rel=1e-6)


def test_parse_jsonl_transcript_multi_vendor_and_malformed(tmp_path: Path) -> None:
    log_path = tmp_path / "mixed_tokenhealth.jsonl"
    lines = [
        # Neon Studio turns_telemetry.jsonl format
        json.dumps(
            {
                "ts_utc": "2026-12-01T10:00:00Z",
                "session_id": "sess-1",
                "model": "gemini-4-hydrogen",
                "role": "web",
                "prompt_chars": 4000,
                "reply_chars": 800,
                "tool_calls_count": 2,
                "duration_s": 4.5,
            }
        ),
        # Malformed JSON line (must be skipped gracefully and counted)
        "{broken-json-line",
        # Non-dict JSON line (must be skipped and counted)
        "[1, 2, 3]",
        # Claude/Anthropic JSONL format
        json.dumps(
            {
                "timestamp": "2026-12-01T10:05:00Z",
                "model": "claude-sonnet-4-5",
                "usage": {
                    "input_tokens": 5000,
                    "output_tokens": 1000,
                    "cache_read_input_tokens": 15000,
                },
                "tool_calls": [{"name": "read_file"}],
            }
        ),
        # OpenAI / Codex format
        json.dumps(
            {
                "timestamp": "2026-12-01T10:10:00Z",
                "model": "gpt-4o",
                "usage": {
                    "prompt_tokens": 10000,
                    "completion_tokens": 500,
                    "prompt_tokens_details": {"cached_tokens": 4000},
                    "completion_tokens_details": {"reasoning_tokens": 200},
                },
            }
        ),
        # Gemini API usageMetadata format
        json.dumps(
            {
                "timestamp": "2026-12-01T10:15:00Z",
                "modelVersion": "gemini-2.5-pro",
                "usageMetadata": {
                    "promptTokenCount": 8000,
                    "candidatesTokenCount": 600,
                    "cachedContentTokenCount": 2000,
                    "thoughtsTokenCount": 300,
                },
            }
        ),
    ]
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    stats: dict[str, int] = {}
    turns = parse_jsonl_transcript(log_path, stats=stats)
    assert len(turns) == 4
    assert stats["skipped_lines"] == 2
    assert turns[0].input_tokens == 1000
    assert turns[0].output_tokens == 200
    assert turns[0].tool_calls == 2
    assert turns[0].latency_ms == pytest.approx(4500.0)
    assert turns[1].cached_tokens == 15000
    assert turns[2].input_tokens == 6000
    assert turns[2].thinking_tokens == 200
    assert turns[3].input_tokens == 6000
    assert turns[3].cached_tokens == 2000
    assert turns[3].thinking_tokens == 300


def test_parse_session_json_file_and_analyze_paths(tmp_path: Path) -> None:
    session_file = tmp_path / "session_01.json"
    payload = {
        "session_id": "web-sess-99",
        "model": "gemini-4-neon",
        "turns": [
            {
                "timestamp": "2026-12-01T12:00:00Z",
                "input_tokens": 10_000,
                "output_tokens": 1_000,
                "cached_tokens": 30_000,
                "latency_ms": 2000.0,
            },
            {
                "timestamp": "2026-12-01T12:30:00Z",
                "input_tokens": 12_000,
                "output_tokens": 1_500,
                "cached_tokens": 36_000,
                "latency_ms": 2500.0,
            },
        ],
    }
    session_file.write_text(json.dumps(payload), encoding="utf-8")

    report = analyze_paths([tmp_path])
    assert report["files_analyzed"] == 1
    assert report["total_turns"] == 2
    assert report["skipped_lines"] == 0
    assert report["cache_hit_ratio"] == pytest.approx(66_000 / 88_000, rel=1e-4)
    assert report["burn_rate"]["duration_seconds"] == pytest.approx(1800.0)
    assert report["burn_rate"]["tokens_per_hour"] > 0
    assert report["anomaly_flags"] == []

    md = format_forensics_markdown(report)
    assert "# Token Forensics Report" in md
    assert "gemini-4-neon" in md
    assert "None detected." in md


def test_anomaly_detection_bloat_cache_miss_retry_and_latency() -> None:
    turns = [
        TurnUsage(
            turn_index=i,
            timestamp=f"2026-12-01T10:0{i}:00Z",
            model="gemini-4-hydrogen",
            input_tokens=10_000 if i == 1 else 40_000 * i,
            output_tokens=40,
            cached_tokens=500,
            latency_ms=75_000.0,
        )
        for i in range(1, 7)
    ]
    report = analyze_turns(turns)
    flags = set(report["anomaly_flags"])
    assert "context_bloat" in flags
    assert "cache_miss_storm" in flags
    assert "retry_loop" in flags
    assert "web_latency_bottleneck" in flags
    assert len(report["top_expensive_turns"]) == 5

    md = format_forensics_markdown(report)
    assert "context_bloat" in md
    assert "cache_miss_storm" in md
    assert "retry_loop" in md
    assert "web_latency_bottleneck" in md


# ---------------------------------------------------------------------------
# 2. Orthogonal Consensus Gate & Verdict Parser
# ---------------------------------------------------------------------------


def test_consensus_pass_with_evidence_approved() -> None:
    obs = [
        Observation(
            agent_id="exec-1",
            role="executor",
            verdict="PASS",
            backend_or_model="gemini-4-neon",
            evidence_refs=["src/neon_studio/pack/forensics.py"],
        ),
        Observation(
            agent_id="qa-1",
            role="auditor",
            verdict="PASS",
            backend_or_model="gemini-4-hydrogen",
            evidence_refs=["tests/test_pack_intel.py:1-120"],
        ),
    ]
    res = evaluate_consensus(obs, require_orthogonal=True, min_agree=1, require_evidence=True)
    assert res["approved"] is True
    assert res["decision"] == "PASS"
    assert res["valid_pass_count"] == 1
    assert res["distinct_model_family"] is True
    assert len(res["evidence_sha256"]) == 64


def test_consensus_pass_without_evidence_rejected() -> None:
    obs = [
        Observation(
            agent_id="qa-1",
            role="auditor",
            verdict="PASS",
            backend_or_model="gemini-4-hydrogen",
            evidence_refs=[],
        )
    ]
    res = evaluate_consensus(obs, require_orthogonal=True, min_agree=1, require_evidence=True)
    assert res["approved"] is False
    assert res["decision"] == "INSUFFICIENT_EVIDENCE"
    assert len(res["downgraded"]) == 1
    assert res["downgraded"][0]["effective_verdict"] == "INSUFFICIENT_EVIDENCE"


def test_consensus_veto_overrides_pass_fail_closed() -> None:
    obs = [
        {
            "agent_id": "qa-1",
            "role": "auditor",
            "verdict": "PASS",
            "backend_or_model": "gemini-4-hydrogen",
            "evidence_refs": ["tests/test_pack_intel.py"],
        },
        {
            "agent_id": "sec-1",
            "role": "security",
            "verdict": "VETO",
            "backend_or_model": "claude-sonnet-4-5",
            "findings": ["Detected unredacted token in fixture"],
        },
    ]
    res = evaluate_consensus(obs, require_orthogonal=True, min_agree=1, require_evidence=True)
    assert res["approved"] is False
    assert res["decision"] == "VETO"
    assert res["veto_count"] == 1


def test_consensus_same_role_non_orthogonal_rejected() -> None:
    obs = [
        Observation(
            agent_id="exec-1",
            role="executor",
            verdict="PASS",
            backend_or_model="gemini-4-neon",
            evidence_refs=["src/a.py"],
        ),
        Observation(
            agent_id="exec-2",
            role="executor",
            verdict="PASS",
            backend_or_model="gemini-4-neon",
            evidence_refs=["src/b.py"],
        ),
    ]
    res = evaluate_consensus(obs, require_orthogonal=True, min_agree=1, require_evidence=True)
    assert res["approved"] is False
    assert res["decision"] == "NON_ORTHOGONAL"
    assert len(res["non_orthogonal_passes"]) == 2


def test_parse_auditor_verdict_structured_and_vague_prose() -> None:
    structured_pass = """
    Review complete.
    VERDICT: PASS
    EVIDENCE: src/neon_studio/pack/forensics.py, tests/test_pack_intel.py
    - Verified pricing lookup and anomaly thresholds.
    - All tests in `tests/test_pack_intel.py` passed.
    """
    parsed = parse_auditor_verdict(structured_pass)
    assert parsed["verdict"] == "PASS"
    assert parsed["explicit"] is True
    assert "src/neon_studio/pack/forensics.py" in parsed["evidence_refs"]
    assert "tests/test_pack_intel.py" in parsed["evidence_refs"]
    assert len(parsed["findings"]) == 2

    structured_veto = "**VERDICT:** VETO\n- [P0] Missing fail-closed check in `src/neon_studio/pack/consensus.py:88`"
    parsed_veto = parse_auditor_verdict(structured_veto)
    assert parsed_veto["verdict"] == "VETO"
    assert parsed_veto["explicit"] is True
    assert any("consensus.py" in ref for ref in parsed_veto["evidence_refs"])

    vague = "Everything looks great to me, nice work! Ship it."
    parsed_vague = parse_auditor_verdict(vague)
    assert parsed_vague["verdict"] == "ABSTAIN"
    assert parsed_vague["explicit"] is False


# ---------------------------------------------------------------------------
# 3. Zero-LLM Swarm Heartbeat
# ---------------------------------------------------------------------------


def test_swarm_heartbeat_healthy_stalled_looping_exhausted() -> None:
    hb = SwarmHeartbeat(stale_timeout_s=180.0, loop_repeat_threshold=3)
    now = 1_700_000_500.0

    # HEALTHY
    healthy = hb.evaluate_swarm_state(
        [
            {"ts_epoch": now - 90, "type": "step", "tool": "read_file", "target": "a.py"},
            {"ts_epoch": now - 20, "type": "step", "tool": "edit_file", "target": "b.py"},
        ],
        now_ts=now,
    )
    assert healthy["status"] == "HEALTHY"
    assert healthy["should_wake_human"] is False
    assert healthy["should_abort"] is False
    assert healthy["llm_calls_used"] == 0

    # STALLED
    stalled = hb.evaluate_swarm_state(
        [
            {"ts_epoch": now - 400, "type": "step", "progress": True},
            {"ts_epoch": now - 10, "type": "heartbeat", "progress": False},
        ],
        now_ts=now,
    )
    assert stalled["status"] == "STALLED"
    assert stalled["should_wake_human"] is True
    assert stalled["should_abort"] is False
    assert stalled["llm_calls_used"] == 0

    # LOOPING
    looping = hb.evaluate_swarm_state(
        [
            {"ts_epoch": now - 30, "type": "error", "error": "ModuleNotFoundError: foo"},
            {"ts_epoch": now - 20, "type": "error", "error": "ModuleNotFoundError: foo"},
            {"ts_epoch": now - 10, "type": "error", "error": "ModuleNotFoundError: foo"},
        ],
        now_ts=now,
    )
    assert looping["status"] == "LOOPING"
    assert looping["should_wake_human"] is True
    assert looping["should_abort"] is True
    assert looping["llm_calls_used"] == 0

    # EXHAUSTED (token auto-brake)
    exhausted = hb.evaluate_swarm_state(
        [
            {"ts_epoch": now - 5, "type": "auto_brake", "tokens": 115_000, "token_budget": 110_000},
        ],
        now_ts=now,
    )
    assert exhausted["status"] == "EXHAUSTED"
    assert exhausted["should_wake_human"] is True
    assert exhausted["should_abort"] is True
    assert exhausted["llm_calls_used"] == 0
