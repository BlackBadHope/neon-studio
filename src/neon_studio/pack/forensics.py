"""forensics.py — Pure-stdlib token usage & cost forensics for Neon Studio and agent JSONL logs."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules", ".venv", "venv", ".pytest_cache"})

# USD per 1M tokens: input, output, cached_input
MODEL_PRICING_PER_1M: dict[str, dict[str, float]] = {
    # Gemini 4 family
    "gemini-4-neon": {"input": 2.50, "output": 15.00, "cached_input": 0.25},
    "gemini-4-hydrogen": {"input": 1.25, "output": 10.00, "cached_input": 0.125},
    "gemini-4-carbon": {"input": 0.50, "output": 3.00, "cached_input": 0.05},
    "gemini-4-argon": {"input": 0.20, "output": 1.20, "cached_input": 0.02},
    # Gemini 3.8 / 3.7 Flash
    "gemini-3.8-flash": {"input": 0.30, "output": 2.50, "cached_input": 0.03},
    "gemini-3.7-flash": {"input": 0.30, "output": 2.50, "cached_input": 0.03},
    # Gemini 2.5 family
    "gemini-2.5-pro": {"input": 1.25, "output": 10.00, "cached_input": 0.3125},
    "gemini-2.5-flash-lite": {"input": 0.10, "output": 0.40, "cached_input": 0.025},
    "gemini-2.5-flash": {"input": 0.30, "output": 2.50, "cached_input": 0.075},
    # Cross-agent fallback keys (Claude / OpenAI / Codex)
    "claude-opus": {"input": 15.00, "output": 75.00, "cached_input": 1.50},
    "claude-sonnet": {"input": 3.00, "output": 15.00, "cached_input": 0.30},
    "claude-haiku": {"input": 0.80, "output": 4.00, "cached_input": 0.08},
    "gpt-5": {"input": 2.50, "output": 10.00, "cached_input": 0.625},
    "gpt-4o-mini": {"input": 0.15, "output": 0.60, "cached_input": 0.075},
    "gpt-4o": {"input": 2.50, "output": 10.00, "cached_input": 1.25},
    "codex": {"input": 2.00, "output": 8.00, "cached_input": 0.50},
    "o3": {"input": 2.00, "output": 8.00, "cached_input": 0.50},
    "default": {"input": 1.25, "output": 10.00, "cached_input": 0.25},
}

_SHORT_ALIASES: dict[str, str] = {
    "opus": "claude-opus",
    "sonnet": "claude-sonnet",
    "haiku": "claude-haiku",
    "neon": "gemini-4-neon",
    "hydrogen": "gemini-4-hydrogen",
    "carbon": "gemini-4-carbon",
    "argon": "gemini-4-argon",
}


@dataclass(frozen=True)
class TurnUsage:
    """Normalized token and latency record for a single model turn."""

    turn_index: int
    timestamp: str = ""
    model: str = "unknown"
    backend: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    cached_tokens: int = 0
    thinking_tokens: int = 0
    tool_calls: int = 0
    latency_ms: float = 0.0
    session_id: str = ""
    source: str = ""

    @property
    def total_input_context(self) -> int:
        return max(0, self.input_tokens) + max(0, self.cached_tokens)

    @property
    def total_tokens(self) -> int:
        return (
            max(0, self.input_tokens)
            + max(0, self.output_tokens)
            + max(0, self.cached_tokens)
            + max(0, self.thinking_tokens)
        )

    @property
    def cache_hit_ratio(self) -> float:
        denom = self.total_input_context
        return (max(0, self.cached_tokens) / denom) if denom > 0 else 0.0


def resolve_pricing(
    model: str,
    pricing_table: dict[str, dict[str, float]] | None = None,
) -> dict[str, float]:
    """Resolve USD/1M pricing for a model name using longest-key matching with safe fallback."""
    table = pricing_table or MODEL_PRICING_PER_1M
    norm = (model or "").strip().lower().replace("_", "-")
    if norm in table and norm != "default":
        return dict(table[norm])

    # Match longest non-default key first so e.g. gemini-2.5-flash-lite beats gemini-2.5-flash.
    candidates = sorted((k for k in table if k != "default"), key=len, reverse=True)
    for key in candidates:
        if key in norm:
            return dict(table[key])

    for alias, target in _SHORT_ALIASES.items():
        if alias in norm and target in table:
            return dict(table[target])

    return dict(table.get("default", MODEL_PRICING_PER_1M["default"]))


def estimate_turn_cost(
    turn: TurnUsage,
    pricing_table: dict[str, dict[str, float]] | None = None,
) -> float:
    """Estimate USD cost for a single TurnUsage (thinking tokens billed at output rate)."""
    rates = resolve_pricing(turn.model, pricing_table)
    in_tok = max(0, int(turn.input_tokens))
    out_tok = max(0, int(turn.output_tokens)) + max(0, int(turn.thinking_tokens))
    cached_tok = max(0, int(turn.cached_tokens))
    return (
        in_tok * rates["input"]
        + out_tok * rates["output"]
        + cached_tok * rates["cached_input"]
    ) / 1_000_000.0


def _as_int(val: Any) -> int:
    if isinstance(val, bool):
        return 0
    if isinstance(val, (int, float)) and val > 0:
        return int(val)
    return 0


def _as_float(val: Any) -> float:
    if isinstance(val, bool):
        return 0.0
    if isinstance(val, (int, float)) and val > 0:
        return float(val)
    return 0.0


def _parse_timestamp_epoch(ts: Any) -> float | None:
    if isinstance(ts, bool) or ts is None:
        return None
    if isinstance(ts, (int, float)):
        return float(ts) if ts > 0 else None
    if not isinstance(ts, str):
        return None
    text = ts.strip()
    if not text:
        return None
    try:
        return float(text)
    except ValueError:
        pass
    try:
        iso = text[:-1] + "+00:00" if text.endswith("Z") else text
        dt = datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        return None


def _extract_model(obj: dict[str, Any], default_model: str = "unknown") -> str:
    for container in (obj, obj.get("message"), obj.get("response"), obj.get("step_update"), obj.get("init")):
        if isinstance(container, dict):
            m = container.get("model") or container.get("modelVersion") or container.get("model_name")
            if isinstance(m, str) and m.strip():
                return m.strip()
    return default_model


def _extract_usage_dict(obj: dict[str, Any]) -> dict[str, Any]:
    for key in ("usage", "usageMetadata"):
        val = obj.get(key)
        if isinstance(val, dict):
            return val
    for nested_key in ("message", "response", "payload", "step_update"):
        nested = obj.get(nested_key)
        if isinstance(nested, dict):
            for key in ("usage", "usageMetadata"):
                val = nested.get(key)
                if isinstance(val, dict):
                    return val
    return obj


def _extract_tool_count(obj: dict[str, Any]) -> int:
    for key in ("tool_calls_count", "tool_count"):
        if key in obj:
            return _as_int(obj.get(key))
    raw_tc = obj.get("tool_calls")
    if isinstance(raw_tc, int) and not isinstance(raw_tc, bool):
        return max(0, raw_tc)
    if isinstance(raw_tc, list):
        return len(raw_tc)
    msg = obj.get("message")
    content = msg.get("content") if isinstance(msg, dict) else obj.get("content")
    if isinstance(content, list):
        return sum(
            1
            for block in content
            if isinstance(block, dict) and block.get("type") in {"tool_use", "function_call"}
        )
    return 0


def _extract_latency_ms(obj: dict[str, Any]) -> float:
    if "latency_ms" in obj:
        return _as_float(obj.get("latency_ms"))
    if "duration_ms" in obj:
        return _as_float(obj.get("duration_ms"))
    if "duration_s" in obj:
        return round(_as_float(obj.get("duration_s")) * 1000.0, 3)
    if "latency_s" in obj:
        return round(_as_float(obj.get("latency_s")) * 1000.0, 3)
    return 0.0


def _extract_tokens(obj: dict[str, Any], usage: dict[str, Any]) -> tuple[int, int, int, int]:
    """Return `(input_tokens, output_tokens, cached_tokens, thinking_tokens)` across schemas."""
    # Direct / Anthropic / Claude / Neon Studio normalized fields
    in_tok = _as_int(usage.get("input_tokens"))
    out_tok = _as_int(usage.get("output_tokens"))
    cached_tok = _as_int(
        usage.get("cached_tokens")
        or usage.get("cache_read_input_tokens")
        or usage.get("cache_read_tokens")
    )
    thinking_tok = _as_int(
        usage.get("thinking_tokens")
        or usage.get("reasoning_tokens")
        or usage.get("thoughtsTokenCount")
    )

    # OpenAI / Codex schema
    if in_tok == 0 and out_tok == 0 and ("prompt_tokens" in usage or "completion_tokens" in usage):
        prompt_tok = _as_int(usage.get("prompt_tokens"))
        out_tok = _as_int(usage.get("completion_tokens"))
        p_details = usage.get("prompt_tokens_details")
        if isinstance(p_details, dict):
            cached_tok = _as_int(p_details.get("cached_tokens"))
        c_details = usage.get("completion_tokens_details")
        if isinstance(c_details, dict) and thinking_tok == 0:
            thinking_tok = _as_int(c_details.get("reasoning_tokens"))
        in_tok = max(0, prompt_tok - cached_tok)

    # Gemini API usageMetadata schema
    if in_tok == 0 and out_tok == 0 and ("promptTokenCount" in usage or "candidatesTokenCount" in usage):
        prompt_tok = _as_int(usage.get("promptTokenCount"))
        out_tok = _as_int(usage.get("candidatesTokenCount"))
        cached_tok = _as_int(usage.get("cachedContentTokenCount"))
        if thinking_tok == 0:
            thinking_tok = _as_int(usage.get("thoughtsTokenCount"))
        in_tok = max(0, prompt_tok - cached_tok)

    # Neon Studio tokenhealth turns_telemetry.jsonl char-count fallback (~4 chars/token)
    if in_tok == 0 and out_tok == 0 and ("prompt_chars" in obj or "reply_chars" in obj):
        p_chars = _as_int(obj.get("prompt_chars"))
        r_chars = _as_int(obj.get("reply_chars"))
        if p_chars > 0:
            in_tok = max(1, p_chars // 4)
        if r_chars > 0:
            out_tok = max(1, r_chars // 4)

    return in_tok, out_tok, cached_tok, thinking_tok


def _record_to_turn(
    obj: dict[str, Any],
    *,
    turn_index: int,
    default_model: str,
    default_session_id: str,
    source: str,
) -> TurnUsage | None:
    usage = _extract_usage_dict(obj)
    in_tok, out_tok, cached_tok, thinking_tok = _extract_tokens(obj, usage)
    if in_tok == 0 and out_tok == 0 and cached_tok == 0 and thinking_tok == 0:
        return None
    ts_raw = obj.get("ts_utc") or obj.get("timestamp") or obj.get("time") or obj.get("ts") or ""
    ts_str = str(ts_raw).strip() if ts_raw is not None else ""
    backend = str(obj.get("backend") or obj.get("provider") or obj.get("role") or "").strip()
    session_id = str(obj.get("session_id") or obj.get("session") or default_session_id).strip()
    return TurnUsage(
        turn_index=turn_index,
        timestamp=ts_str,
        model=_extract_model(obj, default_model=default_model),
        backend=backend,
        input_tokens=in_tok,
        output_tokens=out_tok,
        cached_tokens=cached_tok,
        thinking_tokens=thinking_tok,
        tool_calls=_extract_tool_count(obj),
        latency_ms=_extract_latency_ms(obj),
        session_id=session_id,
        source=source,
    )


def parse_jsonl_with_stats(path: Path | str) -> tuple[list[TurnUsage], dict[str, int]]:
    """Parse a JSONL transcript or session JSON file and return `(turns, stats)`."""
    fpath = Path(path)
    source_label = fpath.name
    turns: list[TurnUsage] = []
    skipped_lines = 0
    total_lines = 0
    session_model = "unknown"
    session_id = fpath.stem

    raw_text = fpath.read_text(encoding="utf-8", errors="replace")

    # Support single-document session JSON files (`.json` or multi-line JSON object/array)
    if fpath.suffix.lower() == ".json":
        try:
            doc = json.loads(raw_text)
        except (json.JSONDecodeError, TypeError, ValueError):
            return [], {"total_lines": len(raw_text.splitlines()), "parsed_turns": 0, "skipped_lines": 1}

        items: list[Any] = []
        if isinstance(doc, dict):
            session_model = _extract_model(doc, default_model=session_model)
            session_id = str(doc.get("session_id") or doc.get("id") or session_id)
            for list_key in ("turns", "messages", "events", "history", "records"):
                candidate = doc.get(list_key)
                if isinstance(candidate, list):
                    items = candidate
                    break
            else:
                items = [doc]
        elif isinstance(doc, list):
            items = doc
        else:
            skipped_lines = 1

        idx = 0
        for item in items:
            total_lines += 1
            if not isinstance(item, dict):
                skipped_lines += 1
                continue
            turn = _record_to_turn(
                item,
                turn_index=idx + 1,
                default_model=session_model,
                default_session_id=session_id,
                source=source_label,
            )
            if turn is not None:
                idx += 1
                turns.append(turn)
        return turns, {"total_lines": total_lines, "parsed_turns": len(turns), "skipped_lines": skipped_lines}

    # Line-by-line JSONL parsing (resilient to malformed lines)
    idx = 0
    fallback_result: dict[str, Any] | None = None
    for raw_line in raw_text.splitlines():
        total_lines += 1
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except (json.JSONDecodeError, TypeError, ValueError):
            skipped_lines += 1
            continue
        if not isinstance(obj, dict):
            skipped_lines += 1
            continue

        ev = str(obj.get("event") or "").lower()
        if ev == "init":
            session_model = _extract_model(obj, default_model=session_model)
            if obj.get("session_id"):
                session_id = str(obj["session_id"])
            continue

        if ev == "result" and isinstance(obj.get("result"), dict):
            fallback_result = obj["result"]
            continue

        turn = _record_to_turn(
            obj,
            turn_index=idx + 1,
            default_model=session_model,
            default_session_id=session_id,
            source=source_label,
        )
        if turn is not None:
            idx += 1
            turns.append(turn)

    if not turns and fallback_result is not None:
        turn = _record_to_turn(
            fallback_result,
            turn_index=1,
            default_model=session_model,
            default_session_id=session_id,
            source=source_label,
        )
        if turn is not None:
            turns.append(turn)

    return turns, {"total_lines": total_lines, "parsed_turns": len(turns), "skipped_lines": skipped_lines}


def parse_jsonl_transcript(
    path: Path | str,
    *,
    stats: dict[str, int] | None = None,
) -> list[TurnUsage]:
    """Parse Neon Studio tokenhealth/session JSON(L) or Claude/Codex/Gemini JSONL logs gracefully."""
    turns, parsed_stats = parse_jsonl_with_stats(path)
    if stats is not None:
        stats.update(parsed_stats)
    return turns


def _detect_anomalies(
    turns: list[TurnUsage],
    *,
    cache_hit_ratio: float,
    avg_latency_ms: float,
) -> tuple[list[str], list[dict[str, Any]]]:
    flags: list[str] = []
    details: list[dict[str, Any]] = []

    if not turns:
        return flags, details

    # 1. context_bloat: input tokens growing >3x or exceeding 150k
    positive_inputs = [t.input_tokens for t in turns if t.input_tokens > 0]
    max_input = max((t.input_tokens for t in turns), default=0)
    growth_ratio = (max_input / positive_inputs[0]) if len(positive_inputs) >= 2 and positive_inputs[0] > 0 else 1.0
    if max_input > 150_000 or growth_ratio > 3.0:
        flags.append("context_bloat")
        details.append(
            {
                "flag": "context_bloat",
                "severity": "high",
                "message": (
                    f"Input tokens peaked at {max_input:,} "
                    f"(growth {growth_ratio:.2f}x from initial {positive_inputs[0] if positive_inputs else 0:,})."
                ),
                "max_input_tokens": max_input,
                "growth_ratio": round(growth_ratio, 2),
            }
        )

    # 2. cache_miss_storm: low cache hit ratio on long session >5 turns
    total_ctx = sum(t.total_input_context for t in turns)
    if len(turns) > 5 and total_ctx > 0 and cache_hit_ratio < 0.25:
        flags.append("cache_miss_storm")
        details.append(
            {
                "flag": "cache_miss_storm",
                "severity": "medium",
                "message": (
                    f"Low cache hit ratio ({cache_hit_ratio * 100:.1f}%) across {len(turns)} turns."
                ),
                "cache_hit_ratio": cache_hit_ratio,
                "turns": len(turns),
            }
        )

    # 3. retry_loop: repeated high-input, low-output turns (>=3 consecutive)
    streak = 0
    max_streak = 0
    for t in turns:
        is_high_in_low_out = t.input_tokens >= 2_000 and t.output_tokens <= max(200, int(t.input_tokens * 0.05))
        if is_high_in_low_out:
            streak += 1
            if streak > max_streak:
                max_streak = streak
        else:
            streak = 0
    if max_streak >= 3:
        flags.append("retry_loop")
        details.append(
            {
                "flag": "retry_loop",
                "severity": "high",
                "message": f"Detected {max_streak} consecutive high-input, low-output turns.",
                "consecutive_turns": max_streak,
            }
        )

    # 4. web_latency_bottleneck: avg latency > 60s
    if avg_latency_ms > 60_000.0:
        flags.append("web_latency_bottleneck")
        details.append(
            {
                "flag": "web_latency_bottleneck",
                "severity": "medium",
                "message": f"Average turn latency is {avg_latency_ms / 1000.0:.1f}s (>60s threshold).",
                "avg_latency_ms": round(avg_latency_ms, 2),
            }
        )

    return flags, details


def analyze_turns(
    turns: list[TurnUsage],
    *,
    pricing_table: dict[str, dict[str, float]] | None = None,
) -> dict[str, Any]:
    """Compute token totals, cache hit ratio, USD cost, burn rate, top turns, and anomaly flags."""
    total_input = sum(max(0, t.input_tokens) for t in turns)
    total_output = sum(max(0, t.output_tokens) for t in turns)
    total_cached = sum(max(0, t.cached_tokens) for t in turns)
    total_thinking = sum(max(0, t.thinking_tokens) for t in turns)
    total_tool_calls = sum(max(0, t.tool_calls) for t in turns)
    total_tokens = total_input + total_output + total_cached + total_thinking

    ctx_denom = total_input + total_cached
    cache_hit_ratio = round(total_cached / ctx_denom, 4) if ctx_denom > 0 else 0.0

    per_model: dict[str, dict[str, Any]] = {}
    scored_turns: list[tuple[float, TurnUsage]] = []
    total_cost = 0.0

    for t in turns:
        cost = estimate_turn_cost(t, pricing_table)
        total_cost += cost
        scored_turns.append((cost, t))
        bucket = per_model.setdefault(
            t.model,
            {
                "turns": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "cached_tokens": 0,
                "thinking_tokens": 0,
                "estimated_cost_usd": 0.0,
            },
        )
        bucket["turns"] += 1
        bucket["input_tokens"] += max(0, t.input_tokens)
        bucket["output_tokens"] += max(0, t.output_tokens)
        bucket["cached_tokens"] += max(0, t.cached_tokens)
        bucket["thinking_tokens"] += max(0, t.thinking_tokens)
        bucket["estimated_cost_usd"] = round(bucket["estimated_cost_usd"] + cost, 6)

    # Latency metrics
    latencies = [t.latency_ms for t in turns if t.latency_ms > 0]
    avg_latency_ms = round(sum(latencies) / len(latencies), 2) if latencies else 0.0

    # Burn rate: prefer timestamp span, fall back to summed latency
    epochs = [ep for ep in (_parse_timestamp_epoch(t.timestamp) for t in turns) if ep is not None]
    duration_s = 0.0
    if len(epochs) >= 2:
        span = max(epochs) - min(epochs)
        if span > 0:
            duration_s = span
    if duration_s <= 0.0 and latencies:
        duration_s = sum(latencies) / 1000.0

    if duration_s > 0.0:
        hours = duration_s / 3600.0
        tokens_per_hour = round(total_tokens / hours, 2)
        usd_per_hour = round(total_cost / hours, 4)
    else:
        tokens_per_hour = 0.0
        usd_per_hour = 0.0

    scored_turns.sort(key=lambda pair: (-pair[0], pair[1].turn_index))
    top_expensive_turns = [
        {
            "turn_index": t.turn_index,
            "model": t.model,
            "input_tokens": t.input_tokens,
            "output_tokens": t.output_tokens,
            "cached_tokens": t.cached_tokens,
            "thinking_tokens": t.thinking_tokens,
            "latency_ms": t.latency_ms,
            "estimated_cost_usd": round(cost, 6),
            "session_id": t.session_id,
            "source": t.source,
        }
        for cost, t in scored_turns[:5]
    ]

    anomaly_flags, anomalies = _detect_anomalies(
        turns,
        cache_hit_ratio=cache_hit_ratio,
        avg_latency_ms=avg_latency_ms,
    )

    return {
        "total_turns": len(turns),
        "total_input_tokens": total_input,
        "total_output_tokens": total_output,
        "total_cached_tokens": total_cached,
        "total_thinking_tokens": total_thinking,
        "total_tokens": total_tokens,
        "total_tool_calls": total_tool_calls,
        "cache_hit_ratio": cache_hit_ratio,
        "estimated_cost_usd": round(total_cost, 6),
        "avg_latency_ms": avg_latency_ms,
        "burn_rate": {
            "tokens_per_hour": tokens_per_hour,
            "usd_per_hour": usd_per_hour,
            "duration_seconds": round(duration_s, 3),
        },
        "per_model": per_model,
        "top_expensive_turns": top_expensive_turns,
        "anomaly_flags": anomaly_flags,
        "anomalies": anomalies,
    }


def _collect_input_files(paths: list[Path | str]) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()
    for raw in paths:
        p = Path(raw).expanduser().resolve()
        if not p.exists():
            raise FileNotFoundError(f"Forensics input path does not exist: {p}")
        if p.is_file():
            if p not in seen:
                seen.add(p)
                files.append(p)
            continue
        for cur_root, dirs, fnames in os.walk(p):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for fname in sorted(fnames):
                if fname.lower().endswith((".jsonl", ".json")):
                    fp = (Path(cur_root) / fname).resolve()
                    if fp not in seen:
                        seen.add(fp)
                        files.append(fp)
    return files


def analyze_paths(
    paths: list[Path | str],
    *,
    pricing_table: dict[str, dict[str, float]] | None = None,
) -> dict[str, Any]:
    """Parse and analyze one or more transcript files or directories."""
    files = _collect_input_files(paths)
    all_turns: list[TurnUsage] = []
    skipped_lines = 0
    for fpath in files:
        file_turns, stats = parse_jsonl_with_stats(fpath)
        all_turns.extend(file_turns)
        skipped_lines += stats["skipped_lines"]

    report = analyze_turns(all_turns, pricing_table=pricing_table)
    report["files_analyzed"] = len(files)
    report["skipped_lines"] = skipped_lines
    report["sources"] = [f.name for f in files]
    return report


def format_forensics_markdown(report: dict[str, Any]) -> str:
    """Format an `analyze_turns` / `analyze_paths` report into GitHub-flavored Markdown."""
    burn = report.get("burn_rate") or {}
    lines = [
        "# Token Forensics Report",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Total turns | {report.get('total_turns', 0)} |",
        f"| Input tokens | {report.get('total_input_tokens', 0):,} |",
        f"| Output tokens | {report.get('total_output_tokens', 0):,} |",
        f"| Cached tokens | {report.get('total_cached_tokens', 0):,} |",
        f"| Thinking tokens | {report.get('total_thinking_tokens', 0):,} |",
        f"| Cache hit ratio | {report.get('cache_hit_ratio', 0.0) * 100:.1f}% |",
        f"| Estimated cost (USD) | ${report.get('estimated_cost_usd', 0.0):.4f} |",
        f"| Burn rate | {burn.get('tokens_per_hour', 0.0):,.1f} tok/h (${burn.get('usd_per_hour', 0.0):.4f}/h) |",
        f"| Avg latency | {report.get('avg_latency_ms', 0.0):.1f} ms |",
    ]
    if "files_analyzed" in report:
        lines.append(f"| Files analyzed | {report['files_analyzed']} (skipped lines: {report.get('skipped_lines', 0)}) |")

    per_model = report.get("per_model") or {}
    if per_model:
        lines.extend(
            [
                "",
                "## Per-Model Breakdown",
                "",
                "| Model | Turns | Input | Output | Cached | Est. USD |",
                "|---|---:|---:|---:|---:|---:|",
            ]
        )
        for model, stats in sorted(per_model.items()):
            lines.append(
                f"| `{model}` | {stats['turns']} | {stats['input_tokens']:,} | "
                f"{stats['output_tokens']:,} | {stats['cached_tokens']:,} | "
                f"${stats['estimated_cost_usd']:.4f} |"
            )

    anomalies = report.get("anomalies") or []
    lines.extend(["", "## Anomaly Flags", ""])
    if anomalies:
        for item in anomalies:
            lines.append(f"- **`{item['flag']}`** ({item.get('severity', 'info')}): {item.get('message', '')}")
    else:
        lines.append("- None detected.")

    return "\n".join(lines)
