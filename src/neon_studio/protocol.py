"""protocol.py — Deterministic fenced-block tool-call protocol, <=22 KB bundle compaction, and reply sanitizer."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any

from neon_studio.policy import assert_no_secrets, strip_ansi_and_c0

FENCE_RE = re.compile(
    r"(?m)^[ \t]*(?P<fence>`{3,})(?P<kind>gemini-tool-call|gemini-tool-result|gemini-final)[ \t]*\r?\n"
    r"(?P<body>.*?)"
    r"(?:\r?\n|^)[ \t]*(?P=fence)[ \t]*$",
    re.DOTALL,
)

CALL_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,96}$")

UNCLOSED_PROTOCOL_FENCE_RE = re.compile(r"(?m)^[ \t]*`{3,}(?:gemini-tool-call|gemini-final)\b")

TRUNCATED_TOOL_CALL_HINT_RE = re.compile(
    r'"id"\s*:\s*"[A-Za-z0-9._:-]{1,96}"\s*,\s*"tool"\s*:\s*"[A-Za-z0-9_.-]+"'
    r'|"tool"\s*:\s*"(?:read_file|list_dir|search_text|file_sha256|create_file|patch_file|write_file|delete_file|rename_file|run_shell)"\s*,\s*"args"\s*:',
    re.DOTALL,
)


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON key: {k!r}")
        out[k] = v
    return out


def _reject_constant(val: str) -> None:
    raise ValueError(f"Unsupported JSON constant: {val}")


def loads_strict(raw: str) -> Any:
    return json.loads(raw, object_pairs_hook=_no_duplicate_keys, parse_constant=_reject_constant)


def payload_sha256(obj: Any) -> str:
    raw = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _validate_tool_call(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise ValueError("Tool call must be a JSON object.")
    call_id = item.get("id")
    tool = item.get("tool")
    args = item.get("args", {})
    if not isinstance(call_id, str) or not CALL_ID_RE.fullmatch(call_id):
        raise ValueError(f"Invalid tool call id: {call_id!r}")
    if not isinstance(tool, str) or not tool.strip():
        raise ValueError("Tool call 'tool' must be a non-empty string.")
    if not isinstance(args, dict):
        raise ValueError("Tool call 'args' must be a JSON object.")
    clean_tool = tool.strip()
    return {
        "id": call_id,
        "tool": clean_tool,
        "args": args,
        "payload_sha256": payload_sha256({"id": call_id, "tool": clean_tool, "args": args}),
    }


def _validate_final(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise ValueError("gemini-final block must be a JSON object.")
    summary = item.get("summary")
    status = item.get("status", "completed")
    if not isinstance(summary, str) or not summary.strip():
        raise ValueError("gemini-final requires a non-empty 'summary' string.")
    if not isinstance(status, str) or not status.strip():
        raise ValueError("gemini-final requires a non-empty 'status' string.")
    return {
        "role": str(item.get("role") or ""),
        "status": status.strip(),
        "summary": summary.strip(),
        "verdict": item.get("verdict"),
    }


def _classify_ui_strip_json(parsed: Any) -> str | None:
    """Identify leaked protocol JSON inside ```json fences strictly for UI display cleanup (NEVER executed)."""
    if isinstance(parsed, list) and parsed:
        if all(
            isinstance(x, dict)
            and isinstance(x.get("id"), str)
            and isinstance(x.get("tool"), str)
            and "ok" not in x
            for x in parsed
        ):
            return "gemini-tool-call"
        return None
    if isinstance(parsed, dict):
        if isinstance(parsed.get("id"), str) and isinstance(parsed.get("tool"), str) and "ok" not in parsed:
            return "gemini-tool-call"
        if (
            isinstance(parsed.get("summary"), str)
            and parsed.get("summary", "").strip()
            and isinstance(parsed.get("status"), str)
            and parsed.get("status", "").strip()
            and (
                str(parsed.get("role") or "").lower() in ("auditor", "arbiter", "executor")
                or "verdict" in parsed
            )
        ):
            return "gemini-final"
    return None


def extract_protocol_messages(text: str) -> dict[str, Any]:
    """Extract deterministic protocol blocks strictly from explicit fenced blocks (zero prose-JSON fallback)."""
    tool_calls: list[dict[str, Any]] = []
    finals: list[dict[str, Any]] = []
    tool_results: list[dict[str, Any]] = []
    parse_errors: list[str] = []

    raw_text = text or ""
    found_explicit = False

    for match in FENCE_RE.finditer(raw_text):
        found_explicit = True
        kind = match.group("kind")
        body = match.group("body").strip()
        if not body:
            parse_errors.append(f"Empty {kind} block")
            continue
        try:
            parsed = loads_strict(body)
        except Exception as exc:
            parse_errors.append(f"Invalid JSON in {kind}: {exc}")
            continue

        if kind == "gemini-tool-call":
            items = parsed if isinstance(parsed, list) else [parsed]
            for item in items:
                try:
                    tool_calls.append(_validate_tool_call(item))
                except Exception as exc:
                    parse_errors.append(f"Invalid tool call: {exc}")
        elif kind == "gemini-final":
            try:
                finals.append(_validate_final(parsed))
            except Exception as exc:
                parse_errors.append(f"Invalid gemini-final: {exc}")
        elif kind == "gemini-tool-result":
            tool_results.append(parsed)

    if not found_explicit and raw_text.strip():
        if UNCLOSED_PROTOCOL_FENCE_RE.search(raw_text):
            parse_errors.append("Unclosed gemini-tool-call or gemini-final fenced block (truncated response).")
        elif (
            TRUNCATED_TOOL_CALL_HINT_RE.search(raw_text)
            and '"ok"' not in raw_text
            and (raw_text.count("{") > raw_text.count("}") or raw_text.count("[") > raw_text.count("]"))
        ):
            parse_errors.append("Truncated or malformed gemini-tool-call JSON detected.")

    return {
        "tool_calls": tool_calls,
        "finals": finals,
        "tool_results": tool_results,
        "parse_errors": parse_errors,
    }


def clean_studio_reply(raw_text: str, fin: dict[str, Any] | None = None) -> str:
    """Preserve user-facing Markdown (including ```json blocks) while stripping internal protocol blocks."""
    cleaned = raw_text or ""
    cleaned = re.sub(
        r"(?ms)^[ \t]*`{3,}(?:gemini-final|gemini-tool-call|gemini-tool-result)[ \t]*\r?\n.*?^[ \t]*`{3,}[ \t]*$",
        "",
        cleaned,
    )

    def _maybe_strip_json_fence(m: re.Match[str]) -> str:
        body = (m.group("body") or "").strip()
        if not body:
            return m.group(0)
        try:
            parsed = loads_strict(body)
            kind = _classify_ui_strip_json(parsed)
            if kind in ("gemini-final", "gemini-tool-call"):
                return ""
        except Exception:
            if '"id"' in body and '"tool"' in body and '"args"' in body:
                return ""
        return m.group(0)

    cleaned = re.sub(
        r"(?ms)^[ \t]*(?P<f>`{3,})json[ \t]*\r?\n(?P<body>.*?)\r?\n[ \t]*(?P=f)[ \t]*$",
        _maybe_strip_json_fence,
        cleaned,
    )
    cleaned = re.sub(
        r"(?ms)(?:^[ \t]*(?:Фрагмент коду|Фрагмент кода|Code snippet)[ \t]*\r?\n)?^[ \t]*\{[^{}]*\"summary\"[^{}]*\}[ \t]*$",
        "",
        cleaned,
    )
    cleaned = re.sub(
        r"(?ms)^[ \t]*(?:Фрагмент коду|Фрагмент кода|Code snippet)[ \t]*\r?\n[ \t]*[\[{][^\n]*\r?\n[ \t]*\{?[ \t]*\"id\"\s*:\s*\"[^\"]+\"\s*,\s*\"tool\"\s*:\s*\"[^\"]+\".*?(?=\r?\n\r?\n|$)",
        "",
        cleaned,
    )
    cleaned = re.sub(r"\r?\n[ \t]*(?:Так|Да|Yes)[ \t]*$", "", cleaned).strip()
    if cleaned:
        return cleaned
    if fin and isinstance(fin.get("summary"), str) and fin["summary"].strip():
        return fin["summary"].strip()
    return ""


def format_tool_result(result_obj: dict[str, Any], *, compact: bool = False) -> str:
    if compact:
        serialized = json.dumps(result_obj, ensure_ascii=False, separators=(",", ":"))
    else:
        serialized = json.dumps(result_obj, ensure_ascii=False, indent=2)
    serialized = strip_ansi_and_c0(serialized)
    assert_no_secrets(serialized, context="gemini-tool-result")
    return f"```gemini-tool-result\n{serialized}\n```"


def _trim_value_for_budget(val: Any, char_budget: int) -> Any:
    """Proportionally trim large strings/lists inside a JSON value copy while keeping JSON valid."""
    if char_budget < 64:
        char_budget = 64
    if isinstance(val, str):
        if len(val) <= char_budget:
            return val
        marker = f"\n...[truncated {len(val) - char_budget} chars]"
        keep = max(16, char_budget - len(marker))
        return val[:keep] + marker
    if isinstance(val, list):
        kept: list[Any] = []
        used = 2
        reserve = 36
        for item in val:
            s = json.dumps(item, ensure_ascii=False, separators=(",", ":"))
            if used + len(s) + 1 + reserve <= char_budget:
                kept.append(item)
                used += len(s) + 1
            elif not kept and char_budget > 128:
                trimmed_item = _trim_value_for_budget(item, max(64, char_budget - reserve - 8))
                kept.append(trimmed_item)
                break
            else:
                break
        if len(kept) < len(val):
            kept.append({"_truncated_items": len(val) - len(kept)})
        return kept
    if isinstance(val, dict):
        out: dict[str, Any] = {}
        large_keys = (
            "content",
            "stdout",
            "stderr",
            "events",
            "entries",
            "hits",
            "matches",
            "lines",
            "items",
            "body",
            "text",
            "diff",
            "output",
            "findings",
            "data",
        )
        small_used = 2
        other_large: list[str] = []
        for k, v in val.items():
            encoded = json.dumps(v, ensure_ascii=False, separators=(",", ":"))
            if k not in large_keys and len(encoded) <= max(160, char_budget // 4):
                out[k] = v
                small_used += len(encoded) + len(k) + 4
            elif k not in large_keys:
                other_large.append(k)
        present_large = [k for k in large_keys if k in val] + other_large
        if present_large:
            rem = max(128, char_budget - small_used)
            per_key = max(96, rem // max(1, len(present_large)))
            for k in present_large:
                out[k] = _trim_value_for_budget(val[k], per_key)
        return out
    return val


def compact_json_payload(obj: Any, *, max_chars: int = 4000) -> str:
    """Serialize any JSON-compatible value within <=max_chars while preserving 100% valid JSON."""
    limit = max(128, int(max_chars))
    raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    if len(raw) <= limit:
        return raw

    budget = max(96, limit - 48)
    for _ in range(5):
        trimmed = _trim_value_for_budget(obj, budget)
        if isinstance(trimmed, dict):
            trimmed = dict(trimmed)
            trimmed["_truncated"] = True
        candidate = json.dumps(trimmed, ensure_ascii=False, separators=(",", ":"))
        if len(candidate) <= limit:
            return candidate
        budget = max(64, int(budget * 0.6))

    # Guaranteed valid-JSON envelope fallback if the root structure has too many tiny keys.
    preview_budget = max(32, limit - 96)
    fallback = {
        "_truncated": True,
        "original_chars": len(raw),
        "preview": raw[:preview_budget],
    }
    return json.dumps(fallback, ensure_ascii=False, separators=(",", ":"))


def truncate_text_or_json(text: str, *, max_chars: int = 4000) -> str:
    """Bound text to <=max_chars using JSON-aware compaction when the text is valid JSON."""
    raw = str(text or "")
    limit = max(128, int(max_chars))
    if len(raw) <= limit:
        return raw

    stripped = raw.strip()
    if stripped and stripped[0] in ("{", "["):
        try:
            parsed = json.loads(stripped)
            if isinstance(parsed, (dict, list)):
                return compact_json_payload(parsed, max_chars=limit)
        except Exception:
            pass

    marker = f"\n...[truncated {len(raw) - limit} chars]"
    keep = max(32, limit - len(marker))
    # Prefer cutting cleanly at a newline near the tail of the kept window.
    window = raw[:keep]
    last_nl = window.rfind("\n")
    if last_nl > int(keep * 0.7):
        window = window[:last_nl]
    return window + marker


def format_tool_results_bundle(
    results: list[dict[str, Any]],
    *,
    hint: str = "",
    max_bundle_chars: int = 22000,
    spill_dir: Path | str | None = None,
    spill_tag: str = "",
) -> str:
    """Format tool results within <=max_bundle_chars (~22 KB) with JSON-aware bounded compaction."""
    hint_clean = strip_ansi_and_c0(hint.strip()) if hint else ""
    if hint_clean:
        assert_no_secrets(hint_clean, context="gemini-tool-results hint")

    blocks = [format_tool_result(r, compact=False) for r in results]
    if hint_clean:
        blocks.append(hint_clean)
    out = "\n\n".join(blocks)

    if max_bundle_chars > 0 and len(out) > max_bundle_chars:
        blocks = [format_tool_result(r, compact=True) for r in results]
        if hint_clean:
            blocks.append(hint_clean)
        out = "\n\n".join(blocks)

    if max_bundle_chars > 0 and len(out) > max_bundle_chars and results:
        spill_rel = ""
        if spill_dir is not None:
            try:
                sp_dir = Path(spill_dir)
                sp_dir.mkdir(parents=True, exist_ok=True)
                safe_tag = re.sub(r"[^A-Za-z0-9_.-]+", "_", spill_tag or "bundle")
                sp_path = sp_dir / f"{safe_tag}.json"
                raw_dump = strip_ansi_and_c0(json.dumps(results, ensure_ascii=False, indent=2))
                assert_no_secrets(raw_dump, context="gemini-tool-results spill")
                sp_path.write_text(raw_dump, encoding="utf-8")
                spill_rel = str(sp_path)
            except Exception:
                spill_rel = ""

        hint_len = len(hint_clean) + 64 if hint_clean else 64
        per_item = max(800, (max_bundle_chars - hint_len - 80 * len(results)) // max(1, len(results)))
        trimmed_results: list[dict[str, Any]] = []
        for r in results:
            if not isinstance(r, dict):
                trimmed_results.append(r)
                continue
            r_copy = dict(r)
            raw_r = json.dumps(r_copy, ensure_ascii=False, separators=(",", ":"))
            if len(raw_r) > per_item:
                if "result" in r_copy:
                    r_copy["result"] = _trim_value_for_budget(r_copy["result"], max(512, per_item - 220))
                elif "error" in r_copy and isinstance(r_copy["error"], str):
                    r_copy["error"] = _trim_value_for_budget(r_copy["error"], max(512, per_item - 220))
                if spill_rel:
                    r_copy["_spilled_full_output"] = spill_rel
            trimmed_results.append(r_copy)

        blocks = [format_tool_result(r, compact=True) for r in trimmed_results]
        if hint_clean:
            blocks.append(hint_clean)
        out = "\n\n".join(blocks)

    out = strip_ansi_and_c0(out)
    assert_no_secrets(out, context="gemini-tool-results bundle")
    return out
