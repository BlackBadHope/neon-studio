"""protocol.py — Deterministic fenced-block tool-call protocol for Web Gemini Ultra / Gemini 4 Neon."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from neon_studio.policy import assert_no_secrets

FENCE_RE = re.compile(
    r"(?m)^[ \t]*(?P<fence>`{3,})(?P<kind>gemini-tool-call|gemini-tool-result|gemini-final)[ \t]*\r?\n"
    r"(?P<body>.*?)"
    r"(?:\r?\n|^)[ \t]*(?P=fence)[ \t]*$",
    re.DOTALL,
)

CALL_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,96}$")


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


def _classify_fallback_json(parsed: Any) -> tuple[str | None, list[Any]]:
    """Classify raw/generic-fenced JSON when Gemini Web strips markdown fence headers."""
    if isinstance(parsed, list) and parsed:
        if all(
            isinstance(x, dict)
            and isinstance(x.get("id"), str)
            and isinstance(x.get("tool"), str)
            and "ok" not in x
            for x in parsed
        ):
            return "gemini-tool-call", parsed
        return None, []
    if isinstance(parsed, dict):
        if isinstance(parsed.get("id"), str) and isinstance(parsed.get("tool"), str) and "ok" not in parsed:
            return "gemini-tool-call", [parsed]
        if (
            isinstance(parsed.get("summary"), str)
            and parsed.get("summary", "").strip()
            and isinstance(parsed.get("status"), str)
            and parsed.get("status", "").strip()
            and (
                str(parsed.get("role") or "").lower() in ("auditor", "executor")
                or "verdict" in parsed
            )
        ):
            return "gemini-final", [parsed]
    return None, []


def _extract_fallback_json_candidates(text: str) -> list[str]:
    out: list[str] = []
    decoder = json.JSONDecoder()
    i = 0
    n = len(text)
    while i < n:
        if text[i] in "{[":
            try:
                _, end = decoder.raw_decode(text, i)
                out.append(text[i:end])
                i = end
                continue
            except json.JSONDecodeError:
                pass
        i += 1
    return out


def extract_protocol_messages(text: str) -> dict[str, Any]:
    """Extract deterministic protocol blocks from a Gemini Web response."""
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
        for snippet in _extract_fallback_json_candidates(raw_text):
            try:
                parsed = loads_strict(snippet)
            except Exception:
                continue
            kind, items = _classify_fallback_json(parsed)
            if kind == "gemini-tool-call":
                for item in items:
                    try:
                        tool_calls.append(_validate_tool_call(item))
                    except Exception as exc:
                        parse_errors.append(f"Invalid tool call: {exc}")
            elif kind == "gemini-final":
                for item in items:
                    try:
                        finals.append(_validate_final(item))
                    except Exception as exc:
                        parse_errors.append(f"Invalid gemini-final: {exc}")

    return {
        "tool_calls": tool_calls,
        "finals": finals,
        "tool_results": tool_results,
        "parse_errors": parse_errors,
    }


def format_tool_result(result_obj: dict[str, Any]) -> str:
    serialized = json.dumps(result_obj, ensure_ascii=False, indent=2)
    assert_no_secrets(serialized, context="gemini-tool-result")
    return f"```gemini-tool-result\n{serialized}\n```"


def format_tool_results_bundle(results: list[dict[str, Any]], *, hint: str = "") -> str:
    blocks = [format_tool_result(r) for r in results]
    if hint:
        blocks.append(hint.strip())
    out = "\n\n".join(blocks)
    assert_no_secrets(out, context="gemini-tool-results bundle")
    return out
