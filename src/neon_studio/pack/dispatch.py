"""dispatch.py — Safe Local Loopback Fleet Dispatcher for Neon Studio."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import random
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any
from urllib import error as urlerr
from urllib import parse as urlparse
from urllib import request as urlreq

from neon_studio.policy import redact_secrets

DEFAULT_LOOPBACK_URL = "http://127.0.0.1:18955"
DEFAULT_MAX_PROMPT_BYTES = 28 * 1024
MAX_SAFE_AUDITOR_CONCURRENCY = 4
MAX_SAFE_EXECUTOR_CONCURRENCY = 1
MAX_DISPATCH_TASKS = 32


def validate_loopback_url(base_url: str) -> str:
    parsed = urlparse.urlparse(base_url.strip())
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}")
    host = (parsed.hostname or "").lower()
    if host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError(f"Fleet dispatch is restricted to loopback hosts only, got {host!r}")
    return base_url.rstrip("/")


def compute_safe_concurrency(
    tasks: list[dict[str, Any]],
    *,
    requested: int,
    default_role: str = "auditor",
    allow_unsafe: bool = False,
) -> int:
    has_exec = default_role == "executor" or any(
        str(t.get("role") or default_role).strip().lower() == "executor" for t in tasks
    )
    cap = MAX_DISPATCH_TASKS if allow_unsafe else (
        MAX_SAFE_EXECUTOR_CONCURRENCY if has_exec else MAX_SAFE_AUDITOR_CONCURRENCY
    )
    return max(1, min(int(requested), len(tasks), cap))


def validate_and_scrub_tasks(
    tasks: list[dict[str, Any]],
    *,
    default_role: str = "auditor",
    max_prompt_bytes: int = DEFAULT_MAX_PROMPT_BYTES,
) -> list[dict[str, Any]]:
    if not isinstance(tasks, list) or not (1 <= len(tasks) <= MAX_DISPATCH_TASKS):
        raise ValueError(f"tasks must be a JSON array with 1..{MAX_DISPATCH_TASKS} items")
    cleaned: list[dict[str, Any]] = []
    for idx, raw in enumerate(tasks, start=1):
        if not isinstance(raw, dict):
            raise ValueError(f"Task #{idx} must be a JSON object")
        wid = str(raw.get("id") or f"W{idx:02d}").strip()
        prompt = str(raw.get("prompt") or "").strip()
        if not prompt:
            raise ValueError(f"Task {wid} has an empty prompt")
        scrubbed = redact_secrets(prompt)
        nbytes = len(scrubbed.encode("utf-8"))
        if max_prompt_bytes > 0 and nbytes > max_prompt_bytes:
            raise ValueError(f"Task {wid} exceeds max_prompt_bytes ({nbytes} > {max_prompt_bytes})")
        role = str(raw.get("role") or default_role).strip().lower()
        if role not in ("auditor", "executor"):
            raise ValueError(f"Task {wid} has invalid role {role!r}")
        cleaned.append({
            "id": wid, "title": str(raw.get("title") or f"dispatch-{wid}").strip(),
            "prompt": scrubbed, "role": role,
            "model": str(raw.get("model") or "").strip(),
            "reasoning": str(raw.get("reasoning") or "high").strip(),
            "prompt_bytes": nbytes,
        })
    return cleaned


def _http_json(
    base_url: str, csrf_token: str, method: str, path: str,
    payload: dict[str, Any] | None = None, timeout: float = 30.0,
) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8") if payload is not None else None
    parsed = urlparse.urlparse(base_url)
    headers = {
        "Host": parsed.netloc, "Origin": f"{parsed.scheme}://{parsed.netloc}",
        "Sec-Fetch-Site": "same-origin", "Content-Type": "application/json; charset=utf-8",
    }
    if csrf_token:
        headers["X-Neon-CSRF"] = csrf_token
    req = urlreq.Request(f"{base_url}{path}", data=data, method=method, headers=headers)
    try:
        with urlreq.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urlerr.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except ValueError:
            body = {"ok": False, "error": raw[:300]}
        return exc.code, body


def _run_single_task(
    task: dict[str, Any], *, base_url: str, csrf_token: str,
    default_model: str, timeout_s: float, poll_s: float,
) -> dict[str, Any]:
    t0 = time.monotonic()
    wid, model = task["id"], task["model"] or default_model
    code, s_res = _http_json(
        base_url, csrf_token, "POST", "/api/sessions",
        {"title": task["title"], "role": task["role"], "model": model},
    )
    if code not in (200, 201) or not s_res.get("ok"):
        return {"id": wid, "ok": False, "error": f"create_session HTTP {code}", "elapsed_s": round(time.monotonic() - t0, 2)}
    sid = str((s_res.get("session") or {}).get("id") or "")
    completed, enqueued = False, False
    try:
        deadline, attempt = t0 + timeout_s, 0
        while time.monotonic() < deadline:
            attempt += 1
            c_code, c_res = _http_json(
                base_url, csrf_token, "POST", "/api/chat",
                {"session_id": sid, "message": task["prompt"], "role": task["role"], "model": model, "reasoning": task["reasoning"]},
            )
            if c_code in (200, 202) and c_res.get("ok"):
                enqueued = True
                break
            if c_code == 409:
                time.sleep(min(8.0, (0.5 * (2 ** min(attempt, 4))) + random.uniform(0.1, 0.5)))
                continue
            return {"id": wid, "session_id": sid, "ok": False, "error": f"enqueue HTTP {c_code}", "elapsed_s": round(time.monotonic() - t0, 2)}
        if not enqueued:
            return {"id": wid, "session_id": sid, "ok": False, "error": "enqueue timeout", "elapsed_s": round(time.monotonic() - t0, 2)}
        while time.monotonic() < deadline:
            time.sleep(max(0.2, poll_s))
            g_code, g_res = _http_json(base_url, csrf_token, "GET", f"/api/sessions/{sid}")
            if g_code != 200 or not g_res.get("ok"):
                continue
            sess = g_res.get("session") or {}
            status = str(sess.get("status") or "").lower()
            if status in ("idle", "done", "completed", "error", "failed"):
                msgs = [m for m in (sess.get("messages") or []) if m.get("role") == "assistant"]
                text = str(msgs[-1].get("content") or "") if msgs else ""
                ok = status not in ("error", "failed") and bool(text.strip())
                completed = True
                return {
                    "id": wid, "session_id": sid, "ok": ok, "text": text, "chars": len(text),
                    "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest() if text else "",
                    "error": "" if ok else f"status={status}",
                    "elapsed_s": round(time.monotonic() - t0, 2),
                }
        return {"id": wid, "session_id": sid, "ok": False, "error": "poll timeout", "elapsed_s": round(time.monotonic() - t0, 2)}
    finally:
        if enqueued and not completed and sid:
            try:
                _http_json(base_url, csrf_token, "POST", "/api/chat/cancel", {"session_id": sid}, timeout=5.0)
            except Exception:
                pass
        if sid:
            try:
                _http_json(base_url, csrf_token, "DELETE", f"/api/sessions/{sid}", timeout=5.0)
            except Exception:
                pass


def render_dispatch_markdown(results: list[dict[str, Any]], *, run_tag: str, model: str, workers: int) -> str:
    ordered = sorted(results, key=lambda r: str(r.get("id") or ""))
    ok_n = sum(1 for r in ordered if r.get("ok"))
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    lines = [
        f"# Neon Studio Fleet Dispatch `{run_tag}` ({ok_n}/{len(ordered)} OK)",
        f"- UTC: `{now}` | Model: `{model}` | Concurrency: `{workers}`",
        "",
        "| Worker | Status | Elapsed (s) | Chars | SHA-256 (12) |",
        "|---|---|---|---|---|",
    ]
    for r in ordered:
        st = "OK" if r.get("ok") else f"FAIL: {str(r.get('error') or '')[:60]}"
        lines.append(
            f"| `{r.get('id', '-')}` | {st} | {r.get('elapsed_s', 0)} | "
            f"{r.get('chars', 0)} | `{str(r.get('sha256') or '-')[:12]}` |"
        )
    lines.append("")
    for r in ordered:
        lines.append(f"## {r.get('id', '-')}")
        lines.append(str(r.get("text") or "") if r.get("ok") else f"**ERROR:** {r.get('error')}")
        lines.append("")
    return "\n".join(lines)


def run_dispatch(
    tasks: list[dict[str, Any]],
    *,
    base_url: str = DEFAULT_LOOPBACK_URL,
    csrf_token: str = "",
    model: str = "auto",
    concurrency: int = 2,
    timeout_s: float = 180.0,
    poll_s: float = 2.0,
    dry_run: bool = False,
    out_path: Path | None = None,
) -> dict[str, Any]:
    clean_url = validate_loopback_url(base_url)
    clean_tasks = validate_and_scrub_tasks(tasks)
    workers = compute_safe_concurrency(clean_tasks, concurrency)
    run_tag = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    if dry_run:
        return {"ok": True, "dry_run": True, "run_tag": run_tag, "workers": workers, "tasks": len(clean_tasks)}
    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [
            pool.submit(_run_single_task, clean_url, csrf_token, t, model=model, timeout_s=timeout_s, poll_s=poll_s)
            for t in clean_tasks
        ]
        for fut in as_completed(futs):
            results.append(fut.result())
    md = render_dispatch_markdown(results, run_tag=run_tag, model=model, workers=workers)
    md_sha = hashlib.sha256(md.encode("utf-8")).hexdigest()
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(md, encoding="utf-8")
    ok_n = sum(1 for r in results if r.get("ok"))
    return {"ok": ok_n == len(results), "ok_count": ok_n, "total": len(results), "sha256": md_sha, "markdown": md}
