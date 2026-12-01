"""killswitch.py — 4-level fail-closed killswitch, multi-client hook installer, and opt-in Cloud PANIC sync.

Pure Python 3.10+ stdlib only. Zero network calls unless `sync_cloud_panic` is explicitly invoked.
"""
from __future__ import annotations

import copy
from enum import Enum
import json
import os
import re
import shutil
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from neon_studio.ledger import acquire_os_file_lock
from neon_studio.policy import KillswitchHalted, default_state_dir, utc_now

SCHEMA_VERSION = "neon-killswitch/v1"
CLOUD_CACHE_SCHEMA = "neon-killswitch-cloud-cache/v1"
MAX_CLOUD_RESPONSE_BYTES = 1024 * 1024
DEFAULT_HOOK_COMMAND = "neon-studio killswitch check"


class KillswitchPosture(str, Enum):
    """4-level safety posture ordered by severity 0..3."""

    OPEN = "OPEN"
    READ_ONLY = "READ_ONLY"
    LOCKDOWN = "LOCKDOWN"
    KILL = "KILL"


OPEN = KillswitchPosture.OPEN
READ_ONLY = KillswitchPosture.READ_ONLY
LOCKDOWN = KillswitchPosture.LOCKDOWN
KILL = KillswitchPosture.KILL

POSTURE_SEVERITY: dict[str, int] = {
    KillswitchPosture.OPEN.value: 0,
    KillswitchPosture.READ_ONLY.value: 1,
    KillswitchPosture.LOCKDOWN.value: 2,
    KillswitchPosture.KILL.value: 3,
}

_POSTURE_ALIASES: dict[str, str] = {
    "OPEN": KillswitchPosture.OPEN.value,
    "OFF": KillswitchPosture.OPEN.value,
    "NORMAL": KillswitchPosture.OPEN.value,
    "READ_ONLY": KillswitchPosture.READ_ONLY.value,
    "READONLY": KillswitchPosture.READ_ONLY.value,
    "READ-ONLY": KillswitchPosture.READ_ONLY.value,
    "RO": KillswitchPosture.READ_ONLY.value,
    "LOCKDOWN": KillswitchPosture.LOCKDOWN.value,
    "LOCK": KillswitchPosture.LOCKDOWN.value,
    "KILL": KillswitchPosture.KILL.value,
    "PANIC": KillswitchPosture.KILL.value,
    "HALT": KillswitchPosture.KILL.value,
    "HALTED": KillswitchPosture.KILL.value,
}

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

_NEON_HOOK_CMD_RE = re.compile(
    r"(?:(?:^|[\s\"'/\\])neon-studio(?:\.exe)?|(?:-m\s+neon_studio))(?:\s|$).*\bkillswitch\b.*\bcheck\b",
    re.IGNORECASE,
)

_HOOK_TARGETS: dict[str, dict[str, str]] = {
    "gemini-cli": {
        "canonical": "gemini-cli",
        "title": "Gemini CLI",
        "rel_path": ".gemini/settings.json",
        "event_key": "BeforeTool",
        "matcher": ".*",
        "mode": "event_group",
    },
    "gemini": {
        "canonical": "gemini-cli",
        "title": "Gemini CLI",
        "rel_path": ".gemini/settings.json",
        "event_key": "BeforeTool",
        "matcher": ".*",
        "mode": "event_group",
    },
    "claude": {
        "canonical": "claude",
        "title": "Claude Code",
        "rel_path": ".claude/settings.json",
        "event_key": "PreToolUse",
        "matcher": ".*",
        "mode": "event_group",
    },
    "codex": {
        "canonical": "codex",
        "title": "Codex CLI",
        "rel_path": ".codex/hooks.json",
        "event_key": "PreToolUse",
        "matcher": ".*",
        "mode": "event_group",
    },
    "cursor": {
        "canonical": "cursor",
        "title": "Cursor",
        "rel_path": ".cursor/hooks.json",
        "matcher": ".*",
        "mode": "cursor",
    },
    "antigravity": {
        "canonical": "antigravity",
        "title": "Antigravity",
        "rel_path": ".gemini/config/hooks.json",
        "event_key": "PreToolUse",
        "matcher": ".*",
        "mode": "event_group",
    },
}

CloudFetcher = Callable[[str, str, float], dict[str, Any]]


def normalize_posture(value: str | KillswitchPosture) -> str:
    """Normalize a posture name or raise ValueError if unrecognized."""
    raw = value.value if isinstance(value, KillswitchPosture) else str(value or "")
    cleaned = raw.strip().upper()
    if cleaned in _POSTURE_ALIASES:
        return _POSTURE_ALIASES[cleaned]
    raise ValueError(
        f"Invalid killswitch posture {value!r}; expected one of OPEN, READ_ONLY, LOCKDOWN, KILL."
    )


def _max_posture(a: str, b: str) -> str:
    return a if POSTURE_SEVERITY.get(a, 3) >= POSTURE_SEVERITY.get(b, 3) else b


def _atomic_write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}.tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def _create_backup(path: Path) -> Path:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    candidate = path.with_name(f"{path.name}.{ts}.bak")
    counter = 1
    while candidate.exists():
        candidate = path.with_name(f"{path.name}.{ts}.{counter}.bak")
        counter += 1
    shutil.copy2(path, candidate)
    return candidate


def _parse_state_file(path: Path, *, label: str) -> dict[str, Any]:
    """Read and parse a killswitch JSON state file fail-closed."""
    if not path.exists():
        return {
            "source": label,
            "path": str(path),
            "exists": False,
            "corrupt": False,
            "posture": OPEN.value,
            "reason": "",
            "updated_at": "",
        }
    try:
        raw = path.read_text(encoding="utf-8-sig")
        data = json.loads(raw)
    except Exception as exc:
        return {
            "source": label,
            "path": str(path),
            "exists": True,
            "corrupt": True,
            "posture": KILL.value,
            "reason": f"Corrupt {label} killswitch JSON ({type(exc).__name__}); fail-closed KILL",
            "updated_at": "",
        }

    if not isinstance(data, dict):
        return {
            "source": label,
            "path": str(path),
            "exists": True,
            "corrupt": True,
            "posture": KILL.value,
            "reason": f"Non-object {label} killswitch JSON ({type(data).__name__}); fail-closed KILL",
            "updated_at": "",
        }

    # Resolve explicit posture/mode first
    explicit_raw = data.get("posture") if data.get("posture") is not None else data.get("mode")
    posture = OPEN.value
    corrupt = False
    reason = str(data.get("reason") or "")
    updated_at = str(data.get("updated_at") or data.get("ts_utc") or "")

    if explicit_raw is not None and str(explicit_raw).strip():
        if not isinstance(explicit_raw, str):
            corrupt = True
            posture = KILL.value
            reason = f"Invalid non-string posture in {label} killswitch JSON; fail-closed KILL"
        else:
            try:
                posture = normalize_posture(explicit_raw)
            except ValueError:
                corrupt = True
                posture = KILL.value
                reason = f"Unknown posture {explicit_raw!r} in {label} killswitch JSON; fail-closed KILL"

    # Legacy boolean compatibility
    legacy_flags = (
        data.get("enabled") is True,
        data.get("halted") is True,
        data.get("global_enabled") is True,
        data.get("panic") is True,
    )
    if data.get("master_panic") is True:
        posture = KILL.value
        if not reason:
            reason = f"master_panic active in {label} killswitch state"
    elif any(legacy_flags) and posture == OPEN.value:
        posture = KILL.value
        if not reason:
            reason = f"Legacy killswitch flag active in {label} state"

    return {
        "source": label,
        "path": str(path),
        "exists": True,
        "corrupt": corrupt,
        "posture": posture,
        "reason": reason,
        "updated_at": updated_at,
    }


def _is_neon_killswitch_command(cmd: Any) -> bool:
    return isinstance(cmd, str) and bool(_NEON_HOOK_CMD_RE.search(cmd))


def _patch_event_group_hook(
    data: dict[str, Any],
    *,
    event_key: str,
    matcher: str,
    command: str,
) -> tuple[dict[str, Any], str]:
    updated = copy.deepcopy(data)
    hooks = updated.get("hooks")
    if hooks is None:
        hooks = {}
        updated["hooks"] = hooks
    if not isinstance(hooks, dict):
        raise ValueError("'hooks' field must be a JSON object")

    entries = hooks.get(event_key)
    if entries is None:
        entries = []
        hooks[event_key] = entries
    if not isinstance(entries, list):
        raise ValueError(f"'hooks.{event_key}' field must be a JSON array")

    found_any = False
    changed = False
    for group in entries:
        if not isinstance(group, dict):
            continue
        inner = group.get("hooks")
        if not isinstance(inner, list):
            continue
        for item in inner:
            if isinstance(item, dict) and _is_neon_killswitch_command(item.get("command")):
                found_any = True
                if item.get("command") != command:
                    item["command"] = command
                    changed = True
                if len(inner) == 1 and group.get("matcher") != matcher:
                    group["matcher"] = matcher
                    changed = True

    if found_any:
        return updated, ("updated" if changed else "unchanged")

    entries.append(
        {
            "matcher": matcher,
            "hooks": [
                {
                    "type": "command",
                    "command": command,
                }
            ],
        }
    )
    return updated, "installed"


def _patch_cursor_hook(
    data: dict[str, Any],
    *,
    matcher: str,
    command: str,
) -> tuple[dict[str, Any], str]:
    updated = copy.deepcopy(data)
    if "version" not in updated:
        updated["version"] = 1
    hooks = updated.get("hooks")
    if hooks is None:
        hooks = {}
        updated["hooks"] = hooks
    if not isinstance(hooks, dict):
        raise ValueError("'hooks' field in Cursor hooks.json must be a JSON object")

    statuses: list[str] = []
    for key in ("beforeShellExecution", "beforeMCPExecution"):
        items = hooks.get(key)
        if items is None:
            items = []
            hooks[key] = items
        if not isinstance(items, list):
            raise ValueError(f"'hooks.{key}' in Cursor hooks.json must be a JSON array")

        found = False
        changed = False
        for entry in items:
            if isinstance(entry, dict) and _is_neon_killswitch_command(entry.get("command")):
                found = True
                if entry.get("command") != command:
                    entry["command"] = command
                    changed = True
                if entry.get("failClosed") is not True:
                    entry["failClosed"] = True
                    changed = True
                if entry.get("matcher") != matcher:
                    entry["matcher"] = matcher
                    changed = True
        if found:
            statuses.append("updated" if changed else "unchanged")
        else:
            items.append(
                {
                    "command": command,
                    "matcher": matcher,
                    "failClosed": True,
                }
            )
            statuses.append("installed")

    if all(s == "unchanged" for s in statuses):
        return updated, "unchanged"
    if any(s == "installed" for s in statuses) and not any(s == "updated" for s in statuses):
        return updated, "installed"
    return updated, "updated"


def _validate_cloud_url(cloud_url: str, *, allow_loopback_http: bool = False) -> str:
    cleaned = (cloud_url or "").strip().rstrip("/")
    if not cleaned:
        raise ValueError("cloud_url must be a non-empty HTTPS URL.")
    parsed = urllib.parse.urlparse(cleaned)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"cloud_url must include a valid host (got {cloud_url!r}).")
    if scheme == "https":
        return cleaned
    if scheme == "http" and allow_loopback_http and host in _LOOPBACK_HOSTS:
        return cleaned
    raise ValueError(
        f"Cloud PANIC sync requires https:// (got {cloud_url!r})."
    )


def _default_cloud_fetch(endpoint: str, api_key: str, timeout_s: float) -> dict[str, Any]:
    req = urllib.request.Request(
        endpoint,
        method="GET",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Accept": "application/json",
            "User-Agent": "neon-studio-killswitch/1.0",
        },
    )
    with urllib.request.urlopen(req, timeout=max(0.5, float(timeout_s))) as resp:
        raw = resp.read(MAX_CLOUD_RESPONSE_BYTES + 1)
        if len(raw) > MAX_CLOUD_RESPONSE_BYTES:
            raise ValueError("Cloud PANIC response exceeded maximum allowed size.")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Cloud PANIC response must be a JSON object.")
        return data


class KillswitchManager:
    """4-level fail-closed killswitch reading local + external state with atomic writes & hook installation."""

    def __init__(
        self,
        state_dir: Path | None = None,
        external_dir: Path | None = None,
    ) -> None:
        self.state_dir = (
            Path(state_dir).expanduser().resolve()
            if state_dir is not None
            else default_state_dir()
        )
        self.external_dir = (
            Path(external_dir).expanduser().resolve()
            if external_dir is not None
            else (Path.home() / ".agent-killswitch").resolve()
        )
        self.local_path = self.state_dir / "killswitch.json"
        self.external_path = self.external_dir / "state.json"
        self.cloud_cache_path = self.state_dir / "killswitch_cloud_cache.json"
        self._lock_path = self.state_dir / ".killswitch.lock"

    def _read_cloud_cache(self) -> tuple[dict[str, Any] | None, dict[str, Any]]:
        if not self.cloud_cache_path.exists():
            return None, {
                "source": "cloud_cache",
                "path": str(self.cloud_cache_path),
                "exists": False,
                "corrupt": False,
                "posture": OPEN.value,
                "reason": "",
                "updated_at": "",
            }
        try:
            data = json.loads(self.cloud_cache_path.read_text(encoding="utf-8-sig"))
        except Exception as exc:
            return None, {
                "source": "cloud_cache",
                "path": str(self.cloud_cache_path),
                "exists": True,
                "corrupt": True,
                "posture": KILL.value,
                "reason": f"Corrupt cloud panic cache ({type(exc).__name__}); fail-closed KILL",
                "updated_at": "",
            }
        if not isinstance(data, dict):
            return None, {
                "source": "cloud_cache",
                "path": str(self.cloud_cache_path),
                "exists": True,
                "corrupt": True,
                "posture": KILL.value,
                "reason": "Non-object cloud panic cache; fail-closed KILL",
                "updated_at": "",
            }
        posture = OPEN.value
        if data.get("master_panic") is True:
            posture = KILL.value
        elif isinstance(data.get("posture"), str) and data["posture"].strip():
            try:
                posture = normalize_posture(data["posture"])
            except ValueError:
                posture = KILL.value
        return data, {
            "source": "cloud_cache",
            "path": str(self.cloud_cache_path),
            "exists": True,
            "corrupt": False,
            "posture": posture,
            "reason": str(data.get("reason") or ""),
            "updated_at": str(data.get("fetched_at") or ""),
        }

    def status(self) -> dict[str, Any]:
        """Return effective 4-level posture merged fail-closed across local, external, and cloud cache."""
        local_src = _parse_state_file(self.local_path, label="local")
        ext_src = _parse_state_file(self.external_path, label="external")
        cloud_payload, cloud_src = self._read_cloud_cache()

        sources = [local_src, ext_src, cloud_src]
        effective = OPEN.value
        winner = local_src
        for src in sources:
            cand = src["posture"]
            if POSTURE_SEVERITY.get(cand, 3) > POSTURE_SEVERITY.get(effective, 3):
                effective = cand
                winner = src
            elif cand == effective and src.get("corrupt") and not winner.get("corrupt"):
                winner = src
            elif cand == effective and src.get("exists") and not winner.get("exists"):
                winner = src

        reason = winner.get("reason") or ""
        updated_at = winner.get("updated_at") or local_src.get("updated_at") or ext_src.get("updated_at") or ""

        return {
            "posture": effective,
            "severity": POSTURE_SEVERITY[effective],
            "active": effective != OPEN.value,
            "allows_read": effective in (OPEN.value, READ_ONLY.value),
            "allows_write": effective == OPEN.value,
            "reason": reason,
            "updated_at": updated_at,
            "sources": {
                "local": local_src,
                "external": ext_src,
                "cloud_cache": cloud_src,
            },
            "cloud_panic": cloud_payload,
        }

    def trip(
        self,
        mode: str | KillswitchPosture = KILL.value,
        reason: str = "Manual PANIC",
        actor: str = "owner",
    ) -> dict[str, Any]:
        """Atomically latch local killswitch to the specified posture under an OS file lock."""
        posture = normalize_posture(mode)
        payload = {
            "schema_version": SCHEMA_VERSION,
            "posture": posture,
            "mode": posture,
            "enabled": posture != OPEN.value,
            "halted": posture in (LOCKDOWN.value, KILL.value),
            "reason": str(reason or "Manual PANIC"),
            "actor": str(actor or "owner"),
            "updated_at": utc_now(),
        }
        with acquire_os_file_lock(self._lock_path):
            _atomic_write_json(self.local_path, payload)
        return self.status()

    def reset(
        self,
        actor: str = "owner",
        reason: str = "Cleared by owner",
    ) -> dict[str, Any]:
        """Atomically clear the local killswitch back to OPEN under an OS file lock."""
        payload = {
            "schema_version": SCHEMA_VERSION,
            "posture": OPEN.value,
            "mode": OPEN.value,
            "enabled": False,
            "halted": False,
            "reason": str(reason or "Cleared by owner"),
            "actor": str(actor or "owner"),
            "updated_at": utc_now(),
        }
        with acquire_os_file_lock(self._lock_path):
            _atomic_write_json(self.local_path, payload)
        return self.status()

    def check_action(self, action: str = "write") -> dict[str, Any]:
        """Enforce killswitch posture for an action ('read' vs 'write'/mutating). Raises KillswitchHalted."""
        st = self.status()
        posture = st["posture"]
        act = (action or "write").strip().lower()

        if posture in (KILL.value, LOCKDOWN.value):
            raise KillswitchHalted(
                f"Killswitch {posture} active (action={act!r}): {st['reason'] or 'halted'}"
            )
        if posture == READ_ONLY.value and act != "read":
            raise KillswitchHalted(
                f"Killswitch READ_ONLY active; mutating action {act!r} blocked: {st['reason'] or 'read-only mode'}"
            )
        return st

    def install_hooks(
        self,
        targets: tuple[str, ...] | list[str] = ("gemini-cli", "claude", "codex", "cursor"),
        *,
        dry_run: bool = False,
        home_dir: Path | None = None,
        command: str = DEFAULT_HOOK_COMMAND,
    ) -> list[dict[str, Any]]:
        """Idempotently install Neon Studio killswitch PreToolUse/BeforeTool hooks for AI coding clients."""
        resolved_home = (
            Path(home_dir).expanduser().resolve()
            if home_dir is not None
            else Path.home().resolve()
        )
        results: list[dict[str, Any]] = []
        seen_canon: set[str] = set()

        for raw_target in targets:
            key = str(raw_target or "").strip().lower()
            spec = _HOOK_TARGETS.get(key)
            if spec is None:
                raise ValueError(
                    f"Unsupported hook target {raw_target!r}; supported: gemini-cli, claude, codex, cursor, antigravity"
                )
            canon = spec["canonical"]
            if canon in seen_canon:
                continue
            seen_canon.add(canon)

            cfg_path = resolved_home / spec["rel_path"]
            existed = cfg_path.exists()
            try:
                if existed:
                    raw_text = cfg_path.read_text(encoding="utf-8-sig")
                    existing_data = json.loads(raw_text) if raw_text.strip() else {}
                    if not isinstance(existing_data, dict):
                        raise ValueError("Configuration root must be a JSON object")
                else:
                    existing_data = {}

                if spec["mode"] == "cursor":
                    patched, change_state = _patch_cursor_hook(
                        existing_data,
                        matcher=spec["matcher"],
                        command=command,
                    )
                else:
                    patched, change_state = _patch_event_group_hook(
                        existing_data,
                        event_key=spec["event_key"],
                        matcher=spec["matcher"],
                        command=command,
                    )
            except Exception as exc:
                results.append(
                    {
                        "target": canon,
                        "title": spec["title"],
                        "path": str(cfg_path),
                        "status": "error",
                        "changed": False,
                        "dry_run": bool(dry_run),
                        "backup": None,
                        "command": command,
                        "error": str(exc),
                    }
                )
                continue

            changed = change_state in ("installed", "updated")
            backup_path: str | None = None
            status_label = change_state
            if dry_run:
                if change_state == "installed":
                    status_label = "would_install"
                elif change_state == "updated":
                    status_label = "would_update"
            elif changed:
                if existed:
                    backup_path = str(_create_backup(cfg_path))
                _atomic_write_json(cfg_path, patched)

            results.append(
                {
                    "target": canon,
                    "title": spec["title"],
                    "path": str(cfg_path),
                    "status": status_label,
                    "changed": changed,
                    "dry_run": bool(dry_run),
                    "backup": backup_path,
                    "command": command,
                    "error": None,
                }
            )
        return results

    def sync_cloud_panic(
        self,
        cloud_url: str,
        api_key: str,
        *,
        timeout_s: float = 5.0,
        cache_ttl_s: float = 15.0,
        allow_loopback_http: bool = False,
        fetcher: CloudFetcher | None = None,
    ) -> dict[str, Any]:
        """Opt-in HTTPS Cloud PANIC sync with local TTL cache and tighten-only local latching."""
        base_url = _validate_cloud_url(cloud_url, allow_loopback_http=allow_loopback_http)
        token = (api_key or "").strip()
        if not token:
            raise ValueError("api_key is required for Cloud PANIC sync.")

        now_epoch = time.time()
        cached_payload, _ = self._read_cloud_cache()
        if (
            isinstance(cached_payload, dict)
            and cached_payload.get("cloud_url") == base_url
            and isinstance(cached_payload.get("fetched_epoch"), (int, float))
            and (now_epoch - float(cached_payload["fetched_epoch"])) <= max(0.0, float(cache_ttl_s))
        ):
            out = dict(cached_payload)
            out["from_cache"] = True
            return out

        endpoint = f"{base_url}/api/v1/killswitch/state"
        fetch_fn = fetcher if fetcher is not None else _default_cloud_fetch
        remote = fetch_fn(endpoint, token, float(timeout_s))
        if not isinstance(remote, dict):
            raise ValueError("Cloud PANIC fetcher must return a JSON object.")

        master_panic = bool(remote.get("master_panic") is True)
        raw_posture = remote.get("posture") or remote.get("mode")
        if master_panic:
            remote_posture = KILL.value
        elif isinstance(raw_posture, str) and raw_posture.strip():
            remote_posture = normalize_posture(raw_posture)
        else:
            remote_posture = OPEN.value

        reason = str(remote.get("reason") or ("Cloud master_panic active" if master_panic else ""))
        cache_doc = {
            "schema_version": CLOUD_CACHE_SCHEMA,
            "cloud_url": base_url,
            "master_panic": master_panic,
            "posture": remote_posture,
            "reason": reason,
            "fetched_at": utc_now(),
            "fetched_epoch": now_epoch,
            "from_cache": False,
        }

        with acquire_os_file_lock(self._lock_path):
            _atomic_write_json(self.cloud_cache_path, cache_doc)
            # Tighten-only local latch if remote requests a stricter posture
            local_cur = _parse_state_file(self.local_path, label="local")
            if POSTURE_SEVERITY[remote_posture] > POSTURE_SEVERITY.get(local_cur["posture"], 0):
                latch_payload = {
                    "schema_version": SCHEMA_VERSION,
                    "posture": remote_posture,
                    "mode": remote_posture,
                    "enabled": True,
                    "halted": remote_posture in (LOCKDOWN.value, KILL.value),
                    "reason": reason or f"Cloud PANIC latch ({remote_posture})",
                    "actor": "cloud-panic-sync",
                    "updated_at": utc_now(),
                }
                _atomic_write_json(self.local_path, latch_payload)

        return cache_doc


__all__ = [
    "KillswitchPosture",
    "KillswitchManager",
    "KillswitchHalted",
    "OPEN",
    "READ_ONLY",
    "LOCKDOWN",
    "KILL",
    "POSTURE_SEVERITY",
    "DEFAULT_HOOK_COMMAND",
    "normalize_posture",
]
