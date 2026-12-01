"""policy.py — Fail-closed workspace path jail, secret scrubber, optional killswitch, and shell classifier."""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


class PolicyError(Exception):
    """Base error for Neon Studio security policy violations."""


class PathJailError(PolicyError):
    """Raised when a path attempts to escape the workspace jail or access restricted files."""


class SecretLeakError(PolicyError):
    """Raised when a secret or credential is detected in outbound or tool content."""


class KillswitchHalted(PolicyError):
    """Raised when the user's local killswitch is triggered or malformed."""


class CommandPolicyError(PolicyError):
    """Raised when a shell command is denied by policy."""


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def default_state_dir() -> Path:
    """Return the user-scoped Neon Studio runtime state directory (~/.neon-studio)."""
    env_home = os.environ.get("NEON_STUDIO_HOME", "").strip()
    if env_home:
        return Path(env_home).expanduser().resolve()
    return (Path.home() / ".neon-studio").resolve()


# --------------------------------------------------------------------------- Workspace Path Jail

_WIN_RESERVED_NAMES = frozenset(
    {
        "con", "prn", "aux", "nul",
        "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
        "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9",
    }
)

_SENSITIVE_DIR_NAMES = frozenset(
    {
        ".ssh",
        ".gnupg",
        ".aws",
        "user data",
        "secrets",
    }
)

_SENSITIVE_FILE_NAMES = frozenset(
    {
        ".env",
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
        "credentials.json",
        "service-account.json",
        ".npmrc",
        ".pypirc",
        ".netrc",
    }
)

_SENSITIVE_EXTENSIONS = frozenset({".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx"})

_SAFE_ENV_EXAMPLES = frozenset({".env.example", ".env.sample", ".env.template", ".env.dist"})


def _is_sensitive_relative(rel_parts: tuple[str, ...]) -> str | None:
    for part in rel_parts[:-1]:
        low = part.lower()
        if low in _SENSITIVE_DIR_NAMES:
            return f"Restricted directory component: {part!r}"
    if rel_parts:
        name = rel_parts[-1]
        low = name.lower()
        if low in _SAFE_ENV_EXAMPLES:
            return None
        if low == ".env" or low.startswith(".env."):
            return f"Restricted environment file: {name!r}"
        if low in _SENSITIVE_FILE_NAMES:
            return f"Restricted credential file: {name!r}"
        for ext in _SENSITIVE_EXTENSIONS:
            if low.endswith(ext):
                return f"Restricted key/certificate file: {name!r}"
    return None


def _validate_raw_path_string(raw: str) -> None:
    if not isinstance(raw, str) or not raw.strip():
        raise PathJailError("Path must be a non-empty string.")
    if "\x00" in raw:
        raise PathJailError("Null byte not allowed in path.")
    stripped = raw.strip()
    if stripped.startswith("\\\\") or stripped.startswith("//"):
        raise PathJailError(f"UNC/network paths are forbidden: {raw!r}")

    # Normalize slashes for component inspection
    norm = stripped.replace("\\", "/")
    # Strip Windows drive prefix like C:/ for component checks
    comp_str = norm
    if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":":
        comp_str = norm[2:]
    if ":" in comp_str:
        raise PathJailError(f"NTFS alternate data streams / colons are forbidden: {raw!r}")

    parts = [p for p in comp_str.split("/") if p]
    for part in parts:
        if part == "..":
            raise PathJailError(f"Parent traversal '..' is forbidden: {raw!r}")
        if part.endswith(".") or part.endswith(" "):
            if part not in (".",):
                raise PathJailError(f"Trailing dot or space in path component is forbidden: {part!r}")
        stem = part.split(".")[0].lower()
        if stem in _WIN_RESERVED_NAMES:
            raise PathJailError(f"Windows reserved device name is forbidden: {part!r}")


def resolve_workspace_path(
    target: str | Path,
    workspace_root: str | Path | None = None,
    *,
    allow_missing: bool = False,
    allow_sensitive: bool = False,
) -> Path:
    """Resolve and strictly jail a path inside workspace_root (fail-closed)."""
    root = Path(workspace_root).resolve() if workspace_root is not None else Path.cwd().resolve()
    raw = str(target)
    _validate_raw_path_string(raw)

    candidate = Path(raw)
    if candidate.is_absolute():
        joined = candidate
    else:
        joined = root / candidate

    # Walk existing prefix to catch symlinks/junctions escaping root
    try:
        resolved = joined.resolve(strict=False)
    except Exception as exc:
        raise PathJailError(f"Failed to resolve path {raw!r}: {exc}") from exc

    # Ensure resolved path is inside root (handles alternate drives on Windows too)
    try:
        rel = resolved.relative_to(root)
    except ValueError as exc:
        raise PathJailError(f"Path {raw!r} escapes workspace root {str(root)!r}") from exc

    # Also verify no intermediate existing symlink points outside root
    cur = root
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            link_target = cur.resolve(strict=False)
            try:
                link_target.relative_to(root)
            except ValueError as exc:
                raise PathJailError(f"Symlink {str(cur)!r} escapes workspace root.") from exc

    if not allow_sensitive:
        reason = _is_sensitive_relative(rel.parts)
        if reason:
            raise PathJailError(reason)

    if not allow_missing and not resolved.exists():
        raise PathJailError(f"Path does not exist: {raw!r}")

    return resolved


# --------------------------------------------------------------------------- Secret Scrubber

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("openai_key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{24,}\b")),
)

_ASSIGNMENT_SECRET_RE = re.compile(
    r"(?im)(?<![A-Za-z0-9_])"
    r"(?P<key>(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|client[_-]?secret|private[_-]?key|password|passwd|db[_-]?password|integrity[_-]?api[_-]?key))"
    r"\s*(?:=|:)\s*(?P<q>\\?['\"])?(?P<val>[^\s'\"`,;}{\\]{12,})(?:\\?['\"])?"
)

_PLACEHOLDER_HINTS = (
    "example",
    "placeholder",
    "changeme",
    "your_",
    "your-",
    "replace_",
    "dummy",
    "fake",
    "xxxx",
    "****",
    "none",
    "absent",
    "disabled",
    "unconfigured",
    "unavailable",
    "not_configured",
    "<",
    "${",
    "env.",
    "os.environ",
)

_FILENAME_EXTS = (".py", ".js", ".ts", ".json", ".yaml", ".yml", ".md", ".txt", ".sh", ".ps1", ".html", ".css")


def _is_false_positive_value(val: str, *, quoted: bool = False) -> bool:
    low = val.lower().strip()
    if _SHA256_HEX_RE.fullmatch(val):
        return True
    if any(low.endswith(ext) for ext in _FILENAME_EXTS):
        return True
    if any(h in low for h in _PLACEHOLDER_HINTS):
        return True
    # Unquoted snake_case or dotted identifier (e.g. api_key = config.api_key_name)
    if not quoted and re.fullmatch(r"[a-z_][a-z0-9_.]*", val) and ("_" in val or "." in val):
        return True
    return False


def find_secrets(text: str) -> list[dict[str, str]]:
    """Return a list of detected secret kinds and safe snippets (never raw secret values)."""
    if not text:
        return []
    hits: list[dict[str, str]] = []
    for kind, pattern in _SECRET_PATTERNS:
        for m in pattern.finditer(text):
            raw = m.group(0)
            if _SHA256_HEX_RE.fullmatch(raw):
                continue
            hits.append({"kind": kind, "preview": f"{raw[:6]}...[redacted]"})
    for m in _ASSIGNMENT_SECRET_RE.finditer(text):
        key = m.group("key")
        val = m.group("val")
        if _is_false_positive_value(val, quoted=bool(m.group("q"))):
            continue
        hits.append({"kind": f"assignment:{key.lower()}", "preview": f"{key}=***[redacted]"})
    return hits


def assert_no_secrets(text: str, *, context: str = "payload") -> None:
    """Fail-closed check: raise SecretLeakError if any secret pattern is found."""
    hits = find_secrets(text)
    if hits:
        kinds = ", ".join(sorted({h["kind"] for h in hits}))
        raise SecretLeakError(f"Secret detected in {context} ({kinds}). Blocked fail-closed.")


def redact_secrets(text: str) -> str:
    """Redact detected secrets from text for safe logging or artifact storage."""
    if not text:
        return text
    out = text
    for kind, pattern in _SECRET_PATTERNS:
        out = pattern.sub(f"[REDACTED:{kind}]", out)

    def _repl(m: re.Match[str]) -> str:
        val = m.group("val")
        if _is_false_positive_value(val, quoted=bool(m.group("q"))):
            return m.group(0)
        return f"{m.group('key')}=[REDACTED]"

    return _ASSIGNMENT_SECRET_RE.sub(_repl, out)


# --------------------------------------------------------------------------- Optional User Killswitch

def check_killswitch(state_dir: Path | None = None) -> dict[str, Any]:
    """Check optional ~/.neon-studio/killswitch.json.

    Default absent = allowed.
    Fail-closed ONLY if the file exists and is explicitly triggered or malformed.
    """
    base = Path(state_dir) if state_dir is not None else default_state_dir()
    ks_path = base / "killswitch.json"
    if not ks_path.exists():
        return {"halted": False, "source": "absent", "path": str(ks_path)}

    try:
        raw = ks_path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except Exception as exc:
        raise KillswitchHalted(f"Killswitch file {ks_path} is malformed ({exc}); halting fail-closed.") from exc

    if not isinstance(data, dict):
        raise KillswitchHalted(f"Killswitch file {ks_path} must be a JSON object; halting fail-closed.")

    is_halted = bool(data.get("halted") or data.get("enabled") or data.get("active"))
    if is_halted:
        reason = str(data.get("reason") or "Triggered by user killswitch.json")
        raise KillswitchHalted(f"Killswitch ACTIVE ({ks_path}): {reason}")

    return {"halted": False, "source": str(ks_path), "path": str(ks_path)}


# --------------------------------------------------------------------------- Cross-Platform Shell Classifier

_DENIED_SHELL_RE = re.compile(
    r"(?i)("
    r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+(/|~|\$HOME|\*|\.\.)|"
    r"\brm\s+-[a-z]*f[a-z]*r[a-z]*\s+(/|~|\$HOME|\*|\.\.)|"
    r"\bRemove-Item\b[^\n]*-Recurse[^\n]*-Force|"
    r"\b(mkfs|fdisk|parted|diskpart|format\.com|shred|wipefs)\b|"
    r"\bdd\s+if=|"
    r"\b(shutdown|reboot|poweroff|halt|Stop-Computer|Restart-Computer)\b|"
    r"\b(Invoke-Expression|iex)\b|"
    r"\b(curl|wget)\b[^\n|]*\|\s*(sh|bash|zsh|pwsh|powershell)\b|"
    r"\breg(\.exe)?\s+(delete|add)\b|"
    r"\bchmod\s+-R\s+777\s+/|"
    r"\bgit\s+push\s+[^\n]*--force\b|"
    r"\bgit\s+reset\s+--hard\b|"
    r"\b(DROP\s+DATABASE|DROP\s+TABLE|TRUNCATE\s+TABLE)\b|"
    r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;"
    r")"
)

_MUTATING_OPERATORS_RE = re.compile(
    r"(?:>>|(?<![0-9&])>(?!\s*(?:/dev/null|\$null|NUL)\b)|`|\$\(|&&|\|\||;)"
)

_SENSITIVE_OR_ESCAPE_SHELL_RE = re.compile(
    r"(?i)("
    r"(?:^|[\s\"'=,/\\])\.\.(?:$|[\s\"'/\\])|"
    r"(?:^|[\s\"'=])~(?:/|\\|$|\s)|"
    r"\$HOME\b|%USERPROFILE%|%APPDATA%|\$env:|"
    r"(?:^|[\s\"'=])[A-Za-z]:[\\/]|"
    r"(?:^|[\s\"'=])/(?:etc|root|home|Users|var|proc|sys)\b|"
    r"(?:^|[\s\"'=/\\])\.env(?:\.[A-Za-z0-9_-]+)?\b|"
    r"(?:^|[\s\"'=/\\])\.ssh\b|"
    r"\b(?:id_rsa|id_ed25519|id_ecdsa)\b|"
    r"\.(?:pem|key|pfx|p12|kdbx)\b|"
    r"\bprintenv\b|\b(?:Get-ChildItem|Get-Item|dir|ls)\s+Env:|"
    r"^\s*(?:env|set)\s*$"
    r")"
)

_RO_LEADING_RE = re.compile(
    r"(?i)^\s*("
    r"git\s+(status|log|diff|show|branch|rev-parse|ls-files|tag|describe)\b|"
    r"(ls|dir|pwd|whoami|uname|hostname|date|id|which|where)\b|"
    r"(cat|head|tail|wc|rg|grep|egrep|fgrep|stat|file|sha256sum|shasum)\b|"
    r"(Get-ChildItem|Get-Content|Select-String|Test-Path|Get-Item|Get-FileHash|Get-Location|Get-Date)\b|"
    r"(python|python3|py)\s+(-[A-Za-z0-9.]+\s+)*(--version|-V|-m\s+(pytest|unittest|py_compile))\b|"
    r"pytest\b|"
    r"(node|npm|cargo|go|rustc)\s+(--version|-v|version)\b"
    r")"
)

_MUTATING_KEYWORDS_RE = re.compile(
    r"(?i)\b("
    r"rm|rmdir|mv|cp|mkdir|touch|tee|truncate|chmod|chown|ln|install|sed\s+-i|perl\s+-i|"
    r"Remove-Item|Set-Content|Add-Content|Out-File|Clear-Content|Move-Item|Copy-Item|Rename-Item|New-Item|"
    r"git\s+(commit|push|pull|merge|rebase|checkout|reset|clean|cherry-pick|stash|add)|"
    r"(pip|pip3|npm|yarn|pnpm|cargo|apt|apt-get|brew)\s+(install|uninstall|remove|upgrade|add|publish)|"
    r"kill|pkill|killall|Stop-Process|Stop-Service|Start-Service|Restart-Service"
    r")\b"
)


def classify_shell_command(command: str) -> str:
    """Classify a shell command as 'ro', 'mutating', or 'denied'."""
    cmd = (command or "").strip()
    if not cmd or len(cmd) > 4000:
        return "denied"
    try:
        assert_no_secrets(cmd, context="shell_command")
    except SecretLeakError:
        return "denied"
    if _DENIED_SHELL_RE.search(cmd):
        return "denied"
    if _SENSITIVE_OR_ESCAPE_SHELL_RE.search(cmd):
        return "denied"
    if _MUTATING_KEYWORDS_RE.search(cmd):
        return "mutating"
    if _MUTATING_OPERATORS_RE.search(cmd):
        return "mutating"
    if _RO_LEADING_RE.search(cmd):
        return "ro"
    return "mutating"


# --------------------------------------------------------------------------- ANSI / Control Stripping & Silent Subprocess

_ANSI_OSC_RE = re.compile(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)")
_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_C0_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def strip_ansi_and_c0(text: str) -> str:
    """Strip ANSI escape sequences and C0 control chars while preserving tabs and newlines."""
    if not text:
        return ""
    cleaned = _ANSI_OSC_RE.sub("", text)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    cleaned = cleaned.replace("\x1b", "")
    return _C0_CTRL_RE.sub("", cleaned)


def hidden_subprocess_kwargs() -> dict[str, Any]:
    """Return Windows subprocess kwargs (STARTUPINFO SW_HIDE + CREATE_NO_WINDOW) to prevent console popups."""
    if sys.platform != "win32":
        return {}
    si = subprocess.STARTUPINFO()
    si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    si.wShowWindow = 0  # SW_HIDE
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return {"startupinfo": si, "creationflags": flags}

