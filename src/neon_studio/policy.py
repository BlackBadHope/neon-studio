"""policy.py — Fail-closed workspace path jail, secret scrubber, optional killswitch, and shell classifier."""
from __future__ import annotations

import datetime as _dt
import json
import os
import re
import shlex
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


class P0HaltError(PolicyError):
    """Raised when p0_halt.lock is present and blocks mutating operations."""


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
        ".kube",
        ".docker",
        ".neon-studio",
        "chrome-profile",
        "user data",
        "secrets",
        ".mozilla",
        "google-chrome",
        "microsoft-edge",
        "brave-browser",
        "chromium",
    }
)

_SENSITIVE_SUBPATH_SEQUENCES: tuple[tuple[str, ...], ...] = (
    ("google", "chrome"),
    ("microsoft", "edge"),
    ("mozilla", "firefox"),
    ("application support", "firefox"),
    ("application support", "google", "chrome"),
    ("application support", "microsoft edge"),
    ("application support", "chromium"),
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
        ".git-credentials",
        ".bash_history",
        ".zsh_history",
        ".python_history",
        ".pgpass",
        ".my.cnf",
        "kubeconfig",
        "killswitch.json",
        "p0_ledger.jsonl",
        "p0_halt.lock",
        "idempotency.jsonl",
        "cookies",
        "cookies-journal",
        "cookies.sqlite",
        "login data",
        "login data-journal",
        "logins.json",
        "local state",
        "web data",
        "key4.db",
        "key3.db",
        "cert9.db",
    }
)

_SENSITIVE_EXTENSIONS = frozenset({".pem", ".key", ".p12", ".pfx", ".jks", ".kdbx"})

_SAFE_ENV_EXAMPLES = frozenset({".env.example", ".env.sample", ".env.template", ".env.dist"})


def _is_junction_or_symlink(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except OSError:
        pass
    is_junc = getattr(path, "is_junction", None)
    if callable(is_junc):
        try:
            if is_junc():
                return True
        except OSError:
            pass
    return False


def _is_sensitive_relative(rel_parts: tuple[str, ...]) -> str | None:
    low_parts = tuple(p.lower() for p in rel_parts)
    for part, low in zip(rel_parts, low_parts):
        if low in _SENSITIVE_DIR_NAMES:
            return f"Restricted directory component: {part!r}"
    for seq in _SENSITIVE_SUBPATH_SEQUENCES:
        seq_len = len(seq)
        if seq_len <= len(low_parts):
            for idx in range(len(low_parts) - seq_len + 1):
                if low_parts[idx : idx + seq_len] == seq:
                    return f"Restricted browser/profile directory: {'/'.join(rel_parts[idx : idx + seq_len])!r}"
    if rel_parts:
        name = rel_parts[-1]
        low = low_parts[-1]
        if low in _SAFE_ENV_EXAMPLES:
            return None
        if low == ".env" or low.startswith(".env."):
            return f"Restricted environment file: {name!r}"
        if low in _SENSITIVE_FILE_NAMES:
            return f"Restricted credential/state file: {name!r}"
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
    # Reject Windows drive-relative paths (e.g. D:file.txt or D:) and strip drive prefix C:/
    comp_str = norm
    if len(norm) >= 2 and norm[0].isalpha() and norm[1] == ":":
        if len(norm) == 2 or norm[2] != "/":
            raise PathJailError(f"Drive-relative paths are forbidden: {raw!r}")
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


def _check_intermediate_links(root: Path, parts: tuple[str, ...]) -> None:
    cur = root
    for part in parts:
        cur = cur / part
        if _is_junction_or_symlink(cur):
            link_target = cur.resolve(strict=False)
            try:
                link_target.relative_to(root)
            except ValueError as exc:
                raise PathJailError(f"Symlink/junction {str(cur)!r} escapes workspace root.") from exc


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
        try:
            lexical_rel = candidate.relative_to(root)
        except ValueError:
            lexical_rel = None
    else:
        joined = root / candidate
        lexical_rel = candidate

    # Walk pre-resolution lexical prefix to catch symlinks/junctions escaping root
    if lexical_rel is not None:
        raw_parts = tuple(p for p in lexical_rel.parts if p not in ("", "."))
        _check_intermediate_links(root, raw_parts)

    try:
        resolved = joined.resolve(strict=False)
    except Exception as exc:
        raise PathJailError(f"Failed to resolve path {raw!r}: {exc}") from exc

    # Ensure resolved path is inside root (handles alternate drives on Windows too)
    try:
        rel = resolved.relative_to(root)
    except ValueError as exc:
        raise PathJailError(f"Path {raw!r} escapes workspace root {str(root)!r}") from exc

    # Also verify no post-resolution intermediate symlink or NTFS junction points outside root
    _check_intermediate_links(root, rel.parts)

    if not allow_sensitive:
        reason = _is_sensitive_relative(rel.parts)
        if reason:
            raise PathJailError(reason)
        state_dir = default_state_dir()
        if state_dir != root and root in state_dir.parents:
            if resolved == state_dir or state_dir in resolved.parents:
                raise PathJailError(f"Restricted Neon Studio state directory: {str(state_dir)!r}")

    if not allow_missing and not resolved.exists():
        raise PathJailError(f"Path does not exist: {raw!r}")

    return resolved


# --------------------------------------------------------------------------- Secret Scrubber

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY-----")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("openai_key", re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{16,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("gitlab_token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("telegram_bot_token", re.compile(r"\b\d{8,11}:AA[A-Za-z0-9_-]{30,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{24,}\b")),
    ("basic_auth", re.compile(r"(?i)\bAuthorization\s*:\s*Basic\s+[A-Za-z0-9+/=]{6,}")),
    (
        "cookie_header",
        re.compile(
            r"(?i)\b(?:Set-Cookie|Cookie)\s*:\s*[A-Za-z0-9_.-]+=[^\s;,\r\n\"'{}]{4,}(?:\s*;[^;\r\n\"'{}]*)*"
        ),
    ),
    (
        "db_connection_uri",
        re.compile(
            r"(?i)\b(?:postgres(?:ql)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|amqp|amqps)://"
            r"[^/\s:@\"'{}]{0,64}:[^/\s@\"'{}]{3,128}@[^\s\"'{}]+"
        ),
    ),
)

_ASSIGNMENT_SECRET_RE = re.compile(
    r"(?im)(?<![A-Za-z0-9_])"
    r"(?P<key>(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret[_-]?key|client[_-]?secret|private[_-]?key|password|passwd|db[_-]?password|integrity[_-]?api[_-]?key))"
    r"\s*(?:=|:)\s*(?P<q>\\?['\"])?(?P<val>[^\s'\"`,;}{\\]{12,})(?:\\?['\"])?"
)

_SHORT_PASSWORD_RE = re.compile(
    r"(?im)(?<![A-Za-z0-9_])"
    r"(?P<key>(?:password|passwd|db[_-]?password))"
    r"\s*(?:=|:)\s*(?P<q>\\?['\"])?(?P<val>[^\s'\"`,;}{\\]{6,11})(?:\\?['\"])?(?=$|[\s'\"`,;}{\\])"
)

_EXACT_PLACEHOLDERS = frozenset(
    {
        "none",
        "null",
        "nil",
        "true",
        "false",
        "n/a",
        "na",
        "absent",
        "disabled",
        "empty",
        "unset",
        "unconfigured",
        "unavailable",
        "not_configured",
        "not-configured",
        "placeholder",
        "changeme",
        "change_me",
        "change-me",
        "example",
        "dummy",
        "fake",
        "redacted",
        "hidden",
        "secret",
        "password",
        "passwd",
        "token",
        "string",
        "str",
        "bytes",
        "optional",
        "any",
        "object",
        "default",
    }
)

_PLACEHOLDER_PREFIXES = (
    "your_",
    "your-",
    "replace_",
    "replace-",
    "insert_",
    "insert-",
    "changeme",
    "todo_",
    "todo-",
    "<",
    "${",
    "env.",
    "os.environ",
    "process.env",
)

_PLACEHOLDER_SUFFIXES = (
    "_placeholder",
    "-placeholder",
    "_example",
    "-example",
    "_here",
    "-here",
)

_FILENAME_EXTS = (".py", ".js", ".ts", ".json", ".yaml", ".yml", ".md", ".txt", ".sh", ".ps1", ".html", ".css")


def _is_false_positive_value(val: str, *, quoted: bool = False) -> bool:
    low = val.lower().strip()
    if not low:
        return True
    if _SHA256_HEX_RE.fullmatch(val):
        return True
    if any(low.endswith(ext) for ext in _FILENAME_EXTS):
        return True
    if len(low) >= 4 and set(low) <= {"x", "*", ".", "-", "_"}:
        return True
    stripped_brackets = low.strip("<>[]")
    if low in _EXACT_PLACEHOLDERS or stripped_brackets in _EXACT_PLACEHOLDERS:
        return True
    if low.startswith(_PLACEHOLDER_PREFIXES):
        return True
    if low.endswith(_PLACEHOLDER_SUFFIXES):
        return True
    if not quoted and re.fullmatch(r"(?:Optional|Union|Sequence|Mapping|List|Dict)\[[^\]]+\]", val):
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
    seen_spans: set[tuple[int, int]] = set()
    for regex in (_ASSIGNMENT_SECRET_RE, _SHORT_PASSWORD_RE):
        for m in regex.finditer(text):
            span = m.span()
            if span in seen_spans:
                continue
            key = m.group("key")
            val = m.group("val")
            if _is_false_positive_value(val, quoted=bool(m.group("q"))):
                continue
            seen_spans.add(span)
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

    out = _ASSIGNMENT_SECRET_RE.sub(_repl, out)
    out = _SHORT_PASSWORD_RE.sub(_repl, out)
    return out


# --------------------------------------------------------------------------- Optional User Killswitch

def check_killswitch(
    state_dir: Path | None = None,
    *,
    action: str = "write",
    external_dir: Path | None = None,
) -> dict[str, Any]:
    """Check 4-level fail-closed killswitch across local killswitch.json and external ~/.agent-killswitch/state.json.

    Default absent = allowed.
    Delegates to pack.killswitch.KillswitchManager (lazy import to avoid circularity).
    External ~/.agent-killswitch/state.json is checked when external_dir is explicitly provided
    or when state_dir is None (default runtime), unless NEON_STUDIO_IGNORE_EXTERNAL_KILLSWITCH=1.
    """
    from neon_studio.pack.killswitch import KillswitchManager

    base = Path(state_dir) if state_dir is not None else default_state_dir()
    ignore_ext = os.environ.get("NEON_STUDIO_IGNORE_EXTERNAL_KILLSWITCH", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    if ignore_ext:
        eff_external_dir: Path | None = base / ".no-external-killswitch"
    elif external_dir is not None:
        eff_external_dir = Path(external_dir)
    elif state_dir is None:
        eff_external_dir = None
    else:
        # Isolated explicit state_dir (e.g. unit tests using tmp_path) avoids host ~/.agent-killswitch pollution
        eff_external_dir = base / ".no-external-killswitch"

    mgr = KillswitchManager(state_dir=base, external_dir=eff_external_dir)
    st = mgr.status()

    # Preserve legacy {"active": true} compatibility in local killswitch.json
    local_src = st["sources"]["local"]
    if local_src["exists"] and not local_src["corrupt"] and st["posture"] == "OPEN":
        try:
            raw_data = json.loads(mgr.local_path.read_text(encoding="utf-8-sig"))
            if isinstance(raw_data, dict) and raw_data.get("active") is True:
                reason = str(raw_data.get("reason") or "Triggered by user killswitch.json")
                raise KillswitchHalted(f"Killswitch ACTIVE ({mgr.local_path}): {reason}")
        except KillswitchHalted:
            raise
        except Exception as exc:
            raise KillswitchHalted(
                f"Killswitch file {mgr.local_path} is malformed ({exc}); halting fail-closed."
            ) from exc

    try:
        mgr.check_action(action=action)
    except KillswitchHalted as exc:
        any_corrupt = any(
            bool(src.get("corrupt")) for src in st.get("sources", {}).values() if isinstance(src, dict)
        )
        if any_corrupt and "malformed" not in str(exc).lower():
            raise KillswitchHalted(f"Killswitch file is malformed: {exc}") from exc
        raise

    ext_src = st["sources"]["external"]
    cloud_src = st["sources"]["cloud_cache"]
    if not local_src["exists"] and not ext_src["exists"] and not cloud_src["exists"]:
        source = "absent"
    elif local_src["exists"]:
        source = str(mgr.local_path)
    elif ext_src["exists"]:
        source = str(mgr.external_path)
    else:
        source = str(mgr.cloud_cache_path)

    return {
        **st,
        "halted": False,
        "source": source,
        "path": str(mgr.local_path),
    }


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

_SENSITIVE_OR_ESCAPE_SHELL_RE = re.compile(
    r"(?i)("
    r"(?:^|[\s\"'=,/\\])\.\.(?:$|[\s\"'/\\])|"
    r"(?:^|[\s\"'=])~(?:/|\\|$|\s)|"
    r"\$HOME\b|%USERPROFILE%|%APPDATA%|\$env:|\$\{env:|"
    r"\b(?:HKLM|HKCU|HKCR|HKU|HKCC|Variable|Cert|Alias|Function|WSMan|Env):|"
    r"\bRegistry::|"
    r"(?:^|[\s\"'=])(?:\\\\|//(?![\s/]))|"
    r"(?:^|[\s\"'=])[A-Za-z]:|"
    r"(?:^|[\s\"'=])/(?:private/etc|private/var|private/tmp|etc|root|home|Users|var|proc|sys|tmp|opt|dev|Volumes|Library|System)\b|"
    r"(?:^|[\s\"'=/\\])\.env(?:\.[A-Za-z0-9_-]+)?\b|"
    r"(?:^|[\s\"'=/\\])\.(?:ssh|gnupg|aws|kube|docker|neon-studio|mozilla|bash_history|zsh_history|git-credentials)\b|"
    r"(?:^|[\s\"'=/\\])(?:chrome-profile|killswitch\.json|p0_ledger\.jsonl|p0_halt\.lock|idempotency\.jsonl)\b|"
    r"\b(?:id_rsa|id_ed25519|id_ecdsa|id_dsa|Login Data|Cookies\.sqlite)\b|"
    r"\.(?:pem|key|pfx|p12|kdbx)\b|"
    r"\bprintenv\b|\b(?:Get-ChildItem|Get-Item|dir|ls)\s+Env:|"
    r"^\s*(?:env|set)\s*$"
    r")"
)

_RO_FORBIDDEN_METACHARS = frozenset("\n\r\x0b\x0c|&;<>()`${}*?[]~!#%")

_GIT_RO_SUBCOMMANDS: dict[str, frozenset[str]] = {
    "status": frozenset(
        {"-s", "--short", "-b", "--branch", "--porcelain", "--ignored", "-u", "--untracked-files", "--no-renames", "--"}
    ),
    "log": frozenset(
        {
            "-n", "--max-count", "--oneline", "--stat", "--shortstat", "--name-only", "--name-status",
            "--graph", "--decorate", "--all", "--no-merges", "--merges", "--first-parent",
            "--since", "--until", "--author", "--grep", "-p", "--patch", "--no-patch",
            "--abbrev-commit", "--reverse", "--",
        }
    ),
    "diff": frozenset(
        {
            "--stat", "--shortstat", "--name-only", "--name-status", "--cached", "--staged",
            "--numstat", "--summary", "--word-diff", "-w", "--ignore-all-space",
            "-b", "--ignore-space-change", "--no-ext-diff", "--no-textconv", "-U", "--unified", "--",
        }
    ),
    "show": frozenset(
        {
            "--stat", "--shortstat", "--name-only", "--name-status", "--oneline",
            "--no-patch", "-s", "--no-ext-diff", "--no-textconv", "--",
        }
    ),
    "branch": frozenset(
        {
            "-a", "--all", "-r", "--remotes", "-v", "-vv", "--verbose",
            "--list", "--show-current", "--merged", "--no-merged",
        }
    ),
    "tag": frozenset({"-l", "--list", "-n", "--merged", "--no-merged"}),
    "rev-parse": frozenset({"--abbrev-ref", "--short", "--verify", "--is-inside-work-tree", "--show-toplevel"}),
    "ls-files": frozenset(
        {"-m", "--modified", "-o", "--others", "-c", "--cached", "-d", "--deleted", "--exclude-standard", "-s", "--stage", "--"}
    ),
    "describe": frozenset({"--tags", "--always", "--dirty", "--long", "--exact-match"}),
}

_GIT_FLAGS_WITH_EQ_VALUE = frozenset(
    {"--max-count", "--since", "--until", "--author", "--grep", "--unified", "--untracked-files", "--abbrev", "--porcelain"}
)
_GIT_FLAGS_WITH_NEXT_VALUE = frozenset({"-n", "--max-count", "--since", "--until", "--author", "--grep", "-U", "--unified"})
_GIT_NO_POSITIONAL_SUBCOMMANDS = frozenset({"branch", "tag"})

_LS_SHORT_FLAG_CHARS = frozenset("laAh1trSdR")
_LS_LONG_FLAGS = frozenset({"--all", "--almost-all", "--human-readable", "--reverse", "--recursive"})
_GCI_FLAGS = frozenset({"-path", "-name", "-file", "-directory", "-recurse", "-depth"})
_GCI_VALUE_FLAGS = frozenset({"-path", "-depth"})
_RG_FLAGS = frozenset(
    {"-n", "-i", "-l", "-c", "-F", "-w", "-H", "-s", "--files", "--line-number", "--ignore-case", "--fixed-strings", "--files-with-matches", "--"}
)
_GREP_FLAGS = frozenset({"-n", "-i", "-l", "-c", "-F", "-w", "-H", "-r", "-R", "-E", "--"})
_WC_FLAGS = frozenset({"-l", "-w", "-c", "-m", "-L"})
_ZERO_ARG_RO_COMMANDS = frozenset({"pwd", "get-location", "whoami", "hostname", "date", "get-date", "id"})
_UNAME_FLAGS = frozenset({"-a", "-s", "-n", "-r", "-m", "-p", "-o"})
_VERSION_ONLY_COMMANDS = frozenset({"node", "npm", "cargo", "rustc"})
_PY_COMMANDS = frozenset({"python", "python3", "py"})
_PY_SELECTOR_RE = re.compile(r"^-3(?:\.\d+)?$")
_SAFE_BIN_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def _tokenize_ro_command(cmd: str) -> list[str] | None:
    """Strictly tokenize a candidate RO command; return None if any shell metacharacter or bad syntax exists."""
    if any(ch in _RO_FORBIDDEN_METACHARS for ch in cmd):
        return None
    if "::" in cmd:
        return None
    if re.search(r"\\[\s\"'\\]", cmd):
        return None
    try:
        raw_tokens = shlex.split(cmd, posix=False)
    except ValueError:
        return None
    if not raw_tokens:
        return None
    tokens: list[str] = []
    for tok in raw_tokens:
        if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ("'", '"'):
            inner = tok[1:-1]
            if tok[0] in inner:
                return None
            tokens.append(inner)
        else:
            if "'" in tok or '"' in tok:
                return None
            tokens.append(tok)
    return tokens


def _is_safe_ro_relpath_arg(arg: str, *, allow_colon_ref: bool = False) -> bool:
    if not arg or arg.startswith("/") or arg.startswith("\\"):
        return False
    if len(arg) >= 2 and arg[0].isalpha() and arg[1] == ":":
        return False
    if ".." in arg.replace("\\", "/").split("/"):
        return False
    if ":" in arg:
        if not allow_colon_ref:
            return False
        _, _, ref_path = arg.partition(":")
        if not ref_path or ref_path.startswith("/") or ref_path.startswith("\\"):
            return False
        parts = tuple(p for p in ref_path.replace("\\", "/").split("/") if p)
        if ".." in parts or _is_sensitive_relative(parts):
            return False
        return True
    parts = tuple(p for p in arg.replace("\\", "/").split("/") if p)
    if _is_sensitive_relative(parts):
        return False
    return True


def _is_allowlisted_git_ro(tokens: list[str]) -> bool:
    if len(tokens) < 2:
        return False
    sub = tokens[1]
    if sub in ("--version", "-v") and len(tokens) == 2:
        return True
    if sub.startswith("-") or sub not in _GIT_RO_SUBCOMMANDS:
        return False
    allowed_flags = _GIT_RO_SUBCOMMANDS[sub]
    args = tokens[2:]
    expect_value = False
    after_double_dash = False
    for arg in args:
        if expect_value:
            expect_value = False
            if not arg or arg.startswith("-") or not _is_safe_ro_relpath_arg(arg):
                return False
            continue
        if after_double_dash:
            if not _is_safe_ro_relpath_arg(arg):
                return False
            continue
        if arg == "--":
            after_double_dash = True
            continue
        if arg.startswith("-"):
            if "=" in arg:
                flag_name, _, flag_val = arg.partition("=")
                if flag_name not in allowed_flags or flag_name not in _GIT_FLAGS_WITH_EQ_VALUE:
                    return False
                if not flag_val or not _is_safe_ro_relpath_arg(flag_val):
                    return False
            elif re.fullmatch(r"-\d+", arg) and sub == "log":
                continue
            elif re.fullmatch(r"-U\d+", arg) and sub == "diff":
                continue
            elif arg in allowed_flags:
                if arg in _GIT_FLAGS_WITH_NEXT_VALUE:
                    expect_value = True
            else:
                return False
        else:
            if sub in _GIT_NO_POSITIONAL_SUBCOMMANDS:
                return False
            if not _is_safe_ro_relpath_arg(arg, allow_colon_ref=(sub == "show")):
                return False
    return not expect_value


def _is_allowlisted_ro_tokens(tokens: list[str]) -> bool:
    prog_raw = tokens[0]
    if not prog_raw or "/" in prog_raw or "\\" in prog_raw or ":" in prog_raw:
        return False
    prog = prog_raw.lower()
    args = tokens[1:]

    if prog == "git":
        return _is_allowlisted_git_ro(tokens)

    if prog in _ZERO_ARG_RO_COMMANDS:
        return len(args) == 0

    if prog == "uname":
        return all(a in _UNAME_FLAGS for a in args)

    if prog in ("which", "where", "where.exe"):
        return len(args) == 1 and bool(_SAFE_BIN_NAME_RE.fullmatch(args[0]))

    if prog in _PY_COMMANDS:
        if len(args) == 1 and args[0] in ("--version", "-V"):
            return True
        if prog == "py" and len(args) == 2 and _PY_SELECTOR_RE.fullmatch(args[0]) and args[1] in ("--version", "-V"):
            return True
        return False

    if prog in _VERSION_ONLY_COMMANDS:
        return len(args) == 1 and args[0] in ("--version", "-v", "-V")

    if prog == "go":
        return args == ["version"]

    if prog == "ls":
        for a in args:
            if a.startswith("--"):
                if a not in _LS_LONG_FLAGS:
                    return False
            elif a.startswith("-") and len(a) > 1:
                if not set(a[1:]).issubset(_LS_SHORT_FLAG_CHARS):
                    return False
            else:
                if not _is_safe_ro_relpath_arg(a):
                    return False
        return True

    if prog == "dir":
        for a in args:
            if a.lower() in ("/b", "/s", "/a", "/on", "-l", "-a", "-la", "-al"):
                continue
            if a.startswith("-") or a.startswith("/"):
                return False
            if not _is_safe_ro_relpath_arg(a):
                return False
        return True

    if prog == "get-childitem":
        expect_val = False
        for a in args:
            low = a.lower()
            if expect_val:
                expect_val = False
                if not _is_safe_ro_relpath_arg(a):
                    return False
                continue
            if low.startswith("-"):
                if low not in _GCI_FLAGS:
                    return False
                if low in _GCI_VALUE_FLAGS:
                    expect_val = True
            else:
                if not _is_safe_ro_relpath_arg(a):
                    return False
        return not expect_val

    if prog == "wc":
        for a in args:
            if a.startswith("-"):
                if a not in _WC_FLAGS:
                    return False
            else:
                if not _is_safe_ro_relpath_arg(a):
                    return False
        return True

    if prog in ("stat", "file", "sha256sum", "shasum", "test-path", "get-item", "get-filehash"):
        if not args:
            return False
        for a in args:
            if a.startswith("-"):
                if prog == "get-filehash" and a.lower() in ("-algorithm", "-path"):
                    continue
                if prog == "get-filehash" and a.upper() in ("SHA256", "SHA1", "MD5"):
                    continue
                if prog == "shasum" and a in ("-a", "256"):
                    continue
                return False
            if not _is_safe_ro_relpath_arg(a):
                return False
        return True

    if prog in ("rg", "grep"):
        allowed = _RG_FLAGS if prog == "rg" else _GREP_FLAGS
        positional = 0
        after_dd = False
        for a in args:
            if not after_dd and a == "--":
                after_dd = True
                continue
            if not after_dd and a.startswith("-"):
                if a not in allowed:
                    return False
            else:
                positional += 1
                if positional >= 2 or (prog == "rg" and "--files" in args):
                    if not _is_safe_ro_relpath_arg(a):
                        return False
                elif len(a) > 128:
                    return False
        return positional >= 1 or (prog == "rg" and "--files" in args)

    return False


def classify_shell_command(command: str) -> str:
    """Classify a shell command as 'ro', 'mutating', or 'denied' using a strict positive RO token allowlist."""
    cmd = (command or "").strip()
    if not cmd or len(cmd) > 4000 or "\x00" in cmd:
        return "denied"
    try:
        assert_no_secrets(cmd, context="shell_command")
    except SecretLeakError:
        return "denied"
    if _DENIED_SHELL_RE.search(cmd):
        return "denied"
    if _SENSITIVE_OR_ESCAPE_SHELL_RE.search(cmd):
        return "denied"

    tokens = _tokenize_ro_command(cmd)
    if tokens is not None and _is_allowlisted_ro_tokens(tokens):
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


def ensure_utf8_stdio() -> None:
    """Reconfigure stdout/stderr to UTF-8 on Windows consoles without crashing on redirected streams."""
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def hidden_subprocess_kwargs() -> dict[str, Any]:
    """Return Windows subprocess kwargs (CREATE_NO_WINDOW) to prevent console popups."""
    if sys.platform != "win32":
        return {}
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return {"creationflags": flags} if flags else {}

