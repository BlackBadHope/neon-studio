"""Public release hygiene test: ensures zero private IPs, personal paths, or live secrets in the repository."""
from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".venv", "venv", "dist", "build"}

# Generic security & OPSEC hygiene patterns (zero internal hostnames committed to public source)
RFC1918_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
)
PERSONAL_WIN_PATH_RE = re.compile(r"(?i)[A-Z]:\\Users\\[A-Za-z0-9._-]+\\")
LIVE_SECRET_RE = re.compile(
    r"(?:-----BEGIN\s+(?:RSA|EC|OPENSSH|PGP|PRIVATE)\s+KEY-----|ghp_[A-Za-z0-9]{30,}|AIza[0-9A-Za-z\-_]{35}|sk-proj-[A-Za-z0-9\-_]{20,})"
)


def test_zero_sensitive_leaks_across_entire_repository() -> None:
    hits: list[str] = []
    for path in sorted(REPO_ROOT.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in path.parts):
            continue
        if path.resolve() == Path(__file__).resolve():
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue
        rel = str(path.relative_to(REPO_ROOT))
        if RFC1918_RE.search(content):
            hits.append(f"{rel}: matched RFC1918 private IP")
        if PERSONAL_WIN_PATH_RE.search(content) and not rel.replace("\\", "/").startswith("tests/"):
            hits.append(f"{rel}: matched hardcoded personal Windows user path")
        if LIVE_SECRET_RE.search(content) and not rel.replace("\\", "/").startswith("tests/"):
            hits.append(f"{rel}: matched live credential/key pattern")
    assert hits == [], f"LEAK_HITS={len(hits)}: {hits}"
