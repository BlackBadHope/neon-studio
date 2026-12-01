"""Public release hygiene test: ensures zero private IPs, internal names, personal emails/paths, live secrets, or inline HTML event handlers."""
from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

SKIP_DIRS = {".git", "__pycache__", ".pytest_cache", ".venv", "venv", "dist", "build"}

# Generic security & OPSEC hygiene patterns (zero internal hostnames committed to public source)
RFC1918_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
)
INTERNAL_NAME_RE = re.compile(r"(?i)\b(?:subnetops|bkmz)\b")
PERSONAL_WIN_PATH_RE = re.compile(r"(?i)[A-Z]:\\Users\\[A-Za-z0-9._-]+\\")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
ALLOWED_EMAIL_DOMAINS = (
    "example.com",
    "example.invalid",
    "example.org",
    "users.noreply.github.com",
    "integrityharness.dev",
)
LIVE_SECRET_RE = re.compile(
    r"(?:-----BEGIN\s+(?:RSA|EC|OPENSSH|PGP|PRIVATE)\s+KEY-----|ghp_[A-Za-z0-9]{30,}|AIza[0-9A-Za-z\-_]{35}|sk-proj-[A-Za-z0-9\-_]{20,}|AKIA[0-9A-Z]{16})"
)
INLINE_HANDLER_RE = re.compile(r"<[a-zA-Z][^>]*\s+on[a-z]+\s*=", re.IGNORECASE)
EXTERNAL_CDN_RE = re.compile(r"<(?:script|link)\b[^>]+(?:src|href)\s*=\s*['\"]https?://", re.IGNORECASE)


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
        rel = str(path.relative_to(REPO_ROOT)).replace("\\", "/")
        if RFC1918_RE.search(content):
            hits.append(f"{rel}: matched RFC1918 private IP")
        if INTERNAL_NAME_RE.search(content):
            hits.append(f"{rel}: matched internal host/project name")
        if PERSONAL_WIN_PATH_RE.search(content) and not rel.startswith("tests/"):
            hits.append(f"{rel}: matched hardcoded personal Windows user path")
        for email in EMAIL_RE.findall(content):
            domain = email.lower().split("@", 1)[1]
            if not any(domain == d or domain.endswith("." + d) for d in ALLOWED_EMAIL_DOMAINS):
                hits.append(f"{rel}: matched non-example email address ({email})")
        if LIVE_SECRET_RE.search(content) and not rel.startswith("tests/"):
            hits.append(f"{rel}: matched live credential/key pattern")
    assert hits == [], f"LEAK_HITS={len(hits)}: {hits}"


def test_static_index_zero_inline_handlers_and_csp_invariants() -> None:
    index_path = REPO_ROOT / "src" / "neon_studio" / "static" / "index.html"
    html = index_path.read_text(encoding="utf-8")
    assert '<script nonce="__CSP_NONCE__">' in html, "Missing rotating CSP nonce placeholder"
    html_without_script = re.sub(r"<script\b[^>]*>[\s\S]*?</script>", "", html, flags=re.IGNORECASE)
    inline_hits = INLINE_HANDLER_RE.findall(html_without_script)
    assert inline_hits == [], f"Found inline on*= HTML handlers: {inline_hits}"
    cdn_hits = EXTERNAL_CDN_RE.findall(html_without_script)
    assert cdn_hits == [], f"Found external CDN script/link tags: {cdn_hits}"
