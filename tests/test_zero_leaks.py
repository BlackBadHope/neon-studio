"""Public release hygiene & Google ToS compliance test.

Checks across the entire repository for:
1. Zero RFC1918 private IPs, personal Windows paths, non-example emails, or live secret patterns.
2. Zero internal project/host identifiers (verified via SHA-256 token hashes — no literal internal strings in tests).
3. Zero banned consumer browser automation / window-hiding tokens (verified via SHA-256 token & URL hashes).
4. Strict CSP nonce placeholder, zero inline HTML event handlers, and zero external CDN links in static/index.html.
"""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

SKIP_DIRS = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "dist",
    "build",
}

RFC1918_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
)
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
    r"(?:-----BEGIN\s+(?:RSA|EC|OPENSSH|PGP|PRIVATE)\s+KEY-----"
    r"|ghp_[A-Za-z0-9]{30,}"
    r"|AIza[0-9A-Za-z\-_]{35}"
    r"|sk-proj-[A-Za-z0-9\-_]{20,}"
    r"|AKIA[0-9A-Z]{16})"
)
INLINE_HANDLER_RE = re.compile(r"<[a-zA-Z][^>]*\s+on[a-z]+\s*=", re.IGNORECASE)
EXTERNAL_CDN_RE = re.compile(r"<(?:script|link)\b[^>]+(?:src|href)\s*=\s*['\"]https?://", re.IGNORECASE)

# Extract normalized word/identifier tokens, host-like strings, and host/path prefixes for SHA-256 matching.
_TOKEN_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{1,63}")
_URL_PATH_RE = re.compile(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}/[A-Za-z0-9._-]+")

# SHA-256 digests of forbidden internal host/ISP identifiers (never stored as plaintext literals).
FORBIDDEN_INTERNAL_TOKEN_SHA256: frozenset[str] = frozenset(
    {
        "e23ccce5002e2d233fb99f24a94e5c2546ed1e19e57e5e5ebd1301a82ab8a874",
        "509a6fce4357a90f86697e275e46d6a892b1528f7993bd69544ad6fcf003fdb0",
        "b5824932c63fbc335d478c793954ebf5f010d1959f6706f73625e84536621c17",
        "1faf8ba2d7687ae2451405851a34d9ffaf248ac8d4e12e6e250359fab2cd54e3",
        "8e9a056d1d3ee4353ce3438617d90b17f261d2303c38c3ce48678eeff5609e1e",
        "463451296811fe5fbbd36de80ce19671381dba0d7876f1d398c3060f6d9ff0bd",
        "3b5d4a01f5acff64a75c4a4f28cbbd86a6f67dc0d393ad4f54448c696c13c452",
        "95a54f9844cfe36bf3d27e929740e75c121f5602c7bd4878582d5c7da9d03af0",
        "0f55a18a1deac1a44770c04390e585c2fc2decd28caf1a68e836f97e713319ab",
        "ea7ced8b022ea9890956141298b83c007c863c284f9c6f7436bbc991798f4387",
    }
)

# SHA-256 digests of forbidden consumer browser automation & window-hiding tokens/URLs (P0-1 Google ToS gate).
FORBIDDEN_TOS_TOKEN_SHA256: frozenset[str] = frozenset(
    {
        "6284213e0f0e9e0c8845da5e8540327c8977bb240440df6a780cfe4094a7cc9e",
        "3ea300985fe4f3540cc1f5b72e2e551e339e0deb561c473627936f28395a9f74",
        "0acca48248152eefaf00fd9e0dae5322a892ecbe51215f60120a57f2458533ba",
        "7827e8eb2cb3b95f4d0ffac324b65208ff813b66884d08327ab0abb04fe780fb",
        "315a7bb09516b25eead2d26aa5a77b332de8cc385406814479651ac3fe18560c",
    }
)


def _sha256_lower(token: str) -> str:
    return hashlib.sha256(token.lower().encode("utf-8")).hexdigest()


def _iter_repo_text_files() -> list[Path]:
    files: list[Path] = []
    for path in sorted(REPO_ROOT.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS or part.endswith(".egg-info") for part in path.parts):
            continue
        if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pyc", ".woff2"}:
            continue
        files.append(path)
    return files


def _extract_candidate_hashes(content: str) -> set[str]:
    hashes: set[str] = set()
    for tok in _TOKEN_RE.findall(content):
        low = tok.lower()
        hashes.add(hashlib.sha256(low.encode("utf-8")).hexdigest())
        # Also hash sub-tokens split on punctuation (e.g. hyphenated or dotted segments)
        for sub in re.split(r"[.\-]", low):
            if len(sub) >= 4:
                hashes.add(hashlib.sha256(sub.encode("utf-8")).hexdigest())
    for url_frag in _URL_PATH_RE.findall(content):
        hashes.add(_sha256_lower(url_frag))
    return hashes


def test_zero_sensitive_leaks_across_entire_repository() -> None:
    hits: list[str] = []
    for path in _iter_repo_text_files():
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(path.relative_to(REPO_ROOT)).replace("\\", "/")

        if RFC1918_RE.search(content):
            hits.append(f"{rel}: matched RFC1918 private IP")
        if PERSONAL_WIN_PATH_RE.search(content) and not rel.startswith("tests/"):
            hits.append(f"{rel}: matched hardcoded personal Windows user path")
        for email in EMAIL_RE.findall(content):
            domain = email.lower().split("@", 1)[1]
            if not any(domain == d or domain.endswith("." + d) for d in ALLOWED_EMAIL_DOMAINS):
                hits.append(f"{rel}: matched non-example email address ({email})")
        if LIVE_SECRET_RE.search(content) and not rel.startswith("tests/"):
            hits.append(f"{rel}: matched live credential/key pattern")

        cand_hashes = _extract_candidate_hashes(content)
        internal_matches = cand_hashes & FORBIDDEN_INTERNAL_TOKEN_SHA256
        if internal_matches:
            hits.append(f"{rel}: matched forbidden internal identifier hash(es) {sorted(internal_matches)}")

    assert hits == [], f"LEAK_HITS={len(hits)}: {hits}"


def test_zero_consumer_browser_automation_tos_invariant() -> None:
    """Enforce P0-1 Google ToS compliance: zero browser automation, DOM scraping, or window-hiding APIs."""
    hits: list[str] = []
    for path in _iter_repo_text_files():
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(path.relative_to(REPO_ROOT)).replace("\\", "/")
        cand_hashes = _extract_candidate_hashes(content)
        tos_matches = cand_hashes & FORBIDDEN_TOS_TOKEN_SHA256
        if tos_matches:
            hits.append(f"{rel}: matched forbidden browser-automation token hash(es) {sorted(tos_matches)}")
    assert hits == [], f"TOS_VIOLATION_HITS={len(hits)}: {hits}"


def test_static_index_zero_inline_handlers_and_csp_invariants() -> None:
    index_path = REPO_ROOT / "src" / "neon_studio" / "static" / "index.html"
    html = index_path.read_text(encoding="utf-8")
    assert '<script nonce="__CSP_NONCE__">' in html, "Missing rotating CSP nonce placeholder"
    html_without_script = re.sub(r"<script\b[^>]*>[\s\S]*?</script>", "", html, flags=re.IGNORECASE)
    inline_hits = INLINE_HANDLER_RE.findall(html_without_script)
    assert inline_hits == [], f"Found inline on*= HTML handlers: {inline_hits}"
    cdn_hits = EXTERNAL_CDN_RE.findall(html_without_script)
    assert cdn_hits == [], f"Found external CDN script/link tags: {cdn_hits}"
