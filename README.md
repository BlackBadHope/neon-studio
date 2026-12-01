# Neon Studio

**Connect your Web Gemini Ultra / Gemini 4 Neon session directly to your local repository — with fail-closed security, atomic CAS edits, 1-click rollback, a tamper-evident P0 audit ledger, and a 3-Stage Hybrid Web Swarm.**

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-60a5fa.svg)](pyproject.toml)

---

## Why Neon Studio (vs. the Google Drive 2-Way Sync Hack)

Developers with a **Google AI Ultra** subscription get massive separate web quota on `gemini.google.com` (Gemini 4 Neon / 4 Carbon / 4 Hydrogen + Deep Research), but no native local repo access. The popular workaround—syncing your repo through Google Drive Desktop—breaks down immediately in real engineering work:

| Capability | Google Drive 2-Way Sync Hack | Neon Studio |
|---|---|---|
| **Real file operations** | Clobbers files, corrupts `.git/`, struggles with deletes/renames | Atomic **CAS (`expected_sha256`)** patches, safe create/delete, automatic `.bak` backups & **1-click rollback** |
| **Secret protection** | Uploads `.env`, SSH keys, and tokens straight to Drive | **Fail-closed secret scrubber** blocks keys, tokens, `.env`, and PEMs *before* anything leaves your machine |
| **Human-in-the-loop control** | Silent background overwrites | Interactive **GO approval modal** with scoped grants (`once`, `turn_files`, `session_files`, `session_all`) & instant 1-click revoke |
| **Shell & tests** | None | Cross-platform `run_shell` (`pwsh` / `bash`) with `ro` / `mutating` / `denied` classifier |
| **Auditability** | None | Tamper-evident **SHA-256 hash-chained local P0 ledger** (`neon-studio verify-ledger`) |
| **Parallelism & QA** | 1 manual browser tab | **1–4 parallel browser tabs** + **3-Stage Hybrid Web Swarm** (Web Recon → 4 Neon Executor → 4 Carbon RO Auditor) |

---

## Quick Start (1 Command)

```bash
pip install git+https://github.com/BlackBadHope/neon-studio.git
```

Launch Neon Studio against your current repository:

```bash
neon-studio --root .
```

This starts a local loopback-only server at `http://127.0.0.1:18955` and opens the dark-terminal Web UI. On first run, sign in once inside the isolated Chromium profile (`~/.neon-studio/chrome-profile`)—your personal browser cookies are never touched.

### Useful CLI Commands

```bash
# Launch in strict Read-Only Auditor mode
neon-studio --root . --ro

# Launch with up to 4 parallel tabs on a custom port, without auto-opening browser
neon-studio --root /path/to/repo --port 18955 --max-parallel 4 --no-open

# Check Playwright, Chromium sandbox, workspace jail, killswitch, and ledger health
neon-studio doctor

# Verify the SHA-256 hash chain of your local P0 audit ledger
neon-studio verify-ledger
```

---

## Architecture Overview

Neon Studio runs **100% locally** on your machine with a single external dependency (`playwright>=1.45.0`):

1. **Loopback HTTP/SSE Server (`server.py`)**: Binds strictly to `127.0.0.1`, enforces `Host`/`Origin` allowlists, injects a per-process 256-bit CSRF token, and serves a zero-CDN dark-terminal UI (`static/index.html`) under a strict Content-Security-Policy.
2. **Async Multi-Tab Playwright Worker (`worker.py`)**: Drives 1–4 isolated Chrome/Chromium/Edge tabs (`chromium_sandbox=True`) with multi-locale (`EN` / `RU` / `UK`) DOM helpers for model selection, reasoning level, native Deep Research / Google Search, and `/usage` quota scraping.
3. **3-Stage Hybrid Web Swarm**:
   - **Stage 0 (Optional):** Native Web Recon via Deep Research or Google Search.
   - **Stage 1:** Executor (`Gemini 4 Neon`) inspects and edits local files under CAS + GO approval.
   - **Stage 2:** Independent Read-Only Auditor (`Gemini 4 Carbon`) verifies actual disk state and SHA-256 digests and emits `VERDICT: PASS|FAIL`.
4. **Local Tools Engine & GO Broker (`tools_engine.py`)**: Enforces fail-closed workspace jailing, CAS optimistic locking, automatic `.bak` preimages in `~/.neon-studio/backups/`, and scoped GO approvals with instant revoke.
5. **Tamper-Evident P0 Ledger (`ledger.py`)**: Appends every mutating action to `~/.neon-studio/p0_ledger.jsonl` with a cryptographic `prev_hash -> entry_hash` SHA-256 chain.

---

## Honest Security Model

- **Zero API keys required, zero cloud relay by default.** All traffic stays between your local loopback server and your authenticated `gemini.google.com` browser session.
- **Fail-closed path jail (`policy.py`):** Blocks path traversal (`..`), symlinks/junctions escaping the workspace root, UNC paths, alternate drives, NTFS ADS, Windows reserved device names, and sensitive paths (`.env`, `.ssh`, `.gnupg`, Chrome `User Data`).
- **Fail-closed secret scrubber:** Scans outgoing prompts, tool results, and shell outputs *before* truncation to prevent accidental leakage of API keys, JWTs, Bearer tokens, and private keys—without false positives on 64-hex SHA-256 hashes or normal source filenames.
- **Optional local killswitch:** Place `~/.neon-studio/killswitch.json` with `{"halted": true, "reason": "maintenance"}` to immediately halt all mutations and turns. Absent = allowed; malformed = fail-closed halt.
- **Zero telemetry:** Local `/usage` history is stored strictly in `~/.neon-studio/tokenhealth/`.

---

## Optional Cloud Witness & Remote Killswitch

Neon Studio is fully standalone and MIT-licensed. If your team needs external tamper-proof notarization or fleet-wide emergency halt:

- **Opt-in Cloud Witness:** Set `INTEGRITY_CLOUD_URL` and `INTEGRITY_API_KEY` to notarize SHA-256 ledger hashes (zero network calls unless explicitly configured).
- Learn more at **[integrityharness.dev/neon-studio](https://integrityharness.dev/neon-studio)** (Integrity Harness Pro / Team).

---

## Development & Testing

```bash
pip install -e ".[dev]"
pytest -v
```

## License

MIT — see [LICENSE](LICENSE).
