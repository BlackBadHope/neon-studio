# Neon Studio

**Connect your Web Gemini Ultra / Gemini 4 Neon session directly to your local repository — 1-click install, zero popups, atomic CAS edits, 1-click rollback, tamper-evident P0 audit ledger, and a 3-Stage Hybrid Web Swarm.**

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![Version: 0.2.0](https://img.shields.io/badge/version-0.2.0-10b981.svg)](pyproject.toml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-60a5fa.svg)](pyproject.toml)

---

## 1-Line Install & Launch (Windows / macOS / Linux)

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/BlackBadHope/neon-studio/main/install.ps1 | iex
```

**macOS / Linux:**

```bash
curl -fsSL https://raw.githubusercontent.com/BlackBadHope/neon-studio/main/install.sh | sh
```

**What the 1-liner does automatically:**
1. Creates an isolated `~/.neon-studio/venv` (never touches your global Python packages).
2. Auto-detects your existing Chrome / Edge / Chromium so **zero 150 MB browser download** is needed (falls back to `playwright install chromium` only if no Chromium browser is installed).
3. Creates a **Desktop launcher (`Neon Studio`)** + CLI command `neon-studio`, starts the local server, and opens `http://127.0.0.1:18955` right away.
4. **First run (one click):** Click **Sign in to Google Gemini** in the onboarding banner. Sign in once inside Neon's isolated profile (`~/.neon-studio/chrome-profile`) — the browser **auto-hides into Ghost Mode** the instant you're signed in, and your personal browser cookies are never touched.

*(Prefer standard `pip`? Run `pip install git+https://github.com/BlackBadHope/neon-studio.git` and then `neon-studio` in any repo!)*

---

## Why Neon Studio (vs. the Google Drive 2-Way Sync Hack)

Developers with a **Google AI Ultra** subscription get massive separate web quota on `gemini.google.com` (Gemini 4 Neon / 4 Carbon / 4 Hydrogen + Deep Research), but no native local repository access. Syncing a codebase through Google Drive Desktop breaks down immediately in real engineering work:

| Capability | Google Drive 2-Way Sync Hack | Neon Studio v0.2.0 |
|---|---|---|
| **Setup & daily UX** | Fragile folder sync, constant conflicts | **1-line install**, Desktop shortcut, zero-flag `neon-studio`, **Ghost-Mode Chrome** (zero annoying popups & zero Win11 DWM background throttling) |
| **Real file operations** | Clobbers files, corrupts `.git/`, struggles with deletes/renames | Atomic **CAS (`expected_sha256`)** patches, safe create/delete, automatic `.bak` backups & **1-click rollback** |
| **Screenshots & rich output** | Manual copy-paste chaos | **`Ctrl+V` clipboard screenshot paste**, Drag & Drop attachments, clean **GFM Markdown tables** (`.md-tbl`), code copy cards, and SSE `Last-Event-ID` replay |
| **Secret protection** | Uploads `.env`, SSH keys, and tokens straight to Drive | **Fail-closed secret scrubber** blocks keys, tokens, `.env`, and PEMs *before* anything leaves your machine |
| **Human-in-the-loop control** | Silent background overwrites | Interactive **GO approval modal** with scoped grants (`once`, `turn_files`, `session_files`, `session_all`) & instant 1-click revoke |
| **Shell & tests** | None | Silent cross-platform `run_shell` (`pwsh` / `bash`) with `ro` / `mutating` / `denied` policy classifier |
| **Auditability** | None | Tamper-evident **SHA-256 hash-chained local P0 ledger** (`neon-studio verify-ledger`) |
| **Parallelism & QA** | 1 manual browser tab | **1–4 isolated parallel tabs** + **3-Stage Hybrid Web Swarm** (Web Recon → 4 Neon Executor → 4 Carbon RO Auditor) |

---

## Everyday CLI Usage

```bash
# Launch in the current directory (auto-opens UI; reuses tab if already running on same workspace, or picks a free port if 18955 is busy)
neon-studio

# Launch against a specific workspace path
neon-studio --workspace /path/to/repo

# Launch in strict Read-Only Auditor lock mode
neon-studio --ro

# Check Playwright, Chromium sandbox, workspace jail, killswitch, and P0 ledger health
neon-studio doctor

# Cryptographically verify the SHA-256 hash chain of your local P0 audit ledger
neon-studio verify-ledger
```

---

## What's New in v0.2.0

- **1-Click Installers (`install.ps1` & `install.sh`) + Zero-Flag CLI:** Isolated `~/.neon-studio/venv`, system Chrome auto-detection, Desktop launcher, automatic free-port fallback, and 1-click Google Gemini onboarding that auto-hides Chrome once signed in.
- **Ghost-Mode Browser on Windows (Zero Popups, Zero DWM Throttling):** Isolated Chromium runs layered/click-through (`alpha=0`, `HWND_BOTTOM`, non-minimized) so Windows 11 DWM never throttles background streaming and zero white browser windows interrupt your work — while **Show Browser** restores `alpha=255` in one click whenever needed.
- **Battle-Hardened Quill & Playwright Driver:** Verified `fill()` + plain `input` event with `>=85%` length & tail verification (plus `ClipboardEvent('paste')` / `<p>` DOM fallback), ANSI/C0 stripping, `<=22 KB` tool-bundle compaction with spill files, step-scoped tool-call idempotency, truncated JSON auto-retry, `TargetClosedError` auto-recovery, and strict tab isolation.
- **Clean DOM-to-GFM Markdown + SSE Replay + `Ctrl+V` Screenshots:** Recursive detached DOM converter strips `<model-thoughts>` and suggestion chips, converts HTML `<table>` elements into GFM pipe tables, replays missed SSE events via `Last-Event-ID` with 10s heartbeats, and supports `Ctrl+V` screenshot paste and Drag & Drop.

---

## Honest Security Guarantees

- **100% local loopback (`127.0.0.1`), zero API keys, zero cloud relay by default.** Strict `Host`/`Origin` allowlists, per-process 256-bit CSRF token, zero external CDN links, and strict `Content-Security-Policy`.
- **Hardened Chromium sandbox:** Enforces `chromium_sandbox=True`, strips Playwright sandbox-weakening flags, and audits live browser command lines before workspace context is sent.
- **Fail-closed workspace path jail (`policy.py`):** Blocks `..` traversal, symlinks/junctions escaping the workspace root, UNC paths, alternate drives, NTFS ADS, Windows reserved names, and sensitive files (`.env`, `.ssh`, `.gnupg`, `.aws`, `.pem`, `.key`).
- **Fail-closed secret scrubber:** Scans prompts, tool results, and shell outputs *before* truncation so real keys/tokens/PEMs are blocked without false positives on 64-hex SHA-256 digests or Markdown files.
- **Optional local killswitch:** Create `~/.neon-studio/killswitch.json` with `{"halted": true, "reason": "maintenance"}` to immediately halt all turns and mutations (absent = allowed; malformed = fail-closed halt).
- **Zero background polling or telemetry:** `/usage` quota is checked only when you click **Refresh /usage**, and history stays locally in `~/.neon-studio/tokenhealth/`.

---

## Optional Integrity Harness Pro (Cloud Witness & Fleet Killswitch)

Neon Studio is standalone and MIT-licensed forever. For teams needing external tamper-proof notarization, cryptographic compliance receipts, or organization-wide emergency killswitches:

- **Opt-in Cloud Witness:** Set `INTEGRITY_CLOUD_URL` and `INTEGRITY_API_KEY` to notarize SHA-256 ledger hashes (zero network calls unless explicitly configured).
- Explore **Integrity Harness Pro & Team** at **[integrityharness.dev/neon-studio](https://integrityharness.dev/neon-studio)**.

---

## Development & Testing

```bash
pip install -e ".[dev]"
pytest -v
```

## License

MIT — see [LICENSE](LICENSE).
