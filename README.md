# Neon Studio

**Connect your Web Gemini Ultra / Gemini 4 Neon session directly to your local repository — 1-click install, atomic CAS edits, 1-click rollback, tamper-evident P0 audit ledger, and a 3-Stage Hybrid Web Swarm.**

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
[![Version: 0.2.0](https://img.shields.io/badge/version-0.2.0-10b981.svg)](pyproject.toml)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-60a5fa.svg)](pyproject.toml)

> **Experimental Web UI Bridge & ToS Notice:** Neon Studio automates the official `gemini.google.com` web interface locally via Playwright inside an isolated browser profile. Because it drives a live web UI rather than a versioned API, DOM selectors can break when Google updates Gemini, and heavy automation may trigger Google rate limits or CAPTCHA verification (which Neon Studio **never** bypasses). You are responsible for complying with Google's Terms of Service; for unattended production pipelines, prefer the official Gemini API or CLI.

---

## 1-Line Install & Launch (Windows / macOS / Linux)

**Windows (PowerShell):**

```powershell
irm https://raw.githubusercontent.com/BlackBadHope/neon-studio/main/install.ps1 | iex
```

*(Pin a release tag or commit with `-Ref v0.2.0` after downloading `install.ps1`, or set `$env:NEON_STUDIO_REF="v0.2.0"` before piping to `iex`.)*

**macOS / Linux:**

```bash
curl -fsSL https://raw.githubusercontent.com/BlackBadHope/neon-studio/main/install.sh | sh
```

**What the 1-liner does automatically:**
1. Creates an isolated `~/.neon-studio/venv` (never touches your global Python packages).
2. Auto-detects your existing Chrome / Edge / Chromium so **zero 150 MB browser download** is needed (falls back to `playwright install chromium` only if no Chromium browser is installed).
3. Creates a **Desktop launcher (`Neon Studio`)** scoped to `~/NeonStudioWorkspace` (never your raw home directory!) + CLI command `neon-studio`, starts the local server, and opens your browser.
4. **First run (one click):** Click **Sign in to Google Gemini** in the onboarding banner. Sign in once inside Neon's isolated profile (`~/.neon-studio/chrome-profile`) — your personal browser profile and cookies are strictly blocked and never touched.

*(Prefer standard `pip`? Run `pip install git+https://github.com/BlackBadHope/neon-studio.git` and then `neon-studio` in any repo!)*

---

## Platform Behavior (Windows vs. macOS / Linux)

- **Windows (Ghost Mode supported):** Isolated Chromium runs layered/click-through (`alpha=0`, `HWND_BOTTOM`, non-minimized) via Win32 APIs so Windows 11 DWM never throttles background streaming and zero popup windows steal focus — while **Show Browser** restores `alpha=255` and taskbar presence in one click. A Win32 Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) ensures crashed or killed servers never leave invisible orphan browser processes behind.
- **macOS & Linux (`ghost_mode_supported = False`):** Transparent click-through Ghost Mode is Windows-only. On macOS and Linux, the isolated Chromium window runs as a normal desktop window so you can sign in and inspect it directly. A graphical desktop session (`DISPLAY` / `WAYLAND_DISPLAY` on Linux) is required — headless Linux servers without a display are detected early with an actionable error.

---

## Why Neon Studio (vs. the Google Drive 2-Way Sync Hack)

Developers with a **Google AI Ultra** subscription get separate web quota on `gemini.google.com` (Gemini 4 Neon / 4 Carbon / 4 Hydrogen + Deep Research), without native local repository access. Syncing a codebase through Google Drive Desktop breaks down quickly in real engineering work:

| Capability | Google Drive 2-Way Sync Hack | Neon Studio v0.2.0 |
|---|---|---|
| **Setup & daily UX** | Fragile folder sync, constant conflicts | **1-line install**, Desktop shortcut (`~/NeonStudioWorkspace`), zero-flag `neon-studio`, Windows **Ghost-Mode Chrome** (normal desktop window on macOS/Linux) |
| **Real file operations** | Clobbers files, corrupts `.git/`, struggles with deletes/renames | Atomic **CAS (`expected_sha256`)** patches, safe `create_file`/`patch_file`/`write_file`/`rename_file`/`delete_file`, automatic `.bak` backups & **1-click rollback** |
| **Screenshots & rich output** | Manual copy-paste chaos | **`Ctrl+V` clipboard screenshot paste**, Drag & Drop attachments (allowlisted + secret-scanned), hardened **GFM Markdown** tables & nested fences, SSE `Last-Event-ID` replay |
| **Secret protection** | Uploads `.env`, SSH keys, and tokens straight to Drive | **Fail-closed secret scrubber** blocks keys, tokens, DB URIs, `.env`, and PEMs *before* anything leaves your machine |
| **Human-in-the-loop control** | Silent background overwrites | Interactive **GO approval modal** with scoped grants (`once`, `turn_files`, `session_files` 15m TTL + optional `path_prefix`, `session_all`) & instant 1-click revoke |
| **Shell & tests** | None | Silent cross-platform `run_shell` (`pwsh` / `bash`) with strict positive-allowlist `ro` / `mutating` / `denied` policy classifier |
| **Auditability** | None | Tamper-evident **SHA-256 hash-chained local P0 ledger** with OS file locking (`neon-studio verify-ledger`) |
| **Parallelism & QA** | 1 manual browser tab | **1–4 isolated parallel tabs** + **3-Stage Hybrid Web Swarm** (Web Recon → 4 Neon Executor → 4 Carbon RO Auditor) + TokenHealth 85% auto-brake |

---

## Everyday CLI Usage

```bash
# Launch in the current directory (auto-opens UI; reuses running server on same workspace, or picks a free port if 18955 is busy)
neon-studio

# Launch against a specific workspace path
neon-studio --workspace /path/to/repo

# Launch in strict Read-Only Auditor lock mode
neon-studio --ro

# Trigger a 3-Stage Hybrid Web Swarm task against a running local Neon Studio server
neon-studio swarm "Audit auth middleware and fix edge-case tests" --stage0 google_search

# Check Playwright, Chromium sandbox, workspace jail, killswitch, and P0 ledger health
neon-studio doctor

# Cryptographically verify the SHA-256 hash chain of your local P0 audit ledger
neon-studio verify-ledger
```

---

## What's New in v0.2.0

- **1-Click Installers (`install.ps1` & `install.sh`) + Zero-Flag CLI:** Isolated `~/.neon-studio/venv`, `-Ref`/`--ref` pinning, system Chrome auto-detection, safe `~/NeonStudioWorkspace` Desktop launcher, automatic free-port fallback, and `neon-studio swarm` CLI subcommand.
- **Hardened Loopback Security:** Per-request CSP nonce (no `'unsafe-inline'` scripts), `form-action 'self'`, `X-Neon-CSRF` + `Sec-Fetch-Site` validation on all `/api/*` endpoints (only minimal `GET /api/health` is unauthenticated), Windows `SO_EXCLUSIVEADDRUSE`, and allowlisted/secret-scanned `/api/upload` with quota cleanup.
- **Fail-Closed Browser & Lifecycle Safety:** Full descendant PID-tree Chromium sandbox audit, system browser profile-dir blocklist (`validate_profile_dir`), cross-platform lock detection (`lockfile` + `SingletonLock`), Win32 Job Object orphan protection, graceful `SIGTERM`/`SIGINT`/`atexit` shutdown, single-tab `TargetClosedError` isolation, and atomic disk persistence.
- **Hardened Protocol, Policy & Swarm:** Strict positive-allowlist shell classifier, explicit fenced-block-only tool parsing, `rename_file` with CAS/backup/GO/P0, 15m TTL + `path_prefix` GO leases, O(1) locked P0 ledger with cached `/api/health` verification, and TokenHealth 85% auto-brake for background Swarm turns.

---

## Honest Security Guarantees

- **100% local loopback (`127.0.0.1`), zero API keys, zero cloud relay by default.** Strict `Host`/`Origin`/`Sec-Fetch-Site` allowlists, per-process 256-bit CSRF token across `/api/*`, zero external CDN links, and strict nonce-based `Content-Security-Policy`.
- **Hardened Chromium sandbox:** Enforces `chromium_sandbox=True`, strips Playwright sandbox-weakening flags, blocks system Chrome/Edge/Firefox user-data dirs, and runs a fail-closed descendant PID-tree sandbox audit at launch.
- **Fail-closed workspace path jail (`policy.py`):** Blocks `..` traversal, symlinks/junctions escaping the workspace root, UNC paths, drive-relative paths, alternate drives, NTFS ADS, Windows reserved names, and sensitive files (`.env`, `.ssh`, `.gnupg`, `.aws`, `.neon-studio`, `.pem`, `.key`, browser cookie stores).
- **Fail-closed secret scrubber:** Scans full files before slicing, uploads before storing, and prompts/tool results/shell outputs before truncation so real keys, tokens, DB URIs, and PEMs are blocked without false positives on 64-hex SHA-256 digests.
- **Optional local killswitch:** Create `~/.neon-studio/killswitch.json` with `{"halted": true, "reason": "maintenance"}` to immediately halt all turns and tools (absent = allowed; malformed = fail-closed halt).
- **Zero background polling or telemetry:** `/usage` quota is checked only when you click **Refresh /usage**, and history stays locally in `~/.neon-studio/tokenhealth/`.

---

## Optional Integrity Harness Pro (Cloud Witness & Fleet Killswitch)

Neon Studio is standalone and MIT-licensed forever. For teams needing external tamper-proof notarization, cryptographic compliance receipts, or organization-wide emergency killswitches:

- **Opt-in Cloud Witness:** Set `INTEGRITY_CLOUD_URL` (`https://` required) and `INTEGRITY_API_KEY` to notarize SHA-256 ledger hashes (zero network calls unless explicitly configured).
- Explore **Integrity Harness Pro & Team** at **[integrityharness.dev/neon-studio](https://integrityharness.dev/neon-studio)**.

---

## Development & Testing

```bash
pip install -e ".[dev]"
pytest -v
```

## License

MIT — see [LICENSE](LICENSE).
