<p align="center">
  <img src="docs/assets/hero.png" alt="Neon Studio" width="100%">
</p>

<h1 align="center">Neon Studio</h1>
<p align="center"><b>100% Google ToS-compliant local fail-closed Gemini coding harness — Official API, Official CLI, HITL Copy-Paste Bridge, atomic CAS patches, GO-gates &amp; P0 ledger.</b></p>

<p align="center">
  <a href="https://github.com/BlackBadHope/neon-studio/actions/workflows/ci.yml"><img src="https://github.com/BlackBadHope/neon-studio/actions/workflows/ci.yml/badge.svg" alt="CI Status"></a>
  <a href="pyproject.toml"><img src="docs/assets/badge-version.svg" alt="Version: v0.4.0"></a>
  <a href="pyproject.toml"><img src="docs/assets/badge-python.svg" alt="Python 3.10+ · 0 core deps"></a>
  <img src="docs/assets/badge-security.svg" alt="Network: 127.0.0.1 loopback · 0 telemetry">
  <img src="docs/assets/badge-platforms.svg" alt="Platforms: Windows, macOS, Linux">
  <a href="LICENSE"><img src="docs/assets/badge-license.svg" alt="License: MIT"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> ·
  <a href="#backends">ToS-Compliant Backends</a> ·
  <a href="#verified-live-demo">Live Demo</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#feature-matrix">Features</a> ·
  <a href="#cli-quickstart">CLI Reference</a> ·
  <a href="#honest-security-guarantees">Security Model</a> ·
  <a href="#integrity-harness-ecosystem">Ecosystem</a>
</p>

---

Running autonomous coding models directly against your repository without a path jail, secret scrubber, or atomic file-patch gate is an outage waiting for a bad diff. **Neon Studio v0.4.0** wraps Gemini in a 100% local loopback (`127.0.0.1`), **100% Google ToS-compliant** fail-closed harness — supporting **Official Gemini API**, **Official `@google/gemini-cli`**, and a **Human-in-the-Loop (HITL) Copy-Paste Bridge** (zero browser automation, zero DOM scraping), paired with Compare-And-Swap (`expected_sha256`) edits, 1-click rollback, Scoped GO approvals, and a SHA-256 P0 audit ledger.

> [!NOTE]
> **Independent Open-Source Disclaimer:** Neon Studio is an independent open-source project — not affiliated with, endorsed by, or sponsored by Google, Anthropic, OpenAI, Cursor, or Cloudflare.

---

<h2 id="quick-start">30-Second Quick Start (Modular Install)</h2>

> [!IMPORTANT]
> **Package Distribution Note:** Neon Studio is **not yet published on PyPI**. Always install directly from this official GitHub repository to avoid third-party/squatted PyPI packages.

Install only what your environment needs:

```bash
# Pure stdlib core (ideal for CI, CLI, HITL Copy-Paste Bridge, Evidence Gate, Killswitch, T0 Audit, and MCP)
pip install git+https://github.com/BlackBadHope/neon-studio.git

# Official Gemini API backend (google-genai SDK)
pip install "neon-studio[api] @ git+https://github.com/BlackBadHope/neon-studio.git"

# Full Harness Pack (API + Pack extras)
pip install "neon-studio[pack] @ git+https://github.com/BlackBadHope/neon-studio.git"
```

**1-Line Installers (`install.ps1` / `install.sh`):**

Both installers support modular modes (`core`, `api`, `pack`):

```powershell
# Windows (PowerShell) — e.g. core, api, or pack
irm https://raw.githubusercontent.com/BlackBadHope/neon-studio/main/install.ps1 | iex
# Or with explicit mode after downloading:
.\install.ps1 -Mode pack
```

```bash
# macOS / Linux — e.g. core, api, or pack
curl -fsSL https://raw.githubusercontent.com/BlackBadHope/neon-studio/main/install.sh | sh -s -- --mode pack
```

Then run a zero-arg health check in any repository:

```bash
neon-studio doctor
```

---

<h2 id="backends">Three 100% Google ToS-Compliant Backends</h2>

| Backend | Flag | How It Works | Best For |
| :--- | :--- | :--- | :--- |
| **Official Gemini API** | `--backend api` | Uses `google-genai` SDK (or zero-dep stdlib HTTPS REST), official models (`gemini-2.5-pro`, `gemini-2.5-flash`, `gemini-2.5-flash-lite`, or any custom model ID), structured JSON outputs (`responseMimeType` + `responseSchema`), and explicit context caching (`cachedContent`). | Unattended coding, CI, QA reviews, low latency, exact token & cache-hit accounting. |
| **Official Gemini CLI** | `--backend cli` | Spawns official `@google/gemini-cli` via `shell=False` with stdin delivery, `--output-format json`, and strict model ID validation. | Unattended coding/audits using official Gemini CLI OAuth or API credentials. |
| **HITL Copy-Paste Bridge** | `--backend hitl` | RepoPrompt / Aider pattern — **zero browser automation, zero DOM scraping**. Packs a scrubbed, Path-Jailed, CAS-SHA256-pinned prompt package that you manually copy into your own browser chat and paste back into Neon Studio (`POST /api/hitl/{turn_id}/submit`) to run through the full CAS / GO-Gate / P0 Ledger pipeline. | Interactive manual workflows with zero incremental API cost and 0% ToS risk. |

In `--backend auto` (default), Neon Studio selects `api` (if `GEMINI_API_KEY` / `GOOGLE_API_KEY` is set) -> `cli` (if `gemini` is on `PATH`) -> `hitl` (always ready).

---

<h2 id="verified-live-demo">Verified Live Demo</h2>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/demo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/demo-light.svg">
    <img src="docs/assets/demo-light.svg" alt="Neon Studio verified neon-studio doctor and killswitch status terminal output" width="100%">
  </picture>
</p>

---

<h2 id="architecture">Architecture</h2>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/architecture-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/architecture-light.svg">
    <img src="docs/assets/architecture-light.svg" alt="Neon Studio five-stage fail-closed Gemini harness and CAS patch architecture diagram" width="100%">
  </picture>
</p>

---

<h2 id="feature-matrix">Feature Matrix</h2>

| Module / Capability | What It Does |
| :--- | :--- |
| **1. Killswitch** | Fail-closed posture state machine (`OPEN` / `READ_ONLY` / `LOCKDOWN` / `KILL`) with 1-click UI pill, CLI control, and automatic halt on malformed state. |
| **2. Token Forensics** | Per-turn token & estimated USD cost accounting, prompt cache-hit ratio tracking, and anomaly detection (runaway loops, cache drops, cost spikes). |
| **3. Evidence Gate** | Content-addressed SHA-256 PASS cache that records verified test/lint/build gates with JSON-aware bounded failtail compaction. |
| **4. Swarm Consensus & Zero-LLM Heartbeat** | Orthogonal multi-agent consensus tracking plus zero-token deterministic liveness heartbeat so stalled workers are caught without burning LLM quota. |
| **5. Uroboros T0 Audit & Pedigree Quarantine** | Static/corridor T0 security & integrity audit (`score` / `grade` / `corridor_open`) paired with a fail-closed Pedigree Quarantine registry. |
| **6. HITL Copy-Paste Bridge** | Path-Jailed, secret-scrubbed, CAS-SHA256-pinned prompt packaging & paste-back verification drawer (zero browser automation). |
| **CAS Edits & 1-Click Rollback** | Atomic `expected_sha256` file patches (`create_file`, `patch_file`, `write_file`, `rename_file`, `delete_file`) with `.bak` backups and instant rollback. |
| **Scoped GO Approvals** | Interactive approval modal (`once`, `turn_files`, `session_files` 15m TTL + optional `path_prefix`, `session_all`) with instant 1-click revoke. |
| **P0 SHA-256 Ledger** | Tamper-evident hash-chained local audit ledger with OS file locking (`neon-studio verify-ledger`). |
| **Local Web UI & Built-In MCP Server** | Zero-CDN loopback Web UI (`127.0.0.1`) with rotating CSP nonces + strict header CSRF protection, plus built-in stdio MCP server (`neon-studio mcp`). |

---

<h2 id="cli-quickstart">CLI Quickstart</h2>

```bash
# Launch the local Web UI & harness server in the current repository
neon-studio

# Launch explicitly with Official Gemini API, Official CLI, or HITL Copy-Paste Bridge
neon-studio --backend api --model gemini-2.5-pro
neon-studio --backend cli --model gemini-2.5-flash
neon-studio --backend hitl

# Inspect backend readiness, workspace jail, killswitch, evidence gate, and P0 ledger
neon-studio doctor

# Manage fail-closed Killswitch posture (OPEN / READ_ONLY / LOCKDOWN / KILL)
neon-studio killswitch status
neon-studio killswitch trip --mode READ_ONLY --reason "maintenance"
neon-studio killswitch reset

# Inspect Token Forensics summary & anomalies
neon-studio forensics

# Inspect or clear the SHA-256 Evidence Gate PASS cache
neon-studio evidence status
neon-studio evidence clear

# Check Swarm Orthogonal Consensus & Zero-LLM Heartbeat
neon-studio consensus heartbeat

# Run Uroboros T0 Audit & inspect Pedigree Quarantine
neon-studio audit t0

# Launch a 3-Stage Swarm task against the running local server
neon-studio swarm "Audit auth middleware and fix edge-case tests"

# Start the built-in stdio MCP server (for Codex, Claude Code, Cursor, etc.)
neon-studio mcp

# Verify the SHA-256 hash chain of your local P0 audit ledger
neon-studio verify-ledger
```

---

<h2 id="honest-security-guarantees">Honest Security Guarantees</h2>

- **100% local loopback (`127.0.0.1`), zero background telemetry.** Strict `Host`/`Origin`/`Sec-Fetch-Site` allowlists, per-process 256-bit `X-Neon-CSRF` header across `/api/*` (query-string tokens rejected on all state-changing endpoints and all JSON GET endpoints), zero external CDN links, and rotating per-request `Content-Security-Policy` script nonces.
- **Zero consumer browser automation:** No headless browser drivers, no DOM scraping, no window-hiding APIs, and no cookie harvesting.
- **Fail-closed workspace path jail:** Blocks `..` traversal, symlinks/junctions escaping the workspace root, UNC paths, alternate drives, NTFS ADS, Windows reserved names, and sensitive files (`.env`, `.ssh`, `.gnupg`, `.aws`, `.neon-studio`, `.pem`, `.key`).
- **Fail-closed secret scrubber:** Scans files, uploads, prompts, tool results, and shell outputs before transmission or truncation to block real API keys, tokens, DB URIs, and PEM private keys.
- See [SECURITY.md](SECURITY.md) for our vulnerability disclosure policy.

---

## Optional Integrity Cloud Pro / Team (Opt-In)

Neon Studio is local-first and MIT-licensed forever, with **zero telemetry by default**.

For teams that want external tamper-proof notarization and organization-wide emergency controls:

- **Integrity Platform 2.0 Ed25519 Cloud Witness:** Opt-in cryptographic notarization of local P0 SHA-256 ledger heads (`INTEGRITY_CLOUD_URL` over `https://` + `INTEGRITY_API_KEY`).
- **Fleet PANIC:** Organization-wide remote killswitch propagation across developer workstations and CI runners.
- Explore **Integrity Harness Pro & Team** at **[integrityharness.dev/neon-studio](https://integrityharness.dev/neon-studio)**.

---

## Development & Testing

```bash
pip install -e ".[dev]"
pytest -v
ruff check .
```

---

<h2 id="integrity-harness-ecosystem">Integrity Harness Ecosystem</h2>

Part of the **[Integrity Harness](https://integrityharness.dev)** open-source suite for deterministic, fail-closed autonomous agent operations:

| Repository | Role in the Integrity Harness |
| :--- | :--- |
| **[BlackBadHope/agent-killswitch](https://github.com/BlackBadHope/agent-killswitch)** | Hardware-grade 4-level circuit breaker & OS process-tree containment for runaway coding agents |
| **[BlackBadHope/agent-token-forensics](https://github.com/BlackBadHope/agent-token-forensics)** | Prompt cache-cliff forensics, per-turn USD cost accounting, and runaway loop detection |
| **[BlackBadHope/evidence-gate](https://github.com/BlackBadHope/evidence-gate)** | Content-addressed SHA-256 PASS cache & deterministic verification gate for test/lint/build claims |
| **[BlackBadHope/integrity-platform](https://github.com/BlackBadHope/integrity-platform)** | Local `<2ms` Go execution firewall, Ed25519 JIT GO-Tokens, and linearizable SQLite DO Witness control plane |
| **[BlackBadHope/neon-studio](https://github.com/BlackBadHope/neon-studio)** *(this repo)* | **100% ToS-compliant fail-closed local Gemini Harness Pack (Official API / CLI / HITL Bridge) with CAS edits, Scoped GO-Gate & P0 ledger** |
| **[BlackBadHope/integrity-landing](https://github.com/BlackBadHope/integrity-landing)** | Public control-plane portal & documentation site at [integrityharness.dev](https://integrityharness.dev) |

## License

MIT — see [LICENSE](LICENSE).
