# Security Policy — Neon Studio

## Independent Open-Source Disclaimer

Neon Studio is an **independent open-source project** and is **not affiliated with, endorsed by, or sponsored by Google, Anthropic, OpenAI, Cursor, or Cloudflare**.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.4.x` | Yes (active security fixes) |
| `< 0.4.0` | No — upgrade to `0.4.0+` (retires legacy browser automation) |

## Security Architecture & Guarantees

Neon Studio is designed as a **100% local loopback (`127.0.0.1`), fail-closed coding harness** with zero background telemetry and zero consumer browser automation:

1. **Google ToS Compliance (v0.4.0+):** Only official Google Gemini API (`google-genai` / HTTPS REST), official `@google/gemini-cli`, and a strictly Human-in-the-Loop (HITL) Copy-Paste Bridge are supported. Browser automation, DOM scraping, and hidden window manipulation are completely absent from the codebase.
2. **Loopback-Only HTTP/SSE Hardening:** Binds strictly to `127.0.0.1`. Validates `Host`, `Origin`, and `Sec-Fetch-Site` headers, enforces a 256-bit per-process `X-Neon-CSRF` header on `/api/*` (query-string tokens are rejected on all state-changing endpoints and all JSON GET endpoints; only read-only SSE `EventSource` `/api/events` may pass the token via query string), uses rotating per-request CSP script nonces, and includes zero external CDN assets.
3. **Fail-Closed Workspace Path Jail:** Blocks `..` traversal, symlinks/junctions escaping the workspace root, UNC paths, alternate drives, NTFS ADS, Windows reserved device names, and sensitive credential paths (`.env`, `.ssh`, `.gnupg`, `.aws`, `.neon-studio`, `.pem`, `.key`).
4. **Fail-Closed Secret Scrubber:** Scans prompts, files, uploads, tool results, and shell outputs before transmission or persistence to block API keys, tokens, DB URIs, and PEM private keys.
5. **Atomic CAS + Scoped GO-Gate + P0 Ledger:** Every mutating tool requires interactive owner approval (GO-Gate), checks Compare-And-Swap (`expected_sha256`), writes automatic `.bak` backups for 1-click rollback, and appends a SHA-256 hash-chained record to the local P0 audit ledger.

## Reporting a Vulnerability

Please do **not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via **GitHub Security Advisories**:
- Go to the repository's **Security** tab -> **Advisories** -> **Report a vulnerability**.

Please include:
- A clear description of the vulnerability and affected component/endpoint
- Minimal reproduction steps or proof-of-concept
- Expected vs. actual security boundary behavior

We aim to acknowledge reports within 48 hours and provide a coordinated remediation plan.
