# Changelog

All notable changes to **Neon Studio** are documented in this file.

## [0.5.0] - 2026-12-05

### Added
- **Synchronous Kahn Swarm Core (`neon_studio.pack.kahn`)**: Pure-stdlib reactive dataflow primitives for multi-worker LLM fleets — `BoundedChannel`, lease-based monotonic `QuorumWaveBarrier` (pause-aware for HITL approvals / compaction), TTL/session-aware `DelayFby`, `GraphValidator`, graceful-reset `SubgraphAutomaton`, `PrioritySnapshot` (`<=10 KB` with unbreakable P0 invariants), fail-closed `DupGuard`, `.kahn_kill` auto-latch circuit-breaker (`run_kahn_batch`), allowlisted `TraceWriter` (pre-write policy gate), and air-gapped `FaultInjectingSink`.
- **Safe Loopback Fleet Dispatcher (`neon_studio.pack.dispatch` + `neon-studio dispatch`)**: Run 1..32 structured tasks against a local loopback server with safe concurrency clamps (`<=4` auditors, `<=1` executor), fail-closed secret scrubbing, prompt byte limits, HTTP 409 exponential backoff with jitter, guaranteed cancel/cleanup in `finally`, `--dry-run`, and SHA-256 stamped Markdown reports.
- **Advisory Lease Registry (`neon_studio.pack.leases`)**: Thread-safe TTL advisory leases (`interactive`, `fleet`, `maintenance`) to coordinate concurrent batch workers and interactive developer sessions without deadlocks.
- **Adaptive API AIMD Pacer & Duplicate Tool-Call Guard (`neon_studio.pack.pacer`)**: Pure-stdlib AIMD rate-limiter with 429 circuit-breaker cooldown for Official Gemini API/CLI backends, plus `DuplicateToolCallGuard` to detect and stop repeated identical tool-call loops.
- **MCP & Agent Skills Ecosystem Manifests**: Added `server.json` (MCP Registry manifest) and `SKILL.md` (Agent Skills manifest), plus MCP client configuration snippets in `README.md`.
- **Dedicated Test Suites**: Added `tests/test_mcp_server.py` (full JSON-RPC 2.0 protocol and edge-case coverage) and `tests/test_v050_pack_and_ecosystem.py`.
- **UI/UX Accessibility Polish**: Added `tabular-nums` metric counters, tactile button active states, and `prefers-reduced-motion` support in `static/index.html` while preserving strict CSP nonces and zero external CDNs.

### Fixed
- Updated `neon_backends_status` MCP tool description to accurately reflect the 100% ToS-compliant Official API, Official CLI, and HITL Copy-Paste Bridge backends.

## [0.4.0] - 2026-12-03

### Added
- 100% Google ToS-compliant backends: Official Gemini API (`google-genai` / stdlib REST), Official `@google/gemini-cli`, and HITL Copy-Paste Bridge (zero browser automation, zero DOM scraping).
- JSON-aware bounded truncation and Red Team P0/P1/P2 hardening.
- `tests/test_zero_leaks.py` automated OPSEC and ToS invariant gate.

## [0.3.0] - 2026-12-01

### Added
- Unified Gemini Harness Pack: Killswitch, Token Forensics, Evidence Gate, Swarm Consensus & Zero-LLM Heartbeat, Uroboros T0 Audit & Pedigree Quarantine.
- Zero-dependency JSON-RPC 2.0 stdio MCP server (`neon-studio mcp`).

## [0.2.0] - 2026-11-30

### Added
- Rotating per-request CSP script nonces, strict `X-Neon-CSRF` header protection, OS-locked O(1) P0 SHA-256 ledger, Scoped GO-Gate approvals, and 1-click rollback.
