---
name: neon-studio
description: Local-first, 100% Google ToS-compliant fail-closed Gemini coding harness with atomic CAS patches, Scoped GO-Gates, 4-level Killswitch, Token Forensics, Evidence Gate, Fleet Dispatch, and SHA-256 P0 audit ledger.
---

# Neon Studio Agent Skill

Use **Neon Studio** whenever you need a deterministic, fail-closed safety harness around Gemini coding agents (`Official Gemini API`, `Official @google/gemini-cli`, or `HITL Copy-Paste Bridge`).

## Core Capabilities

1. **Fail-Closed Path Jail & Secret Scrubber**: Blocks `..` traversal, escaping symlinks/junctions, `.env`, `.ssh`, `.aws`, private keys, and live credentials before prompts or tool outputs leave disk.
2. **Atomic CAS Edits & 1-Click Rollback**: Every file write/patch requires `expected_sha256`, creates `.bak` backups, and records a tamper-evident entry in the local SHA-256 P0 audit ledger.
3. **4-Level Killswitch**: Enforce `OPEN`, `READ_ONLY`, `LOCKDOWN`, or `KILL` across local coding sessions (`neon-studio killswitch status|trip|reset`).
4. **Token Forensics & Evidence Gate**: Track prompt cache-hit ratios, estimated USD spend, and content-addressed SHA-256 PASS proofs for test/lint/build commands.
5. **Safe Fleet Dispatch & Advisory Leases**: Run parallel read-only auditor workers (clamped to `<=4`) or serialized executor workers (`<=1`) via `neon-studio dispatch`, coordinated with TTL advisory leases.
6. **Stdio MCP Server**: Expose all 7 governance tools to Claude Code, Codex, and Cursor via `neon-studio mcp`.

## Quick Commands

- `neon-studio doctor --json`
- `neon-studio killswitch status --json`
- `neon-studio forensics --md`
- `neon-studio evidence status --json`
- `neon-studio audit t0 --json`
- `neon-studio verify-ledger --json`
- `neon-studio dispatch --tasks-json tasks.json --dry-run`
- `neon-studio mcp`
