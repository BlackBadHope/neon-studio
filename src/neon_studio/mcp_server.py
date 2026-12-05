"""mcp_server.py — Zero-dependency JSON-RPC 2.0 stdio MCP server for Neon Studio."""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable, TextIO

from neon_studio import __version__
from neon_studio.drivers.base import detect_available_backends
from neon_studio.ledger import P0AuditLedger
from neon_studio.pack.audit import run_t0_audit
from neon_studio.pack.evidence import EvidenceGate
from neon_studio.pack.forensics import analyze_paths, analyze_turns
from neon_studio.pack.killswitch import KillswitchManager, normalize_posture
from neon_studio.policy import default_state_dir, redact_secrets

MCP_PROTOCOL_VERSION = "2024-11-05"

_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (
    {
        "name": "neon_backends_status",
        "description": "Detect locally available Official Gemini API, Official CLI, and HITL Copy-Paste Bridge backends without exposing secrets.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "neon_killswitch_status",
        "description": "Return current 4-level killswitch posture (OPEN, READ_ONLY, LOCKDOWN, or KILL).",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "neon_killswitch_trip",
        "description": "Trip the local Neon Studio killswitch to READ_ONLY, LOCKDOWN, or KILL.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["READ_ONLY", "LOCKDOWN", "KILL"],
                    "description": "Target killswitch posture (tighten-only; default: KILL).",
                },
                "reason": {
                    "type": "string",
                    "description": "Human-readable reason for tripping the killswitch.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "neon_forensics_analyze",
        "description": "Run Token Forensics over state_dir tokenhealth.jsonl or explicit JSONL transcript paths.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "paths": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of JSONL transcript paths. Defaults to state_dir/tokenhealth.jsonl.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "neon_evidence_status",
        "description": "Inspect the Evidence Gate workspace-fingerprinted cached-PASS ledger.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "description": "Maximum number of recent records to return (default: 20).",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "neon_audit_t0",
        "description": "Run the Uroboros T0 Anti-Glass-Cage corridor audit on the current workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
    {
        "name": "neon_ledger_verify",
        "description": "Verify the SHA-256 hash chain of the local P0 audit ledger.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
)


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


class NeonMCPServer:
    """Zero-dependency JSON-RPC 2.0 stdio MCP server for Neon Studio."""

    def __init__(
        self,
        workspace_root: Path | str = ".",
        state_dir: Path | str | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root).expanduser().resolve()
        self.state_dir = (
            Path(state_dir).expanduser().resolve()
            if state_dir is not None
            else default_state_dir()
        )
        self._tool_handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = {
            "neon_backends_status": self._tool_backends_status,
            "neon_killswitch_status": self._tool_killswitch_status,
            "neon_killswitch_trip": self._tool_killswitch_trip,
            "neon_forensics_analyze": self._tool_forensics_analyze,
            "neon_evidence_status": self._tool_evidence_status,
            "neon_audit_t0": self._tool_audit_t0,
            "neon_ledger_verify": self._tool_ledger_verify,
        }

    def _tool_backends_status(self, _args: dict[str, Any]) -> dict[str, Any]:
        return detect_available_backends()

    def _tool_killswitch_status(self, _args: dict[str, Any]) -> dict[str, Any]:
        return KillswitchManager(state_dir=self.state_dir).status()

    def _tool_killswitch_trip(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_mode = args.get("mode", "KILL")
        if not isinstance(raw_mode, str) or not raw_mode.strip():
            raise ValueError("mode must be a non-empty string")
        mode = normalize_posture(raw_mode)
        if mode == "OPEN":
            raise ValueError(
                "neon_killswitch_trip is tighten-only (READ_ONLY, LOCKDOWN, or KILL); "
                "use owner CLI/UI to reset to OPEN."
            )
        reason = str(args.get("reason") or "Tripped via MCP").strip() or "Tripped via MCP"
        return KillswitchManager(state_dir=self.state_dir).trip(
            mode=mode,
            reason=reason,
            actor="mcp",
        )

    def _tool_forensics_analyze(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_paths = args.get("paths")
        if raw_paths is None:
            default_log = self.state_dir / "tokenhealth.jsonl"
            if not default_log.is_file():
                return analyze_turns([])
            return analyze_paths([default_log])
        if not isinstance(raw_paths, list) or not all(isinstance(p, str) and p.strip() for p in raw_paths):
            raise ValueError("paths must be a list of non-empty path strings")
        if not raw_paths:
            return analyze_turns([])
        return analyze_paths([Path(p).expanduser() for p in raw_paths])

    def _tool_evidence_status(self, args: dict[str, Any]) -> dict[str, Any]:
        raw_limit = args.get("limit", 20)
        if isinstance(raw_limit, bool) or not isinstance(raw_limit, int):
            raise ValueError("limit must be an integer")
        limit = max(1, min(raw_limit, 500))
        gate = EvidenceGate(workspace_root=self.workspace_root, state_dir=self.state_dir)
        return gate.status(limit=limit)

    def _tool_audit_t0(self, _args: dict[str, Any]) -> dict[str, Any]:
        return run_t0_audit(workspace_root=self.workspace_root, state_dir=self.state_dir)

    def _tool_ledger_verify(self, _args: dict[str, Any]) -> dict[str, Any]:
        return P0AuditLedger(state_dir=self.state_dir).verify_chain()

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        """Handle a single decoded JSON-RPC 2.0 request dict. Returns None for notifications."""
        if not isinstance(req, dict):
            return _jsonrpc_error(None, -32600, "Invalid Request")

        has_id = "id" in req
        req_id = req.get("id")
        method = req.get("method")
        if not isinstance(method, str) or not method:
            return _jsonrpc_error(req_id, -32600, "Invalid Request: missing method") if has_id else None

        # Notifications (e.g., notifications/initialized) must not produce a response.
        if method == "notifications/initialized" or (not has_id and method.startswith("notifications/")):
            return None
        if not has_id:
            return None

        if method == "initialize":
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "neon-studio", "version": __version__},
                },
            )

        if method == "ping":
            return _jsonrpc_result(req_id, {})

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": list(_TOOL_DEFINITIONS)})

        if method == "tools/call":
            params = req.get("params")
            if not isinstance(params, dict):
                return _jsonrpc_error(req_id, -32602, "Invalid params: expected object")
            tool_name = params.get("name")
            if not isinstance(tool_name, str) or tool_name not in self._tool_handlers:
                return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name!r}")
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, dict):
                return _jsonrpc_error(req_id, -32602, "Invalid params: arguments must be an object")
            try:
                payload = self._tool_handlers[tool_name](arguments)
                return _jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(payload, indent=2, ensure_ascii=False),
                            }
                        ],
                        "structuredContent": payload,
                        "isError": False,
                    },
                )
            except Exception as exc:
                return _jsonrpc_result(
                    req_id,
                    {
                        "content": [{"type": "text", "text": redact_secrets(str(exc))}],
                        "isError": True,
                    },
                )

        return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

    def serve_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> int:
        """Run the newline-delimited JSON-RPC 2.0 loop over stdio."""
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout
        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError:
                err = _jsonrpc_error(None, -32700, "Parse error")
                out_stream.write(json.dumps(err, ensure_ascii=False) + "\n")
                out_stream.flush()
                continue
            resp = self.handle_request(req)
            if resp is not None:
                out_stream.write(json.dumps(resp, ensure_ascii=False) + "\n")
                out_stream.flush()
        return 0
