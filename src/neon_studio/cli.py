"""cli.py — Zero-friction `neon-studio` CLI (--root/--workspace, --profile-dir, auto-port, reuse-running, swarm, doctor, verify-ledger)."""
from __future__ import annotations

import argparse
import atexit
import importlib.util
import inspect
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import urlparse

from neon_studio import __version__
from neon_studio.drivers.base import detect_available_backends
from neon_studio.ledger import P0AuditLedger
from neon_studio.mcp_server import NeonMCPServer
from neon_studio.pack.audit import (
    PedigreeQuarantine,
    lint_policy_rules,
    redact_failtail,
    run_t0_audit,
)
from neon_studio.pack.consensus import SwarmHeartbeat, evaluate_consensus
from neon_studio.pack.evidence import EvidenceGate
from neon_studio.pack.forensics import analyze_paths, analyze_turns, format_forensics_markdown
from neon_studio.pack.killswitch import KillswitchManager
from neon_studio.policy import KillswitchHalted, default_state_dir, hidden_subprocess_kwargs
from neon_studio.server import NeonStudioServer
from neon_studio.worker import NeonStudioWorker, audit_chrome_sandbox, detect_browser_executable


def _redirect_null_stdio(state_dir: Path) -> None:
    """Redirect None stdout/stderr (e.g. Windows pythonw.exe) to daemon.log so prints never crash."""
    if sys.stdout is not None and sys.stderr is not None:
        return
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        log_fp = (state_dir / "daemon.log").open("a", encoding="utf-8", buffering=1)
        if sys.stdout is None:
            sys.stdout = log_fp
        if sys.stderr is None:
            sys.stderr = log_fp
    except Exception:
        pass


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="neon-studio",
        description="Neon Studio — Local fail-closed AI coding studio for Web Gemini Ultra / Gemini 4 Neon.",
    )
    parser.add_argument("--version", action="version", version=f"neon-studio {__version__}")
    parser.add_argument(
        "--root",
        "--workspace",
        dest="root",
        default=".",
        help="Workspace repository root (default: current directory)",
    )
    parser.add_argument("--port", type=int, default=18955, help="Loopback HTTP port (default: 18955)")
    parser.add_argument("--max-parallel", type=int, default=4, help="Max parallel browser tabs (1-4, default: 4)")
    parser.add_argument("--ro", action="store_true", help="Launch in strict Read-Only Auditor mode")
    parser.add_argument("--no-open", action="store_true", help="Do not auto-open the Web UI in browser")
    parser.add_argument(
        "--skip-browser-install",
        action="store_true",
        help="Skip automatic Playwright Chromium install check when no system browser is detected",
    )
    parser.add_argument("--state-dir", default=None, help="Override ~/.neon-studio state directory")
    parser.add_argument("--profile-dir", default=None, help="Override isolated Chromium profile directory")
    parser.add_argument(
        "--backend",
        choices=("auto", "api", "cli", "web"),
        default="auto",
        help="Gemini backend driver: auto, api, cli, or web (default: auto)",
    )
    parser.add_argument(
        "--model",
        default="gemini-4-neon",
        help="Default Gemini model (default: gemini-4-neon)",
    )

    sub = parser.add_subparsers(dest="command")

    doc = sub.add_parser("doctor", help="Check Playwright, browser binary, sandbox, killswitch, and ledger health")
    doc.add_argument("--root", "--workspace", dest="root", default=".", help="Workspace root to inspect")
    doc.add_argument("--state-dir", default=None, help="Override ~/.neon-studio state directory")
    doc.add_argument("--profile-dir", default=None, help="Override isolated Chromium profile directory")
    doc.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")

    ver = sub.add_parser("verify-ledger", help="Verify SHA-256 hash chain of local P0 audit ledger")
    ver.add_argument("--state-dir", default=None, help="Override ~/.neon-studio state directory")
    ver.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")

    sw = sub.add_parser("swarm", help="Send a 3-Stage Hybrid Web Swarm task to a running local Neon Studio server")
    sw.add_argument("goal", nargs="?", default="", help="Swarm task goal / objective")
    sw.add_argument("--url", default="http://127.0.0.1:18955", help="Running local Neon Studio loopback URL")
    sw.add_argument("--token", default="", help="Optional CSRF token (auto-discovered from local UI if omitted)")
    sw.add_argument(
        "--stage0",
        choices=("none", "google_search", "deep_research"),
        default="none",
        help="Optional Stage 0 Web Recon tool (default: none)",
    )
    sw.add_argument("--max-rounds", type=int, default=2, help="Max Executor/Auditor rounds (1-4, default: 2)")
    sw.add_argument("--executor-model", default="gemini-4-neon", help="Stage 1 Executor model (default: gemini-4-neon)")
    sw.add_argument("--auditor-model", default="gemini-4-carbon", help="Stage 2 RO Auditor model (default: gemini-4-carbon)")
    sw.add_argument("--reasoning", default="high", help="Reasoning effort: low, medium, high (default: high)")
    sw.add_argument("--json", action="store_true", dest="as_json", help="Output JSON response")

    ks = sub.add_parser("killswitch", help="Manage 4-level fail-closed killswitch and agent hooks")
    ks.add_argument("ks_action", choices=("status", "trip", "reset", "check", "install-hooks"))
    ks.add_argument("--mode", default="KILL", help="Posture for trip (OPEN, READ_ONLY, LOCKDOWN, KILL)")
    ks.add_argument("--reason", default="", help="Reason for trip or reset")
    ks.add_argument("--targets", nargs="*", default=None, help="Hook targets (gemini-cli, claude, codex, cursor)")
    ks.add_argument("--dry-run", action="store_true", help="Preview hook installation without writing files")
    ks.add_argument("--state-dir", default=None, help="Override ~/.neon-studio state directory")
    ks.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")

    fr = sub.add_parser("forensics", help="Analyze token usage, cache hits, and cost from JSONL transcripts")
    fr.add_argument("paths", nargs="*", help="JSONL transcript paths (defaults to state_dir/tokenhealth.jsonl)")
    fr.add_argument("--state-dir", default=None, help="Override ~/.neon-studio state directory")
    fr.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    fr.add_argument("--md", action="store_true", dest="as_md", help="Output Markdown report")

    ev = sub.add_parser("evidence", help="Run or inspect deterministic workspace-fingerprinted Evidence Gate")
    ev.add_argument("ev_action", choices=("run", "status", "clear"))
    ev.add_argument("ev_command", nargs=argparse.REMAINDER, help="Command to execute for 'run'")
    ev.add_argument("--root", "--workspace", dest="root", default=".", help="Workspace root")
    ev.add_argument("--state-dir", default=None, help="Override ~/.neon-studio state directory")
    ev.add_argument("--force", action="store_true", help="Bypass cached PASS and force re-run")
    ev.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")

    co = sub.add_parser("consensus", help="Evaluate orthogonal consensus or zero-LLM swarm heartbeat")
    co.add_argument("co_action", choices=("evaluate", "heartbeat"))
    co.add_argument("--input", default="-", help="JSON input file path or '-' for stdin")
    co.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")

    au = sub.add_parser("audit", help="Run T0 corridor audit, policy linter, pedigree quarantine, or failtail redactor")
    au.add_argument("au_action", choices=("t0", "lint", "pedigree", "redact"))
    au.add_argument("--root", "--workspace", dest="root", default=".", help="Workspace root")
    au.add_argument("--state-dir", default=None, help="Override ~/.neon-studio state directory")
    au.add_argument("--target", default="", help="Target file/path for lint, pedigree, or redact")
    au.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")

    mcp_p = sub.add_parser("mcp", help="Run zero-dependency JSON-RPC 2.0 stdio MCP server")
    mcp_p.add_argument("--root", "--workspace", dest="root", default=".", help="Workspace root")
    mcp_p.add_argument("--state-dir", default=None, help="Override ~/.neon-studio state directory")

    return parser


def run_doctor(*, root: Path, state_dir: Path, profile_dir: Path | None = None) -> dict[str, Any]:
    py_ok = sys.version_info >= (3, 10)
    backends = detect_available_backends()
    pw_ok = bool(backends.get("web", {}).get("playwright_installed", False))
    browser = detect_browser_executable()
    eff_profile = profile_dir.resolve() if profile_dir is not None else (state_dir / "chrome-profile")
    sandbox = audit_chrome_sandbox(eff_profile)
    ledger = P0AuditLedger(state_dir=state_dir)
    ledger_check = ledger.verify_chain()
    ks = KillswitchManager(state_dir=state_dir).status()
    ks.setdefault("halted", ks.get("posture", "OPEN") != "OPEN")
    evidence_status = EvidenceGate(workspace_root=root, state_dir=state_dir).status(limit=5)
    cloud_witness = {
        "configured": bool(
            (os.environ.get("NEON_CLOUD_URL") or "").strip()
            and (os.environ.get("NEON_CLOUD_API_KEY") or "").strip()
        ),
        "opt_in": True,
        "tier": "Pro/Team opt-in",
    }

    overall_ok = py_ok and sandbox["ok"] and ledger_check["ok"] and not ks.get("halted")
    return {
        "ok": overall_ok,
        "version": __version__,
        "python": {"ok": py_ok, "version": sys.version.split()[0]},
        "backends": backends,
        "api_key_present": bool(backends.get("api", {}).get("has_api_key", False)),
        "genai_sdk": bool(backends.get("api", {}).get("sdk_installed", False)),
        "gemini_cli": backends.get("cli", {}),
        "playwright": {"ok": pw_ok, "optional": True, "extra": "web"},
        "browser": {"detected": browser is not None, "path": browser or ""},
        "ghost_mode_supported": sys.platform == "win32",
        "sandbox": sandbox,
        "workspace_root": str(root.resolve()),
        "state_dir": str(state_dir.resolve()),
        "profile_dir": str(eff_profile),
        "killswitch": ks,
        "evidence": evidence_status,
        "ledger": ledger_check,
        "cloud_witness": cloud_witness,
    }


def _is_port_in_use(port: int) -> bool:
    if port <= 0:
        return False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.25)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def _probe_existing_studio(port: int) -> dict[str, Any] | None:
    if port <= 0:
        return None
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/health", method="GET")
        with urllib.request.urlopen(req, timeout=0.6) as resp:
            if resp.status != 200:
                return None
            data = json.loads(resp.read().decode("utf-8"))
            if isinstance(data, dict) and data.get("ok") and "workspace_root" in data and "ledger_ok" in data:
                return data
    except Exception:
        return None
    return None


def _pick_free_port(preferred: int = 18955) -> int:
    for cand in range(preferred, preferred + 40):
        if not _is_port_in_use(cand):
            return cand
    return 0


def _ensure_browser_installed_if_needed() -> None:
    if detect_browser_executable() is not None:
        return
    try:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as pw:
            exe = Path(pw.chromium.executable_path)
            if exe.is_file():
                return
    except Exception:
        pass
    print("No system Chrome/Edge found — installing Playwright Chromium (one-time setup)...")
    try:
        subprocess.run([sys.executable, "-m", "playwright", "install", "chromium"], check=False)
    except Exception:
        pass


def _open_studio_ui(url: str) -> None:
    browser = detect_browser_executable()
    if browser:
        try:
            subprocess.Popen(
                [browser, f"--app={url}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                **hidden_subprocess_kwargs(),
            )
            return
        except Exception:
            pass
    try:
        webbrowser.open(url)
    except Exception:
        pass


def _extract_csrf_from_index(base_url: str) -> str:
    req = urllib.request.Request(f"{base_url}/", method="GET")
    with urllib.request.urlopen(req, timeout=3.0) as resp:
        html_text = resp.read().decode("utf-8", errors="ignore")
    m = re.search(r"""(?:const|let|var)\s+CSRF\s*=\s*["']([0-9a-fA-F]{64})["']""", html_text)
    if m:
        return m.group(1)
    m2 = re.search(r"""\b([0-9a-fA-F]{64})\b""", html_text)
    return m2.group(1) if m2 else ""


def _run_swarm_cli(args: argparse.Namespace) -> int:
    goal = str(args.goal or "").strip()
    if not goal:
        print(
            'Usage: neon-studio swarm "<goal>" [--url http://127.0.0.1:18955] [--stage0 none|google_search|deep_research]',
            file=sys.stderr,
        )
        return 2

    raw_url = str(args.url or "http://127.0.0.1:18955").strip().rstrip("/")
    parsed = urlparse(raw_url)
    if parsed.scheme != "http" or (parsed.hostname or "").lower() not in ("127.0.0.1", "localhost"):
        print(f"Error: neon-studio swarm only targets local loopback servers (got {raw_url!r}).", file=sys.stderr)
        return 2

    try:
        with urllib.request.urlopen(urllib.request.Request(f"{raw_url}/api/health", method="GET"), timeout=2.0) as r:
            health = json.loads(r.read().decode("utf-8"))
            if not health.get("ok"):
                raise RuntimeError("unhealthy")
    except Exception:
        print(
            f"Neon Studio server is not reachable at {raw_url}.\n"
            "Start it first in your repository:\n"
            "  neon-studio --workspace /path/to/repo\n"
            "Then re-run:\n"
            f'  neon-studio swarm "{goal}" --url {raw_url}',
            file=sys.stderr,
        )
        return 1

    token = str(args.token or "").strip()
    if not token:
        try:
            token = _extract_csrf_from_index(raw_url)
        except Exception as exc:
            print(f"Error: failed to discover local CSRF token from {raw_url}/: {exc}", file=sys.stderr)
            return 1
    if not token:
        print("Error: could not discover CSRF token from local server; pass --token explicitly.", file=sys.stderr)
        return 1

    payload = json.dumps(
        {
            "goal": goal,
            "stage0_tool": args.stage0,
            "max_rounds": max(1, min(int(args.max_rounds), 4)),
            "executor_model": args.executor_model,
            "auditor_model": args.auditor_model,
            "reasoning": args.reasoning,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        f"{raw_url}/api/swarm",
        data=payload,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-Neon-CSRF": token,
            "Origin": raw_url,
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        if args.as_json:
            print(err_body)
        else:
            print(f"Swarm request failed (HTTP {exc.code}): {err_body}", file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"Swarm request failed: {exc}", file=sys.stderr)
        return 1

    if args.as_json:
        print(json.dumps(data, indent=2))
    else:
        print(f"Swarm started: {data.get('swarm_id')} (monitor progress at {raw_url})")
    return 0 if data.get("ok") else 1


def _run_killswitch_cli(args: argparse.Namespace, state_dir: Path) -> int:
    mgr = KillswitchManager(state_dir=state_dir)
    act = args.ks_action
    if act == "status":
        res: Any = mgr.status()
        rc = 0
    elif act == "trip":
        res = mgr.trip(mode=args.mode, reason=args.reason or "Tripped via CLI", actor="cli")
        rc = 0
    elif act == "reset":
        res = mgr.reset(actor="cli", reason=args.reason or "Cleared via CLI")
        rc = 0
    elif act == "check":
        try:
            res = mgr.check_action("write")
            rc = 0 if res.get("allowed", True) else 2
        except KillswitchHalted as exc:
            res = {"ok": False, "allowed": False, "halted": True, "error": str(exc)}
            rc = 2
    else:  # install-hooks
        raw_targets = args.targets or ["gemini-cli", "claude", "codex", "cursor"]
        targets: list[str] = []
        for item in raw_targets:
            targets.extend(part.strip() for part in str(item).split(",") if part.strip())
        res = mgr.install_hooks(targets=targets, dry_run=bool(args.dry_run))
        rc = 0

    if args.as_json:
        print(json.dumps(res, indent=2))
    elif isinstance(res, dict):
        print(f"Killswitch [{act}]: posture={res.get('posture', 'UNKNOWN')} halted={res.get('halted', False)}")
    else:
        for entry in res:
            print(f"Hook [{entry.get('target')}]: {entry.get('status')} -> {entry.get('path')}")
    return rc


def _run_forensics_cli(args: argparse.Namespace, state_dir: Path) -> int:
    if args.paths:
        report = analyze_paths([Path(p).expanduser() for p in args.paths])
    else:
        default_log = state_dir / "tokenhealth.jsonl"
        report = analyze_paths([default_log]) if default_log.is_file() else analyze_turns([])
    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(format_forensics_markdown(report))
    return 0


def _run_evidence_cli(args: argparse.Namespace, state_dir: Path) -> int:
    gate = EvidenceGate(workspace_root=Path(args.root), state_dir=state_dir)
    act = args.ev_action
    if act == "status":
        res = gate.status()
        rc = 0
    elif act == "clear":
        res = gate.clear()
        rc = 0
    else:  # run
        cmd = [c for c in (args.ev_command or []) if c != "--"]
        if not cmd:
            print("Error: evidence run requires a command", file=sys.stderr)
            return 2
        res = gate.run_evidence(cmd, force=bool(args.force))
        rc = 0 if res.get("passed") else int(res.get("returncode") or 1)
    if args.as_json:
        print(json.dumps(res, indent=2))
    else:
        print(json.dumps(res, indent=2))
    return rc


def _run_consensus_cli(args: argparse.Namespace) -> int:
    if args.input == "-":
        raw = sys.stdin.read()
    else:
        raw = Path(args.input).expanduser().read_text(encoding="utf-8")
    data = json.loads(raw) if raw.strip() else {}
    if args.co_action == "evaluate":
        obs = data.get("observations", data) if isinstance(data, dict) else data
        res = evaluate_consensus(obs if isinstance(obs, list) else [])
    else:
        evts = data.get("events", data) if isinstance(data, dict) else data
        res = SwarmHeartbeat().evaluate_swarm_state(evts if isinstance(evts, list) else [])
    print(json.dumps(res, indent=2))
    return 0


def _run_audit_cli(args: argparse.Namespace, state_dir: Path) -> int:
    act = args.au_action
    ws = Path(args.root).expanduser().resolve()
    if act == "t0":
        res = run_t0_audit(workspace_root=ws, state_dir=state_dir)
        rc = 0 if res.get("corridor_open", False) else 1
    elif act == "lint":
        rules: list[dict[str, Any]] = []
        if args.target:
            raw = json.loads(Path(args.target).expanduser().read_text(encoding="utf-8"))
            rules = raw.get("rules", raw) if isinstance(raw, dict) else list(raw)
        res = lint_policy_rules(rules)
        rc = 0 if res.get("ok") else 1
    elif act == "pedigree":
        pq = PedigreeQuarantine(state_dir=state_dir)
        res = pq.list_quarantined()
        if args.target:
            q_flag, q_reason = pq.is_quarantined(args.target)
            res["target"] = args.target
            res["quarantined"] = q_flag
            res["reason"] = q_reason
        rc = 0
    else:  # redact
        if args.target and args.target != "-":
            txt = Path(args.target).expanduser().read_text(encoding="utf-8")
        else:
            txt = sys.stdin.read()
        redacted = redact_failtail(txt)
        if args.as_json:
            res = {"ok": True, "redacted": redacted}
        else:
            print(redacted)
            return 0
        rc = 0
    print(json.dumps(res, indent=2))
    return rc


def main(argv: Sequence[str] | None = None) -> int:
    eff_argv = list(sys.argv[1:] if argv is None else argv)
    parser = build_parser()
    args = parser.parse_args(eff_argv)
    state_dir = Path(args.state_dir).expanduser().resolve() if getattr(args, "state_dir", None) else default_state_dir()
    _redirect_null_stdio(state_dir)
    profile_dir = (
        Path(getattr(args, "profile_dir", None)).expanduser().resolve()
        if getattr(args, "profile_dir", None)
        else None
    )

    if args.command == "doctor":
        report = run_doctor(root=Path(args.root), state_dir=state_dir, profile_dir=profile_dir)
        if args.as_json:
            print(json.dumps(report, indent=2))
        else:
            print(f"Neon Studio Doctor v{report['version']}")
            print(f"  Python >=3.10 : {'PASS' if report['python']['ok'] else 'FAIL'} ({report['python']['version']})")
            print(f"  Gemini API   : {'CONFIGURED' if report['api_key_present'] else 'not set'} (SDK={'yes' if report['genai_sdk'] else 'urllib REST'})")
            cli_info = report.get("gemini_cli") or {}
            print(f"  Gemini CLI   : {'FOUND' if cli_info.get('available') else 'not found'}")
            print(f"  Playwright   : {'PASS' if report['playwright']['ok'] else 'OPTIONAL [web] (not installed)'}")
            print(f"  Browser      : {report['browser']['path'] or 'not found (optional)'}")
            print(
                f"  Ghost Mode   : {'supported (Windows)' if report['ghost_mode_supported'] else 'not supported (normal desktop window)'}"
            )
            print(f"  Sandbox      : {'PASS' if report['sandbox']['ok'] else 'FAIL'} ({report['sandbox']['platform']})")
            print(f"  Killswitch   : {report['killswitch'].get('posture', 'OPEN')} (halted={report['killswitch'].get('halted')})")
            print(f"  Evidence Gate: {report['evidence'].get('total_entries', 0)} cached records")
            print(f"  P0 Ledger    : {'PASS' if report['ledger']['ok'] else 'FAIL'} ({report['ledger']['count']} events)")
            cw = report.get("cloud_witness") or {}
            print(f"  Cloud Witness: {'configured' if cw.get('configured') else 'disabled'} ({cw.get('tier', 'Pro/Team opt-in')})")
            print(f"  Workspace    : {report['workspace_root']}")
        return 0 if report["ok"] else 1

    if args.command == "verify-ledger":
        ledger = P0AuditLedger(state_dir=state_dir)
        res = ledger.verify_chain()
        if args.as_json:
            print(json.dumps(res, indent=2))
        else:
            status = "PASS" if res["ok"] else "FAIL"
            print(f"P0 Ledger Verification: {status} ({res['count']} events, head={res['head_hash'][:16]}...)")
            for err in res["errors"]:
                print(f"  ERROR: {err}")
        return 0 if res["ok"] else 1

    if args.command == "swarm":
        return _run_swarm_cli(args)

    if args.command == "killswitch":
        return _run_killswitch_cli(args, state_dir)

    if args.command == "forensics":
        return _run_forensics_cli(args, state_dir)

    if args.command == "evidence":
        return _run_evidence_cli(args, state_dir)

    if args.command == "consensus":
        return _run_consensus_cli(args)

    if args.command == "audit":
        return _run_audit_cli(args, state_dir)

    if args.command == "mcp":
        return NeonMCPServer(workspace_root=Path(args.root), state_dir=state_dir).serve_stdio()

    workspace_root = Path(args.root).expanduser().resolve()
    if not workspace_root.exists():
        print(f"Error: workspace root does not exist: {workspace_root}", file=sys.stderr)
        return 2

    port_explicit = any(tok == "--port" or tok.startswith("--port=") for tok in eff_argv)
    target_port = int(args.port)

    if target_port > 0 and _is_port_in_use(target_port):
        existing = _probe_existing_studio(target_port)
        if existing and not port_explicit:
            try:
                existing_ws = Path(str(existing.get("workspace_root") or "")).resolve()
            except Exception:
                existing_ws = None
            if existing_ws == workspace_root:
                url = f"http://127.0.0.1:{target_port}"
                print(f"Neon Studio is already running for {workspace_root} at {url}")
                if not args.no_open:
                    _open_studio_ui(url)
                return 0
        if not port_explicit:
            target_port = _pick_free_port(target_port + 1)

    if not args.skip_browser_install and args.backend == "web":
        _ensure_browser_installed_if_needed()

    role = "auditor" if args.ro else "executor"
    worker_kwargs: dict[str, Any] = {
        "workspace_root": workspace_root,
        "state_dir": state_dir,
        "profile_dir": profile_dir,
        "max_parallel": args.max_parallel,
        "default_role": role,
    }
    init_params = inspect.signature(NeonStudioWorker.__init__).parameters
    if "backend" in init_params:
        worker_kwargs["backend"] = args.backend
    if "default_model" in init_params:
        worker_kwargs["default_model"] = args.model
    worker = NeonStudioWorker(**worker_kwargs)
    server = NeonStudioServer(worker, host="127.0.0.1", port=target_port)

    stop_event = threading.Event()
    shutdown_done = threading.Event()

    def _shutdown_once() -> None:
        if shutdown_done.is_set():
            return
        shutdown_done.set()
        try:
            server.shutdown()
        except Exception:
            pass

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop_event.set()

    atexit.register(_shutdown_once)
    prev_sigint = None
    prev_sigterm = None
    try:
        prev_sigint = signal.signal(signal.SIGINT, _on_signal)
        if hasattr(signal, "SIGTERM"):
            prev_sigterm = signal.signal(signal.SIGTERM, _on_signal)
    except ValueError:
        pass

    server.start(background=True)
    bound_port = server.port
    url = f"http://127.0.0.1:{bound_port}"
    print(f"Neon Studio v{__version__} listening on {url} (root={workspace_root}, role={role})")
    if not args.no_open:
        _open_studio_ui(url)
    try:
        while not stop_event.is_set() and server._thread is not None and server._thread.is_alive():
            server._thread.join(timeout=0.3)
    except KeyboardInterrupt:
        print("\nShutting down Neon Studio...")
    finally:
        _shutdown_once()
        try:
            if prev_sigint is not None:
                signal.signal(signal.SIGINT, prev_sigint)
            if prev_sigterm is not None and hasattr(signal, "SIGTERM"):
                signal.signal(signal.SIGTERM, prev_sigterm)
        except ValueError:
            pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
