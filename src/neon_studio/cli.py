"""cli.py — `neon-studio` CLI entrypoint (--root, --port, --max-parallel, --ro, --no-open, doctor, verify-ledger)."""
from __future__ import annotations

import argparse
import importlib.util
import json
import subprocess
import sys
import webbrowser
from pathlib import Path
from typing import Any, Sequence

from neon_studio import __version__
from neon_studio.ledger import P0AuditLedger
from neon_studio.policy import KillswitchHalted, check_killswitch, default_state_dir
from neon_studio.server import NeonStudioServer
from neon_studio.worker import NeonStudioWorker, audit_chrome_sandbox, detect_browser_executable


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="neon-studio",
        description="Neon Studio — Local fail-closed AI coding studio for Web Gemini Ultra / Gemini 4 Neon.",
    )
    parser.add_argument("--version", action="version", version=f"neon-studio {__version__}")
    parser.add_argument("--root", default=".", help="Workspace repository root (default: current directory)")
    parser.add_argument("--port", type=int, default=18955, help="Loopback HTTP port (default: 18955)")
    parser.add_argument("--max-parallel", type=int, default=4, help="Max parallel browser tabs (1-4, default: 4)")
    parser.add_argument("--ro", action="store_true", help="Launch in strict Read-Only Auditor mode")
    parser.add_argument("--no-open", action="store_true", help="Do not auto-open the Web UI in browser")
    parser.add_argument("--state-dir", default=None, help="Override ~/.neon-studio state directory")

    sub = parser.add_subparsers(dest="command")

    doc = sub.add_parser("doctor", help="Check Playwright, browser binary, sandbox, killswitch, and ledger health")
    doc.add_argument("--root", default=".", help="Workspace root to inspect")
    doc.add_argument("--state-dir", default=None, help="Override ~/.neon-studio state directory")
    doc.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")

    ver = sub.add_parser("verify-ledger", help="Verify SHA-256 hash chain of local P0 audit ledger")
    ver.add_argument("--state-dir", default=None, help="Override ~/.neon-studio state directory")
    ver.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")

    return parser


def run_doctor(*, root: Path, state_dir: Path) -> dict[str, Any]:
    py_ok = sys.version_info >= (3, 10)
    pw_ok = importlib.util.find_spec("playwright") is not None
    browser = detect_browser_executable()
    sandbox = audit_chrome_sandbox(state_dir / "chrome-profile")
    ledger = P0AuditLedger(state_dir=state_dir)
    ledger_check = ledger.verify_chain()
    try:
        ks = check_killswitch(state_dir)
    except KillswitchHalted as exc:
        ks = {"halted": True, "error": str(exc)}

    overall_ok = py_ok and pw_ok and sandbox["ok"] and ledger_check["ok"] and not ks.get("halted")
    return {
        "ok": overall_ok,
        "version": __version__,
        "python": {"ok": py_ok, "version": sys.version.split()[0]},
        "playwright": {"ok": pw_ok},
        "browser": {"detected": browser is not None, "path": browser or ""},
        "sandbox": sandbox,
        "workspace_root": str(root.resolve()),
        "state_dir": str(state_dir.resolve()),
        "killswitch": ks,
        "ledger": ledger_check,
    }


def _open_studio_ui(url: str) -> None:
    browser = detect_browser_executable()
    if browser:
        try:
            subprocess.Popen([browser, f"--app={url}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return
        except Exception:
            pass
    try:
        webbrowser.open(url)
    except Exception:
        pass


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    state_dir = Path(args.state_dir).expanduser().resolve() if args.state_dir else default_state_dir()

    if args.command == "doctor":
        report = run_doctor(root=Path(args.root), state_dir=state_dir)
        if args.as_json:
            print(json.dumps(report, indent=2))
        else:
            print(f"Neon Studio Doctor v{report['version']}")
            print(f"  Python >=3.10 : {'PASS' if report['python']['ok'] else 'FAIL'} ({report['python']['version']})")
            print(f"  Playwright   : {'PASS' if report['playwright']['ok'] else 'FAIL'}")
            print(f"  Browser      : {report['browser']['path'] or 'not found (Playwright chromium fallback)'}")
            print(f"  Sandbox      : {'PASS' if report['sandbox']['ok'] else 'FAIL'} ({report['sandbox']['platform']})")
            print(f"  Killswitch   : {'HALTED' if report['killswitch'].get('halted') else 'OK (clear)'}")
            print(f"  P0 Ledger    : {'PASS' if report['ledger']['ok'] else 'FAIL'} ({report['ledger']['count']} events)")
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

    # Default: launch loopback HTTP/SSE server
    workspace_root = Path(args.root).resolve()
    if not workspace_root.exists():
        print(f"Error: workspace root does not exist: {workspace_root}", file=sys.stderr)
        return 2

    role = "auditor" if args.ro else "executor"
    worker = NeonStudioWorker(
        workspace_root=workspace_root,
        state_dir=state_dir,
        max_parallel=args.max_parallel,
        default_role=role,
    )
    server = NeonStudioServer(worker, host="127.0.0.1", port=args.port)
    server.start(background=True)
    bound_port = server.port
    url = f"http://127.0.0.1:{bound_port}"
    print(f"Neon Studio v{__version__} listening on {url} (root={workspace_root}, role={role})")
    if not args.no_open:
        _open_studio_ui(url)
    try:
        while server._thread is not None and server._thread.is_alive():
            server._thread.join(timeout=0.5)
    except KeyboardInterrupt:
        print("\nShutting down Neon Studio...")
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
