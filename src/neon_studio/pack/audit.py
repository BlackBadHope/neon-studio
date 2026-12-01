"""audit.py — Unified failtail redactor, static policy linter, pedigree quarantine, and T0 corridor audit.

Pure Python 3.10+ stdlib only. Zero external dependencies.
"""
from __future__ import annotations

import ast
import collections
import hashlib
import json
import os
import re
import threading
import uuid
from pathlib import Path
from typing import Any

try:  # Python 3.11+
    import re._constants as _sc
    import re._parser as _sp
except ImportError:  # pragma: no cover
    import sre_constants as _sc  # type: ignore[no-redef]
    import sre_parse as _sp  # type: ignore[no-redef]

from neon_studio.ledger import P0AuditLedger, acquire_os_file_lock, compute_entry_hash, GENESIS_HASH
from neon_studio.pack.evidence import DEFAULT_IGNORE_DIRS, EvidenceGate
from neon_studio.pack.killswitch import KILL, LOCKDOWN, OPEN, KillswitchManager
from neon_studio.policy import default_state_dir, redact_secrets, strip_ansi_and_c0, utc_now

QUARANTINE_SCHEMA = "neon-quarantine/v1"
T0_AUDIT_SCHEMA = "neon-t0-audit/v1"

# --------------------------------------------------------------------------- Unified Failtail Redactor

def redact_failtail(text: str, *, max_lines: int = 40, max_chars: int = 4000) -> str:
    """Strip ANSI/C0, redact secrets via neon_studio.policy, and keep a bounded tail."""
    if not text:
        return ""
    cleaned = redact_secrets(strip_ansi_and_c0(str(text)))
    if not cleaned:
        return ""
    lines = cleaned.splitlines()
    if max_lines > 0 and len(lines) > max_lines:
        lines = lines[-max_lines:]
    tail = "\n".join(lines)
    if max_chars > 0 and len(tail) > max_chars:
        tail = tail[-max_chars:]
    return tail


# --------------------------------------------------------------------------- Static Policy / Route Linter

_VALID_KINDS = frozenset({"read", "write", "allow", "deny", "ro", "mutating"})
_WRITE_KINDS = frozenset({"write", "mutating"})
_BROAD_WILDCARDS = frozenset({"*", "**", "/*", "/**", ".*", "^.*$", "/", "\\", "all"})

_PLACEHOLDER_RE = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_]{0,40})\}\}")
_RENDER_TOKEN_RE = re.compile(r"\$\{([A-Z][A-Z0-9_]{1,32})\}")
_START_ANCHORS = {_sc.AT_BEGINNING: "^", _sc.AT_BEGINNING_STRING: "\\A"}
_END_ANCHORS = {_sc.AT_END: "$", _sc.AT_END_STRING: "\\Z"}
_REPEATS = tuple(x for x in (_sc.MAX_REPEAT, _sc.MIN_REPEAT, getattr(_sc, "POSSESSIVE_REPEAT", None)) if x)
_ATOMIC = getattr(_sc, "ATOMIC_GROUP", None)
_WS_CODES = {9, 10, 11, 12, 13, 32}


def _is_start_anchor(item: Any) -> bool:
    op, av = item
    return op is _sc.AT and av in _START_ANCHORS


def _is_ws_atom(item: Any) -> bool:
    op, av = item
    if op is _sc.LITERAL:
        return av in _WS_CODES
    if op is _sc.IN:
        return all((o is _sc.CATEGORY and a is _sc.CATEGORY_SPACE) or (o is _sc.LITERAL and a in _WS_CODES) for o, a in av)
    return False


def _is_ws_only(item: Any) -> bool:
    op, av = item
    if op is _sc.AT and av in _END_ANCHORS:
        return True
    if op is _sc.LITERAL and av in _WS_CODES:
        return True
    if op in _REPEATS and av[0] == 0:
        return all(_is_ws_atom(x) for x in av[2])
    return False


def _walk_regex_ast(seq: Any, at_start: bool, at_end: bool, mline: bool, bad: list[str]) -> None:
    items = list(seq)
    for idx, item in enumerate(items):
        op, av = item
        s_ok = at_start and all(_is_start_anchor(x) for x in items[:idx])
        e_ok = at_end and all(_is_ws_only(x) for x in items[idx + 1 :])
        if op is _sc.AT:
            if av in _START_ANCHORS and not s_ok and (av is _sc.AT_BEGINNING_STRING or not mline):
                bad.append(_START_ANCHORS[av])
            elif av in _END_ANCHORS and not e_ok and (av is _sc.AT_END_STRING or not mline):
                bad.append(_END_ANCHORS[av])
        elif op is _sc.BRANCH:
            for alt in av[1]:
                _walk_regex_ast(alt, s_ok, e_ok, mline, bad)
        elif op is _sc.SUBPATTERN:
            add, dele = av[1], av[2]
            _walk_regex_ast(av[-1], s_ok, e_ok, (mline or bool(add & re.MULTILINE)) and not (dele & re.MULTILINE), bad)
        elif _ATOMIC is not None and op is _ATOMIC:
            _walk_regex_ast(av, s_ok, e_ok, mline, bad)
        elif op in _REPEATS:
            _walk_regex_ast(av[2], False, False, mline, bad)
        elif op in (_sc.ASSERT, _sc.ASSERT_NOT):
            direction, sub = av
            _walk_regex_ast(sub, s_ok, True, mline, bad) if direction == 1 else _walk_regex_ast(sub, False, False, mline, bad)
        elif op is _sc.GROUPREF_EXISTS:
            for sub in av[1:]:
                if sub is not None:
                    _walk_regex_ast(sub, False, False, mline, bad)


def check_expect_anchor(pattern: str) -> str | None:
    """Return an error string if an expect regex is invalid or has unreachable ^/$ anchors, else None."""
    filled = _RENDER_TOKEN_RE.sub("X", _PLACEHOLDER_RE.sub("X", pattern))
    try:
        parsed = _sp.parse(filled)
    except re.error as exc:
        return f"invalid expect regex syntax: {exc}"
    bad: list[str] = []
    _walk_regex_ast(parsed, True, True, bool(parsed.state.flags & re.MULTILINE), bad)
    if not bad:
        return None
    return (
        f"unreachable anchor(s) {''.join(sorted(set(bad)))!r} in expect regex without (?m)"
    )


def _is_broad_wildcard(val: Any) -> bool:
    if isinstance(val, str):
        s = val.strip()
        if s in _BROAD_WILDCARDS:
            return True
        if s.endswith("/*") or s.endswith("/**") or s == "**/*":
            return True
        return False
    if isinstance(val, list):
        return any(_is_broad_wildcard(x) for x in val)
    return False


def lint_policy_rules(rules: list[dict[str, Any]]) -> dict[str, Any]:
    """Validate custom policy/route rules for IDs, kinds, write wildcards, rollback, and expect anchors."""
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    if not isinstance(rules, list):
        return {
            "ok": False,
            "rule_count": 0,
            "errors": [{"index": -1, "rule_id": "", "code": "invalid_rules_type", "message": "rules must be a list"}],
            "warnings": [],
        }

    for idx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            errors.append(
                {
                    "index": idx,
                    "rule_id": "",
                    "code": "invalid_rule",
                    "message": f"Rule at index {idx} must be a dict.",
                }
            )
            continue

        raw_id = rule.get("id") if rule.get("id") is not None else rule.get("route_id")
        rule_id = str(raw_id).strip() if isinstance(raw_id, str) else ""
        if not rule_id:
            errors.append(
                {
                    "index": idx,
                    "rule_id": "",
                    "code": "missing_id",
                    "message": f"Rule at index {idx} is missing a non-empty 'id'.",
                }
            )
        elif rule_id in seen_ids:
            errors.append(
                {
                    "index": idx,
                    "rule_id": rule_id,
                    "code": "duplicate_id",
                    "message": f"Duplicate rule id {rule_id!r}.",
                }
            )
        else:
            seen_ids.add(rule_id)

        raw_kind = rule.get("kind") if rule.get("kind") is not None else rule.get("safety")
        kind = str(raw_kind).strip().lower() if isinstance(raw_kind, str) else ""
        if not kind or kind not in _VALID_KINDS:
            errors.append(
                {
                    "index": idx,
                    "rule_id": rule_id,
                    "code": "invalid_kind",
                    "message": f"Rule {rule_id or idx!r} has missing or invalid kind {raw_kind!r}.",
                }
            )

        is_write = kind in _WRITE_KINDS
        if is_write:
            for field in ("target", "path", "paths", "pattern", "command", "scope"):
                if field in rule and _is_broad_wildcard(rule[field]):
                    errors.append(
                        {
                            "index": idx,
                            "rule_id": rule_id,
                            "code": "broad_write_wildcard",
                            "message": f"Write rule {rule_id or idx!r} uses overly broad wildcard in {field!r}: {rule[field]!r}.",
                        }
                    )

            rollback = rule.get("rollback")
            has_rollback = (
                (isinstance(rollback, str) and bool(rollback.strip()))
                or (isinstance(rollback, (list, dict)) and len(rollback) > 0)
            )
            if not has_rollback:
                warnings.append(
                    {
                        "index": idx,
                        "rule_id": rule_id,
                        "code": "missing_rollback",
                        "message": f"Write rule {rule_id or idx!r} is missing a 'rollback' definition.",
                    }
                )

        expect = rule.get("expect")
        if expect is None or (isinstance(expect, str) and not expect.strip()):
            if kind in ("read", "write", "mutating", "ro"):
                warnings.append(
                    {
                        "index": idx,
                        "rule_id": rule_id,
                        "code": "missing_expect",
                        "message": f"Rule {rule_id or idx!r} has no 'expect' verification anchor.",
                    }
                )
        elif isinstance(expect, str):
            anchor_err = check_expect_anchor(expect)
            if anchor_err:
                errors.append(
                    {
                        "index": idx,
                        "rule_id": rule_id,
                        "code": "invalid_expect_anchor",
                        "message": f"Rule {rule_id or idx!r}: {anchor_err}",
                    }
                )

    return {
        "ok": len(errors) == 0,
        "rule_count": len(rules),
        "errors": errors,
        "warnings": warnings,
    }


# --------------------------------------------------------------------------- Pedigree & Cascading Quarantine

_JS_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:[^'"]+\s+from\s+)?|require\s*\(\s*)['"]([^'"]+)['"]""",
    re.MULTILINE,
)


def _norm_rel_path(rel_path: str) -> str:
    cleaned = str(rel_path or "").strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.strip("/")


def _resolve_python_imports(
    src_rel: str,
    source_text: str,
    module_index: dict[str, str],
) -> set[str]:
    deps: set[str] = set()
    try:
        tree = ast.parse(source_text)
    except SyntaxError:
        return deps

    src_parts = Path(src_rel).with_suffix("").parts
    if src_parts and src_parts[-1] == "__init__":
        pkg_parts = list(src_parts[:-1])
    else:
        pkg_parts = list(src_parts[:-1])

    def _lookup(mod_name: str) -> None:
        if not mod_name:
            return
        if mod_name in module_index:
            target = module_index[mod_name]
            if target != src_rel:
                deps.add(target)
            return
        # Try parent module (e.g. from pkg.mod import func -> pkg.mod)
        parts = mod_name.split(".")
        while len(parts) > 1:
            parts.pop()
            cand = ".".join(parts)
            if cand in module_index:
                target = module_index[cand]
                if target != src_rel:
                    deps.add(target)
                return

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                _lookup(alias.name)
        elif isinstance(node, ast.ImportFrom):
            level = node.level or 0
            mod = node.module or ""
            if level > 0:
                up = level - 1
                base = pkg_parts[: len(pkg_parts) - up] if up <= len(pkg_parts) else []
                prefix = ".".join(base)
                full_mod = f"{prefix}.{mod}".strip(".") if mod else prefix
            else:
                full_mod = mod

            if full_mod:
                _lookup(full_mod)
            for alias in node.names:
                if alias.name == "*":
                    continue
                cand = f"{full_mod}.{alias.name}".strip(".") if full_mod else alias.name
                _lookup(cand)

    return deps


def _resolve_js_imports(
    src_rel: str,
    source_text: str,
    known_files: set[str],
) -> set[str]:
    deps: set[str] = set()
    src_dir = Path(src_rel).parent
    exts = ("", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs")

    for match in _JS_IMPORT_RE.finditer(source_text):
        spec = match.group(1).strip()
        if not spec.startswith("."):
            continue
        raw_base = (src_dir / spec).as_posix()
        norm_base = os.path.normpath(raw_base).replace("\\", "/")
        for ext in exts:
            cand = _norm_rel_path(norm_base + ext)
            if cand in known_files and cand != src_rel:
                deps.add(cand)
                break
        else:
            for idx_ext in ("/index.js", "/index.ts", "/index.tsx", "/index.jsx"):
                cand = _norm_rel_path(norm_base + idx_ext)
                if cand in known_files and cand != src_rel:
                    deps.add(cand)
                    break
    return deps


class PedigreeQuarantine:
    """Lightweight code dependency graph, BFS blast-radius calculator, and atomic quarantine registry."""

    def __init__(self, state_dir: Path | str | None = None) -> None:
        self.state_dir = (
            Path(state_dir).expanduser().resolve()
            if state_dir is not None
            else default_state_dir()
        )
        self.quarantine_path = self.state_dir / "quarantine.json"
        self._lock_path = self.state_dir / ".quarantine.lock"

    def build_dependency_graph(
        self,
        workspace_root: Path | str,
        *,
        max_files: int = 3000,
    ) -> dict[str, list[str]]:
        """Build a relative-path dependency graph {file: [imported_files...]} for Python and JS/TS files."""
        root = Path(workspace_root).expanduser().resolve()
        if not root.is_dir():
            return {}

        py_files: list[str] = []
        js_files: list[str] = []
        known_files: set[str] = set()
        count = 0

        for cur_root, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in DEFAULT_IGNORE_DIRS)
            for fname in sorted(files):
                if count >= max_files:
                    break
                ext = Path(fname).suffix.lower()
                if ext not in (".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs"):
                    continue
                fpath = Path(cur_root) / fname
                rel = _norm_rel_path(fpath.relative_to(root).as_posix())
                known_files.add(rel)
                if ext == ".py":
                    py_files.append(rel)
                else:
                    js_files.append(rel)
                count += 1

        # Build Python module name -> relative file path index (supports both root and src/ layouts)
        module_index: dict[str, str] = {}
        for rel in py_files:
            p = Path(rel)
            parts = list(p.with_suffix("").parts)
            if not parts:
                continue
            candidates = [parts]
            if len(parts) > 1 and parts[0] == "src":
                candidates.append(parts[1:])
            for cand_parts in candidates:
                if cand_parts[-1] == "__init__" and len(cand_parts) > 1:
                    mod = ".".join(cand_parts[:-1])
                else:
                    mod = ".".join(cand_parts)
                if mod:
                    module_index.setdefault(mod, rel)

        graph: dict[str, list[str]] = {}
        for rel in py_files:
            try:
                text = (root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                graph[rel] = []
                continue
            graph[rel] = sorted(_resolve_python_imports(rel, text, module_index))

        for rel in js_files:
            try:
                text = (root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                graph[rel] = []
                continue
            graph[rel] = sorted(_resolve_js_imports(rel, text, known_files))

        return graph

    @staticmethod
    def blast_radius(target_rel_path: str, graph: dict[str, list[str]]) -> list[str]:
        """Compute transitive dependents of target_rel_path via BFS over reverse dependency edges."""
        target = _norm_rel_path(target_rel_path)
        if not target or not graph:
            return []

        reverse_adj: dict[str, list[str]] = collections.defaultdict(list)
        for src, deps in graph.items():
            norm_src = _norm_rel_path(src)
            for dep in deps or ():
                norm_dep = _norm_rel_path(dep)
                if norm_dep and norm_src:
                    reverse_adj[norm_dep].append(norm_src)

        visited: set[str] = {target}
        queue: collections.deque[str] = collections.deque([target])
        impacted: list[str] = []

        while queue:
            cur = queue.popleft()
            for dependent in sorted(reverse_adj.get(cur, ())):
                if dependent not in visited:
                    visited.add(dependent)
                    impacted.append(dependent)
                    queue.append(dependent)

        return impacted

    def _read_store(self) -> dict[str, dict[str, Any]]:
        if not self.quarantine_path.exists():
            return {}
        try:
            doc = json.loads(self.quarantine_path.read_text(encoding="utf-8-sig"))
        except Exception:
            return {}
        if isinstance(doc, dict) and isinstance(doc.get("items"), dict):
            return { _norm_rel_path(k): v for k, v in doc["items"].items() if isinstance(v, dict) }
        return {}

    def _write_store(self, items: dict[str, dict[str, Any]]) -> None:
        self.quarantine_path.parent.mkdir(parents=True, exist_ok=True)
        body = {
            "schema_version": QUARANTINE_SCHEMA,
            "updated_at": utc_now(),
            "count": len(items),
            "items": dict(sorted(items.items())),
        }
        canonical = json.dumps(body["items"], sort_keys=True, separators=(",", ":")).encode("utf-8")
        body["sha256"] = hashlib.sha256(canonical).hexdigest()
        tmp = self.quarantine_path.with_name(
            f".{self.quarantine_path.name}.{os.getpid()}.{threading.get_ident()}.{uuid.uuid4().hex[:8]}.tmp"
        )
        tmp.write_text(json.dumps(body, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.replace(tmp, self.quarantine_path)

    def quarantine(
        self,
        paths: list[str],
        reason: str,
        *,
        cascade: bool = False,
        graph: dict[str, list[str]] | None = None,
    ) -> dict[str, Any]:
        """Quarantine paths (and optionally their transitive dependents via blast_radius)."""
        clean_reason = str(reason or "Quarantined").strip()
        ts = utc_now()
        direct: list[str] = []
        cascaded: list[str] = []

        with acquire_os_file_lock(self._lock_path):
            items = self._read_store()
            for raw_p in paths:
                norm_p = _norm_rel_path(raw_p)
                if not norm_p:
                    continue
                direct.append(norm_p)
                items[norm_p] = {
                    "reason": clean_reason,
                    "quarantined_at": ts,
                    "cascaded_from": None,
                }
                if cascade and graph is not None:
                    for dep in self.blast_radius(norm_p, graph):
                        if dep not in items:
                            cascaded.append(dep)
                            items[dep] = {
                                "reason": f"Cascaded quarantine from {norm_p}: {clean_reason}",
                                "quarantined_at": ts,
                                "cascaded_from": norm_p,
                            }
            self._write_store(items)
            total = len(items)

        return {
            "quarantined": sorted(set(direct)),
            "cascaded": sorted(set(cascaded)),
            "total_quarantined": total,
            "reason": clean_reason,
            "ts_utc": ts,
        }

    def unquarantine(self, paths: list[str]) -> dict[str, Any]:
        """Remove paths from quarantine atomically."""
        removed: list[str] = []
        with acquire_os_file_lock(self._lock_path):
            items = self._read_store()
            for raw_p in paths:
                norm_p = _norm_rel_path(raw_p)
                if norm_p in items:
                    del items[norm_p]
                    removed.append(norm_p)
            self._write_store(items)
            total = len(items)
        return {
            "removed": sorted(removed),
            "total_quarantined": total,
            "ts_utc": utc_now(),
        }

    def list_quarantined(self) -> dict[str, Any]:
        """Return all currently quarantined paths and metadata."""
        items = self._read_store()
        return {
            "count": len(items),
            "items": dict(sorted(items.items())),
        }

    def is_quarantined(self, rel_path: str) -> tuple[bool, str]:
        """Return (True, reason) if rel_path is quarantined, else (False, '')."""
        norm_p = _norm_rel_path(rel_path)
        items = self._read_store()
        meta = items.get(norm_p)
        if not meta:
            return False, ""
        return True, str(meta.get("reason") or "Quarantined")


# --------------------------------------------------------------------------- T0 Anti-Glass-Cage Corridor Audit

def _verify_event_list(events: list[dict[str, Any]]) -> tuple[bool, int, list[str]]:
    errors: list[str] = []
    prev_hash = GENESIS_HASH
    for idx, ev in enumerate(events):
        if not isinstance(ev, dict):
            errors.append(f"Event {idx} is not a dict.")
            continue
        if "entry_hash" in ev and "prev_hash" in ev:
            if ev.get("prev_hash") != prev_hash:
                errors.append(f"Event {idx} prev_hash mismatch.")
            expected = compute_entry_hash({k: v for k, v in ev.items() if k != "entry_hash"})
            if ev.get("entry_hash") != expected:
                errors.append(f"Event {idx} entry_hash mismatch.")
            prev_hash = str(ev.get("entry_hash") or "")
    return len(errors) == 0, len(events), errors


def _score_to_grade(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


def run_t0_audit(
    workspace_root: Path | str,
    state_dir: Path | str | None = None,
    *,
    ledger_events: list[dict[str, Any]] | None = None,
    evidence_records: list[dict[str, Any]] | None = None,
    killswitch_status: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run Anti-Glass-Cage T0 corridor audit across ledger, evidence, killswitch, and quarantine."""
    ws = Path(workspace_root).expanduser().resolve()
    base = Path(state_dir).expanduser().resolve() if state_dir is not None else default_state_dir()

    findings: list[dict[str, Any]] = []
    score = 100
    critical_block = False

    # 1. Ledger chain health
    if ledger_events is not None:
        ledger_ok, ledger_count, ledger_errors = _verify_event_list(ledger_events)
    else:
        ledger = P0AuditLedger(state_dir=base)
        ver = ledger.verify_chain()
        ledger_ok = bool(ver.get("ok"))
        ledger_count = int(ver.get("count", 0))
        ledger_errors = list(ver.get("errors") or [])

    if not ledger_ok:
        score -= 40
        critical_block = True
        findings.append(
            {
                "code": "ledger_chain_corrupt",
                "severity": "critical",
                "message": f"P0 audit ledger verification failed ({len(ledger_errors)} error(s)).",
            }
        )
    elif ledger_count == 0:
        score -= 5
        findings.append(
            {
                "code": "ledger_empty",
                "severity": "info",
                "message": "P0 audit ledger has 0 recorded events.",
            }
        )

    # 2. Real-vs-unverified evidence coverage
    if evidence_records is None:
        gate = EvidenceGate(ws, state_dir=base)
        ev_rows = gate.status(limit=500).get("recent", [])
    else:
        ev_rows = [r for r in evidence_records if isinstance(r, dict)]

    executed = [r for r in ev_rows if r.get("cached") is not True]
    cache_hits = sum(1 for r in ev_rows if r.get("cached") is True or r.get("saved_run") is True)
    passed_runs = sum(1 for r in executed if r.get("passed") is True)
    failed_runs = len(executed) - passed_runs

    if len(ev_rows) == 0:
        score -= 15
        findings.append(
            {
                "code": "no_evidence_recorded",
                "severity": "warning",
                "message": "No verification evidence runs recorded yet.",
            }
        )
    else:
        if len(executed) == 0 and cache_hits > 0:
            score -= 25
            findings.append(
                {
                    "code": "glass_cage_zero_real_runs",
                    "severity": "high",
                    "message": "All evidence records are cache hits with zero real executed verification runs.",
                }
            )
        elif failed_runs > 0:
            fail_ratio = failed_runs / max(1, len(executed))
            penalty = min(25, int(round(fail_ratio * 30)))
            score -= max(5, penalty)
            findings.append(
                {
                    "code": "evidence_failures_present",
                    "severity": "warning",
                    "message": f"{failed_runs} of {len(executed)} executed evidence run(s) failed.",
                }
            )
        # Anti-Glass-Cage: warn if cache share > 92% over a sizable window (ossification signal)
        if len(ev_rows) >= 10:
            cache_share_pct = (cache_hits / len(ev_rows)) * 100.0
            if cache_share_pct > 92.0:
                score -= 10
                findings.append(
                    {
                        "code": "corridor_ossification_risk",
                        "severity": "warning",
                        "message": f"Cache-only evidence share is {cache_share_pct:.1f}% (>92% corridor ceiling).",
                    }
                )

    # 3. Killswitch readiness
    if killswitch_status is None:
        ks = KillswitchManager(state_dir=base, external_dir=base / "_no_external")
        ks_st = ks.status()
    else:
        ks_st = dict(killswitch_status)

    ks_posture = str(ks_st.get("posture") or OPEN.value).upper()
    ks_sources = ks_st.get("sources") or {}
    ks_corrupt = any(
        isinstance(s, dict) and s.get("corrupt") is True
        for s in (ks_sources.values() if isinstance(ks_sources, dict) else [])
    )
    if ks_corrupt:
        score -= 35
        critical_block = True
        findings.append(
            {
                "code": "killswitch_corrupt",
                "severity": "critical",
                "message": "Killswitch state file is corrupt (fail-closed KILL engaged).",
            }
        )
    elif ks_posture in (KILL.value, LOCKDOWN.value):
        score -= 25
        critical_block = True
        findings.append(
            {
                "code": "killswitch_halted",
                "severity": "high",
                "message": f"Killswitch posture is {ks_posture}; automation corridor is closed.",
            }
        )

    # 4. Quarantine count
    pq = PedigreeQuarantine(state_dir=base)
    q_info = pq.list_quarantined()
    q_count = int(q_info.get("count", 0))
    if q_count > 0:
        score -= min(20, q_count * 5)
        findings.append(
            {
                "code": "quarantined_files_active",
                "severity": "warning",
                "message": f"{q_count} file(s) currently under pedigree quarantine.",
            }
        )

    score = max(0, min(100, int(score)))
    grade = _score_to_grade(score)
    corridor_open = (not critical_block) and (score >= 60)

    return {
        "schema_version": T0_AUDIT_SCHEMA,
        "ts_utc": utc_now(),
        "workspace_root": str(ws),
        "score": score,
        "grade": grade,
        "corridor_open": corridor_open,
        "findings": findings,
        "metrics": {
            "ledger_ok": ledger_ok,
            "ledger_count": ledger_count,
            "evidence_total": len(ev_rows),
            "evidence_executed": len(executed),
            "evidence_passed": passed_runs,
            "evidence_failed": failed_runs,
            "cache_hits": cache_hits,
            "killswitch_posture": ks_posture,
            "quarantine_count": q_count,
        },
    }


__all__ = [
    "redact_failtail",
    "lint_policy_rules",
    "check_expect_anchor",
    "PedigreeQuarantine",
    "run_t0_audit",
]
