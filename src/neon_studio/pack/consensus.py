"""consensus.py — Orthogonal Consensus Gate & Zero-LLM Swarm Heartbeat for Neon Studio."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import re
import time
from typing import Any

VALID_VERDICTS = frozenset({"PASS", "VETO", "WARN", "ABSTAIN"})
EXECUTOR_ROLES = frozenset({"executor", "builder", "author", "worker", "implementer"})
AUDITOR_ROLES = frozenset({"auditor", "reviewer", "qa", "verifier", "security", "independent_auditor"})

_VERDICT_RE = re.compile(
    r"(?im)^\s*(?:[-*]\s*)?(?:(?:\*\*|`)?VERDICT\s*:(?:\*\*|`)?|(?:\*\*|`)?VERDICT(?:\*\*|`)?\s*:)\s*(?:\*\*|`)?(PASS|VETO|WARN|ABSTAIN)(?:\*\*|`)?\b"
)
_EVIDENCE_LINE_RE = re.compile(
    r"(?im)^\s*(?:[-*]\s*)?(?:(?:\*\*|`)?EVIDENCE\s*:(?:\*\*|`)?|(?:\*\*|`)?EVIDENCE(?:\*\*|`)?\s*:)\s*(.+)$"
)
_FINDING_LINE_RE = re.compile(r"(?m)^\s*[-*]\s+(.+)$")
_FILE_REF_RE = re.compile(
    r"`([^`\n]+\.(?:py|ts|tsx|js|jsx|json|jsonl|md|yaml|yml|toml|sh|ps1)(?:[:#][^\s`]+)?)`"
    r"|\b((?:[A-Za-z0-9_.-]+/)+[A-Za-z0-9_.-]+\.(?:py|ts|tsx|js|jsx|json|jsonl|md|yaml|yml|toml|sh|ps1)(?:[:#][A-Za-z0-9_-]+)?)"
    r"|\b(test_[A-Za-z0-9_]+(?:\.py)?)"
)


@dataclass
class Observation:
    """Single agent/auditor observation submitted to the Orthogonal Consensus Gate."""

    agent_id: str
    role: str
    verdict: str
    backend_or_model: str
    evidence_refs: list[str] = field(default_factory=list)
    findings: list[str] = field(default_factory=list)
    confidence: float = 1.0
    timestamp: str = ""

    def __post_init__(self) -> None:
        self.agent_id = str(self.agent_id or "").strip()
        self.role = str(self.role or "").strip().lower()
        self.verdict = str(self.verdict or "").strip().upper()
        self.backend_or_model = str(self.backend_or_model or "").strip()
        self.evidence_refs = [str(e).strip() for e in (self.evidence_refs or []) if str(e).strip()]
        self.findings = [str(f).strip() for f in (self.findings or []) if str(f).strip()]
        self.confidence = max(0.0, min(1.0, float(self.confidence)))
        self.timestamp = str(self.timestamp or "").strip()


def _coerce_observation(item: Observation | dict[str, Any]) -> Observation:
    if isinstance(item, Observation):
        return item
    if isinstance(item, dict):
        return Observation(
            agent_id=str(item.get("agent_id") or ""),
            role=str(item.get("role") or ""),
            verdict=str(item.get("verdict") or ""),
            backend_or_model=str(item.get("backend_or_model") or item.get("model") or ""),
            evidence_refs=list(item.get("evidence_refs") or []),
            findings=list(item.get("findings") or []),
            confidence=float(item.get("confidence", 1.0)),
            timestamp=str(item.get("timestamp") or ""),
        )
    raise TypeError(f"Expected Observation or dict, got {type(item).__name__}")


def _model_family(backend_or_model: str) -> str:
    low = (backend_or_model or "").strip().lower().replace("_", "-")
    if not low:
        return "unknown"
    for family in (
        "gemini-2.5-pro",
        "gemini-2.5-flash-lite",
        "gemini-2.5-flash",
        "gemini-2.0-flash",
        "gemini-pro-latest",
        "gemini-flash-latest",
        "gemini-2.5",
        "gemini-2.0",
        "claude-opus",
        "claude-sonnet",
        "claude-haiku",
        "gpt-5",
        "gpt-4o",
        "codex",
        "o3",
    ):
        if family in low:
            return family
    return low


def _is_auditor_role(role: str) -> bool:
    r = role.strip().lower()
    if r in AUDITOR_ROLES:
        return True
    if r in EXECUTOR_ROLES or not r:
        return False
    return True


def evaluate_consensus(
    observations: list[Observation | dict[str, Any]],
    *,
    require_orthogonal: bool = True,
    min_agree: int = 1,
    require_evidence: bool = True,
) -> dict[str, Any]:
    """Fail-closed Orthogonal Consensus Gate over multi-agent observations."""
    if min_agree < 1:
        raise ValueError("min_agree must be >= 1")

    obs_list = [_coerce_observation(o) for o in (observations or [])]
    executors = [o for o in obs_list if o.role in EXECUTOR_ROLES]
    executor_ids = {o.agent_id for o in executors if o.agent_id}
    executor_models = {_model_family(o.backend_or_model) for o in executors if o.backend_or_model}

    vetoes: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    downgraded: list[dict[str, Any]] = []
    non_orthogonal_passes: list[dict[str, Any]] = []
    valid_passes: list[dict[str, Any]] = []
    invalid_verdicts: list[dict[str, Any]] = []

    for obs in obs_list:
        rec = asdict(obs)
        if obs.verdict not in VALID_VERDICTS:
            invalid_verdicts.append({**rec, "reason": f"unknown verdict {obs.verdict!r}"})
            continue

        if obs.verdict == "VETO":
            # Fail-closed: any VETO blocks approval (especially from independent auditors).
            vetoes.append(rec)
            continue

        if obs.verdict == "WARN":
            warnings.append(rec)
            continue

        if obs.verdict == "ABSTAIN":
            continue

        # obs.verdict == "PASS"
        if require_evidence and not obs.evidence_refs:
            downgraded.append(
                {
                    **rec,
                    "original_verdict": "PASS",
                    "effective_verdict": "INSUFFICIENT_EVIDENCE",
                    "reason": "PASS without evidence_refs is rejected (fail-closed)",
                }
            )
            continue

        if require_orthogonal:
            fam = _model_family(obs.backend_or_model)
            is_auditor = _is_auditor_role(obs.role)
            if not is_auditor:
                # An executor/builder cannot self-certify unless another distinct model family
                # is NOT required to be an auditor — wait: same-role executors are non-orthogonal.
                non_orthogonal_passes.append(
                    {
                        **rec,
                        "reason": f"role {obs.role!r} is not an independent auditor role",
                    }
                )
                continue
            if obs.agent_id and obs.agent_id in executor_ids:
                non_orthogonal_passes.append(
                    {
                        **rec,
                        "reason": f"agent {obs.agent_id!r} also acted as executor",
                    }
                )
                continue
            # Independent auditor role is orthogonal to executor; also track distinct plane key.
            valid_passes.append({**rec, "plane_key": f"{obs.role}:{fam}"})
        else:
            valid_passes.append({**rec, "plane_key": f"{obs.role}:{_model_family(obs.backend_or_model)}"})

    # Deduplicate independent planes when require_orthogonal=True and min_agree > 1
    if require_orthogonal:
        seen_agents: set[str] = set()
        seen_planes: set[str] = set()
        unique_passes: list[dict[str, Any]] = []
        for p in valid_passes:
            aid = p["agent_id"]
            pkey = p["plane_key"]
            if aid and aid in seen_agents:
                non_orthogonal_passes.append({**p, "reason": "duplicate agent_id"})
                continue
            if min_agree > 1 and pkey in seen_planes:
                non_orthogonal_passes.append({**p, "reason": f"duplicate role/model plane {pkey!r}"})
                continue
            if aid:
                seen_agents.add(aid)
            seen_planes.add(pkey)
            unique_passes.append(p)
        valid_passes = unique_passes

    # Determine final fail-closed decision
    if vetoes:
        decision = "VETO"
        approved = False
        reason = f"Blocked by {len(vetoes)} VETO observation(s)."
    elif len(valid_passes) >= min_agree:
        decision = "PASS"
        approved = True
        reason = f"Approved with {len(valid_passes)} independent evidenced PASS observation(s)."
    elif downgraded:
        decision = "INSUFFICIENT_EVIDENCE"
        approved = False
        reason = f"Rejected: {len(downgraded)} PASS observation(s) lacked required evidence_refs."
    elif non_orthogonal_passes:
        decision = "NON_ORTHOGONAL"
        approved = False
        reason = "Rejected: no independent orthogonal auditor PASS (same-role or self-approval)."
    else:
        decision = "INSUFFICIENT_QUORUM"
        approved = False
        reason = f"Rejected: need {min_agree} qualifying PASS observation(s), got {len(valid_passes)}."

    orthogonal_satisfied = bool(valid_passes) if require_orthogonal else True
    if executors and valid_passes and require_orthogonal:
        # Note whether auditor also used a distinct model family (informational bonus)
        auditor_models = {_model_family(p["backend_or_model"]) for p in valid_passes if p["backend_or_model"]}
        distinct_model_family = bool(auditor_models - executor_models)
    else:
        distinct_model_family = len({_model_family(p["backend_or_model"]) for p in valid_passes}) > 1

    result: dict[str, Any] = {
        "approved": approved,
        "decision": decision,
        "reason": reason,
        "require_orthogonal": require_orthogonal,
        "require_evidence": require_evidence,
        "min_agree": min_agree,
        "orthogonal_satisfied": orthogonal_satisfied,
        "distinct_model_family": distinct_model_family,
        "valid_pass_count": len(valid_passes),
        "veto_count": len(vetoes),
        "vetoes": vetoes,
        "warnings": warnings,
        "valid_passes": valid_passes,
        "downgraded": downgraded,
        "non_orthogonal_passes": non_orthogonal_passes,
        "invalid_verdicts": invalid_verdicts,
    }
    result["evidence_sha256"] = hashlib.sha256(
        json.dumps(result, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return result


def parse_auditor_verdict(reply_text: str) -> dict[str, Any]:
    """Parse structured auditor reply text; never accepts vague prose as PASS."""
    text = str(reply_text or "")
    matches = _VERDICT_RE.findall(text)
    if matches:
        # Use the last explicit VERDICT directive if multiple appear; fail-closed if VETO appears anywhere.
        upper_matches = [m.upper() for m in matches]
        verdict = "VETO" if "VETO" in upper_matches else upper_matches[-1]
        explicit = True
    else:
        verdict = "ABSTAIN"
        explicit = False

    evidence_refs: list[str] = []
    seen_ev: set[str] = set()
    for line_match in _EVIDENCE_LINE_RE.findall(text):
        for part in re.split(r"[,;]", line_match):
            cleaned = part.strip().strip("`")
            if cleaned and cleaned not in seen_ev:
                seen_ev.add(cleaned)
                evidence_refs.append(cleaned)

    for grp in _FILE_REF_RE.findall(text):
        ref = next((g for g in grp if g), "").strip()
        if ref and ref not in seen_ev:
            seen_ev.add(ref)
            evidence_refs.append(ref)

    findings: list[str] = []
    for bullet in _FINDING_LINE_RE.findall(text):
        item = bullet.strip()
        if not item:
            continue
        if re.match(r"(?i)^(?:\*\*|`)?(?:VERDICT|EVIDENCE)(?:\*\*|`)?\s*:", item):
            continue
        findings.append(item)

    return {
        "verdict": verdict,
        "explicit": explicit,
        "findings": findings,
        "evidence_refs": evidence_refs,
        "raw_length": len(text),
    }


def _parse_event_ts(event: dict[str, Any]) -> float | None:
    for key in ("ts_epoch", "ts", "timestamp", "time", "ts_utc"):
        val = event.get(key)
        if val is None or isinstance(val, bool):
            continue
        if isinstance(val, (int, float)):
            return float(val)
        if isinstance(val, str):
            text = val.strip()
            if not text:
                continue
            try:
                return float(text)
            except ValueError:
                pass
            try:
                iso = text[:-1] + "+00:00" if text.endswith("Z") else text
                dt = datetime.fromisoformat(iso)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt.timestamp()
            except ValueError:
                continue
    return None


def _event_loop_signature(event: dict[str, Any]) -> str | None:
    sig = event.get("signature")
    if isinstance(sig, str) and sig.strip():
        return sig.strip()
    err = event.get("error") or event.get("error_code")
    if isinstance(err, str) and err.strip():
        return f"error:{err.strip().lower()}"
    tool = event.get("tool") or event.get("tool_name")
    if isinstance(tool, str) and tool.strip():
        target = str(event.get("target") or event.get("args_hash") or event.get("status") or "").strip().lower()
        return f"tool:{tool.strip().lower()}:{target}"
    return None


class SwarmHeartbeat:
    """Pure deterministic Zero-LLM swarm health sensor (`llm_calls_used == 0`)."""

    def __init__(
        self,
        stale_timeout_s: float = 180.0,
        loop_repeat_threshold: int = 3,
    ) -> None:
        if stale_timeout_s <= 0:
            raise ValueError("stale_timeout_s must be positive")
        if loop_repeat_threshold < 2:
            raise ValueError("loop_repeat_threshold must be >= 2")
        self.stale_timeout_s = float(stale_timeout_s)
        self.loop_repeat_threshold = int(loop_repeat_threshold)

    def evaluate_swarm_state(
        self,
        events: list[dict[str, Any]],
        *,
        now_ts: float | None = None,
    ) -> dict[str, Any]:
        """Deterministically classify swarm state as HEALTHY, STALLED, LOOPING, or EXHAUSTED."""
        now = time.time() if now_ts is None else float(now_ts)
        event_list = [e for e in (events or []) if isinstance(e, dict)]

        exhausted_reason: str | None = None
        last_progress_ts: float | None = None
        last_any_ts: float | None = None

        cur_sig: str | None = None
        cur_streak = 0
        max_streak = 0
        loop_sig: str | None = None

        non_progress_types = {"heartbeat", "ping", "idle", "wait", "waiting", "poll"}
        exhausted_types = {"auto_brake", "token_brake", "budget_exhausted", "max_rounds_exceeded", "exhausted"}

        for ev in event_list:
            ev_type = str(ev.get("type") or ev.get("event") or ev.get("kind") or "").strip().lower()
            ev_ts = _parse_event_ts(ev)
            if ev_ts is not None:
                if last_any_ts is None or ev_ts > last_any_ts:
                    last_any_ts = ev_ts

            # Check exhaustion / auto-brake conditions
            if ev_type in exhausted_types or bool(ev.get("auto_brake")) or bool(ev.get("exhausted")):
                exhausted_reason = str(ev.get("reason") or f"exhaustion event: {ev_type or 'auto_brake'}")
            else:
                tokens = ev.get("tokens")
                budget = ev.get("token_budget")
                if (
                    isinstance(tokens, (int, float))
                    and isinstance(budget, (int, float))
                    and not isinstance(tokens, bool)
                    and not isinstance(budget, bool)
                    and budget > 0
                    and tokens >= budget
                ):
                    exhausted_reason = f"token budget exhausted ({int(tokens)} >= {int(budget)})"
                rnd = ev.get("round") if "round" in ev else ev.get("turn")
                max_rnd = ev.get("max_rounds") if "max_rounds" in ev else ev.get("max_turns")
                if (
                    isinstance(rnd, (int, float))
                    and isinstance(max_rnd, (int, float))
                    and not isinstance(rnd, bool)
                    and not isinstance(max_rnd, bool)
                    and max_rnd > 0
                    and rnd >= max_rnd
                ):
                    exhausted_reason = f"max rounds reached ({int(rnd)} >= {int(max_rnd)})"

            # Check repeat-loop streaks
            sig = _event_loop_signature(ev)
            if sig is not None and sig == cur_sig:
                cur_streak += 1
            elif sig is not None:
                cur_sig = sig
                cur_streak = 1
            else:
                cur_sig = None
                cur_streak = 0

            if cur_streak > max_streak:
                max_streak = cur_streak
                loop_sig = cur_sig

            # Track latest forward-progress timestamp
            is_progress = bool(ev.get("progress", ev_type not in non_progress_types and not ev.get("error")))
            if is_progress and ev_ts is not None:
                if last_progress_ts is None or ev_ts > last_progress_ts:
                    last_progress_ts = ev_ts

        idle_s: float | None = None
        if last_progress_ts is not None:
            idle_s = round(max(0.0, now - last_progress_ts), 3)
        elif last_any_ts is not None:
            idle_s = round(max(0.0, now - last_any_ts), 3)

        metrics = {
            "event_count": len(event_list),
            "idle_seconds": idle_s,
            "max_repeat_streak": max_streak,
            "stale_timeout_s": self.stale_timeout_s,
            "loop_repeat_threshold": self.loop_repeat_threshold,
        }

        if exhausted_reason is not None:
            return {
                "status": "EXHAUSTED",
                "should_wake_human": True,
                "should_abort": True,
                "reason": exhausted_reason,
                "llm_calls_used": 0,
                "metrics": metrics,
            }

        if max_streak >= self.loop_repeat_threshold:
            return {
                "status": "LOOPING",
                "should_wake_human": True,
                "should_abort": True,
                "reason": f"Repeated signature {loop_sig!r} {max_streak} times (>= {self.loop_repeat_threshold}).",
                "llm_calls_used": 0,
                "metrics": metrics,
            }

        if not event_list or last_progress_ts is None or (idle_s is not None and idle_s > self.stale_timeout_s):
            return {
                "status": "STALLED",
                "should_wake_human": True,
                "should_abort": False,
                "reason": (
                    "No progress events recorded."
                    if not event_list or last_progress_ts is None
                    else f"No progress for {idle_s:.1f}s (> {self.stale_timeout_s:.1f}s stale timeout)."
                ),
                "llm_calls_used": 0,
                "metrics": metrics,
            }

        return {
            "status": "HEALTHY",
            "should_wake_human": False,
            "should_abort": False,
            "reason": f"Swarm making forward progress (idle {idle_s:.1f}s <= {self.stale_timeout_s:.1f}s).",
            "llm_calls_used": 0,
            "metrics": metrics,
        }
