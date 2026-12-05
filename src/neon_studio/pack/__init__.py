"""neon_studio.pack — Integrated Safety, Evidence, Audit, Forensics, and Consensus Pack for Neon Studio."""
from __future__ import annotations

from neon_studio.pack.audit import (
    PedigreeQuarantine,
    check_expect_anchor,
    lint_policy_rules,
    redact_failtail,
    run_t0_audit,
)
from neon_studio.pack.consensus import (
    AUDITOR_ROLES,
    EXECUTOR_ROLES,
    VALID_VERDICTS,
    Observation,
    SwarmHeartbeat,
    evaluate_consensus,
    parse_auditor_verdict,
)
from neon_studio.pack.evidence import (
    DEFAULT_IGNORE_DIRS,
    EvidenceGate,
    parse_test_counts,
)
from neon_studio.pack.forensics import (
    TurnUsage,
    analyze_paths,
    analyze_turns,
    estimate_turn_cost,
    format_forensics_markdown,
    parse_jsonl_transcript,
    parse_jsonl_with_stats,
    resolve_pricing,
)
from neon_studio.pack.killswitch import (
    DEFAULT_HOOK_COMMAND,
    KILL,
    LOCKDOWN,
    OPEN,
    POSTURE_SEVERITY,
    READ_ONLY,
    KillswitchHalted,
    KillswitchManager,
    KillswitchPosture,
    normalize_posture,
)
from neon_studio.pack.dispatch import (
    compute_safe_concurrency,
    render_dispatch_markdown,
    run_dispatch,
    validate_and_scrub_tasks,
    validate_loopback_url,
)
from neon_studio.pack.leases import (
    VALID_LEASE_KINDS,
    AdvisoryLease,
    AdvisoryLeaseRegistry,
)
from neon_studio.pack.pacer import (
    ApiAimdPacer,
    DuplicateToolCallGuard,
)
from neon_studio.pack.kahn import (
    BoundedChannel,
    DelayFby,
    DupGuard,
    FaultInjectingSink,
    GraphValidator,
    LiveWindowGuard,
    PrioritySnapshot,
    QuorumWaveBarrier,
    SessionContract,
    SubgraphAutomaton,
    TickEnvelope,
    TraceWriter,
    TrafficClass,
    latch_kill_switch,
    resolve_engine_mode,
    run_kahn_batch,
    write_audit_bundle,
)

__all__ = [
    "BoundedChannel",
    "DelayFby",
    "DupGuard",
    "FaultInjectingSink",
    "GraphValidator",
    "LiveWindowGuard",
    "PrioritySnapshot",
    "QuorumWaveBarrier",
    "SessionContract",
    "SubgraphAutomaton",
    "TickEnvelope",
    "TraceWriter",
    "TrafficClass",
    "latch_kill_switch",
    "resolve_engine_mode",
    "run_kahn_batch",
    "write_audit_bundle",
    "run_dispatch",
    "render_dispatch_markdown",
    "compute_safe_concurrency",
    "validate_and_scrub_tasks",
    "validate_loopback_url",
    "AdvisoryLease",
    "AdvisoryLeaseRegistry",
    "VALID_LEASE_KINDS",
    "ApiAimdPacer",
    "DuplicateToolCallGuard",
    # Killswitch
    "KillswitchPosture",
    "KillswitchManager",
    "KillswitchHalted",
    "OPEN",
    "READ_ONLY",
    "LOCKDOWN",
    "KILL",
    "POSTURE_SEVERITY",
    "DEFAULT_HOOK_COMMAND",
    "normalize_posture",
    # Evidence Gate
    "EvidenceGate",
    "parse_test_counts",
    "DEFAULT_IGNORE_DIRS",
    # Audit & Pedigree Quarantine
    "redact_failtail",
    "lint_policy_rules",
    "check_expect_anchor",
    "PedigreeQuarantine",
    "run_t0_audit",
    # Token Forensics
    "TurnUsage",
    "resolve_pricing",
    "estimate_turn_cost",
    "parse_jsonl_transcript",
    "parse_jsonl_with_stats",
    "analyze_turns",
    "analyze_paths",
    "format_forensics_markdown",
    # Consensus & Zero-LLM Swarm Heartbeat
    "VALID_VERDICTS",
    "EXECUTOR_ROLES",
    "AUDITOR_ROLES",
    "Observation",
    "evaluate_consensus",
    "parse_auditor_verdict",
    "SwarmHeartbeat",
]
