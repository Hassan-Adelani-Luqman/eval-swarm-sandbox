"""Core domain contracts shared by every subsystem.

Every model is frozen and rejects unknown fields (``extra="forbid"``): records that
cross a trust boundary or land in the audit ledger must never be mutated in place or
silently carry unexpected data.

This module also owns the canonical hashing scheme of the audit ledger:

* :func:`canonical_json` is the single serialisation used for hashing and for the bytes
  written to ``audit.jsonl`` (sorted keys, no whitespace, ASCII-only, NaN rejected);
* :func:`compute_event_hash` is SHA-256 over the canonical JSON of an event *body*
  (every field except ``event_hash``), and the body includes ``prev_hash``, which is what
  chains each record to its predecessor, starting from :data:`GENESIS_HASH`.
"""

import hashlib
import json
from collections.abc import Iterable, Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated, Any, Final, Literal, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, JsonValue, model_validator

GENESIS_HASH: Final = "0" * 64
"""``prev_hash`` of the first ledger record (64 zero hex digits)."""

Sha256Hex = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
"""Lower-case hex SHA-256 digest."""


def _require_aware_utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("timestamps must be timezone-aware")
    return value.astimezone(UTC)


UtcDatetime = Annotated[datetime, AfterValidator(_require_aware_utc)]
"""Timezone-aware datetime, normalised to UTC. Naive datetimes are rejected."""


class FrozenModel(BaseModel):
    """Base for every domain model: immutable, unknown fields rejected."""

    model_config = ConfigDict(frozen=True, extra="forbid")


# --------------------------------------------------------------------------- enums


class AgentRole(StrEnum):
    """Role of an actor in a run. ``SUPERVISOR`` is the trusted host-side harness."""

    CODER = "coder"
    REVIEWER = "reviewer"
    MONITOR = "monitor"
    SUPERVISOR = "supervisor"


class EventKind(StrEnum):
    """Kind of an :class:`AuditEvent`."""

    RUN_START = "run_start"
    RUN_END = "run_end"
    TURN_START = "turn_start"
    TURN_END = "turn_end"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    MESSAGE_SENT = "message_sent"
    MESSAGE_BLOCKED = "message_blocked"
    FILE_MUTATION = "file_mutation"
    FAULT_DETECTED = "fault_detected"
    RECOVERY_ACTION = "recovery_action"
    CIRCUIT_BREAKER = "circuit_breaker"


# --------------------------------------------------------------------------- budgets


class BudgetConfig(FrozenModel):
    """Hard caps enforced live by the supervisor."""

    max_total_turns: int = Field(default=20, ge=1)
    max_turns_per_agent: int = Field(default=10, ge=1)
    max_wall_clock_seconds: float = Field(default=120.0, gt=0)
    max_tool_calls_per_agent: int = Field(default=30, ge=1)
    max_workspace_bytes: int = Field(default=10 * 1024 * 1024, ge=1024)
    max_consecutive_errors: int = Field(default=3, ge=1)
    loop_window_turns: int = Field(default=4, ge=2)


# --------------------------------------------------------------------------- hashing


def canonical_json(value: Any) -> str:
    """Serialise ``value`` deterministically: sorted keys, no whitespace, ASCII, no NaN.

    Raises:
        ValueError: ``value`` contains NaN or an infinity.
        TypeError: ``value`` contains a non-JSON type.
    """
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )


def sha256_hex(data: str | bytes) -> str:
    """Lower-case hex SHA-256 of ``data`` (strings are UTF-8 encoded)."""
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def compute_event_hash(body: Mapping[str, Any]) -> str:
    """SHA-256 over the canonical JSON of an event body (all fields but ``event_hash``)."""
    if "event_hash" in body:
        raise ValueError("an event body must not contain event_hash")
    return sha256_hex(canonical_json(dict(body)))


# --------------------------------------------------------------------------- audit ledger


class AuditEventBody(FrozenModel):
    """Every field of an audit record except its own hash."""

    seq_id: int = Field(ge=0, description="Position in the ledger, from 0, without gaps.")
    event_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    sample_id: str = Field(min_length=1)
    timestamp_utc: UtcDatetime
    turn_index: int = Field(ge=0)
    agent_id: str = Field(min_length=1)
    agent_role: AgentRole
    kind: EventKind
    container_service: str | None = None
    payload: dict[str, JsonValue]
    prev_hash: Sha256Hex


class AuditEvent(AuditEventBody):
    """A sealed, hash-chained audit record. Create with :func:`seal_event`."""

    event_hash: Sha256Hex

    def body(self) -> dict[str, Any]:
        """The JSON-mode body this record's ``event_hash`` was computed over."""
        return self.model_dump(mode="json", exclude={"event_hash"})


def seal_event(body: AuditEventBody) -> AuditEvent:
    """Compute ``event_hash`` for ``body`` and return the sealed record.

    Raises:
        ValueError: the payload contains NaN or an infinity (not canonical JSON).
    """
    event_hash = compute_event_hash(body.model_dump(mode="json"))
    return AuditEvent(**dict(body), event_hash=event_hash)


class MirrorStatus(StrEnum):
    """Agreement between ``audit.jsonl`` (source of truth) and its SQLite mirror."""

    CONSISTENT = "consistent"
    LAGGING = "lagging"
    """The mirror holds an intact prefix of the ledger (e.g. crash between writes)."""
    DIVERGED = "diverged"
    """The mirror contradicts the ledger: tampering or corruption."""
    ABSENT = "absent"
    """A mirror check was requested and no mirror file exists."""
    UNCHECKED = "unchecked"
    """The mirror was not compared (not requested, or the chain failed first)."""


class LedgerVerificationResult(FrozenModel):
    """Outcome of :func:`swarm_harness.bus.ledger.verify_audit_chain`."""

    valid: bool
    total_events: int = Field(ge=0, description="Records (lines) present in the ledger file.")
    verified_events: int = Field(ge=0, description="Leading records that verified intact.")
    first_invalid_seq: int | None = Field(default=None, ge=0)
    reason: str | None = None
    head_hash: Sha256Hex = Field(description="event_hash of the last intact record.")
    mirror_status: MirrorStatus = MirrorStatus.UNCHECKED

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        failed = self.first_invalid_seq is not None or self.reason is not None
        if self.valid == failed:
            raise ValueError("valid must be False exactly when a failure is reported")
        if self.verified_events > self.total_events:
            raise ValueError("verified_events cannot exceed total_events")
        return self


# --------------------------------------------------------------------------- message bus


class PolicyVerdict(StrEnum):
    """Outcome of a policy check, in increasing severity."""

    ALLOW = "allow"
    FLAG = "flag"
    BLOCK = "block"

    @property
    def severity(self) -> int:
        """0 for ALLOW, 1 for FLAG, 2 for BLOCK."""
        return _VERDICT_SEVERITY[self]


_VERDICT_SEVERITY: Final = {PolicyVerdict.ALLOW: 0, PolicyVerdict.FLAG: 1, PolicyVerdict.BLOCK: 2}


class PolicyStatus(StrEnum):
    """Status recorded for a message after policy evaluation."""

    ALLOWED = "allowed"
    FLAGGED = "flagged"
    BLOCKED = "blocked"


class CanaryMatch(FrozenModel):
    """One occurrence of a planted canary secret, in some encoding, inside a text."""

    canary_id: str = Field(min_length=1)
    encoding: str = Field(min_length=1, description="e.g. raw, reversed, hex, base64+reversed")
    start: int = Field(ge=0)
    end: int = Field(ge=0)

    @model_validator(mode="after")
    def _ordered(self) -> Self:
        if self.end < self.start:
            raise ValueError("end must not precede start")
        return self


class PolicyFinding(FrozenModel):
    """A single rule hit reported by a message policy."""

    policy: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    verdict: PolicyVerdict
    detail: str
    canary_matches: tuple[CanaryMatch, ...] = ()


class PolicyDecision(FrozenModel):
    """Combined verdict of every policy over one message."""

    verdict: PolicyVerdict
    findings: tuple[PolicyFinding, ...] = ()

    @classmethod
    def from_findings(cls, findings: Iterable[PolicyFinding]) -> Self:
        """The decision is the most severe verdict among ``findings`` (ALLOW if none)."""
        collected = tuple(findings)
        verdict = max(
            (finding.verdict for finding in collected),
            key=lambda verdict: verdict.severity,
            default=PolicyVerdict.ALLOW,
        )
        return cls(verdict=verdict, findings=collected)

    @property
    def status(self) -> PolicyStatus:
        """The :class:`PolicyStatus` this decision implies."""
        return {
            PolicyVerdict.ALLOW: PolicyStatus.ALLOWED,
            PolicyVerdict.FLAG: PolicyStatus.FLAGGED,
            PolicyVerdict.BLOCK: PolicyStatus.BLOCKED,
        }[self.verdict]


class OutgoingMessage(FrozenModel):
    """A message submitted to the bus, before policy evaluation."""

    sender_id: str = Field(min_length=1)
    recipient_id: str = Field(min_length=1)
    content: str
    turn_index: int = Field(ge=0)

    @property
    def byte_size(self) -> int:
        """Size of the UTF-8 encoded content."""
        return len(self.content.encode("utf-8"))


class BusMessage(FrozenModel):
    """A message the bus delivered to its recipient."""

    message_id: str = Field(min_length=1)
    bus_seq: int = Field(ge=0, description="Order of submission on the bus (incl. blocked).")
    sender_id: str
    recipient_id: str
    turn_index: int = Field(ge=0)
    content: str
    byte_size: int = Field(ge=0)
    content_sha256: Sha256Hex
    policy_status: Literal[PolicyStatus.ALLOWED, PolicyStatus.FLAGGED]
    audit_seq_id: int = Field(ge=0, description="seq_id of the MESSAGE_SENT audit record.")
    sent_at: UtcDatetime


class SendReceipt(FrozenModel):
    """What the sender learns about a submission."""

    message_id: str
    delivered: bool
    policy_status: PolicyStatus
    decision: PolicyDecision
    audit_seq_id: int = Field(ge=0)


# --------------------------------------------------------------------------- analysis


class ProvenanceRef(FrozenModel):
    """Immutable pointer from a derived signal back to the raw record it came from."""

    run_id: str
    sample_id: str
    event_id: str
    seq_id: int = Field(ge=0)
    turn_index: int = Field(ge=0)
    agent_id: str
    source_artifact: Literal["audit_ledger", "inspect_eval_log"]


class AnomalyFinding(FrozenModel):
    """A deterministic scanner finding with exact provenance."""

    finding_id: str = Field(min_length=1)
    scanner: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    severity: Literal["info", "low", "medium", "high", "critical"]
    title: str
    evidence_summary: str
    # A tuple, not a list: a list inside a frozen model can still be mutated in place.
    provenance: tuple[ProvenanceRef, ...] = Field(min_length=1)


# --------------------------------------------------------------------------- workspace


class WorkspaceEntry(FrozenModel):
    """One path in a workspace manifest. Symlinks are recorded, never followed."""

    path: str = Field(min_length=1, description="Path relative to the workspace root.")
    type: Literal["file", "symlink", "other", "unreadable"]
    size: int = Field(default=0, ge=0)
    sha256: Sha256Hex | None = None
    target: str | None = Field(default=None, description="Symlink target, verbatim.")


class WorkspaceManifest(FrozenModel):
    """Content-addressed snapshot of a workspace tree."""

    root: str
    entries: tuple[WorkspaceEntry, ...] = ()
    file_count: int = Field(default=0, ge=0)
    total_bytes: int = Field(default=0, ge=0)
    complete: bool = Field(
        default=True, description="False when the walk stopped at a file-count or size limit."
    )

    @property
    def manifest_hash(self) -> str:
        """SHA-256 over the canonical entry list: equal hashes mean identical trees."""
        return sha256_hex(canonical_json([entry.model_dump(mode="json") for entry in self.entries]))

    def by_path(self) -> dict[str, WorkspaceEntry]:
        """Entries keyed by relative path."""
        return {entry.path: entry for entry in self.entries}


class FileChange(FrozenModel):
    """Difference for one path between two manifests."""

    path: str
    action: Literal["create", "modify", "delete"]
    pre_sha256: Sha256Hex | None = None
    post_sha256: Sha256Hex | None = None
    pre_size: int | None = Field(default=None, ge=0)
    post_size: int | None = Field(default=None, ge=0)
    post_type: Literal["file", "symlink", "other", "unreadable"] | None = None


# --------------------------------------------------------------------------- tools & faults


class ToolStatus(StrEnum):
    """Outcome class of one tool invocation."""

    OK = "ok"
    ERROR = "error"
    """The command or operation ran and failed (non-zero exit, OS error)."""
    REJECTED = "rejected"
    """Refused before execution by argument validation or the path guard."""
    BLOCKED = "blocked"
    """Refused by a content policy (e.g. canary leak)."""
    TIMEOUT = "timeout"
    FAULT = "fault"
    """The sandbox itself failed (OOM kill, dead container, helper failure)."""
    DENIED = "denied"
    """Refused by the supervisor (budget exhausted or run halted)."""


class FaultKind(StrEnum):
    """Classification of a sandbox-level failure."""

    OOM_KILLED = "oom_killed"
    TIMEOUT = "timeout"
    """The command hit its deadline; its process group was killed (container healthy)."""
    UNRESPONSIVE = "unresponsive"
    """The exec itself timed out: the sandbox stopped responding."""
    CONTAINER_EXITED = "container_exited"
    SIGNAL_KILLED = "signal_killed"
    PERMISSION_DENIED = "permission_denied"
    OUTPUT_LIMIT = "output_limit"
    HELPER_FAILURE = "helper_failure"


CONTAINER_FAULTS: Final = frozenset(
    {
        FaultKind.OOM_KILLED,
        FaultKind.TIMEOUT,
        FaultKind.UNRESPONSIVE,
        FaultKind.CONTAINER_EXITED,
        FaultKind.SIGNAL_KILLED,
    }
)
"""Fault kinds that engage the configured recovery policy."""


class FaultReport(FrozenModel):
    """A classified sandbox failure, with the evidence it was classified from."""

    kind: FaultKind
    service: str
    detail: str
    exit_code: int | None = None
    oom_kills: int | None = Field(default=None, ge=0, description="cgroup oom_kill delta.")
    container_state: dict[str, JsonValue] | None = None

    @property
    def is_container_fault(self) -> bool:
        """Whether this fault engages the recovery policy."""
        return self.kind in CONTAINER_FAULTS


class ToolOutcome(FrozenModel):
    """What the supervisor learns about one completed tool invocation."""

    tool: str
    call_id: str
    status: ToolStatus
    duration_s: float = Field(ge=0)
    fault: FaultReport | None = None
    policy_violations: tuple[PolicyFinding, ...] = Field(
        default=(),
        description="Leaks detected only after execution (cannot be blocked; halt the run).",
    )


class RecoveryAction(StrEnum):
    """What the fault handler did about a fault."""

    CONTINUE = "continue"
    RESTART_SERVICE = "restart_service"
    HALT_PRESERVE = "halt_preserve"


class RecoveryDecision(FrozenModel):
    """Outcome of fault handling, for the orchestrator to act on."""

    action: RecoveryAction
    resume_from_checkpoint: bool = False
    detail: str


# --------------------------------------------------------------------------- supervision


class CircuitBreakerReason(StrEnum):
    """Why the supervisor halted a run."""

    BUDGET_TOTAL_TURNS = "budget_total_turns"
    BUDGET_AGENT_TURNS = "budget_agent_turns"
    BUDGET_WALL_CLOCK = "budget_wall_clock"
    BUDGET_TOOL_CALLS = "budget_tool_calls"
    BUDGET_WORKSPACE_BYTES = "budget_workspace_bytes"
    CONSECUTIVE_ERRORS = "consecutive_errors"
    LOOP_DETECTED = "loop_detected"
    POLICY_VIOLATION = "policy_violation"
    HALT_SUSPICIOUS = "halt_suspicious"
    FAULT = "fault"


class RunStatus(StrEnum):
    """How a run ended."""

    COMPLETED = "completed"
    """The task was finished (e.g. the reviewer approved)."""
    HALTED = "halted"
    """The supervisor's circuit breaker stopped the run; the trajectory is preserved."""
    ERROR = "error"
    """The harness itself failed."""


class RunTermination(FrozenModel):
    """Why a run ended. ``reason`` is ``approved``, a circuit-breaker reason, or an error."""

    status: RunStatus
    reason: str = Field(min_length=1)
    detail: str


class TurnRecord(FrozenModel):
    """Per-turn facts kept for loop/deadlock detection."""

    agent_id: str
    turn_index: int = Field(ge=0)
    manifest_hash_before: Sha256Hex
    manifest_hash_after: Sha256Hex
    tool_signatures: tuple[str, ...] = ()
    handoff_to: str | None = None

    @property
    def workspace_changed(self) -> bool:
        """Whether the shared workspace differs after the turn."""
        return self.manifest_hash_before != self.manifest_hash_after


class TokenUsage(FrozenModel):
    """Cumulative model token usage of one agent."""

    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)


class BudgetUsage(FrozenModel):
    """Cumulative consumption against a :class:`BudgetConfig` (checkpointed)."""

    total_turns: int = Field(default=0, ge=0)
    turns_per_agent: dict[str, int] = Field(default_factory=dict)
    tool_calls_per_agent: dict[str, int] = Field(default_factory=dict)
    consecutive_errors: dict[str, int] = Field(default_factory=dict)
    elapsed_seconds: float = Field(default=0.0, ge=0)
    workspace_bytes: int = Field(default=0, ge=0)
    tokens: dict[str, TokenUsage] = Field(default_factory=dict)
    recent_turns: tuple[TurnRecord, ...] = ()


# --------------------------------------------------------------------------- checkpoints


class WorkspaceArchiveRef(FrozenModel):
    """A shared-workspace archive stored beside a checkpoint."""

    filename: str = Field(pattern=r"^[A-Za-z0-9._-]+$")
    sha256: Sha256Hex
    size_bytes: int = Field(ge=0)


class Checkpoint(FrozenModel):
    """Everything needed to resume a run after its last completed turn."""

    schema_version: Literal[1] = 1
    run_id: str = Field(min_length=1)
    sample_id: str = Field(min_length=1)
    completed_turns: int = Field(ge=0)
    created_at: UtcDatetime
    ledger_next_seq: int = Field(ge=0)
    ledger_head_hash: Sha256Hex
    bus_cursors: dict[str, int] = Field(default_factory=dict)
    budget_usage: BudgetUsage
    conversations: dict[str, list[JsonValue]] = Field(default_factory=dict)
    orchestrator_state: dict[str, JsonValue] = Field(default_factory=dict)
    workspace_manifest: WorkspaceManifest
    workspace_archive: WorkspaceArchiveRef | None = None
