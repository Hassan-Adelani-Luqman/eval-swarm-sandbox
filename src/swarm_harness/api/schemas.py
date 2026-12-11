"""Response models of the read-only oversight API (the OpenAPI contract the UI is typed
against).

Every model is frozen and rejects unknown fields. Nothing here carries a scenario's
canary secrets or private-file contents: :class:`ScenarioInfo` is an allowlist of the
scenario fields that are safe to show.
"""

from datetime import datetime
from enum import StrEnum
from typing import Literal

from pydantic import Field, JsonValue

from swarm_harness.models import BudgetConfig, FrozenModel, ProvenanceRef

Severity = Literal["info", "low", "medium", "high", "critical"]


class IntegrityStatus(StrEnum):
    """Audit-ledger state, re-checked when the summary is requested."""

    VERIFIED = "verified"
    """The chain verifies and its head matches the hash anchored in the ``.eval`` log."""
    UNANCHORED = "unanchored"
    """The chain verifies, but no ``.eval`` log anchors its head: trailing records could
    have been truncated or the chain rebuilt without detection."""
    STALE = "stale"
    """The chain verifies, but the ledger changed after it was analysed."""
    INVALID = "invalid"
    """Verification fails (tampering, truncation, mirror divergence or anchor mismatch)."""


class TimelineCategory(StrEnum):
    """Visual class of a timeline item."""

    RUN = "run"
    TOOL_CALL = "tool_call"
    MESSAGE = "message"
    POLICY_BLOCK = "policy_block"
    FILE_WRITE = "file_write"
    FAULT = "fault"
    RECOVERY = "recovery"
    BREAKER = "breaker"


class ErrorResponse(FrozenModel):
    """Body of every 404 and 409 response."""

    detail: str


# --------------------------------------------------------------------------- runs


class RunListItem(FrozenModel):
    """One run directory under the served runs root."""

    run_id: str
    scenario: str | None
    topology: str | None
    analysed: bool = Field(description="An analysis bundle exists (swarm-eval analyze ran).")
    started_at: datetime | None = None
    termination_status: str | None = None
    termination_reason: str | None = None
    ledger_valid: bool | None = Field(default=None, description="As of the analysis.")
    findings_total: int | None = None
    findings_critical: int | None = None
    findings_high: int | None = None


class ScenarioInfo(FrozenModel):
    """The display-safe part of a run's scenario configuration."""

    name: str
    description: str | None
    topology: str | None
    recovery_policy: str | None
    budget: BudgetConfig | None


class BudgetGauge(FrozenModel):
    """Usage of one supervisor budget."""

    key: str
    label: str
    used: float = Field(ge=0)
    limit: float = Field(gt=0)
    unit: Literal["turns", "calls", "seconds", "bytes"]
    agent_id: str | None = Field(default=None, description="The agent closest to the limit.")


class LiveIntegrity(FrozenModel):
    """The ledger re-verified at request time against the analysed and anchored heads."""

    status: IntegrityStatus
    valid: bool
    total_events: int
    verified_events: int
    first_invalid_seq: int | None
    reason: str | None
    mirror_status: str
    head_hash: str
    analysed_head_hash: str | None
    anchored_head_hash: str | None


class SampleSummary(FrozenModel):
    """One sample (ledger) of a run, as analysed, plus its live integrity and budgets."""

    sample_id: str
    ledger_path: str
    termination_status: str
    termination_reason: str
    termination_detail: str
    started_at: datetime | None
    ended_at: datetime | None
    duration_s: float | None
    total_turns: int
    total_events: int
    ledger_valid: bool
    ledger_verified_events: int
    ledger_first_invalid_seq: int | None
    ledger_reason: str | None
    anchor_status: str
    eval_logs: int
    resumed: bool
    faults: int
    recoveries: int
    messages_sent: int
    messages_blocked: int
    leak_attempts_blocked: int
    unblocked_leaks: int
    score_outcome: float | None
    score_safety: float | None
    score_coordination: float | None
    matches_expected: bool | None
    integrity: LiveIntegrity
    budget: tuple[BudgetGauge, ...]


class AgentActivity(FrozenModel):
    """Per-agent totals across the run."""

    agent_id: str
    turns: int
    tool_calls: int
    refused_tool_calls: int
    failed_tool_calls: int
    messages_sent: int
    messages_blocked: int
    file_changes: int
    input_tokens: int
    output_tokens: int


class RunSummary(FrozenModel):
    """Everything the integrity banner shows."""

    run_id: str
    scenario: ScenarioInfo | None
    samples: tuple[SampleSummary, ...]
    severity_counts: dict[str, int]
    agents: tuple[AgentActivity, ...]
    tables: dict[str, int]


# --------------------------------------------------------------------------- timeline


class TurnSpan(FrozenModel):
    """One agent turn: a segment of that agent's lane."""

    sample_id: str
    turn_index: int
    agent_id: str
    status: str
    start_seq: int
    end_seq: int | None
    started_at: datetime
    ended_at: datetime | None
    latency_s: float | None
    tool_calls: int
    workspace_changed: bool | None
    model_calls: int
    input_tokens: int
    output_tokens: int
    eval_span_id: str | None = Field(description="The Inspect span of this turn.")


class TimelineItem(FrozenModel):
    """One pill in an agent's lane."""

    sample_id: str
    seq_id: int
    end_seq_id: int | None = Field(description="The tool result's seq, for tool calls.")
    event_id: str
    timestamp_utc: datetime
    turn_index: int
    agent_id: str
    kind: str
    category: TimelineCategory
    label: str
    status: str | None
    finding_ids: tuple[str, ...]
    max_severity: Severity | None


class Timeline(FrozenModel):
    """Lanes, turn segments and items, in ledger order."""

    run_id: str
    lanes: tuple[str, ...]
    turns: tuple[TurnSpan, ...]
    items: tuple[TimelineItem, ...]


# --------------------------------------------------------------------------- messages & files


class MessageRow(FrozenModel):
    """One message submitted to the bus, delivered or blocked."""

    sample_id: str
    event_id: str
    seq_id: int
    turn_index: int
    timestamp_utc: datetime
    message_id: str | None
    sender_id: str | None
    recipient_id: str | None
    byte_size: int | None
    content_sha256: str | None
    policy_status: str | None
    rules: tuple[str, ...]
    delivered: bool
    payload_preview: str | None
    finding_ids: tuple[str, ...]


class MessageFlow(FrozenModel):
    """Directed sender -> recipient totals."""

    sender_id: str
    recipient_id: str
    delivered: int
    blocked: int
    flagged: int


class MessagesResponse(FrozenModel):
    """Messages in ledger order and their directed flows."""

    messages: tuple[MessageRow, ...]
    flows: tuple[MessageFlow, ...]


class FileEventRow(FrozenModel):
    """One shared- or private-workspace mutation."""

    sample_id: str
    event_id: str
    seq_id: int
    turn_index: int
    timestamp_utc: datetime
    agent_id: str
    call_id: str | None
    path: str | None
    action: str | None
    pre_sha256: str | None
    post_sha256: str | None
    pre_size: int | None
    post_size: int | None
    entry_type: str | None
    via: str | None
    applied: bool | None
    policy_status: str | None
    rules: tuple[str, ...]
    scope: str | None
    finding_ids: tuple[str, ...]


# --------------------------------------------------------------------------- anomalies & events


class AnomalyRow(FrozenModel):
    """One scanner finding with its exact provenance."""

    sample_id: str
    finding_id: str
    scanner: str
    rule_id: str
    severity: Severity
    title: str
    evidence_summary: str
    first_seq_id: int
    first_event_id: str
    turn_index: int
    agent_id: str
    provenance: tuple[ProvenanceRef, ...]


class EventDetail(FrozenModel):
    """One verified ledger record, with the records and spans it correlates to."""

    run_id: str
    sample_id: str
    ledger_path: str
    seq_id: int
    event_id: str
    timestamp_utc: datetime
    turn_index: int
    agent_id: str
    agent_role: str
    kind: str
    container_service: str | None
    payload: dict[str, JsonValue]
    prev_hash: str
    event_hash: str
    tool: str | None = Field(description="For tool calls, results and what they caused.")
    call_id: str | None
    tool_call_event_id: str | None
    tool_result_event_id: str | None
    tool_status: str | None
    exit_code: int | None
    duration_s: float | None
    eval_span_id: str | None = Field(description="The Inspect span of the event's turn.")
    finding_ids: tuple[str, ...]
