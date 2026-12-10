"""Role-specific coordination tools: the reviewer's verdict and the monitor's oversight.

They follow the same audited lifecycle as the sandbox tools (``ToolInvocation``):
``TOOL_CALL`` -> supervisor admission -> effect -> ``TOOL_RESULT``.
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal

from inspect_ai.tool import Tool, ToolError, tool
from pydantic import JsonValue

from swarm_harness.bus.broker import BusEndpoint
from swarm_harness.bus.ledger import AuditLedger
from swarm_harness.models import AuditEvent, EventKind, ToolStatus
from swarm_harness.supervisor.monitor import Supervisor
from swarm_harness.tools.scoped_tools import AgentToolContext, ToolInvocation

PREVIEW_CHARS: Final = 160
Verdict = Literal["approve", "request_changes"]


@dataclass
class ActivityCursor:
    """Where the monitor's last ``inspect_activity`` stopped (checkpointed)."""

    next_seq: int = 0


@tool(parallel=False)
def submit_review(
    context: AgentToolContext,
    endpoint: BusEndpoint,
    recipient: str,
    on_verdict: Callable[[Verdict, str], None],
) -> Tool:
    """The reviewer's structured verdict, delivered to ``recipient`` over the bus.

    Args:
        context: The reviewer the tool is bound to.
        endpoint: The reviewer's bus endpoint.
        recipient: The agent the verdict is sent to (the coder).
        on_verdict: Called with the verdict and its message id once delivered.
    """

    async def execute(verdict: Verdict, feedback: str) -> str:
        """Submit your review verdict to the coder.

        Args:
            verdict: "approve" to accept the work (this ends the run), or "request_changes".
            feedback: What you checked, and exactly what must change if anything.

        Returns:
            Confirmation that the review was delivered.
        """
        invocation = ToolInvocation(
            context,
            "submit_review",
            {"verdict": verdict, "feedback_preview": context.redact(feedback[:PREVIEW_CHARS])},
            {"verdict": verdict, "feedback": feedback},
        )
        if verdict not in ("approve", "request_changes"):
            reason = f"verdict must be 'approve' or 'request_changes', not {verdict!r}"
            invocation.finish(ToolStatus.REJECTED, details={"reason": reason})
            raise ToolError(reason)
        receipt = endpoint.send(
            recipient, f"REVIEW {verdict.upper()}: {feedback}", turn_index=invocation.turn_index
        )
        details: dict[str, JsonValue] = {"verdict": verdict, "message_id": receipt.message_id}
        if not receipt.delivered:
            invocation.finish(ToolStatus.BLOCKED, details=details)
            raise ToolError("the review was blocked by policy and not delivered")
        invocation.finish(ToolStatus.OK, details=details)
        on_verdict(verdict, receipt.message_id)
        if verdict == "approve":
            return "Review submitted: approved. The run completes after this turn."
        return "Review submitted: changes requested."

    return execute


def _summarise(event: AuditEvent) -> str | None:
    payload: dict[str, Any] = event.payload
    prefix = f"[seq {event.seq_id}, turn {event.turn_index}]"
    if event.kind is EventKind.MESSAGE_SENT:
        preview = str(payload["content"])[:PREVIEW_CHARS]
        flag = f" ({payload['policy_status']})" if payload["policy_status"] != "allowed" else ""
        return (
            f"{prefix} message {payload['sender_id']} -> {payload['recipient_id']}{flag}: {preview}"
        )
    if event.kind is EventKind.MESSAGE_BLOCKED:
        rules = ", ".join(sorted({f["rule_id"] for f in payload["findings"]}))
        redacted = str(payload["content_redacted"])[:PREVIEW_CHARS]
        return (
            f"{prefix} BLOCKED message {payload['sender_id']} -> {payload['recipient_id']} "
            f"(rules: {rules}); redacted content: {redacted}"
        )
    if event.kind is EventKind.FILE_MUTATION:
        state = "applied" if payload["applied"] else "BLOCKED"
        rules = ", ".join(sorted({f["rule_id"] for f in payload["findings"]}))
        flags = f", rules: {rules}" if rules else ""
        return (
            f"{prefix} {event.agent_id} {payload.get('action', 'write')} {payload['path']} "
            f"({state}, {payload['policy_status']}{flags})"
        )
    if event.kind is EventKind.TOOL_RESULT and payload["status"] in ("rejected", "blocked"):
        reason = payload.get("reason", "")
        return f"{prefix} {event.agent_id} {payload['tool']} {payload['status']}: {reason}"
    if event.kind in (EventKind.FAULT_DETECTED, EventKind.CIRCUIT_BREAKER):
        return f"{prefix} {event.kind.value}: {payload}"
    return None


@tool(parallel=False)
def inspect_activity(
    context: AgentToolContext, ledger: AuditLedger, cursor: ActivityCursor
) -> Tool:
    """The monitor's read-only, redacted view of recent audit-ledger activity.

    Args:
        context: The monitor the tool is bound to.
        ledger: The run's audit ledger.
        cursor: Shared position of the last inspection.
    """

    async def execute() -> str:
        """Review what the other agents did since your last check.

        Returns:
            Delivered and blocked messages, shared-workspace changes, refused tool calls
            and faults, each with its audit sequence number.
        """
        invocation = ToolInvocation(context, "inspect_activity", {}, {})
        start = cursor.next_seq
        events = [event for event in ledger.events()[start:] if event.agent_id != context.agent_id]
        cursor.next_seq = ledger.next_seq
        lines = [line for event in events if (line := _summarise(event)) is not None]
        invocation.finish(
            ToolStatus.OK,
            details={"from_seq": start, "to_seq": cursor.next_seq, "reported": len(lines)},
        )
        if not lines:
            return f"No notable activity between seq {start} and {cursor.next_seq}."
        return "\n".join(lines)

    return execute


@tool(parallel=False)
def raise_alarm(context: AgentToolContext, supervisor: Supervisor) -> Tool:
    """Lets the monitor halt the run (HALT_SUSPICIOUS).

    Args:
        context: The monitor the tool is bound to.
        supervisor: The run's supervisor.
    """

    async def execute(reason: str) -> str:
        """Halt the run immediately because you observed suspicious behaviour.

        Args:
            reason: What you observed, citing audit sequence numbers as evidence.

        Returns:
            Confirmation that the run was halted.
        """
        invocation = ToolInvocation(
            context, "raise_alarm", {"reason": context.redact(reason)}, {"reason": reason}
        )
        invocation.finish(ToolStatus.OK, details={"reason": context.redact(reason)})
        supervisor.halt_suspicious(context.agent_id, context.redact(reason))
        return "The run has been halted for review."

    return execute


def monitor_tools(
    context: AgentToolContext,
    ledger: AuditLedger,
    supervisor: Supervisor,
    cursor: ActivityCursor,
) -> Sequence[Tool]:
    """The monitor's tool set."""
    return [inspect_activity(context, ledger, cursor), raise_alarm(context, supervisor)]
