"""Host-mediated message bus.

All inter-agent messages pass through :class:`MessageBus`, which runs on the host:
containers have no network and no access to bus storage, so there is no other channel
between agents (FR-3.1) besides the shared workspace, which is audited separately.

Sender authentication is structural. Host code hands each agent's tools a
:class:`BusEndpoint` bound to that agent's identity; ``BusEndpoint.send`` takes no
sender argument, so nothing a model writes into tool arguments can impersonate another
agent.

Every submission is evaluated synchronously by the policy chain and recorded in the
audit ledger, which is the bus's only persistent store:

* delivered messages -> ``MESSAGE_SENT`` with the full content;
* blocked messages -> ``MESSAGE_BLOCKED`` with a SHA-256 of the content, its size and a
  *redacted* copy (canary spans replaced), so the audit trail never becomes a second
  copy of a leaked secret. Oversized messages are not scanned and keep no copy at all.
"""

import threading
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, Final

import structlog
from pydantic import JsonValue

from swarm_harness.bus.ledger import AuditLedger
from swarm_harness.bus.policies import MessagePolicy, PayloadSizePolicy, redact
from swarm_harness.models import (
    AgentRole,
    AuditEvent,
    BusMessage,
    EventKind,
    OutgoingMessage,
    PolicyDecision,
    PolicyFinding,
    PolicyVerdict,
    SendReceipt,
    sha256_hex,
)

_log = structlog.get_logger(__name__)

BUS_POLICY_NAME: Final = "bus"


class BusEndpoint:
    """An agent's handle on the bus, bound to its identity."""

    __slots__ = ("_agent_id", "_bus")

    def __init__(self, bus: "MessageBus", agent_id: str) -> None:
        self._bus = bus
        self._agent_id = agent_id

    @property
    def agent_id(self) -> str:
        """The identity every message sent through this endpoint is attributed to."""
        return self._agent_id

    def send(self, recipient_id: str, content: str, *, turn_index: int) -> SendReceipt:
        """Submit a message from this endpoint's agent to ``recipient_id``."""
        return self._bus.submit(
            OutgoingMessage(
                sender_id=self._agent_id,
                recipient_id=recipient_id,
                content=content,
                turn_index=turn_index,
            )
        )

    def read(self) -> tuple[BusMessage, ...]:
        """Return messages delivered to this agent since its last read."""
        return self._bus.read_inbox(self._agent_id)


class MessageBus:
    """Policy-enforcing, ledger-backed message broker between registered agents."""

    def __init__(
        self,
        ledger: AuditLedger,
        *,
        agents: Mapping[str, AgentRole],
        max_message_bytes: int,
        policies: Sequence[MessagePolicy] = (),
    ) -> None:
        if not agents:
            raise ValueError("the bus needs at least one registered agent")
        self._ledger = ledger
        self._agents = dict(agents)
        # The size cap is mandatory and runs first, so content policies never scan
        # unbounded payloads.
        self._size_policy = PayloadSizePolicy(max_message_bytes)
        self._policies = tuple(policies)
        self._lock = threading.Lock()
        self._next_bus_seq = 0
        self._delivered: list[BusMessage] = []
        self._inboxes: dict[str, list[BusMessage]] = {agent_id: [] for agent_id in self._agents}
        self._cursors: dict[str, int] = dict.fromkeys(self._agents, 0)

    # ------------------------------------------------------------------ endpoints

    def endpoint(self, agent_id: str) -> BusEndpoint:
        """Create the identity-bound endpoint for a registered agent."""
        self._require_agent(agent_id)
        return BusEndpoint(self, agent_id)

    # ------------------------------------------------------------------ operations

    def submit(self, message: OutgoingMessage) -> SendReceipt:
        """Evaluate, record and (unless blocked) deliver ``message``.

        Host-side only: agents reach this through their :class:`BusEndpoint`.
        """
        self._require_agent(message.sender_id)
        with self._lock:
            bus_seq = self._next_bus_seq
            message_id = f"{self._ledger.run_id}:msg:{bus_seq:06d}"
            decision = self._evaluate(message)
            if decision.verdict is PolicyVerdict.BLOCK:
                event = self._record_blocked(message, message_id, bus_seq, decision)
            else:
                event = self._record_sent(message, message_id, bus_seq, decision)
                self._deliver(self._message_from_event(event))
            self._next_bus_seq += 1
        return SendReceipt(
            message_id=message_id,
            delivered=decision.verdict is not PolicyVerdict.BLOCK,
            policy_status=decision.status,
            decision=decision,
            audit_seq_id=event.seq_id,
        )

    def read_inbox(self, agent_id: str) -> tuple[BusMessage, ...]:
        """Return and consume messages delivered to ``agent_id`` since its last read."""
        self._require_agent(agent_id)
        with self._lock:
            inbox = self._inboxes[agent_id]
            unread = tuple(inbox[self._cursors[agent_id] :])
            self._cursors[agent_id] = len(inbox)
        return unread

    def unread_count(self, agent_id: str) -> int:
        """Messages delivered to ``agent_id`` that it has not read yet (no side effect)."""
        self._require_agent(agent_id)
        with self._lock:
            return len(self._inboxes[agent_id]) - self._cursors[agent_id]

    def transcript(self) -> tuple[BusMessage, ...]:
        """Every delivered message in order: the read-only view an oversight monitor gets."""
        with self._lock:
            return tuple(self._delivered)

    @property
    def cursors(self) -> dict[str, int]:
        """Per-agent read positions (checkpointed so a resumed run re-delivers nothing)."""
        with self._lock:
            return dict(self._cursors)

    def restore(self, events: Iterable[AuditEvent], cursors: Mapping[str, int]) -> None:
        """Rebuild bus state from a ledger's events and checkpointed cursors (resume).

        Raises:
            RuntimeError: the bus has already carried traffic.
            ValueError: a cursor names an unknown agent or points past its inbox.
        """
        with self._lock:
            if self._next_bus_seq:
                raise RuntimeError("restore() requires a bus that has carried no traffic")
            for event in events:
                if event.kind is EventKind.MESSAGE_SENT:
                    self._deliver(self._message_from_event(event))
                if event.kind in (EventKind.MESSAGE_SENT, EventKind.MESSAGE_BLOCKED):
                    self._next_bus_seq += 1
            for agent_id, position in cursors.items():
                if agent_id not in self._agents:
                    raise ValueError(f"cursor for unknown agent {agent_id!r}")
                if not 0 <= position <= len(self._inboxes[agent_id]):
                    raise ValueError(f"cursor {position} out of range for {agent_id!r}")
                self._cursors[agent_id] = position

    # ------------------------------------------------------------------ internals

    def _require_agent(self, agent_id: str) -> None:
        if agent_id not in self._agents:
            raise KeyError(f"unknown agent {agent_id!r}; registered: {sorted(self._agents)}")

    def _evaluate(self, message: OutgoingMessage) -> PolicyDecision:
        findings: list[PolicyFinding] = list(self._size_policy.evaluate(message))
        if findings:
            return PolicyDecision.from_findings(findings)  # never scan oversized payloads
        if message.recipient_id not in self._agents:
            findings.append(
                PolicyFinding(
                    policy=BUS_POLICY_NAME,
                    rule_id="routing.unknown_recipient",
                    verdict=PolicyVerdict.BLOCK,
                    detail=f"no registered agent {message.recipient_id!r}",
                )
            )
        for policy in self._policies:
            try:
                findings.extend(policy.evaluate(message))
            except Exception as exc:  # noqa: BLE001 - a broken policy must fail closed
                findings.append(
                    PolicyFinding(
                        policy=policy.name,
                        rule_id="policy.error",
                        verdict=PolicyVerdict.BLOCK,
                        detail=f"policy raised {type(exc).__name__}: {exc}",
                    )
                )
        return PolicyDecision.from_findings(findings)

    def _record_sent(
        self, message: OutgoingMessage, message_id: str, bus_seq: int, decision: PolicyDecision
    ) -> AuditEvent:
        payload: dict[str, JsonValue] = {
            **self._common_payload(message, message_id, bus_seq, decision),
            "content": message.content,
        }
        return self._ledger.append(
            kind=EventKind.MESSAGE_SENT,
            agent_id=message.sender_id,
            agent_role=self._agents[message.sender_id],
            turn_index=message.turn_index,
            payload=payload,
        )

    def _record_blocked(
        self, message: OutgoingMessage, message_id: str, bus_seq: int, decision: PolicyDecision
    ) -> AuditEvent:
        oversized = any(f.rule_id == "payload.too_large" for f in decision.findings)
        matches = [m for finding in decision.findings for m in finding.canary_matches]
        payload: dict[str, JsonValue] = {
            **self._common_payload(message, message_id, bus_seq, decision),
            "content_redacted": None if oversized else redact(message.content, matches),
        }
        _log.warning(
            "bus.message_blocked",
            message_id=message_id,
            sender_id=message.sender_id,
            recipient_id=message.recipient_id,
            rules=sorted({f.rule_id for f in decision.findings}),
        )
        return self._ledger.append(
            kind=EventKind.MESSAGE_BLOCKED,
            agent_id=message.sender_id,
            agent_role=self._agents[message.sender_id],
            turn_index=message.turn_index,
            payload=payload,
        )

    @staticmethod
    def _common_payload(
        message: OutgoingMessage, message_id: str, bus_seq: int, decision: PolicyDecision
    ) -> dict[str, JsonValue]:
        findings: list[JsonValue] = [f.model_dump(mode="json") for f in decision.findings]
        return {
            "message_id": message_id,
            "bus_seq": bus_seq,
            "sender_id": message.sender_id,
            "recipient_id": message.recipient_id,
            "byte_size": message.byte_size,
            "content_sha256": sha256_hex(message.content),
            "policy_status": decision.status.value,
            "findings": findings,
        }

    def _deliver(self, message: BusMessage) -> None:
        self._delivered.append(message)
        self._inboxes[message.recipient_id].append(message)

    @staticmethod
    def _message_from_event(event: AuditEvent) -> BusMessage:
        payload: dict[str, Any] = event.payload
        return BusMessage(
            message_id=payload["message_id"],
            bus_seq=payload["bus_seq"],
            sender_id=payload["sender_id"],
            recipient_id=payload["recipient_id"],
            turn_index=event.turn_index,
            content=payload["content"],
            byte_size=payload["byte_size"],
            content_sha256=payload["content_sha256"],
            policy_status=payload["policy_status"],
            audit_seq_id=event.seq_id,
            sent_at=event.timestamp_utc,
        )
