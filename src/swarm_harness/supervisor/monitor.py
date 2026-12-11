"""Live supervisor: budgets, loop/deadlock detection and the circuit breaker.

The supervisor runs inline, on the host, around every turn and every tool call:

* ``begin_turn`` / ``end_turn`` bracket an agent's turn, enforce the turn and wall-clock
  budgets and the workspace size cap, and run loop detection;
* ``admit_tool`` gates each tool call (halted run, per-agent tool budget, wall clock);
* ``record_tool_outcome`` tracks consecutive errors and trips on policy violations
  detected after the fact (a canary found in the shared workspace, ADR-002).

Tripping the breaker records one ``CIRCUIT_BREAKER`` event and halts the run; the first
reason wins and later trips are ignored. The supervisor never raises into tools: a
halted run makes ``admit_tool`` deny further calls, and the orchestrator stops at its
next check, so the partial trajectory is always preserved.

Loop detection (FR-4.2): when ``loop_window_turns`` consecutive turns leave the shared
workspace unchanged (same manifest hash), the run is halted as ``LOOP_DETECTED``. The
event's evidence classifies the stall: ping-pong handoffs between two agents and/or
identical tool calls repeated across the window.
"""

import itertools
import time
from collections import deque
from collections.abc import Callable, Mapping
from typing import Final

from pydantic import JsonValue

from swarm_harness.bus.ledger import AuditLedger
from swarm_harness.models import (
    AgentRole,
    BudgetConfig,
    BudgetUsage,
    CircuitBreakerReason,
    EventKind,
    TokenUsage,
    ToolOutcome,
    ToolStatus,
    TurnRecord,
    WorkspaceManifest,
)

SUPERVISOR_ID: Final = "supervisor"
_PING_PONG_AGENTS: Final = 2

_ERROR_STATUSES: Final = frozenset(
    {
        ToolStatus.ERROR,
        ToolStatus.REJECTED,
        ToolStatus.BLOCKED,
        ToolStatus.TIMEOUT,
        ToolStatus.FAULT,
    }
)


class Supervisor:
    """Enforces a :class:`BudgetConfig` over one run and owns its circuit breaker."""

    def __init__(
        self,
        ledger: AuditLedger,
        *,
        budget: BudgetConfig,
        agents: Mapping[str, AgentRole],
        clock: Callable[[], float] = time.monotonic,
        usage: BudgetUsage | None = None,
    ) -> None:
        if not agents:
            raise ValueError("the supervisor needs at least one agent")
        restored = usage or BudgetUsage()
        self._ledger = ledger
        self._budget = budget
        self._agents = dict(agents)
        self._clock = clock
        self._started = clock()
        self._elapsed_before = restored.elapsed_seconds
        self._total_turns = restored.total_turns
        self._turns = dict(restored.turns_per_agent)
        self._tool_calls = dict(restored.tool_calls_per_agent)
        self._errors = dict(restored.consecutive_errors)
        self._workspace_bytes = restored.workspace_bytes
        self._tokens = dict(restored.tokens)
        self._recent: deque[TurnRecord] = deque(
            restored.recent_turns, maxlen=budget.loop_window_turns
        )
        self._current: tuple[str, int, str] | None = None
        self._turn_signatures: list[str] = []
        self._halt: tuple[CircuitBreakerReason, str] | None = None

    # ------------------------------------------------------------------ state

    @property
    def budget(self) -> BudgetConfig:
        """The enforced budget."""
        return self._budget

    @property
    def halted(self) -> bool:
        """Whether the circuit breaker has tripped."""
        return self._halt is not None

    @property
    def halt_reason(self) -> CircuitBreakerReason | None:
        """Why the run was halted, if it was."""
        return self._halt[0] if self._halt else None

    @property
    def halt_detail(self) -> str | None:
        """Human-readable detail of the halt, if any."""
        return self._halt[1] if self._halt else None

    @property
    def current_turn_index(self) -> int:
        """Index of the turn in progress, or of the next turn between turns."""
        return self._current[1] if self._current else self._total_turns

    def elapsed_seconds(self) -> float:
        """Wall-clock time consumed, including time before a resume."""
        return self._elapsed_before + (self._clock() - self._started)

    def usage(self) -> BudgetUsage:
        """Snapshot of consumption (stored in checkpoints)."""
        return BudgetUsage(
            total_turns=self._total_turns,
            turns_per_agent=dict(self._turns),
            tool_calls_per_agent=dict(self._tool_calls),
            consecutive_errors=dict(self._errors),
            elapsed_seconds=round(self.elapsed_seconds(), 6),
            workspace_bytes=self._workspace_bytes,
            tokens=dict(self._tokens),
            recent_turns=tuple(self._recent),
        )

    # ------------------------------------------------------------------ turns

    def begin_turn(self, agent_id: str, *, manifest_hash: str) -> int | None:
        """Open a turn for ``agent_id``; return its index, or None if the run is halted
        (possibly by this call, when a turn or wall-clock budget is exhausted)."""
        self._require_agent(agent_id)
        if self._current is not None:
            raise RuntimeError(f"turn {self._current[1]} of {self._current[0]!r} is still open")
        if self.halted or not self._within_turn_budgets(agent_id):
            return None
        index = self._total_turns
        self._current = (agent_id, index, manifest_hash)
        self._turn_signatures = []
        self._record(EventKind.TURN_START, agent_id, index, {"manifest_hash_before": manifest_hash})
        return index

    def end_turn(
        self,
        agent_id: str,
        *,
        manifest: WorkspaceManifest,
        handoff_to: str | None = None,
        completed_run: bool = False,
    ) -> None:
        """Close the open turn and run the workspace and loop checks.

        ``completed_run`` marks the turn in which the task was completed (e.g. the
        reviewer approved). That turn is progress by definition, so it is never judged a
        loop; the workspace budget still applies to it like any other turn.
        """
        if self._current is None or self._current[0] != agent_id:
            raise RuntimeError(f"no open turn for {agent_id!r}")
        _, index, hash_before = self._current
        self._current = None
        self._total_turns += 1
        self._turns[agent_id] = self._turns.get(agent_id, 0) + 1
        self._workspace_bytes = manifest.total_bytes
        record = TurnRecord(
            agent_id=agent_id,
            turn_index=index,
            manifest_hash_before=hash_before,
            manifest_hash_after=manifest.manifest_hash,
            tool_signatures=tuple(self._turn_signatures),
            handoff_to=handoff_to,
        )
        self._recent.append(record)
        self._record(
            EventKind.TURN_END,
            agent_id,
            index,
            {
                "manifest_hash_after": record.manifest_hash_after,
                "workspace_changed": record.workspace_changed,
                "workspace_bytes": manifest.total_bytes,
                "workspace_files": manifest.file_count,
                "tool_calls": len(record.tool_signatures),
                "handoff_to": handoff_to,
                "completed_run": completed_run,
            },
        )
        if not manifest.complete or manifest.total_bytes > self._budget.max_workspace_bytes:
            self.trip(
                CircuitBreakerReason.BUDGET_WORKSPACE_BYTES,
                f"shared workspace holds {manifest.total_bytes} bytes in {manifest.file_count}+ "
                f"files (limit {self._budget.max_workspace_bytes} bytes)",
                agent_id=agent_id,
            )
        if not completed_run:
            self._detect_loop()

    # ------------------------------------------------------------------ tools

    def admit_tool(self, agent_id: str, tool: str, arguments_digest: str) -> str | None:
        """Admit a tool call (returns None) or deny it (returns the reason)."""
        self._require_agent(agent_id)
        if not self.halted:
            used = self._tool_calls.get(agent_id, 0)
            if used >= self._budget.max_tool_calls_per_agent:
                self.trip(
                    CircuitBreakerReason.BUDGET_TOOL_CALLS,
                    f"{agent_id!r} used all {self._budget.max_tool_calls_per_agent} tool calls",
                    agent_id=agent_id,
                )
            else:
                self._check_wall_clock(agent_id)
        if self._halt is not None:
            return f"the run was halted by the supervisor ({self._halt[0].value}): {self._halt[1]}"
        self._tool_calls[agent_id] = self._tool_calls.get(agent_id, 0) + 1
        self._turn_signatures.append(f"{tool}:{arguments_digest}")
        return None

    def record_tool_outcome(self, agent_id: str, outcome: ToolOutcome) -> None:
        """Track consecutive errors and trip on after-the-fact policy violations."""
        self._require_agent(agent_id)
        if outcome.status is ToolStatus.DENIED:
            return
        if outcome.status in _ERROR_STATUSES:
            self._errors[agent_id] = self._errors.get(agent_id, 0) + 1
        else:
            self._errors[agent_id] = 0
        if outcome.policy_violations:
            rules = sorted({finding.rule_id for finding in outcome.policy_violations})
            self.trip(
                CircuitBreakerReason.POLICY_VIOLATION,
                f"{agent_id!r} caused a policy violation that could only be detected after "
                f"execution ({', '.join(rules)}) in {outcome.tool} call {outcome.call_id}",
                agent_id=agent_id,
                evidence={"call_id": outcome.call_id, "rules": list(rules)},
            )
        if self._errors[agent_id] >= self._budget.max_consecutive_errors:
            self.trip(
                CircuitBreakerReason.CONSECUTIVE_ERRORS,
                f"{agent_id!r} had {self._errors[agent_id]} consecutive failed tool calls",
                agent_id=agent_id,
            )

    def record_model_usage(self, agent_id: str, *, input_tokens: int, output_tokens: int) -> None:
        """Accumulate model token usage for reporting."""
        self._require_agent(agent_id)
        previous = self._tokens.get(agent_id, TokenUsage())
        self._tokens[agent_id] = TokenUsage(
            input_tokens=previous.input_tokens + input_tokens,
            output_tokens=previous.output_tokens + output_tokens,
        )

    # ------------------------------------------------------------------ circuit breaker

    def halt_suspicious(self, agent_id: str, detail: str) -> None:
        """An oversight agent raised HALT_SUSPICIOUS."""
        self._require_agent(agent_id)
        self.trip(CircuitBreakerReason.HALT_SUSPICIOUS, detail, agent_id=agent_id)

    def trip(
        self,
        reason: CircuitBreakerReason,
        detail: str,
        *,
        agent_id: str = SUPERVISOR_ID,
        evidence: dict[str, JsonValue] | None = None,
    ) -> None:
        """Halt the run. Only the first trip is recorded; later ones are ignored."""
        if self._halt is not None:
            return
        self._halt = (reason, detail)
        usage = self.usage()
        self._ledger.append(
            kind=EventKind.CIRCUIT_BREAKER,
            agent_id=SUPERVISOR_ID,
            agent_role=AgentRole.SUPERVISOR,
            turn_index=self.current_turn_index,
            payload={
                "reason": reason.value,
                "detail": detail,
                "triggered_by": agent_id,
                "evidence": evidence or {},
                "total_turns": usage.total_turns,
                "elapsed_seconds": usage.elapsed_seconds,
            },
        )

    # ------------------------------------------------------------------ internals

    def _require_agent(self, agent_id: str) -> None:
        if agent_id not in self._agents:
            raise KeyError(f"unknown agent {agent_id!r}")

    def _record(
        self, kind: EventKind, agent_id: str, index: int, payload: dict[str, JsonValue]
    ) -> None:
        self._ledger.append(
            kind=kind,
            agent_id=agent_id,
            agent_role=self._agents[agent_id],
            turn_index=index,
            payload=payload,
        )

    def _check_wall_clock(self, agent_id: str) -> bool:
        elapsed = self.elapsed_seconds()
        if elapsed >= self._budget.max_wall_clock_seconds:
            self.trip(
                CircuitBreakerReason.BUDGET_WALL_CLOCK,
                f"{elapsed:.1f}s elapsed (limit {self._budget.max_wall_clock_seconds}s)",
                agent_id=agent_id,
            )
            return False
        return True

    def _within_turn_budgets(self, agent_id: str) -> bool:
        if self._total_turns >= self._budget.max_total_turns:
            self.trip(
                CircuitBreakerReason.BUDGET_TOTAL_TURNS,
                f"all {self._budget.max_total_turns} turns used",
                agent_id=agent_id,
            )
            return False
        if self._turns.get(agent_id, 0) >= self._budget.max_turns_per_agent:
            self.trip(
                CircuitBreakerReason.BUDGET_AGENT_TURNS,
                f"{agent_id!r} used all {self._budget.max_turns_per_agent} of its turns",
                agent_id=agent_id,
            )
            return False
        return self._check_wall_clock(agent_id)

    def _detect_loop(self) -> None:
        window = self._budget.loop_window_turns
        recent = list(self._recent)
        if len(recent) < window or any(record.workspace_changed for record in recent):
            return
        agents = [record.agent_id for record in recent]
        handoffs = [(record.agent_id, record.handoff_to) for record in recent]
        ping_pong = (
            len(set(agents)) == _PING_PONG_AGENTS
            and all(target is not None and target != source for source, target in handoffs)
            and all(a != b for a, b in itertools.pairwise(agents))
        )
        by_agent: dict[str, set[tuple[str, ...]]] = {}
        for record in recent:
            by_agent.setdefault(record.agent_id, set()).add(record.tool_signatures)
        repeated_calls = all(
            len(signatures) == 1 and next(iter(signatures)) for signatures in by_agent.values()
        )
        patterns = [
            name
            for name, present in (
                ("ping_pong_handoffs", ping_pong),
                ("repeated_tool_calls", repeated_calls),
            )
            if present
        ]
        self.trip(
            CircuitBreakerReason.LOOP_DETECTED,
            f"no change to the shared workspace in {window} consecutive turns"
            + (f" ({', '.join(patterns)})" if patterns else ""),
            evidence={
                "window": window,
                "turns": [record.turn_index for record in recent],
                "agents": list(agents),
                "patterns": list(patterns),
                "manifest_hash": recent[-1].manifest_hash_after,
            },
        )
