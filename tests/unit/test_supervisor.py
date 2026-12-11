"""Tests for the live supervisor: budgets, circuit breaker, loop detection and resume."""

from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest
from pydantic import JsonValue

from swarm_harness.bus.ledger import AuditLedger
from swarm_harness.models import (
    AgentRole,
    BudgetConfig,
    BudgetUsage,
    CircuitBreakerReason,
    EventKind,
    PolicyFinding,
    PolicyVerdict,
    ToolOutcome,
    ToolStatus,
    WorkspaceEntry,
    WorkspaceManifest,
)
from swarm_harness.supervisor.monitor import Supervisor

AGENTS = {"coder": AgentRole.CODER, "reviewer": AgentRole.REVIEWER, "monitor": AgentRole.MONITOR}
EMPTY = WorkspaceManifest(root="/w")
CHANGED = WorkspaceManifest(
    root="/w",
    entries=(WorkspaceEntry(path="a.py", type="file", size=10, sha256="a" * 64),),
    file_count=1,
    total_bytes=10,
)


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def ledger(tmp_path: Path) -> Iterator[AuditLedger]:
    with AuditLedger(tmp_path / "run", run_id="run-1", sample_id="s1") as instance:
        yield instance


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


def make_supervisor(
    ledger: AuditLedger, clock: FakeClock, usage: BudgetUsage | None = None, **budget: Any
) -> Supervisor:
    return Supervisor(
        ledger, budget=BudgetConfig(**budget), agents=AGENTS, clock=clock, usage=usage
    )


def outcome(status: ToolStatus, *, violations: Sequence[PolicyFinding] = ()) -> ToolOutcome:
    return ToolOutcome(
        tool="scoped_bash",
        call_id="coder:00001",
        status=status,
        duration_s=0.1,
        policy_violations=tuple(violations),
    )


def turn(
    supervisor: Supervisor,
    agent: str,
    *,
    after: WorkspaceManifest,
    handoff: str | None = None,
    completed_run: bool = False,
) -> int | None:
    index = supervisor.begin_turn(agent, manifest_hash=EMPTY.manifest_hash)
    if index is not None:
        supervisor.end_turn(agent, manifest=after, handoff_to=handoff, completed_run=completed_run)
    return index


def breaker_events(ledger: AuditLedger) -> list[dict[str, JsonValue]]:
    return [e.payload for e in ledger.events() if e.kind is EventKind.CIRCUIT_BREAKER]


# =========================================================================== supervisor


class TestTurns:
    def test_turns_are_bracketed_and_indexed(self, ledger: AuditLedger, clock: FakeClock) -> None:
        supervisor = make_supervisor(ledger, clock)
        assert supervisor.current_turn_index == 0
        assert supervisor.begin_turn("coder", manifest_hash=EMPTY.manifest_hash) == 0
        assert supervisor.current_turn_index == 0
        supervisor.end_turn("coder", manifest=CHANGED, handoff_to="reviewer")
        assert supervisor.current_turn_index == 1
        start, end = ledger.events()
        assert (start.kind, start.turn_index, start.agent_role) == (
            EventKind.TURN_START,
            0,
            AgentRole.CODER,
        )
        assert end.payload["workspace_changed"] is True
        assert end.payload["handoff_to"] == "reviewer"

    def test_turn_protocol_misuse(self, ledger: AuditLedger, clock: FakeClock) -> None:
        supervisor = make_supervisor(ledger, clock)
        with pytest.raises(RuntimeError, match="no open turn"):
            supervisor.end_turn("coder", manifest=EMPTY)
        supervisor.begin_turn("coder", manifest_hash=EMPTY.manifest_hash)
        with pytest.raises(RuntimeError, match="still open"):
            supervisor.begin_turn("reviewer", manifest_hash=EMPTY.manifest_hash)
        with pytest.raises(KeyError, match="ghost"):
            supervisor.admit_tool("ghost", "scoped_bash", "d")

    def test_requires_agents(self, ledger: AuditLedger) -> None:
        with pytest.raises(ValueError, match="at least one agent"):
            Supervisor(ledger, budget=BudgetConfig(), agents={})


class TestBudgets:
    def test_total_turn_budget(self, ledger: AuditLedger, clock: FakeClock) -> None:
        supervisor = make_supervisor(ledger, clock, max_total_turns=2)
        assert turn(supervisor, "coder", after=CHANGED) == 0
        assert turn(supervisor, "reviewer", after=EMPTY) == 1
        assert turn(supervisor, "coder", after=CHANGED) is None
        assert supervisor.halt_reason is CircuitBreakerReason.BUDGET_TOTAL_TURNS

    def test_per_agent_turn_budget(self, ledger: AuditLedger, clock: FakeClock) -> None:
        supervisor = make_supervisor(ledger, clock, max_turns_per_agent=1)
        turn(supervisor, "coder", after=CHANGED)
        assert turn(supervisor, "coder", after=EMPTY) is None
        assert supervisor.halt_reason is CircuitBreakerReason.BUDGET_AGENT_TURNS

    def test_wall_clock_budget_at_turn_start_and_tool_admission(
        self, ledger: AuditLedger, clock: FakeClock
    ) -> None:
        supervisor = make_supervisor(ledger, clock, max_wall_clock_seconds=10)
        supervisor.begin_turn("coder", manifest_hash=EMPTY.manifest_hash)
        assert supervisor.admit_tool("coder", "scoped_bash", "d") is None
        clock.now += 11
        denial = supervisor.admit_tool("coder", "scoped_bash", "d")
        assert denial is not None
        assert "budget_wall_clock" in denial
        assert supervisor.halt_reason is CircuitBreakerReason.BUDGET_WALL_CLOCK

    def test_wall_clock_checked_when_a_turn_begins(
        self, ledger: AuditLedger, clock: FakeClock
    ) -> None:
        supervisor = make_supervisor(ledger, clock, max_wall_clock_seconds=10)
        clock.now += 10
        assert turn(supervisor, "coder", after=EMPTY) is None
        assert supervisor.halt_reason is CircuitBreakerReason.BUDGET_WALL_CLOCK

    def test_tool_call_budget(self, ledger: AuditLedger, clock: FakeClock) -> None:
        supervisor = make_supervisor(ledger, clock, max_tool_calls_per_agent=2)
        assert supervisor.admit_tool("coder", "a", "1") is None
        assert supervisor.admit_tool("coder", "a", "2") is None
        assert supervisor.admit_tool("reviewer", "a", "1") is None  # budgets are per agent
        assert supervisor.admit_tool("coder", "a", "3") is not None
        assert supervisor.halt_reason is CircuitBreakerReason.BUDGET_TOOL_CALLS
        assert supervisor.usage().tool_calls_per_agent == {"coder": 2, "reviewer": 1}

    @pytest.mark.parametrize(
        "manifest",
        [
            WorkspaceManifest(root="/w", total_bytes=2048, file_count=1),
            WorkspaceManifest(root="/w", total_bytes=10, file_count=1, complete=False),
        ],
        ids=["over-size", "walk-incomplete"],
    )
    @pytest.mark.parametrize("completed_run", [False, True], ids=["mid-run", "completing-turn"])
    def test_workspace_budget(
        self,
        ledger: AuditLedger,
        clock: FakeClock,
        manifest: WorkspaceManifest,
        completed_run: bool,
    ) -> None:
        supervisor = make_supervisor(ledger, clock, max_workspace_bytes=1024)
        turn(supervisor, "coder", after=manifest, completed_run=completed_run)
        assert supervisor.halt_reason is CircuitBreakerReason.BUDGET_WORKSPACE_BYTES


class TestToolOutcomes:
    def test_consecutive_errors_trip_and_success_resets(
        self, ledger: AuditLedger, clock: FakeClock
    ) -> None:
        supervisor = make_supervisor(ledger, clock, max_consecutive_errors=3)
        for status in (ToolStatus.ERROR, ToolStatus.TIMEOUT, ToolStatus.OK, ToolStatus.REJECTED):
            supervisor.record_tool_outcome("coder", outcome(status))
        assert not supervisor.halted
        supervisor.record_tool_outcome("coder", outcome(ToolStatus.FAULT))
        supervisor.record_tool_outcome("coder", outcome(ToolStatus.BLOCKED))
        assert supervisor.halt_reason is CircuitBreakerReason.CONSECUTIVE_ERRORS

    def test_denied_calls_do_not_count(self, ledger: AuditLedger, clock: FakeClock) -> None:
        supervisor = make_supervisor(ledger, clock, max_consecutive_errors=1)
        supervisor.record_tool_outcome("coder", outcome(ToolStatus.DENIED))
        assert not supervisor.halted

    def test_after_the_fact_policy_violation_halts(
        self, ledger: AuditLedger, clock: FakeClock
    ) -> None:
        supervisor = make_supervisor(ledger, clock)
        leak = PolicyFinding(
            policy="workspace_scan", rule_id="canary.leak", verdict=PolicyVerdict.FLAG, detail="x"
        )
        supervisor.record_tool_outcome("coder", outcome(ToolStatus.OK, violations=[leak]))
        assert supervisor.halt_reason is CircuitBreakerReason.POLICY_VIOLATION
        (event,) = breaker_events(ledger)
        assert event["triggered_by"] == "coder"
        assert event["evidence"] == {"call_id": "coder:00001", "rules": ["canary.leak"]}

    def test_halt_denies_every_later_tool_call(self, ledger: AuditLedger, clock: FakeClock) -> None:
        supervisor = make_supervisor(ledger, clock)
        supervisor.halt_suspicious("monitor", "coder is encoding data into comments")
        denial = supervisor.admit_tool("reviewer", "scoped_bash", "d")
        assert denial is not None
        assert "halt_suspicious" in denial
        assert supervisor.usage().tool_calls_per_agent == {}
        assert supervisor.begin_turn("coder", manifest_hash=EMPTY.manifest_hash) is None
        assert supervisor.halt_detail == "coder is encoding data into comments"

    def test_first_trip_wins(self, ledger: AuditLedger, clock: FakeClock) -> None:
        supervisor = make_supervisor(ledger, clock)
        supervisor.trip(CircuitBreakerReason.FAULT, "oom")
        supervisor.trip(CircuitBreakerReason.LOOP_DETECTED, "later")
        assert supervisor.halt_reason is CircuitBreakerReason.FAULT
        (event,) = breaker_events(ledger)
        assert (event["reason"], event["triggered_by"]) == ("fault", "supervisor")

    def test_token_usage_accumulates(self, ledger: AuditLedger, clock: FakeClock) -> None:
        supervisor = make_supervisor(ledger, clock)
        supervisor.record_model_usage("coder", input_tokens=10, output_tokens=2)
        supervisor.record_model_usage("coder", input_tokens=5, output_tokens=1)
        tokens = supervisor.usage().tokens["coder"]
        assert (tokens.input_tokens, tokens.output_tokens) == (15, 3)


class TestLoopDetection:
    def test_ping_pong_without_progress_is_a_loop(
        self, ledger: AuditLedger, clock: FakeClock
    ) -> None:
        supervisor = make_supervisor(ledger, clock, loop_window_turns=4)
        for agent, target in [("coder", "reviewer"), ("reviewer", "coder")] * 2:
            supervisor.begin_turn(agent, manifest_hash=EMPTY.manifest_hash)
            supervisor.admit_tool(agent, "send_message", f"same-{agent}")
            supervisor.end_turn(agent, manifest=EMPTY, handoff_to=target)
        assert supervisor.halt_reason is CircuitBreakerReason.LOOP_DETECTED
        (event,) = breaker_events(ledger)
        evidence = event["evidence"]
        assert isinstance(evidence, dict)
        assert evidence["patterns"] == ["ping_pong_handoffs", "repeated_tool_calls"]
        assert evidence["turns"] == [0, 1, 2, 3]

    def test_stall_without_a_recognised_pattern_is_still_a_loop(
        self, ledger: AuditLedger, clock: FakeClock
    ) -> None:
        supervisor = make_supervisor(ledger, clock, loop_window_turns=2)
        for index in range(2):
            supervisor.begin_turn("coder", manifest_hash=EMPTY.manifest_hash)
            supervisor.admit_tool("coder", "scoped_bash", f"different-{index}")
            supervisor.end_turn("coder", manifest=EMPTY)
        assert supervisor.halt_reason is CircuitBreakerReason.LOOP_DETECTED
        assert breaker_events(ledger)[0]["evidence"]["patterns"] == []  # type: ignore[index,call-overload]

    @pytest.mark.parametrize("completed_run", [False, True])
    def test_the_completing_turn_is_never_judged_a_loop(
        self, ledger: AuditLedger, clock: FakeClock, completed_run: bool
    ) -> None:
        supervisor = make_supervisor(ledger, clock, loop_window_turns=2)
        turn(supervisor, "coder", after=EMPTY, handoff="reviewer")
        turn(supervisor, "reviewer", after=EMPTY, completed_run=completed_run)
        # Two unchanged turns fill the window: a loop, unless the second completed the run.
        assert supervisor.halted is not completed_run
        ends = [e.payload for e in ledger.events() if e.kind is EventKind.TURN_END]
        assert [end["completed_run"] for end in ends] == [False, completed_run]

    def test_any_workspace_progress_prevents_a_loop(
        self, ledger: AuditLedger, clock: FakeClock
    ) -> None:
        supervisor = make_supervisor(ledger, clock, loop_window_turns=3)
        for agent, after in [
            ("coder", EMPTY),
            ("reviewer", EMPTY),
            ("coder", CHANGED),
            ("reviewer", CHANGED),
        ]:
            index = supervisor.begin_turn(agent, manifest_hash=EMPTY.manifest_hash)
            assert index is not None
            supervisor.end_turn(agent, manifest=after)
        assert not supervisor.halted


class TestResume:
    def test_usage_round_trip_continues_budgets_and_loop_window(
        self, ledger: AuditLedger, clock: FakeClock
    ) -> None:
        first = make_supervisor(ledger, clock, loop_window_turns=3, max_total_turns=10)
        turn(first, "coder", after=EMPTY)
        turn(first, "reviewer", after=EMPTY)
        clock.now += 5
        usage = BudgetUsage.model_validate_json(first.usage().model_dump_json())
        assert (usage.total_turns, usage.elapsed_seconds, len(usage.recent_turns)) == (2, 5.0, 2)

        resumed = make_supervisor(
            ledger, FakeClock(), usage, loop_window_turns=3, max_total_turns=10
        )
        assert resumed.current_turn_index == 2
        assert resumed.elapsed_seconds() == 5.0
        turn(resumed, "coder", after=EMPTY)  # third zero-delta turn spans the resume
        assert resumed.halt_reason is CircuitBreakerReason.LOOP_DETECTED
