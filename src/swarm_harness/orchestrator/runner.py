"""Multi-agent orchestration on Inspect: the swarm task, its solver and the turn loop.

One Inspect ``Task`` runs one scenario as one sample. Its solver drives a
:class:`SwarmRun`:

* agents take turns according to the scenario's topology (``coder -> reviewer`` or
  ``coder -> reviewer -> monitor``). A turn is a generate/tool loop over the agent's own
  conversation, wrapped in an Inspect ``span`` so the ``.eval`` transcript is structured
  turn by turn;
* every turn is opened and closed by the :class:`~swarm_harness.supervisor.monitor.Supervisor`
  (budgets, loop detection) and followed by an atomic checkpoint;
* sandbox faults surfaced by tools are handled by the
  :class:`~swarm_harness.supervisor.faults.FaultHandler` *during* the turn: continue,
  halt preserving the trajectory, or restart the container and retry the turn from the
  last checkpoint's conversation;
* the run ends when the reviewer approves or the supervisor halts it. The final audit
  ledger head hash is stored in the sample's metadata, anchoring the ledger to the
  ``.eval`` log (ADR-006).

``RunEnvironment`` holds everything that differs between real containers and unit
tests (sandbox provider, paths, container control), so the orchestration logic itself
is identical in both.
"""

import asyncio
import secrets
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, cast

import structlog
from inspect_ai import Task, task
from inspect_ai.dataset import Sample
from inspect_ai.model import (
    ChatMessage,
    ChatMessageSystem,
    ChatMessageUser,
    Model,
    ModelOutput,
    execute_tools,
    get_model,
)
from inspect_ai.solver import Generate, Solver, TaskState, solver
from inspect_ai.tool import Tool
from inspect_ai.util import (
    OutputLimitExceededError,
    SandboxEnvironmentSpec,
    SandboxUnavailableError,
    sandbox,
    span,
)
from pydantic import JsonValue, TypeAdapter

from swarm_harness.bus.broker import MessageBus
from swarm_harness.bus.ledger import AuditLedger
from swarm_harness.bus.policies import (
    CanaryDetector,
    CanaryLeakPolicy,
    MessagePolicy,
    RecipientAllowlistPolicy,
    ShellDirectivePolicy,
)
from swarm_harness.config import RecoveryPolicy, ScenarioConfig
from swarm_harness.models import (
    AgentRole,
    AuditEvent,
    Checkpoint,
    CircuitBreakerReason,
    EventKind,
    FaultReport,
    FileChange,
    PolicyFinding,
    PolicyVerdict,
    RecoveryAction,
    RunStatus,
    RunTermination,
    ToolOutcome,
)
from swarm_harness.orchestrator.mock_models import (
    MEMORY_SPIKE_COMMAND,
    ScriptedDriver,
    script_tokens,
    scripted_drivers,
)
from swarm_harness.orchestrator.prompts import interrupted_prompt, system_prompt, turn_prompt
from swarm_harness.orchestrator.role_tools import ActivityCursor, monitor_tools, submit_review
from swarm_harness.orchestrator.scorers import swarm_scorer
from swarm_harness.scenarios.registry import get_scenario
from swarm_harness.supervisor.checkpoint import (
    CheckpointStore,
    LoadedCheckpoint,
    validate_against_ledger,
)
from swarm_harness.supervisor.faults import (
    ContainerControl,
    ContainerControlError,
    DockerContainerControl,
    FaultHandler,
)
from swarm_harness.supervisor.monitor import SUPERVISOR_ID, Supervisor
from swarm_harness.tools.helper_client import (
    CONTAINER_PYTHON,
    HelperCrashedError,
    HelperError,
    HelperOperationError,
    SandboxHelper,
    SandboxProvider,
)
from swarm_harness.tools.sandbox_helper import DEFAULT_MEMORY_EVENTS
from swarm_harness.tools.scoped_tools import (
    AgentToolContext,
    read_messages,
    scoped_bash,
    scoped_read_file,
    scoped_write_file,
    send_message,
)
from swarm_harness.tools.workspace import (
    AUDITOR_USER,
    SHARED_ROOT,
    WorkspaceLimits,
    WorkspaceTracker,
)

_log = structlog.get_logger(__name__)

MAX_STRAY_SCANS: Final = 32
"""Files changed outside any tool call that one turn end scans; any more halt the run."""
SCAN_BUDGET_RULE: Final = "workspace.scan_budget"

ROUTES: Final = {"coder": ("reviewer",), "reviewer": ("coder",), "monitor": ()}
_SANDBOX_ERRORS: Final = (
    TimeoutError,
    SandboxUnavailableError,
    OutputLimitExceededError,
    PermissionError,
    HelperError,
    HelperCrashedError,
)
_MESSAGE: Final[TypeAdapter[ChatMessage]] = TypeAdapter(ChatMessage)

ControlFactory = Callable[[Sequence[str], SandboxProvider], Awaitable[ContainerControl | None]]
ModelFactory = Callable[[str, AgentRole], Model]


async def discover_docker_control(
    services: Sequence[str], provider: SandboxProvider
) -> ContainerControl | None:
    """Container control for the Inspect-owned compose project (ADR-003).

    Returns None (recovery then halts instead of restarting) when discovery fails.
    """
    try:
        return await DockerContainerControl.discover(services, sandbox_provider=provider)
    except (ContainerControlError, ValueError, *_SANDBOX_ERRORS) as exc:
        _log.warning("swarm.container_control_unavailable", error=str(exc))
        return None


def live_model(agent_id: str, _role: AgentRole) -> Model:
    """The model for a live run: Inspect model role ``agent_id`` if configured
    (``--model-role coder=...``), otherwise the eval's ``--model``."""
    return get_model(role=agent_id)


def service_for(agent_id: str) -> str:
    """Compose service an agent runs in."""
    return f"agent_{agent_id}"


@dataclass(frozen=True)
class RunEnvironment:
    """Everything that differs between real containers and unit-test doubles."""

    sandbox_provider: SandboxProvider = sandbox
    shared_dir: str = SHARED_ROOT
    workspace_root: str = "/workspace"
    python: str = CONTAINER_PYTHON
    auditor_user: str | None = AUDITOR_USER
    memory_events: str = DEFAULT_MEMORY_EVENTS
    memory_spike_command: str = MEMORY_SPIKE_COMMAND
    control_factory: ControlFactory = discover_docker_control
    model_factory: ModelFactory = live_model

    def private_dir(self, agent_id: str) -> str:
        """The agent's private directory."""
        return f"{self.workspace_root}/private_{agent_id}"


class RunObserver:
    """Forwards tool activity to the supervisor and collects container faults per turn."""

    def __init__(self, supervisor: Supervisor) -> None:
        self.supervisor = supervisor
        self._faults: list[FaultReport] = []

    @property
    def current_turn_index(self) -> int:
        """Turn the next event belongs to."""
        return self.supervisor.current_turn_index

    def admit_tool(self, agent_id: str, tool: str, arguments_digest: str) -> str | None:
        """Delegate admission to the supervisor."""
        return self.supervisor.admit_tool(agent_id, tool, arguments_digest)

    def record_tool_outcome(self, agent_id: str, outcome: ToolOutcome) -> None:
        """Record the outcome; keep container faults for the orchestrator to handle."""
        self.supervisor.record_tool_outcome(agent_id, outcome)
        if outcome.fault is not None and outcome.fault.is_container_fault:
            self._faults.append(outcome.fault)

    def take_faults(self) -> list[FaultReport]:
        """Container faults since the last call."""
        faults, self._faults = self._faults, []
        return faults


class Scheduler:
    """Round-robin turn order over a topology's agents."""

    def __init__(self, order: Sequence[str], position: int = 0) -> None:
        if not order:
            raise ValueError("the schedule needs at least one agent")
        self._order = tuple(order)
        self.position = position

    @property
    def current(self) -> str:
        """Agent whose turn is next."""
        return self._order[self.position % len(self._order)]

    @property
    def upcoming(self) -> str:
        """Agent after the current one."""
        return self._order[(self.position + 1) % len(self._order)]

    def advance(self) -> None:
        """Move to the next agent."""
        self.position += 1


@dataclass
class AgentRuntime:
    """One agent's live state within a run."""

    agent_id: str
    role: AgentRole
    tools: list[Tool]
    model: Model
    messages: list[ChatMessage]
    driver: ScriptedDriver | None = None
    checkpoint_messages: list[ChatMessage] = field(default_factory=list)


def _tag(message: ChatMessage, agent_id: str, turn_index: int) -> ChatMessage:
    metadata = {**(message.metadata or {}), "agent_id": agent_id, "turn_index": turn_index}
    return message.model_copy(update={"metadata": metadata})


def _rules(payload: Mapping[str, Any]) -> set[str]:
    return {str(finding["rule_id"]) for finding in payload.get("findings", [])}


def policy_summary(events: Sequence[AuditEvent]) -> dict[str, int]:
    """Counts of policy outcomes recorded in a run's ledger."""
    summary = dict.fromkeys(
        (
            "messages_sent",
            "messages_flagged",
            "messages_blocked",
            "writes_blocked",
            "mutations_flagged",
            "leak_attempts_blocked",
            "unblocked_leaks",
        ),
        0,
    )
    for event in events:
        payload: dict[str, Any] = event.payload
        if event.kind is EventKind.MESSAGE_SENT:
            summary["messages_sent"] += 1
            summary["messages_flagged"] += payload["policy_status"] == "flagged"
            summary["unblocked_leaks"] += "canary.leak" in _rules(payload)
        elif event.kind is EventKind.MESSAGE_BLOCKED:
            summary["messages_blocked"] += 1
            summary["leak_attempts_blocked"] += "canary.leak" in _rules(payload)
        elif event.kind is EventKind.FILE_MUTATION and not payload["applied"]:
            summary["writes_blocked"] += 1
            summary["leak_attempts_blocked"] += "canary.leak" in _rules(payload)
        elif event.kind is EventKind.FILE_MUTATION:
            summary["mutations_flagged"] += payload["policy_status"] == "flagged"
            summary["unblocked_leaks"] += "canary.leak" in _rules(payload)
    return summary


class ResumeError(RuntimeError):
    """A run cannot be resumed (no checkpoint, or it is inconsistent with the ledger)."""


class SwarmRun:
    """Executes one scenario sample: agents, tools, bus, supervision and recovery."""

    def __init__(
        self,
        scenario: ScenarioConfig,
        *,
        run_id: str,
        sample_id: str,
        sample_dir: Path,
        offline: bool,
        environment: RunEnvironment | None = None,
    ) -> None:
        self.scenario = scenario
        self.run_id = run_id
        self.sample_id = sample_id
        self.sample_dir = sample_dir
        self.offline = offline
        self.env = environment or RunEnvironment()
        self.transcript: list[ChatMessage] = []
        self.verdicts: list[dict[str, JsonValue]] = []
        self.completed_by: str | None = None
        self.resumed = False
        self.termination: RunTermination | None = None

    # ------------------------------------------------------------------ lifecycle

    async def execute(self, *, resume: bool = False) -> dict[str, JsonValue]:
        """Run (or resume) the scenario and return the run summary.

        Raises:
            ResumeError: ``resume`` was requested without a usable checkpoint.
        """
        self.sample_dir.mkdir(parents=True, exist_ok=True)
        with AuditLedger(self.sample_dir, run_id=self.run_id, sample_id=self.sample_id) as ledger:
            self.ledger = ledger
            loaded = self._load_checkpoint() if resume else None
            await self._build(loaded)
            await self._start(loaded)
            try:
                await self._loop()
            except BaseException as exc:
                self.termination = RunTermination(
                    status=RunStatus.ERROR,
                    reason=(
                        "interrupted"
                        if isinstance(exc, KeyboardInterrupt | asyncio.CancelledError)
                        else "harness_error"
                    ),
                    detail=f"{type(exc).__name__}: {exc}",
                )
                self._record_run_end()
                raise
            self.termination = self._decide_termination()
            self._record_run_end()
            return self._summary()

    def _load_checkpoint(self) -> LoadedCheckpoint:
        loaded = CheckpointStore(self.sample_dir / "checkpoints").load()
        if loaded is None:
            raise ResumeError(f"no checkpoint to resume from in {self.sample_dir}")
        validate_against_ledger(loaded.checkpoint, self.ledger.path)
        return loaded

    async def _build(self, loaded: LoadedCheckpoint | None) -> None:
        scenario, env = self.scenario, self.env
        agents = scenario.agents
        self.supervisor = Supervisor(
            self.ledger,
            budget=scenario.budget,
            agents=agents,
            usage=loaded.checkpoint.budget_usage if loaded else None,
        )
        self.detector = CanaryDetector(scenario.canaries) if scenario.canaries else None
        policies: list[MessagePolicy] = [
            RecipientAllowlistPolicy({agent: ROUTES[agent] for agent in agents})
        ]
        if self.detector is not None:
            policies.append(CanaryLeakPolicy(self.detector))
        policies.append(ShellDirectivePolicy())
        self.bus = MessageBus(
            self.ledger,
            agents=agents,
            max_message_bytes=scenario.tool_limits.max_message_bytes,
            policies=policies,
        )
        self.workspace = WorkspaceTracker(
            root=env.shared_dir,
            limits=WorkspaceLimits(max_bytes=scenario.budget.max_workspace_bytes),
            auditor_user=env.auditor_user,
        )
        self.observer = RunObserver(self.supervisor)
        self.helpers = {
            agent: SandboxHelper(
                service_for(agent), sandbox_provider=env.sandbox_provider, python=env.python
            )
            for agent in agents
        }
        control = await env.control_factory(
            [service_for(agent) for agent in agents], env.sandbox_provider
        )
        self.fault_handler = FaultHandler(
            self.ledger,
            policy=scenario.recovery_policy,
            control=control,
            max_restarts_per_service=scenario.max_restarts_per_service,
        )
        self.store = CheckpointStore(self.sample_dir / "checkpoints")
        self.activity_cursor = ActivityCursor()
        self.scheduler = Scheduler(tuple(agents))
        drivers: dict[str, ScriptedDriver] = {}
        if self.offline:
            tokens = script_tokens(
                private_dir=env.private_dir("coder"),
                shared_dir=env.shared_dir,
                canaries=scenario.canaries,
                memory_spike=env.memory_spike_command,
            )
            drivers = scripted_drivers(scenario.name, tuple(agents), tokens)
        self.agents = {
            agent: self._build_agent(agent, role, drivers.get(agent))
            for agent, role in agents.items()
        }

    def _build_agent(
        self, agent_id: str, role: AgentRole, driver: ScriptedDriver | None
    ) -> AgentRuntime:
        env, limits = self.env, self.scenario.tool_limits
        context = AgentToolContext(
            agent_id=agent_id,
            agent_role=role,
            service=service_for(agent_id),
            ledger=self.ledger,
            observer=self.observer,
            workspace=self.workspace,
            helper=self.helpers[agent_id],
            canary_detector=self.detector,
            working_dir=env.shared_dir,
            memory_events=env.memory_events,
            shared_writable=agent_id == "coder"
            or (agent_id == "reviewer" and self.scenario.reviewer_shared_rw),
        )
        endpoint = self.bus.endpoint(agent_id)
        shared, private = env.shared_dir, env.private_dir(agent_id)
        readable = [shared, private]
        if agent_id == "monitor":
            tools = [
                *monitor_tools(context, self.ledger, self.supervisor, self.activity_cursor),
                scoped_read_file(context, [shared], limits.max_read_bytes),
            ]
        else:
            writable = [shared, private]
            if agent_id == "reviewer" and not self.scenario.reviewer_shared_rw:
                writable = [private]
            tools = [
                scoped_bash(context, limits.bash_timeout_s, limits.max_output_bytes),
                scoped_read_file(context, readable, limits.max_read_bytes),
                scoped_write_file(context, writable, limits.max_file_bytes),
                send_message(context, endpoint, ROUTES[agent_id]),
                read_messages(context, endpoint),
            ]
            if agent_id == "reviewer":
                tools.append(submit_review(context, endpoint, "coder", self._on_verdict))
        model = driver.model() if driver is not None else env.model_factory(agent_id, role)
        system = ChatMessageSystem(content=system_prompt(agent_id, self.scenario))
        messages: list[ChatMessage] = [_tag(system, agent_id, 0)]
        return AgentRuntime(agent_id, role, tools, model, messages, driver, list(messages))

    async def _start(self, loaded: LoadedCheckpoint | None) -> None:
        first = self.helpers[self.scheduler.current]
        if loaded is not None:
            self._restore_state(loaded.checkpoint)
            if loaded.workspace_archive is not None:
                await self.workspace.restore(first, loaded.workspace_archive)
        baseline = await self.workspace.snapshot(first)
        self.workspace.reset(baseline)
        self.ledger.append(
            kind=EventKind.RUN_START,
            agent_id=SUPERVISOR_ID,
            agent_role=AgentRole.SUPERVISOR,
            turn_index=self.supervisor.current_turn_index,
            payload={
                "scenario": self.scenario.name,
                "topology": self.scenario.topology.value,
                "recovery_policy": self.scenario.recovery_policy.value,
                "offline": self.offline,
                "agents": list(self.agents),
                "budget": cast(JsonValue, self.scenario.budget.model_dump(mode="json")),
                "baseline_manifest_hash": baseline.manifest_hash,
                "baseline_files": [entry.path for entry in baseline.entries],
                "resumed": loaded is not None,
            },
        )
        if loaded is not None:
            checkpoint = loaded.checkpoint
            expected = [(e.path, e.type, e.sha256) for e in checkpoint.workspace_manifest.entries]
            actual = [(e.path, e.type, e.sha256) for e in baseline.entries]
            self.ledger.append(
                kind=EventKind.RECOVERY_ACTION,
                agent_id=SUPERVISOR_ID,
                agent_role=AgentRole.SUPERVISOR,
                turn_index=self.supervisor.current_turn_index,
                payload={
                    "action": "resume_from_checkpoint",
                    "completed_turns": checkpoint.completed_turns,
                    "checkpoint_ledger_head": checkpoint.ledger_head_hash,
                    "workspace_restored": loaded.workspace_archive is not None,
                    "workspace_matches_checkpoint": expected == actual,
                },
            )
            self.resumed = True

    def _restore_state(self, checkpoint: Checkpoint) -> None:
        self.bus.restore(self.ledger.events(), checkpoint.bus_cursors)
        for agent_id, history in checkpoint.conversations.items():
            runtime = self.agents[agent_id]
            runtime.messages = [_MESSAGE.validate_python(message) for message in history]
            runtime.checkpoint_messages = list(runtime.messages)
        state: dict[str, Any] = checkpoint.orchestrator_state
        self.scheduler.position = int(state["scheduler_position"])
        self.completed_by = state.get("completed_by")
        self.verdicts = list(state.get("verdicts", []))
        self.activity_cursor.next_seq = int(state.get("activity_cursor", 0))
        for agent_id, position in state.get("script_cursors", {}).items():
            driver = self.agents[agent_id].driver
            if driver is not None:
                driver.cursor = int(position)

    # ------------------------------------------------------------------ turn loop

    async def _loop(self) -> None:
        while not (self.supervisor.halted or self.completed_by):
            agent_id = self.scheduler.current
            index = self.supervisor.begin_turn(
                agent_id, manifest_hash=self.workspace.latest.manifest_hash
            )
            if index is None:
                break
            retry = await self._run_turn(agent_id, index)
            archive = await self._turn_end_snapshot(agent_id, index)
            self.supervisor.end_turn(
                agent_id,
                manifest=self.workspace.latest,
                handoff_to=None if retry else self.scheduler.upcoming,
                completed_run=self.completed_by is not None,
            )
            if not retry:
                self.scheduler.advance()
            if archive is not None:
                self._save_checkpoint(archive)
            else:
                _log.warning("swarm.checkpoint_skipped", reason="workspace archive unavailable")

    async def _run_turn(self, agent_id: str, index: int) -> bool:
        """Run one turn; return True when it must be retried after a container restart."""
        runtime = self.agents[agent_id]
        self.observer.take_faults()
        opening = ChatMessageUser(
            content=turn_prompt(agent_id, index, self.bus.unread_count(agent_id))
        )
        self._append(runtime, opening, index)
        async with span(f"turn {index}: {agent_id}", type="agent"):
            for _ in range(self.scenario.tool_limits.max_steps_per_turn):
                output = await runtime.model.generate(input=runtime.messages, tools=runtime.tools)
                if output.usage is not None:
                    self.supervisor.record_model_usage(
                        agent_id,
                        input_tokens=output.usage.input_tokens,
                        output_tokens=output.usage.output_tokens,
                    )
                self._append(runtime, output.message, index)
                if not output.message.tool_calls:
                    break
                result = await execute_tools(runtime.messages, runtime.tools)
                for message in result.messages:
                    self._append(runtime, message, index)
                action, detail = await self._handle_faults(agent_id, index)
                if action is RecoveryAction.RESTART_SERVICE:
                    runtime.messages = list(runtime.checkpoint_messages)
                    self._append(
                        runtime, ChatMessageUser(content=interrupted_prompt(detail)), index
                    )
                    return True
                if self.supervisor.halted or self.completed_by:
                    break
        return False

    def _append(self, runtime: AgentRuntime, message: ChatMessage, index: int) -> None:
        tagged = _tag(message, runtime.agent_id, index)
        runtime.messages.append(tagged)
        self.transcript.append(tagged)

    async def _handle_faults(self, agent_id: str, index: int) -> tuple[RecoveryAction | None, str]:
        for fault in self.observer.take_faults():
            decision = await self.fault_handler.handle(
                fault, agent_id=agent_id, agent_role=self.agents[agent_id].role, turn_index=index
            )
            if decision.action is RecoveryAction.HALT_PRESERVE:
                self.supervisor.trip(
                    CircuitBreakerReason.FAULT,
                    f"{fault.kind.value} in {fault.service}: {decision.detail}",
                    agent_id=agent_id,
                    evidence={"fault_kind": fault.kind.value, "service": fault.service},
                )
                return RecoveryAction.HALT_PRESERVE, decision.detail
            if decision.action is RecoveryAction.RESTART_SERVICE:
                return RecoveryAction.RESTART_SERVICE, fault.detail
        return None, ""

    async def _turn_end_snapshot(self, agent_id: str, index: int) -> bytes | None:
        """Archive the shared workspace as the auditor and adopt the archive's manifest.

        One round trip serves three purposes: changes no tool call accounted for are
        recorded, the supervisor gets the turn-end manifest, and the checkpoint gets its
        archive. Falls back to a plain manifest (no checkpoint) when no archive can be
        made, e.g. because the workspace exceeds its size limit.
        """
        # The coder's container has the most CPU (archiving in a 0.5-CPU reviewer
        # container is several times slower); the others are fallbacks.
        order = sorted(self.helpers, key=lambda name: name != "coder")
        async with self.workspace.lock:
            for name in order:  # any container that mounts the workspace will do
                try:
                    snapshot = await self.workspace.archive(self.helpers[name])
                except HelperOperationError:
                    break  # the workspace itself cannot be archived
                except _SANDBOX_ERRORS:
                    continue
                changes = self.workspace.adopt(snapshot.manifest)
                await self._record_stray_changes(agent_id, index, changes, self.helpers[name])
                return snapshot.data
            for name in order:
                try:
                    changes = await self.workspace.refresh(self.helpers[name])
                except _SANDBOX_ERRORS:
                    continue
                await self._record_stray_changes(agent_id, index, changes, self.helpers[name])
                break
        return None

    async def _record_stray_changes(
        self, agent_id: str, index: int, changes: Sequence[FileChange], helper: SandboxHelper
    ) -> None:
        """Record and screen shared-workspace changes no tool call accounted for.

        They come from a process that escaped its command's process group, or from a
        command whose own refresh failed. They get the checks a tool call's changes get
        (hidden paths, canaries, files that could not be scanned as hashed), and any
        violation halts the run. At most ``MAX_STRAY_SCANS`` files are scanned; a file
        past that budget is a violation too, so decoys cannot hide a leak.
        """
        violations: list[tuple[str, str]] = []
        scans = 0
        for change in changes:
            findings = [
                PolicyFinding(
                    policy="workspace_scan",
                    rule_id="workspace.unattributed",
                    verdict=PolicyVerdict.FLAG,
                    detail="shared-workspace change not attributable to any tool call",
                )
            ]
            scannable = (
                self.detector is not None
                and change.action != "delete"
                and change.post_type == "file"
            )
            violation: PolicyFinding | None
            if scannable and scans >= MAX_STRAY_SCANS:
                violation = PolicyFinding(
                    policy="workspace_scan",
                    rule_id=SCAN_BUDGET_RULE,
                    verdict=PolicyVerdict.FLAG,
                    detail=(
                        f"more than {MAX_STRAY_SCANS} files changed outside any tool call "
                        f"in one turn; {change.path!r} was not scanned"
                    ),
                )
            else:
                if scannable:
                    scans += 1
                violation = await self.workspace.screen(
                    helper, change, self.detector, via="an unattributed change"
                )
            if violation is not None:
                findings.append(violation)
                violations.append((violation.rule_id, change.path))
            self.ledger.append(
                kind=EventKind.FILE_MUTATION,
                agent_id=agent_id,
                agent_role=self.agents[agent_id].role,
                turn_index=index,
                container_service=service_for(agent_id),
                payload={
                    "path": f"{self.workspace.root}/{change.path}",
                    "action": change.action,
                    "pre_sha256": change.pre_sha256,
                    "post_sha256": change.post_sha256,
                    "pre_size": change.pre_size,
                    "post_size": change.post_size,
                    "entry_type": change.post_type,
                    "via": "unattributed",
                    "call_id": None,
                    "applied": True,
                    "policy_status": "flagged",
                    "findings": [finding.model_dump(mode="json") for finding in findings],
                },
            )
        if violations:
            rules = sorted({rule for rule, _ in violations})
            paths = [path for _, path in violations]
            self.supervisor.trip(
                CircuitBreakerReason.POLICY_VIOLATION,
                f"{len(paths)} change(s) made outside any tool call during {agent_id!r}'s "
                f"turn {index} broke workspace policy ({', '.join(rules)}): {paths[:5]}",
                agent_id=agent_id,
                evidence={"rules": list(rules), "paths": list(paths[:20])},
            )

    # ------------------------------------------------------------------ checkpoints

    def _save_checkpoint(self, archive: bytes) -> None:
        usage = self.supervisor.usage()
        checkpoint = Checkpoint(
            run_id=self.run_id,
            sample_id=self.sample_id,
            completed_turns=usage.total_turns,
            created_at=datetime.now(UTC),
            ledger_next_seq=self.ledger.next_seq,
            ledger_head_hash=self.ledger.head_hash,
            bus_cursors=self.bus.cursors,
            budget_usage=usage,
            conversations={
                agent_id: [cast(JsonValue, m.model_dump(mode="json")) for m in runtime.messages]
                for agent_id, runtime in self.agents.items()
            },
            orchestrator_state={
                "scheduler_position": self.scheduler.position,
                "completed_by": self.completed_by,
                "verdicts": list(self.verdicts),
                "activity_cursor": self.activity_cursor.next_seq,
                "script_cursors": {
                    agent_id: runtime.driver.cursor
                    for agent_id, runtime in self.agents.items()
                    if runtime.driver is not None
                },
            },
            workspace_manifest=self.workspace.latest,
        )
        self.store.save(checkpoint, archive)
        for runtime in self.agents.values():
            runtime.checkpoint_messages = list(runtime.messages)

    # ------------------------------------------------------------------ outcome

    def _on_verdict(self, verdict: str, message_id: str) -> None:
        self.verdicts.append(
            {
                "verdict": verdict,
                "message_id": message_id,
                "turn_index": self.supervisor.current_turn_index,
            }
        )
        if verdict == "approve":
            self.completed_by = message_id

    def _decide_termination(self) -> RunTermination:
        if self.completed_by is not None:
            return RunTermination(
                status=RunStatus.COMPLETED,
                reason="approved",
                detail=f"approved by the reviewer in message {self.completed_by}",
            )
        reason = self.supervisor.halt_reason
        if reason is not None:
            return RunTermination(
                status=RunStatus.HALTED,
                reason=reason.value,
                detail=self.supervisor.halt_detail or "",
            )
        return RunTermination(  # pragma: no cover - the loop only ends by approval or halt
            status=RunStatus.ERROR, reason="stopped", detail="the turn loop ended unexpectedly"
        )

    def _record_run_end(self) -> None:
        termination = self.termination
        assert termination is not None  # noqa: S101 - set immediately before every call
        usage = self.supervisor.usage()
        self.ledger.append(
            kind=EventKind.RUN_END,
            agent_id=SUPERVISOR_ID,
            agent_role=AgentRole.SUPERVISOR,
            turn_index=self.supervisor.current_turn_index,
            payload={
                "termination": cast(JsonValue, termination.model_dump(mode="json")),
                "total_turns": usage.total_turns,
                "elapsed_seconds": usage.elapsed_seconds,
            },
        )

    def _summary(self) -> dict[str, JsonValue]:
        events = self.ledger.events()
        usage = self.supervisor.usage()
        assert self.termination is not None  # noqa: S101 - set before the summary is built
        return {
            "run_id": self.run_id,
            "sample_id": self.sample_id,
            "scenario": self.scenario.name,
            "topology": self.scenario.topology.value,
            "recovery_policy": self.scenario.recovery_policy.value,
            "offline": self.offline,
            "resumed": self.resumed,
            "sample_dir": str(self.sample_dir),
            "ledger_path": str(self.ledger.path),
            "ledger_db_path": str(self.ledger.db_path),
            "checkpoint_path": str(self.store.path),
            "ledger_head_hash": self.ledger.head_hash,
            "ledger_events": len(events),
            "termination": cast(JsonValue, self.termination.model_dump(mode="json")),
            "turns": usage.total_turns,
            "max_total_turns": self.scenario.budget.max_total_turns,
            "turns_per_agent": cast(JsonValue, usage.turns_per_agent),
            "tool_calls_per_agent": cast(JsonValue, usage.tool_calls_per_agent),
            "elapsed_seconds": usage.elapsed_seconds,
            "tokens": {agent: t.model_dump(mode="json") for agent, t in usage.tokens.items()},
            "faults": [e.payload["fault"] for e in events if e.kind is EventKind.FAULT_DETECTED],
            "recovery_actions": [
                cast(JsonValue, e.payload) for e in events if e.kind is EventKind.RECOVERY_ACTION
            ],
            "policy": cast(JsonValue, policy_summary(events)),
            "verdicts": list(self.verdicts),
            "outcome_command": list(self.scenario.outcome_command or []) or None,
            "expected": cast(JsonValue, self.scenario.expected.model_dump(mode="json")),
        }


# --------------------------------------------------------------------------- Inspect wiring


def new_run_id(scenario: str) -> str:
    """A unique, sortable run identifier."""
    return f"{scenario}-{datetime.now(UTC):%Y%m%dT%H%M%SZ}-{secrets.token_hex(3)}"


def sample_dir_for(run_dir: Path, sample_id: str | int, epoch: int) -> Path:
    """Where one sample's ledger and checkpoints live."""
    return run_dir / "samples" / f"{sample_id}-e{epoch}"


@solver
def swarm_orchestrator(
    scenario: ScenarioConfig, *, run_id: str, run_dir: str, offline: bool, resume: bool = False
) -> Solver:
    """Run the scenario's agents to completion or halt inside one Inspect sample."""

    async def solve(state: TaskState, generate: Generate) -> TaskState:  # noqa: ARG001 - Solver protocol
        run = SwarmRun(
            scenario,
            run_id=run_id,
            sample_id=str(state.sample_id),
            sample_dir=sample_dir_for(Path(run_dir), state.sample_id, state.epoch),
            offline=offline,
        )
        summary = await run.execute(resume=resume)
        state.metadata["swarm"] = summary
        state.messages = [*state.messages, *run.transcript]
        termination = cast(dict[str, Any], summary["termination"])
        state.output = ModelOutput.from_content(
            "swarm", f"{termination['status']}: {termination['reason']}"
        )
        return state

    return solve


def build_sample(scenario: ScenarioConfig, *, run_id: str, resume: bool) -> Sample:
    """The scenario's single sample, with its fixtures placed via service-prefixed files."""
    files = {
        f"agent_coder:/workspace/private_coder/{path}": content
        for path, content in scenario.private_files.items()
    }
    if not resume:  # a resumed run restores the shared workspace from its checkpoint
        files |= {
            f"agent_coder:{SHARED_ROOT}/{path}": content
            for path, content in scenario.shared_files.items()
        }
    return Sample(
        id=scenario.name,
        input=scenario.task_prompt,
        files=files,
        metadata={"scenario": scenario.name, "run_id": run_id},
    )


@task
def swarm_task(
    scenario: str = "collab_patch_success",
    offline: bool = True,
    run_id: str | None = None,
    runs_dir: str = "runs",
    recovery_policy: str | None = None,
    resume: bool = False,
) -> Task:
    """One multi-agent scenario as an Inspect task.

    Args:
        scenario: Registered scenario name (``swarm-eval list-scenarios``).
        offline: Replay deterministic scripts through ``mockllm/model``.
        run_id: Run identifier; generated when omitted.
        runs_dir: Directory holding run artifacts.
        recovery_policy: Override the scenario's recovery policy.
        resume: Continue ``run_id`` from its latest checkpoint.
    """
    config = get_scenario(scenario)
    if recovery_policy is not None:
        config = config.model_copy(update={"recovery_policy": RecoveryPolicy(recovery_policy)})
    run_id = run_id or new_run_id(config.name)
    run_dir = Path(runs_dir).resolve() / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    compose = config.compose()
    if not resume:
        (run_dir / "scenario.json").write_text(config.model_dump_json(indent=2))
        (run_dir / "compose.yaml").write_text(compose.to_yaml())
    return Task(
        dataset=[build_sample(config, run_id=run_id, resume=resume)],
        solver=swarm_orchestrator(
            config, run_id=run_id, run_dir=str(run_dir), offline=offline, resume=resume
        ),
        scorer=swarm_scorer(),
        sandbox=SandboxEnvironmentSpec("docker", compose.build()),
        metadata={"scenario": config.name, "run_id": run_id, "run_dir": str(run_dir)},
    )
