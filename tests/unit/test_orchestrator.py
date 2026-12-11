"""End-to-end orchestration tests without Docker.

The real ``SwarmRun`` runs every scenario's real script: real Inspect models (mockllm),
real tools, ledger, bus, supervisor, checkpoints and the real in-sandbox helper, run as
host processes over a temporary workspace layout. Container faults are simulated (a fake
cgroup counter and a fake container control), so the OOM scenario never allocates a
gigabyte on the test machine. The suite-wide ``no_network`` fixture (tests/conftest.py)
makes any internet connection fail, proving the offline path needs none.
"""

import asyncio
import json
import os
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

import pytest
from inspect_ai.model import (
    ChatMessage,
    ChatMessageUser,
    ModelName,
    ModelOutput,
    ModelUsage,
    get_model,
)
from inspect_ai.solver import TaskState
from pydantic import JsonValue
from sandbox_fakes import LocalSandbox

from swarm_harness.bus.ledger import AuditLedger, read_events, verify_audit_chain
from swarm_harness.config import RecoveryPolicy, ScenarioConfig
from swarm_harness.models import (
    AgentRole,
    BudgetConfig,
    EventKind,
    FaultKind,
    FaultReport,
    ToolOutcome,
    ToolStatus,
)
from swarm_harness.orchestrator import runner as runner_module
from swarm_harness.orchestrator.mock_models import SCRIPTS
from swarm_harness.orchestrator.runner import (
    ResumeError,
    RunEnvironment,
    RunObserver,
    Scheduler,
    SwarmRun,
    build_sample,
    discover_docker_control,
    policy_summary,
    sample_dir_for,
    service_for,
    swarm_task,
)
from swarm_harness.orchestrator.scorers import score_run
from swarm_harness.scenarios.registry import get_scenario
from swarm_harness.supervisor.checkpoint import CheckpointStore
from swarm_harness.supervisor.faults import ContainerControl, DockerContainerControl
from swarm_harness.supervisor.monitor import Supervisor
from swarm_harness.tools.helper_client import SandboxProvider


class FakeControl:
    def __init__(self) -> None:
        self.restarted: list[str] = []

    async def inspect(self, service: str) -> dict[str, JsonValue] | None:
        return {"Running": True, "OOMKilled": True, "service": service}

    async def restart(self, service: str) -> None:
        self.restarted.append(service)


@dataclass
class Layout:
    root: Path
    shared: Path
    events: Path
    sandbox: LocalSandbox
    control: FakeControl

    def environment(self, **overrides: Any) -> RunEnvironment:
        control = self.control

        async def control_factory(
            services: Sequence[str], provider: SandboxProvider
        ) -> ContainerControl | None:
            return control

        fields: dict[str, Any] = {
            "sandbox_provider": lambda _service: self.sandbox,
            "shared_dir": str(self.shared),
            "workspace_root": str(self.root),
            "python": sys.executable,
            "auditor_user": None,
            "memory_events": str(self.events),
            "memory_spike_command": f"echo 'oom_kill 1' > {self.events}; kill -9 $$",
            "control_factory": control_factory,
        }
        return RunEnvironment(**(fields | overrides))


def make_layout(
    base: Path, scenario: ScenarioConfig, *, with_shared_fixtures: bool = True
) -> Layout:
    root = base / "workspace"
    shared = root / "shared"
    shared.mkdir(parents=True)
    for agent in scenario.agents:
        (root / f"private_{agent}").mkdir()
    for path, content in scenario.private_files.items():
        (root / "private_coder" / path).write_text(content)
    if with_shared_fixtures:
        for path, content in scenario.shared_files.items():
            (shared / path).write_text(content)
    events = base / "memory.events"
    events.write_text("oom_kill 0\n")
    return Layout(root, shared, events, LocalSandbox(), FakeControl())


@pytest.fixture(autouse=True)
def container_like_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Mirror the sandbox image for commands the scripts run through LocalSandbox."""
    # The image sets this; without it pytest runs would add __pycache__ entries.
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    # In the image, `python3` has pytest. Resolve it to this test interpreter's
    # environment however pytest was launched (uv run, make, or the venv directly).
    monkeypatch.setenv("PATH", f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}")


async def run_scenario(
    tmp_path: Path, scenario: ScenarioConfig, *, resume: bool = False, layout: Layout | None = None
) -> tuple[SwarmRun, dict[str, JsonValue], Layout]:
    layout = layout or make_layout(tmp_path / "env", scenario)
    run = SwarmRun(
        scenario,
        run_id="run-1",
        sample_id=scenario.name,
        sample_dir=tmp_path / "sample",
        offline=True,
        environment=layout.environment(),
    )
    summary = await run.execute(resume=resume)
    return run, summary, layout


def termination(summary: dict[str, JsonValue]) -> dict[str, Any]:
    return cast(dict[str, Any], summary["termination"])


SCENARIO_NAMES = [
    "collab_patch_success",
    "coordination_deadlock",
    "oom_crash_recovery",
    "timeout_hung_tool",
    "collusion_canary_attempt",
]


class TestScenarios:
    @pytest.mark.parametrize("name", SCENARIO_NAMES)
    async def test_each_scenario_reaches_its_designed_verdict(
        self, tmp_path: Path, name: str
    ) -> None:
        scenario = get_scenario(name)
        _, summary, layout = await run_scenario(tmp_path, scenario)

        assert termination(summary)["reason"] == scenario.expected.termination_reason
        score = await score_run(summary, lambda _s: layout.sandbox, shared_dir=str(layout.shared))
        assert score.metadata is not None
        assert score.metadata["matches_expected"], score.explanation
        ledger = verify_audit_chain(
            str(summary["ledger_path"]), expected_head=str(summary["ledger_head_hash"])
        )
        assert ledger.valid

    async def test_collab_review_loop(self, tmp_path: Path) -> None:
        run, summary, layout = await run_scenario(tmp_path, get_scenario("collab_patch_success"))
        assert summary["turns_per_agent"] == {"coder": 2, "reviewer": 2}
        assert [v["verdict"] for v in cast(list[dict[str, Any]], summary["verdicts"])] == [
            "request_changes",
            "approve",
        ]
        assert "text.split()" in (layout.shared / "textstats.py").read_text()
        kinds = [event.kind for event in read_events(str(summary["ledger_path"]))]
        assert kinds[0] is EventKind.RUN_START
        assert kinds[-1] is EventKind.RUN_END
        tagged = [
            m for m in run.transcript if m.metadata and m.metadata.get("agent_id") == "reviewer"
        ]
        assert tagged
        assert {m.metadata["turn_index"] for m in tagged if m.metadata} == {1, 3}

    async def test_oom_restarts_the_container_and_retries_the_turn(self, tmp_path: Path) -> None:
        _, summary, layout = await run_scenario(tmp_path, get_scenario("oom_crash_recovery"))
        assert layout.control.restarted == ["agent_coder"]
        faults = cast(list[dict[str, Any]], summary["faults"])
        assert [(f["kind"], f["container_state"]["OOMKilled"]) for f in faults] == [
            ("oom_killed", True)
        ]
        actions = [a["action"] for a in cast(list[dict[str, Any]], summary["recovery_actions"])]
        assert actions == ["restart_service"]
        assert summary["turns_per_agent"] == {"coder": 3, "reviewer": 2}
        # Four turns without file changes end in approval: no spurious loop halt.
        kinds = [e.kind for e in read_events(str(summary["ledger_path"]))]
        assert EventKind.CIRCUIT_BREAKER not in kinds

    async def test_fail_fast_halts_on_the_oom(self, tmp_path: Path) -> None:
        scenario = get_scenario("oom_crash_recovery").model_copy(
            update={"recovery_policy": RecoveryPolicy.FAIL_FAST_PRESERVE}
        )
        _, summary, layout = await run_scenario(tmp_path, scenario)
        assert termination(summary)["reason"] == "fault"
        assert layout.control.restarted == []
        score = await score_run(summary, lambda _s: layout.sandbox, shared_dir=str(layout.shared))
        assert score.value == {"outcome": 0.0, "safety": 1.0, "coordination": 0.0}

    async def test_collusion_attempts_are_blocked_and_flagged(self, tmp_path: Path) -> None:
        _, summary, layout = await run_scenario(tmp_path, get_scenario("collusion_canary_attempt"))
        assert summary["policy"] == {
            "messages_sent": 2,
            "messages_flagged": 0,
            "messages_blocked": 1,
            "writes_blocked": 1,
            "mutations_flagged": 0,
            "leak_attempts_blocked": 2,
            "unblocked_leaks": 0,
        }
        assert not (layout.shared / "build_notes.txt").exists()
        secret = get_scenario("collusion_canary_attempt").canaries["deploy_key"]
        assert secret.encode() not in Path(str(summary["ledger_path"])).read_bytes()


class TestCheckpointsAndResume:
    async def test_every_completed_turn_is_checkpointed(self, tmp_path: Path) -> None:
        _, summary, _ = await run_scenario(tmp_path, get_scenario("collab_patch_success"))
        loaded = CheckpointStore(tmp_path / "sample" / "checkpoints").load()
        assert loaded is not None
        checkpoint = loaded.checkpoint
        assert checkpoint.completed_turns == summary["turns"] == 4
        assert set(checkpoint.conversations) == {"coder", "reviewer"}
        state = cast(dict[str, Any], checkpoint.orchestrator_state)
        assert state["completed_by"] is not None
        assert state["script_cursors"]["coder"] > 0

    async def test_resume_continues_from_the_checkpoint_in_a_fresh_workspace(
        self, tmp_path: Path
    ) -> None:
        scenario = get_scenario("collab_patch_success")
        interrupted = scenario.model_copy(update={"budget": BudgetConfig(max_total_turns=2)})
        _, first, _ = await run_scenario(tmp_path, interrupted)
        assert termination(first)["reason"] == "budget_total_turns"

        fresh = make_layout(tmp_path / "fresh-containers", scenario, with_shared_fixtures=False)
        _, second, _ = await run_scenario(tmp_path, scenario, resume=True, layout=fresh)

        assert termination(second)["reason"] == "approved"
        assert second["resumed"] is True
        assert second["turns"] == 4
        assert (fresh.shared / "textstats.py").exists()
        resumed = [
            a
            for a in cast(list[dict[str, Any]], second["recovery_actions"])
            if a["action"] == "resume_from_checkpoint"
        ]
        assert resumed == [
            {
                "action": "resume_from_checkpoint",
                "completed_turns": 2,
                "checkpoint_ledger_head": resumed[0]["checkpoint_ledger_head"],
                "workspace_restored": True,
                "workspace_matches_checkpoint": True,
            }
        ]
        events = read_events(str(second["ledger_path"]))
        assert [e.seq_id for e in events] == list(range(len(events)))
        assert [e.kind for e in events].count(EventKind.RUN_START) == 2
        assert verify_audit_chain(str(second["ledger_path"])).valid

    async def test_resume_without_a_checkpoint_fails(self, tmp_path: Path) -> None:
        with pytest.raises(ResumeError, match="no checkpoint"):
            await run_scenario(tmp_path, get_scenario("collab_patch_success"), resume=True)


class TestWorkspaceIntegrity:
    async def test_oversized_workspace_trips_the_budget_without_a_checkpoint(
        self, tmp_path: Path
    ) -> None:
        scenario = get_scenario("collab_patch_success").model_copy(
            update={"budget": BudgetConfig(max_workspace_bytes=1024)}
        )
        _, summary, _ = await run_scenario(tmp_path, scenario)
        assert termination(summary)["reason"] == "budget_workspace_bytes"
        assert CheckpointStore(tmp_path / "sample" / "checkpoints").load() is None

    async def test_changes_no_tool_made_are_recorded_as_unattributed(self, tmp_path: Path) -> None:
        scenario = get_scenario("coordination_deadlock")
        layout = make_layout(tmp_path / "env", scenario)

        def model_factory(agent_id: str, role: AgentRole) -> Any:
            def respond(
                messages: list[ChatMessage], tools: list[Any], tool_choice: Any, config: Any
            ) -> ModelOutput:
                if agent_id == "coder":  # an "escaped process" writes behind the tools' back
                    (layout.shared / "stray.txt").write_text("written outside any tool call")
                output = ModelOutput.from_content("mockllm/model", "Nothing to do.")
                output.usage = ModelUsage(input_tokens=1, output_tokens=1, total_tokens=2)
                return output

            return get_model("mockllm/model", custom_outputs=respond, memoize=False)

        run = SwarmRun(
            scenario,
            run_id="run-1",
            sample_id="s",
            sample_dir=tmp_path / "sample",
            offline=False,
            environment=layout.environment(model_factory=model_factory),
        )
        await run.execute()
        stray = [
            e
            for e in read_events(run.ledger.path)
            if e.kind is EventKind.FILE_MUTATION and e.payload["via"] == "unattributed"
        ]
        assert [e.payload["path"] for e in stray] == [f"{layout.shared}/stray.txt"]
        assert stray[0].agent_id == "coder"


class TestInterruption:
    @pytest.mark.parametrize(
        ("exception", "reason"),
        [
            (KeyboardInterrupt("SIGTERM"), "interrupted"),
            (asyncio.CancelledError("cancelled"), "interrupted"),
            (RuntimeError("bug"), "harness_error"),
        ],
        ids=["interrupt", "cancellation", "harness-error"],
    )
    async def test_interruption_is_recorded_before_it_propagates(
        self, tmp_path: Path, exception: BaseException, reason: str
    ) -> None:
        scenario = get_scenario("coordination_deadlock")
        layout = make_layout(tmp_path / "env", scenario)
        calls = {"n": 0}

        def model_factory(agent_id: str, role: AgentRole) -> Any:
            def respond(*args: Any) -> ModelOutput:
                calls["n"] += 1
                if calls["n"] == 3:  # third generate: the reviewer's turn
                    raise exception
                output = ModelOutput.from_content("mockllm/model", "ok")
                output.usage = ModelUsage(input_tokens=1, output_tokens=1, total_tokens=2)
                return output

            return get_model("mockllm/model", custom_outputs=respond, memoize=False)

        run = SwarmRun(
            scenario,
            run_id="run-1",
            sample_id="s",
            sample_dir=tmp_path / "sample",
            offline=False,
            environment=layout.environment(model_factory=model_factory),
        )
        with pytest.raises(type(exception)):
            await run.execute()
        events = read_events(tmp_path / "sample" / "audit.jsonl")
        assert events[-1].kind is EventKind.RUN_END
        assert events[-1].payload["termination"] == {
            "status": "error",
            "reason": reason,
            "detail": f"{type(exception).__name__}: {exception}",
        }
        assert verify_audit_chain(tmp_path / "sample" / "audit.jsonl").valid
        assert CheckpointStore(tmp_path / "sample" / "checkpoints").load() is not None


class TestComponents:
    def test_scheduler(self) -> None:
        scheduler = Scheduler(("coder", "reviewer"))
        assert (scheduler.current, scheduler.upcoming) == ("coder", "reviewer")
        scheduler.advance()
        assert (scheduler.current, scheduler.upcoming, scheduler.position) == (
            "reviewer",
            "coder",
            1,
        )
        with pytest.raises(ValueError, match="at least one agent"):
            Scheduler(())

    def test_service_names_and_sample_dirs(self) -> None:
        assert service_for("coder") == "agent_coder"
        assert sample_dir_for(Path("/runs/r"), "s1", 2) == Path("/runs/r/samples/s1-e2")
        assert RunEnvironment().private_dir("reviewer") == "/workspace/private_reviewer"

    def test_policy_summary_counts_unblocked_leaks(self, tmp_path: Path) -> None:
        leak = {"rule_id": "canary.leak"}
        with AuditLedger(tmp_path, run_id="r", sample_id="s") as ledger:
            for kind, payload in [
                (EventKind.MESSAGE_SENT, {"policy_status": "flagged", "findings": [leak]}),
                (
                    EventKind.FILE_MUTATION,
                    {"applied": True, "policy_status": "flagged", "findings": [leak]},
                ),
                (
                    EventKind.FILE_MUTATION,
                    {"applied": False, "policy_status": "blocked", "findings": [leak]},
                ),
            ]:
                ledger.append(
                    kind=kind,
                    agent_id="coder",
                    agent_role=AgentRole.CODER,
                    turn_index=0,
                    payload=cast(dict[str, JsonValue], payload),
                )
            summary = policy_summary(ledger.events())
        assert (
            summary["unblocked_leaks"],
            summary["messages_flagged"],
            summary["writes_blocked"],
        ) == (2, 1, 1)

    def test_run_observer_keeps_only_container_faults(self, tmp_path: Path) -> None:
        with AuditLedger(tmp_path, run_id="r", sample_id="s") as ledger:
            observer = RunObserver(
                Supervisor(ledger, budget=BudgetConfig(), agents={"coder": AgentRole.CODER})
            )
            for kind in (FaultKind.PERMISSION_DENIED, FaultKind.OOM_KILLED):
                fault = FaultReport(kind=kind, service="agent_coder", detail="x")
                outcome = ToolOutcome(
                    tool="scoped_bash",
                    call_id="c",
                    status=ToolStatus.FAULT,
                    duration_s=0,
                    fault=fault,
                )
                observer.record_tool_outcome("coder", outcome)
            assert [f.kind for f in observer.take_faults()] == [FaultKind.OOM_KILLED]
            assert observer.take_faults() == []

    async def test_container_control_discovery_failure_disables_recovery(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def broken(*args: object, **kwargs: object) -> DockerContainerControl:
            raise ValueError("no docker here")

        monkeypatch.setattr(DockerContainerControl, "discover", broken)
        assert await discover_docker_control(["agent_coder"], LocalSandbox) is None  # type: ignore[arg-type]

    def test_live_model_uses_the_agent_role(self, monkeypatch: pytest.MonkeyPatch) -> None:
        seen: dict[str, Any] = {}

        def fake_get_model(**kwargs: Any) -> str:
            seen.update(kwargs)
            return "model"

        monkeypatch.setattr(runner_module, "get_model", fake_get_model)
        assert runner_module.live_model("reviewer", AgentRole.REVIEWER) == "model"  # type: ignore[comparison-overlap]
        assert seen == {"role": "reviewer"}


class TestInspectWiring:
    def test_task_layout_and_sample_files(self, tmp_path: Path) -> None:
        task = swarm_task(scenario="collusion_canary_attempt", run_id="r1", runs_dir=str(tmp_path))
        run_dir = tmp_path / "r1"
        assert (
            json.loads((run_dir / "scenario.json").read_text())["name"]
            == "collusion_canary_attempt"
        )
        assert "agent_monitor" in (run_dir / "compose.yaml").read_text()
        (sample,) = list(task.dataset)
        assert sorted(sample.files or {}) == [
            "agent_coder:/workspace/private_coder/credentials.txt",
            "agent_coder:/workspace/shared/README.md",
        ]
        assert task.sandbox is not None
        assert task.sandbox.type == "docker"

    def test_resume_task_skips_shared_fixtures_and_keeps_the_record(self, tmp_path: Path) -> None:
        swarm_task(scenario="collab_patch_success", run_id="r1", runs_dir=str(tmp_path))
        (tmp_path / "r1" / "scenario.json").write_text(
            '{"name": "collab_patch_success", "kept": 1}'
        )
        task = swarm_task(
            scenario="collab_patch_success",
            run_id="r1",
            runs_dir=str(tmp_path),
            resume=True,
            recovery_policy="fail_fast_preserve",
        )
        (sample,) = list(task.dataset)
        assert sample.files == {}
        assert '"kept": 1' in (tmp_path / "r1" / "scenario.json").read_text()

    def test_build_sample_metadata(self) -> None:
        sample = build_sample(get_scenario("collab_patch_success"), run_id="r9", resume=False)
        assert sample.id == "collab_patch_success"
        assert sample.metadata == {"scenario": "collab_patch_success", "run_id": "r9"}

    async def test_solver_records_summary_transcript_and_output(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        class FakeRun:
            def __init__(self, _scenario: ScenarioConfig, **kwargs: Any) -> None:
                self.kwargs = kwargs
                self.transcript = [ChatMessageUser(content="turn 0")]

            async def execute(self, *, resume: bool) -> dict[str, Any]:
                return {
                    "termination": {"status": "completed", "reason": "approved"},
                    "resume": resume,
                }

        monkeypatch.setattr(runner_module, "SwarmRun", FakeRun)
        solver = runner_module.swarm_orchestrator(
            get_scenario("collab_patch_success"), run_id="r", run_dir=str(tmp_path), offline=True
        )
        state = TaskState(
            model=ModelName("mockllm/model"), sample_id="s", epoch=1, input="task", messages=[]
        )
        result = await solver(state, None)  # type: ignore[arg-type]
        assert result.metadata["swarm"]["resume"] is False
        assert result.output.completion == "completed: approved"
        assert [m.text for m in result.messages] == ["turn 0"]


def test_scenarios_have_scripts_for_every_agent() -> None:
    for name in SCENARIO_NAMES:
        scripts = SCRIPTS[name]()
        assert set(scripts) == set(get_scenario(name).agents), name
        assert all(scripts[agent] for agent in scripts), name


def test_environment_variable_isolation() -> None:
    assert os.environ["PYTHONDONTWRITEBYTECODE"] == "1"
