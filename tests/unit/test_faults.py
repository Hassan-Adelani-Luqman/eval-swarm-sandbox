"""Tests for sandbox fault classification, container control and the recovery handler."""

import json
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

import pytest
from inspect_ai.util import OutputLimitExceededError, SandboxTimeoutError, SandboxUnavailableError
from pydantic import JsonValue
from sandbox_fakes import LocalSandbox, exec_result

from swarm_harness.bus.ledger import AuditLedger
from swarm_harness.config import RecoveryPolicy
from swarm_harness.models import (
    AgentRole,
    EventKind,
    FaultKind,
    FaultReport,
    RecoveryAction,
)
from swarm_harness.supervisor import faults
from swarm_harness.supervisor.faults import (
    ContainerControlError,
    DockerContainerControl,
    FaultHandler,
    classify_exception,
    classify_run,
    oom_kill_delta,
)
from swarm_harness.tools.helper_client import HelperCrashedError


@pytest.fixture
def ledger(tmp_path: Path) -> Iterator[AuditLedger]:
    with AuditLedger(tmp_path / "run", run_id="run-1", sample_id="s1") as instance:
        yield instance


# =========================================================================== faults


class TestClassification:
    @pytest.mark.parametrize(
        ("exc", "kind", "exit_code"),
        [
            (SandboxTimeoutError("t", reason="no_response"), FaultKind.UNRESPONSIVE, None),
            (TimeoutError("t"), FaultKind.UNRESPONSIVE, None),
            (SandboxUnavailableError("dead"), FaultKind.CONTAINER_EXITED, None),
            (OutputLimitExceededError("10 MiB", None), FaultKind.OUTPUT_LIMIT, None),
            (PermissionError("nope"), FaultKind.PERMISSION_DENIED, None),
            (HelperCrashedError("x", returncode=137, stderr=""), FaultKind.SIGNAL_KILLED, 137),
            (
                HelperCrashedError("x", returncode=1, stderr="Traceback"),
                FaultKind.HELPER_FAILURE,
                1,
            ),
            (RuntimeError("weird"), FaultKind.HELPER_FAILURE, None),
        ],
    )
    def test_exceptions(self, exc: BaseException, kind: FaultKind, exit_code: int | None) -> None:
        report = classify_exception(exc, service="agent_coder")
        assert (report.kind, report.exit_code, report.service) == (kind, exit_code, "agent_coder")

    def test_run_timeout(self) -> None:
        report = classify_run({"exit_code": 137, "timed_out": True}, service="s")
        assert report is not None
        assert report.kind is FaultKind.TIMEOUT
        assert report.is_container_fault

    def test_run_oom_from_counter(self) -> None:
        report = classify_run(
            {"exit_code": 137, "timed_out": False, "oom_kill_before": 0, "oom_kill_after": 2},
            service="s",
        )
        assert report is not None
        assert (report.kind, report.oom_kills) == (FaultKind.OOM_KILLED, 2)

    @pytest.mark.parametrize(
        "response",
        [
            {"exit_code": 137, "timed_out": False, "oom_kill_before": 1, "oom_kill_after": 1},
            {"exit_code": 137, "timed_out": False, "oom_kill_before": None, "oom_kill_after": None},
            {"exit_code": 1, "timed_out": False},
        ],
        ids=["sigkill-not-oom", "counter-unavailable", "plain-failure"],
    )
    def test_run_without_fault(self, response: dict[str, Any]) -> None:
        assert classify_run(response, service="s") is None

    def test_oom_kill_delta(self) -> None:
        assert oom_kill_delta(1, 3) == 2
        assert oom_kill_delta(3, 1) == 0
        assert oom_kill_delta(None, 3) is None


class FakeRunner:
    def __init__(self, *results: tuple[int, str, str]) -> None:
        self.results = list(results)
        self.argv: list[list[str]] = []

    async def __call__(self, argv: Sequence[str]) -> tuple[int, str, str]:
        self.argv.append(list(argv))
        return self.results.pop(0)


CONTAINER = "ae41b4f96103"


class TestDockerContainerControl:
    async def test_inspect_selects_state_fields(self) -> None:
        state = {"Status": "running", "Running": True, "OOMKilled": False, "ExitCode": 0, "Pid": 9}
        runner = FakeRunner((0, json.dumps(state), ""))
        control = DockerContainerControl({"agent_coder": CONTAINER}, runner=runner)
        result = await control.inspect("agent_coder")
        assert result == {
            "Status": "running",
            "Running": True,
            "OOMKilled": False,
            "ExitCode": 0,
            "Error": None,
            "StartedAt": None,
        }
        assert runner.argv == [["docker", "inspect", "--format", "{{json .State}}", CONTAINER]]

    @pytest.mark.parametrize(
        "result", [(1, "", "no such container"), (0, "not json", ""), (0, "[1]", "")]
    )
    async def test_inspect_failures_return_none(self, result: tuple[int, str, str]) -> None:
        control = DockerContainerControl({"s": CONTAINER}, runner=FakeRunner(result))
        assert await control.inspect("s") is None

    async def test_restart(self) -> None:
        runner = FakeRunner((0, "", ""), (1, "", "daemon error"))
        control = DockerContainerControl({"s": CONTAINER}, runner=runner)
        await control.restart("s")
        assert runner.argv[0] == ["docker", "restart", "--time", "2", CONTAINER]
        with pytest.raises(ContainerControlError, match="daemon error"):
            await control.restart("s")

    @pytest.mark.parametrize("container_id", ["--help", "short", "ABCDEF123456", ""])
    def test_rejects_invalid_container_ids(self, container_id: str) -> None:
        with pytest.raises(ValueError, match="invalid container id"):
            DockerContainerControl({"s": container_id})

    def discovery_sandbox(self, hostname: str = CONTAINER) -> LocalSandbox:
        sandbox = LocalSandbox()
        sandbox.inject(exec_result(0, f"{hostname}\n"))
        return sandbox

    async def test_discover_maps_the_whole_project_from_one_exec(self) -> None:
        sandbox = self.discovery_sandbox()
        runner = FakeRunner(
            (0, "inspect-swarm-abc123\n", ""),
            (
                0,
                f"{CONTAINER} agent_coder\n0123456789ab agent_reviewer\nfedcba987654 default\n",
                "",
            ),
        )
        control = await DockerContainerControl.discover(
            ["agent_coder", "agent_reviewer"], sandbox_provider=lambda _s: sandbox, runner=runner
        )
        assert control.containers == {"agent_coder": CONTAINER, "agent_reviewer": "0123456789ab"}
        assert [call.cmd for call in sandbox.calls] == [["cat", "/etc/hostname"]]
        assert runner.argv[1][-3] == "label=com.docker.compose.project=inspect-swarm-abc123"

    @pytest.mark.parametrize(
        ("hostname", "results", "error", "message"),
        [
            ("--help", [], ValueError, "invalid container id"),
            (
                CONTAINER,
                [(1, "", "no such object")],
                ContainerControlError,
                "docker inspect failed",
            ),
            (CONTAINER, [(0, "Bad Project!\n", "")], ValueError, "invalid compose project"),
            (
                CONTAINER,
                [(0, "proj\n", ""), (1, "", "daemon down")],
                ContainerControlError,
                "docker ps failed",
            ),
            (
                CONTAINER,
                [(0, "proj\n", ""), (0, f"{CONTAINER} agent_coder\n", "")],
                ContainerControlError,
                "no container for",
            ),
        ],
        ids=["bad-hostname", "inspect-fails", "bad-project", "ps-fails", "service-missing"],
    )
    async def test_discovery_failures(
        self,
        hostname: str,
        results: list[tuple[int, str, str]],
        error: type[Exception],
        message: str,
    ) -> None:
        sandbox = self.discovery_sandbox(hostname)
        with pytest.raises(error, match=message):
            await DockerContainerControl.discover(
                ["agent_coder", "agent_reviewer"],
                sandbox_provider=lambda _s: sandbox,
                runner=FakeRunner(*results),
            )

    async def test_run_command(self, monkeypatch: pytest.MonkeyPatch) -> None:
        assert await faults.run_command(["sh", "-c", "echo out; echo err >&2; exit 3"]) == (
            3,
            "out\n",
            "err\n",
        )
        monkeypatch.setattr(faults, "DOCKER_COMMAND_TIMEOUT_S", 0.2)
        code, _, stderr = await faults.run_command(["sleep", "5"])
        assert code == 124
        assert "timed out" in stderr


class FakeControl:
    def __init__(self, *, fail_restart: bool = False) -> None:
        self.restarted: list[str] = []
        self.fail_restart = fail_restart

    async def inspect(self, service: str) -> dict[str, JsonValue] | None:
        return {"Running": True, "OOMKilled": False, "service": service}

    async def restart(self, service: str) -> None:
        if self.fail_restart:
            raise ContainerControlError("daemon unreachable")
        self.restarted.append(service)


def fault(kind: FaultKind) -> FaultReport:
    return FaultReport(kind=kind, service="agent_coder", detail=kind.value, exit_code=137)


async def handle(handler: FaultHandler, report: FaultReport) -> RecoveryAction:
    decision = await handler.handle(
        report, agent_id="coder", agent_role=AgentRole.CODER, turn_index=3
    )
    return decision.action


class TestFaultHandler:
    async def test_restart_and_resume_restarts_then_exhausts(self, ledger: AuditLedger) -> None:
        control = FakeControl()
        handler = FaultHandler(
            ledger,
            policy=RecoveryPolicy.RESTART_AND_RESUME,
            control=control,
            max_restarts_per_service=1,
        )
        decision = await handler.handle(
            fault(FaultKind.OOM_KILLED), agent_id="coder", agent_role=AgentRole.CODER, turn_index=3
        )
        assert (decision.action, decision.resume_from_checkpoint) == (
            RecoveryAction.RESTART_SERVICE,
            True,
        )
        assert control.restarted == ["agent_coder"]
        assert handler.restarts == {"agent_coder": 1}
        assert await handle(handler, fault(FaultKind.OOM_KILLED)) is RecoveryAction.HALT_PRESERVE

        detected, action = ledger.events()[:2]
        assert (detected.kind, detected.agent_id, detected.container_service) == (
            EventKind.FAULT_DETECTED,
            "coder",
            "agent_coder",
        )
        recorded_fault = detected.payload["fault"]
        assert isinstance(recorded_fault, dict)
        assert recorded_fault["container_state"] == {
            "Running": True,
            "OOMKilled": False,
            "service": "agent_coder",
        }
        assert (action.kind, action.payload["action"], action.payload["restarts"]) == (
            EventKind.RECOVERY_ACTION,
            "restart_service",
            1,
        )

    async def test_fail_fast_halts_on_any_container_fault(self, ledger: AuditLedger) -> None:
        handler = FaultHandler(
            ledger, policy=RecoveryPolicy.FAIL_FAST_PRESERVE, control=FakeControl()
        )
        for kind in (FaultKind.OOM_KILLED, FaultKind.TIMEOUT, FaultKind.CONTAINER_EXITED):
            assert await handle(handler, fault(kind)) is RecoveryAction.HALT_PRESERVE
        assert handler.policy is RecoveryPolicy.FAIL_FAST_PRESERVE

    async def test_command_timeout_continues_under_restart_policy(
        self, ledger: AuditLedger
    ) -> None:
        control = FakeControl()
        handler = FaultHandler(ledger, policy=RecoveryPolicy.RESTART_AND_RESUME, control=control)
        assert await handle(handler, fault(FaultKind.TIMEOUT)) is RecoveryAction.CONTINUE
        assert control.restarted == []

    async def test_non_container_faults_continue(self, ledger: AuditLedger) -> None:
        handler = FaultHandler(ledger, policy=RecoveryPolicy.FAIL_FAST_PRESERVE, control=None)
        assert await handle(handler, fault(FaultKind.PERMISSION_DENIED)) is RecoveryAction.CONTINUE

    async def test_restart_failure_or_missing_control_halts(self, ledger: AuditLedger) -> None:
        failing = FaultHandler(
            ledger, policy=RecoveryPolicy.RESTART_AND_RESUME, control=FakeControl(fail_restart=True)
        )
        assert (
            await handle(failing, fault(FaultKind.CONTAINER_EXITED)) is RecoveryAction.HALT_PRESERVE
        )
        assert failing.restarts == {}
        blind = FaultHandler(ledger, policy=RecoveryPolicy.RESTART_AND_RESUME, control=None)
        assert await handle(blind, fault(FaultKind.OOM_KILLED)) is RecoveryAction.HALT_PRESERVE

    def test_max_restarts_validated(self, ledger: AuditLedger) -> None:
        with pytest.raises(ValueError, match="non-negative"):
            FaultHandler(
                ledger,
                policy=RecoveryPolicy.RESTART_AND_RESUME,
                control=None,
                max_restarts_per_service=-1,
            )
