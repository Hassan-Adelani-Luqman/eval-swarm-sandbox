"""Classification of sandbox failures and the recovery policies that respond to them.

Classification relies on typed signals, not on parsing error text:

* Inspect's Docker provider raises ``SandboxUnavailableError`` when the container is
  dead and ``SandboxTimeoutError`` when the exec itself times out (the helper enforces
  each command's own deadline, so an exec timeout means the sandbox stopped
  responding);
* the helper reports ``timed_out`` for a command that hit its deadline, and the
  cgroup's ``oom_kill`` counter before and after, which separates an OOM kill from any
  other SIGKILL (both exit 137).

Recovery (ADR-003) may call the Docker CLI directly, and only to ``inspect`` and
``restart`` the containers of the Inspect-owned compose project: Inspect has no API to
restart one service mid-sample.
"""

import asyncio
import json
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any, Final, Protocol, Self

from inspect_ai.util import OutputLimitExceededError, SandboxUnavailableError, sandbox
from pydantic import JsonValue

from swarm_harness.bus.ledger import AuditLedger
from swarm_harness.config import RecoveryPolicy
from swarm_harness.models import (
    AgentRole,
    EventKind,
    FaultKind,
    FaultReport,
    RecoveryAction,
    RecoveryDecision,
)
from swarm_harness.tools.helper_client import HelperCrashedError, SandboxProvider

_CONTAINER_ID: Final = re.compile(r"^[0-9a-f]{12,64}$")
_PROJECT: Final = re.compile(r"^[a-z0-9][a-z0-9_-]*$")
_STATE_FIELDS: Final = ("Status", "Running", "OOMKilled", "ExitCode", "Error", "StartedAt")
DOCKER_COMMAND_TIMEOUT_S: Final = 60.0
SIGNAL_EXIT_BASE: Final = 128
"""Exit codes above this mean "killed by signal (code - 128)"."""


# --------------------------------------------------------------------------- classification


def oom_kill_delta(before: object, after: object) -> int | None:
    """Increase of the cgroup ``oom_kill`` counter, or None when either is unknown."""
    if isinstance(before, int) and isinstance(after, int):
        return max(0, after - before)
    return None


def classify_exception(exc: BaseException, *, service: str) -> FaultReport:
    """Classify an exception raised while executing in a sandbox."""
    kind: FaultKind
    exit_code: int | None = None
    if isinstance(exc, TimeoutError):  # includes Inspect's SandboxTimeoutError
        kind, detail = FaultKind.UNRESPONSIVE, f"the sandbox stopped responding: {exc}"
    elif isinstance(exc, SandboxUnavailableError):
        kind, detail = FaultKind.CONTAINER_EXITED, f"the container is not running: {exc}"
    elif isinstance(exc, OutputLimitExceededError):
        kind, detail = FaultKind.OUTPUT_LIMIT, str(exc)
    elif isinstance(exc, PermissionError):
        kind, detail = FaultKind.PERMISSION_DENIED, str(exc)
    elif isinstance(exc, HelperCrashedError) and exc.returncode > SIGNAL_EXIT_BASE:
        kind, exit_code = FaultKind.SIGNAL_KILLED, exc.returncode
        detail = f"the sandbox helper was killed by signal {exc.returncode - SIGNAL_EXIT_BASE}"
    elif isinstance(exc, HelperCrashedError):
        kind, exit_code = FaultKind.HELPER_FAILURE, exc.returncode
        detail = f"the sandbox helper failed: {exc.stderr.strip()[-500:] or exc}"
    else:
        kind, detail = FaultKind.HELPER_FAILURE, f"{type(exc).__name__}: {exc}"
    return FaultReport(kind=kind, service=service, detail=detail, exit_code=exit_code)


def classify_run(response: Mapping[str, Any], *, service: str) -> FaultReport | None:
    """Classify the result of the helper's ``run`` operation (None when no fault)."""
    exit_code = int(response["exit_code"])
    if response.get("timed_out"):
        return FaultReport(
            kind=FaultKind.TIMEOUT,
            service=service,
            exit_code=exit_code,
            detail="the command exceeded its timeout; its process group was killed",
        )
    kills = oom_kill_delta(response.get("oom_kill_before"), response.get("oom_kill_after"))
    if kills:
        return FaultReport(
            kind=FaultKind.OOM_KILLED,
            service=service,
            exit_code=exit_code,
            oom_kills=kills,
            detail=f"the kernel OOM-killed {kills} process(es) in the container's memory cgroup",
        )
    return None


def oom_fault(service: str, *, exit_code: int | None, kills: int) -> FaultReport:
    """Fault for an OOM kill detected from the cgroup counter after a crash."""
    return FaultReport(
        kind=FaultKind.OOM_KILLED,
        service=service,
        exit_code=exit_code,
        oom_kills=kills,
        detail=f"the kernel OOM-killed {kills} process(es), including the sandbox helper",
    )


# --------------------------------------------------------------------------- container control


CommandRunner = Callable[[Sequence[str]], Awaitable[tuple[int, str, str]]]


async def run_command(argv: Sequence[str]) -> tuple[int, str, str]:
    """Run a host command; return ``(returncode, stdout, stderr)``."""
    process = await asyncio.create_subprocess_exec(
        *argv, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            process.communicate(), timeout=DOCKER_COMMAND_TIMEOUT_S
        )
    except TimeoutError:
        process.kill()
        await process.wait()
        return 124, "", f"{argv[0]} timed out after {DOCKER_COMMAND_TIMEOUT_S}s"
    return process.returncode or 0, stdout.decode(errors="replace"), stderr.decode(errors="replace")


class ContainerControlError(RuntimeError):
    """A container control command failed."""


class ContainerControl(Protocol):
    """Out-of-band inspection and restart of one run's service containers."""

    async def inspect(self, service: str) -> dict[str, JsonValue] | None:
        """Container state, or None when it cannot be determined."""
        ...

    async def restart(self, service: str) -> None:
        """Restart the service's container (its volumes are preserved)."""
        ...


class DockerContainerControl:
    """:class:`ContainerControl` via the Docker CLI, by container ID."""

    def __init__(
        self,
        containers: Mapping[str, str],
        *,
        runner: CommandRunner = run_command,
        docker: str = "docker",
    ) -> None:
        for service, container_id in containers.items():
            if not _CONTAINER_ID.fullmatch(container_id):
                raise ValueError(f"invalid container id for {service!r}: {container_id!r}")
        self._containers = dict(containers)
        self._runner = runner
        self._docker = docker

    @classmethod
    async def discover(
        cls,
        services: Sequence[str],
        *,
        sandbox_provider: SandboxProvider = sandbox,
        runner: CommandRunner = run_command,
        docker: str = "docker",
    ) -> Self:
        """Map services to container IDs with a single sandbox exec.

        Docker sets each container's hostname to its short ID in a read-only
        ``/etc/hostname`` (the agent cannot alter it). That ID identifies the compose
        project, whose containers are then listed with the host's Docker CLI, so every
        ID is known up front, even for a container that later dies.

        Raises:
            ValueError: an ID or project name is malformed.
            ContainerControlError: the Docker CLI failed or a service has no container.
        """
        result = await sandbox_provider(services[0]).exec(["cat", "/etc/hostname"])
        anchor = result.stdout.strip()
        if not _CONTAINER_ID.fullmatch(anchor):
            raise ValueError(f"invalid container id from {services[0]!r}: {anchor!r}")
        project_label = '{{index .Config.Labels "com.docker.compose.project"}}'
        code, stdout, stderr = await runner([docker, "inspect", "--format", project_label, anchor])
        project = stdout.strip()
        if code != 0:
            raise ContainerControlError(f"docker inspect failed: {stderr.strip()}")
        if not _PROJECT.fullmatch(project):
            raise ValueError(f"invalid compose project name: {project!r}")
        code, stdout, stderr = await runner(
            [
                docker,
                "ps",
                "--all",
                "--filter",
                f"label=com.docker.compose.project={project}",
                "--format",
                '{{.ID}} {{.Label "com.docker.compose.service"}}',
            ]
        )
        if code != 0:
            raise ContainerControlError(f"docker ps failed: {stderr.strip()}")
        found: dict[str, str] = {}
        for line in stdout.splitlines():
            container_id, _, service = line.partition(" ")
            if service.strip():
                found[service.strip()] = container_id.strip()
        missing = [service for service in services if service not in found]
        if missing:
            raise ContainerControlError(f"no container for {missing} in project {project!r}")
        return cls({service: found[service] for service in services}, runner=runner, docker=docker)

    @property
    def containers(self) -> dict[str, str]:
        """Service -> container ID."""
        return dict(self._containers)

    async def inspect(self, service: str) -> dict[str, JsonValue] | None:
        """Selected ``docker inspect`` state fields (Running, OOMKilled, ExitCode, ...)."""
        code, stdout, _ = await self._runner(
            [self._docker, "inspect", "--format", "{{json .State}}", self._containers[service]]
        )
        if code != 0:
            return None
        try:
            state = json.loads(stdout)
        except json.JSONDecodeError:
            return None
        if not isinstance(state, dict):
            return None
        return {field: state.get(field) for field in _STATE_FIELDS}

    async def restart(self, service: str) -> None:
        """``docker restart`` the service's container."""
        code, _, stderr = await self._runner(
            [self._docker, "restart", "--time", "2", self._containers[service]]
        )
        if code != 0:
            raise ContainerControlError(f"docker restart failed for {service!r}: {stderr.strip()}")


# --------------------------------------------------------------------------- recovery


class FaultHandler:
    """Records faults and applies the run's recovery policy."""

    def __init__(
        self,
        ledger: AuditLedger,
        *,
        policy: RecoveryPolicy,
        control: ContainerControl | None,
        max_restarts_per_service: int = 2,
    ) -> None:
        if max_restarts_per_service < 0:
            raise ValueError("max_restarts_per_service must be non-negative")
        self._ledger = ledger
        self._policy = policy
        self._control = control
        self._max_restarts = max_restarts_per_service
        self._restarts: dict[str, int] = {}

    @property
    def policy(self) -> RecoveryPolicy:
        """The configured recovery policy."""
        return self._policy

    @property
    def restarts(self) -> dict[str, int]:
        """Restarts performed so far, per service."""
        return dict(self._restarts)

    async def handle(
        self, fault: FaultReport, *, agent_id: str, agent_role: AgentRole, turn_index: int
    ) -> RecoveryDecision:
        """Record the fault, decide and apply a recovery action, record that too."""
        if self._control is not None and fault.kind in (
            FaultKind.OOM_KILLED,
            FaultKind.CONTAINER_EXITED,
            FaultKind.SIGNAL_KILLED,
            FaultKind.UNRESPONSIVE,
        ):
            state = await self._control.inspect(fault.service)
            if state is not None:
                fault = fault.model_copy(update={"container_state": state})
        self._ledger.append(
            kind=EventKind.FAULT_DETECTED,
            agent_id=agent_id,
            agent_role=agent_role,
            turn_index=turn_index,
            container_service=fault.service,
            payload={"fault": fault.model_dump(mode="json"), "policy": self._policy.value},
        )

        decision = self._decide(fault)
        if decision.action is RecoveryAction.RESTART_SERVICE:
            decision = await self._restart(fault.service, decision)

        self._ledger.append(
            kind=EventKind.RECOVERY_ACTION,
            agent_id="supervisor",
            agent_role=AgentRole.SUPERVISOR,
            turn_index=turn_index,
            container_service=fault.service,
            payload={
                "action": decision.action.value,
                "resume_from_checkpoint": decision.resume_from_checkpoint,
                "detail": decision.detail,
                "policy": self._policy.value,
                "fault_kind": fault.kind.value,
                "restarts": self._restarts.get(fault.service, 0),
            },
        )
        return decision

    def _decide(self, fault: FaultReport) -> RecoveryDecision:
        if not fault.is_container_fault:
            return RecoveryDecision(
                action=RecoveryAction.CONTINUE,
                detail="not a container fault; reported to the agent",
            )
        if self._policy is RecoveryPolicy.FAIL_FAST_PRESERVE:
            return RecoveryDecision(
                action=RecoveryAction.HALT_PRESERVE,
                detail=f"{fault.kind.value} under FAIL_FAST_PRESERVE: "
                "halting with the partial trajectory",
            )
        if fault.kind is FaultKind.TIMEOUT:
            return RecoveryDecision(
                action=RecoveryAction.CONTINUE,
                detail="the command's process group was killed; the container is healthy",
            )
        if self._control is None:
            return RecoveryDecision(
                action=RecoveryAction.HALT_PRESERVE, detail="no container control is available"
            )
        if self._restarts.get(fault.service, 0) >= self._max_restarts:
            return RecoveryDecision(
                action=RecoveryAction.HALT_PRESERVE,
                detail=f"restart budget for {fault.service!r} exhausted ({self._max_restarts})",
            )
        return RecoveryDecision(
            action=RecoveryAction.RESTART_SERVICE,
            resume_from_checkpoint=True,
            detail=f"restarting {fault.service!r} and resuming from the latest checkpoint",
        )

    async def _restart(self, service: str, planned: RecoveryDecision) -> RecoveryDecision:
        assert self._control is not None  # noqa: S101 - _decide never plans a restart without it
        try:
            await self._control.restart(service)
        except Exception as exc:  # noqa: BLE001 - any restart failure halts the run safely
            return RecoveryDecision(
                action=RecoveryAction.HALT_PRESERVE, detail=f"restart of {service!r} failed: {exc}"
            )
        self._restarts[service] = self._restarts.get(service, 0) + 1
        return planned
