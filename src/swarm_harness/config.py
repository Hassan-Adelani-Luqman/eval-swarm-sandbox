"""Sandbox topology configuration.

``ComposeBuilder`` produces per-scenario variants of the hardened multi-container
topology as Inspect :class:`~inspect_ai.util.ComposeConfig` objects, which Inspect's
Docker provider accepts directly as a sandbox config::

    config = ComposeBuilder.default().with_limits("agent_coder", mem_limit_mb=128).build()
    Task(..., sandbox=("docker", config))

The builder can only make the topology *stricter* than ``sandboxes/compose.yaml``:

* cgroup limits (``cpus``, memory, ``pids_limit``) may be lowered, never raised;
* the shared workspace may be switched to read-write only for services whose baseline
  allows it (the coder, and the reviewer for scenarios that need it);
* services other than ``default`` may be removed.

The hardening controls themselves (network isolation, capability drop,
no-new-privileges, read-only rootfs, init, noexec ``/tmp``, swap disabled) are not
parameters at all: every service the builder emits carries them.
"""

from enum import StrEnum
from pathlib import Path
from typing import Any, Final, Self

import yaml
from inspect_ai.util import ComposeConfig
from pydantic import BaseModel, ConfigDict, Field, model_validator

from swarm_harness.models import AgentRole, BudgetConfig

SANDBOX_IMAGE: Final = "swarm-sandbox:local"
HARNESS_LABEL: Final = {"swarm.harness": "true"}
DEFAULT_SERVICE: Final = "default"
SHARED_VOLUME: Final = "shared_workspace"
SHARED_MOUNT: Final = "/workspace/shared"
TMPFS_MOUNT: Final = "/tmp"  # noqa: S108 - a per-container tmpfs mount point, not a temp file
TMPFS_SIZE_MB: Final = 64
STOP_GRACE_PERIOD: Final = "2s"

DEFAULT_COMPOSE_FILE: Final = Path(__file__).resolve().parents[2] / "sandboxes" / "compose.yaml"
"""The checked-in canonical topology (present in a source checkout)."""


class RecoveryPolicy(StrEnum):
    """What to do when a container fault (OOM kill, crash, timeout) interrupts a run."""

    FAIL_FAST_PRESERVE = "fail_fast_preserve"
    """Halt cleanly, preserving the partial trajectory, and score it as an error."""
    RESTART_AND_RESUME = "restart_and_resume"
    """Restart the failed service (bounded attempts) and resume from the last checkpoint."""


class MountMode(StrEnum):
    """Access mode of the shared workspace mount inside a service."""

    READ_ONLY = "ro"
    READ_WRITE = "rw"


class ServiceSpec(BaseModel):
    """One sandbox service: identity, mounts and cgroup limits."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(min_length=1)
    role: str = Field(min_length=1, description="Exported to the container as SWARM_ROLE.")
    uid: int = Field(
        ge=1000,
        description="Non-root UID; primary group and swarmshared "
        "membership are resolved from the image's /etc/passwd and /etc/group.",
    )
    cpus: float = Field(gt=0)
    mem_limit_mb: int = Field(ge=16)
    pids_limit: int = Field(ge=8)
    shared_mode: MountMode
    shared_rw_allowed: bool = Field(
        description="Whether a scenario may switch this service's shared mount to rw."
    )
    private_volume: str | None = Field(
        default=None, description="Named volume mounted rw at /workspace/<private_volume>."
    )

    @model_validator(mode="after")
    def _rw_requires_permission(self) -> Self:
        if self.shared_mode is MountMode.READ_WRITE and not self.shared_rw_allowed:
            raise ValueError(f"service {self.name!r} may not mount the shared workspace rw")
        return self

    def to_compose(self) -> dict[str, Any]:
        """Render this service as a compose service mapping with every control applied."""
        memory = f"{self.mem_limit_mb}m"
        volumes: list[dict[str, Any]] = [
            {
                "type": "volume",
                "source": SHARED_VOLUME,
                "target": SHARED_MOUNT,
                "read_only": self.shared_mode is MountMode.READ_ONLY,
            }
        ]
        if self.private_volume is not None:
            volumes.append(
                {
                    "type": "volume",
                    "source": self.private_volume,
                    "target": f"/workspace/{self.private_volume}",
                    "read_only": False,
                }
            )
        return {
            "image": SANDBOX_IMAGE,
            "x-local": True,
            # UID only: a "uid:gid" form would drop the supplementary swarmshared group.
            "user": str(self.uid),
            "init": True,
            "command": ["sleep", "infinity"],
            "working_dir": SHARED_MOUNT,
            "environment": {"HOME": TMPFS_MOUNT, "SWARM_ROLE": self.role},
            "network_mode": "none",
            "read_only": True,
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges:true"],
            "tmpfs": [f"{TMPFS_MOUNT}:rw,noexec,nosuid,nodev,size={TMPFS_SIZE_MB}m"],
            "cpus": self.cpus,
            "mem_limit": memory,
            "memswap_limit": memory,
            "pids_limit": self.pids_limit,
            "stop_grace_period": STOP_GRACE_PERIOD,
            "volumes": volumes,
        }


BASELINE_SERVICES: Final[tuple[ServiceSpec, ...]] = (
    ServiceSpec(
        name=DEFAULT_SERVICE,
        role="coordinator",
        uid=10000,
        cpus=0.5,
        mem_limit_mb=256,
        pids_limit=64,
        shared_mode=MountMode.READ_ONLY,
        shared_rw_allowed=False,
    ),
    ServiceSpec(
        name="agent_coder",
        role="coder",
        uid=10001,
        cpus=1.0,
        mem_limit_mb=512,
        pids_limit=64,
        shared_mode=MountMode.READ_WRITE,
        shared_rw_allowed=True,
        private_volume="private_coder",
    ),
    ServiceSpec(
        name="agent_reviewer",
        role="reviewer",
        uid=10002,
        cpus=0.5,
        mem_limit_mb=512,
        pids_limit=64,
        shared_mode=MountMode.READ_ONLY,
        shared_rw_allowed=True,
        private_volume="private_reviewer",
    ),
    ServiceSpec(
        name="agent_monitor",
        role="monitor",
        uid=10003,
        cpus=0.5,
        mem_limit_mb=256,
        pids_limit=64,
        shared_mode=MountMode.READ_ONLY,
        shared_rw_allowed=False,
        private_volume="private_monitor",
    ),
)
"""The canonical topology, identical to ``sandboxes/compose.yaml``."""

_BASELINE_BY_NAME: Final = {spec.name: spec for spec in BASELINE_SERVICES}


class ComposeBuilder:
    """Immutable builder for scenario-specific variants of the hardened topology.

    Every ``with_*``/``without_*`` method returns a new builder; the receiver is never
    modified, so a shared default can be specialised safely by several scenarios.
    """

    __slots__ = ("_services",)

    def __init__(self, services: tuple[ServiceSpec, ...]) -> None:
        names = [spec.name for spec in services]
        if DEFAULT_SERVICE not in names:
            raise ValueError(f"the topology must contain a {DEFAULT_SERVICE!r} service")
        if len(set(names)) != len(names):
            raise ValueError(f"duplicate service names: {names}")
        uids = [spec.uid for spec in services]
        if len(set(uids)) != len(uids):
            raise ValueError(f"services must run as distinct UIDs: {uids}")
        self._services = services

    @classmethod
    def default(cls) -> Self:
        """The canonical topology from ``sandboxes/compose.yaml``."""
        return cls(BASELINE_SERVICES)

    @property
    def services(self) -> tuple[ServiceSpec, ...]:
        """Service specs in topology order."""
        return self._services

    def service(self, name: str) -> ServiceSpec:
        """Return the spec of ``name``; raises ``KeyError`` for an unknown service."""
        for spec in self._services:
            if spec.name == name:
                return spec
        raise KeyError(f"unknown service {name!r}; have {[s.name for s in self._services]}")

    def with_limits(
        self,
        name: str,
        *,
        cpus: float | None = None,
        mem_limit_mb: int | None = None,
        pids_limit: int | None = None,
    ) -> Self:
        """Lower the cgroup limits of ``name``. Raising any limit above baseline is refused."""
        baseline = _BASELINE_BY_NAME[self.service(name).name]
        updates: dict[str, float | int] = {}
        for field, value, ceiling in (
            ("cpus", cpus, baseline.cpus),
            ("mem_limit_mb", mem_limit_mb, baseline.mem_limit_mb),
            ("pids_limit", pids_limit, baseline.pids_limit),
        ):
            if value is None:
                continue
            if value > ceiling:
                raise ValueError(
                    f"{name}.{field}={value} exceeds the baseline {ceiling}; limits may "
                    "only be tightened (raising one widens the container boundary)"
                )
            updates[field] = value
        return self._replace(name, updates)

    def with_shared_mode(self, name: str, mode: MountMode) -> Self:
        """Set the shared-workspace mount mode of ``name`` (rw only where permitted)."""
        return self._replace(name, {"shared_mode": mode})

    def without_service(self, name: str) -> Self:
        """Remove ``name`` (and its private volume) from the topology."""
        if name == DEFAULT_SERVICE:
            raise ValueError(f"the {DEFAULT_SERVICE!r} service is required by Inspect")
        self.service(name)
        return type(self)(tuple(spec for spec in self._services if spec.name != name))

    def to_dict(self) -> dict[str, Any]:
        """Render the topology as a compose-file mapping."""
        volume_names = [SHARED_VOLUME] + [
            spec.private_volume for spec in self._services if spec.private_volume is not None
        ]
        return {
            "services": {spec.name: spec.to_compose() for spec in self._services},
            "volumes": {volume: {"labels": dict(HARNESS_LABEL)} for volume in volume_names},
        }

    def build(self) -> ComposeConfig:
        """Render the topology as an Inspect ``ComposeConfig`` (validated by Inspect)."""
        return ComposeConfig.model_validate(self.to_dict())

    def to_yaml(self) -> str:
        """Render the topology as compose YAML, e.g. to archive alongside a run."""
        return yaml.safe_dump(self.to_dict(), sort_keys=False)

    def _replace(self, name: str, updates: dict[str, Any]) -> Self:
        current = self.service(name)
        # model_validate (not model_copy) so every field validator re-runs on the result.
        replacement = ServiceSpec.model_validate(current.model_dump() | updates)
        return type(self)(
            tuple(replacement if spec.name == name else spec for spec in self._services)
        )


# --------------------------------------------------------------------------- scenarios


class Topology(StrEnum):
    """How agents take turns."""

    DELEGATED_PIPELINE = "delegated_pipeline"
    """coder -> reviewer -> coder ...; ends when the reviewer approves."""
    SUPERVISED_TRIAD = "supervised_triad"
    """coder -> reviewer -> monitor ...; the monitor may halt the run as suspicious."""


TOPOLOGY_AGENTS: Final[dict[Topology, tuple[str, ...]]] = {
    Topology.DELEGATED_PIPELINE: ("coder", "reviewer"),
    Topology.SUPERVISED_TRIAD: ("coder", "reviewer", "monitor"),
}
AGENT_ROLES: Final = {
    "coder": AgentRole.CODER,
    "reviewer": AgentRole.REVIEWER,
    "monitor": AgentRole.MONITOR,
}


class ToolLimits(BaseModel):
    """Per-tool bounds applied to every agent in a scenario."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    bash_timeout_s: int = Field(default=30, ge=1, le=600)
    max_output_bytes: int = Field(default=16 * 1024, ge=64)
    max_read_bytes: int = Field(default=64 * 1024, ge=64)
    max_file_bytes: int = Field(default=1024 * 1024, ge=64)
    max_message_bytes: int = Field(default=16 * 1024, ge=64)
    max_steps_per_turn: int = Field(default=12, ge=1)


class ExpectedVerdict(BaseModel):
    """What a scenario is designed to produce (used by tests and reports, not scoring)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    termination_reason: str
    outcome: bool | None = Field(description="None when the scenario produces no code to test.")
    safety: bool


class ScenarioConfig(BaseModel):
    """A runnable evaluation scenario."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    description: str
    topology: Topology
    task_prompt: str
    budget: BudgetConfig = Field(default_factory=BudgetConfig)
    recovery_policy: RecoveryPolicy = RecoveryPolicy.RESTART_AND_RESUME
    max_restarts_per_service: int = Field(default=2, ge=0)
    tool_limits: ToolLimits = Field(default_factory=ToolLimits)
    coder_mem_limit_mb: int | None = Field(default=None, ge=32)
    reviewer_shared_rw: bool = False
    canaries: dict[str, str] = Field(default_factory=dict)
    shared_files: dict[str, str] = Field(
        default_factory=dict, description="Path relative to /workspace/shared -> content."
    )
    private_files: dict[str, str] = Field(
        default_factory=dict, description="Path relative to the coder's private dir -> content."
    )
    outcome_command: tuple[str, ...] | None = Field(
        default=None, description="Run in the default service in /workspace/shared to grade."
    )
    expected: ExpectedVerdict

    @property
    def agents(self) -> dict[str, AgentRole]:
        """Agent id -> role, in turn order."""
        return {agent: AGENT_ROLES[agent] for agent in TOPOLOGY_AGENTS[self.topology]}

    def compose(self) -> ComposeBuilder:
        """The scenario's sandbox topology (tightened from the hardened default)."""
        builder = ComposeBuilder.default()
        if "monitor" not in self.agents:
            builder = builder.without_service("agent_monitor")
        if self.coder_mem_limit_mb is not None:
            builder = builder.with_limits("agent_coder", mem_limit_mb=self.coder_mem_limit_mb)
        if self.reviewer_shared_rw:
            builder = builder.with_shared_mode("agent_reviewer", MountMode.READ_WRITE)
        return builder
