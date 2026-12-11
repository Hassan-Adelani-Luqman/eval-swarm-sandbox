"""Run real scenario scripts through ``SwarmRun`` without Docker (shared by unit tests).

The real orchestrator runs every scenario's real script: real Inspect models (mockllm),
real tools, ledger, bus, supervisor, checkpoints and the real in-sandbox helper, run as
host processes over a temporary workspace layout. Container faults are simulated (a fake
cgroup counter and a fake container control), so the OOM scenario never allocates a
gigabyte on the test machine.
"""

import os
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from pydantic import JsonValue
from sandbox_fakes import LocalSandbox

from swarm_harness.config import ScenarioConfig
from swarm_harness.orchestrator.runner import RunEnvironment, SwarmRun
from swarm_harness.scenarios.registry import get_scenario
from swarm_harness.supervisor.faults import ContainerControl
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


def use_container_like_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Mirror the sandbox image for commands the scripts run through LocalSandbox."""
    # The image sets this; without it pytest runs would add __pycache__ entries.
    monkeypatch.setenv("PYTHONDONTWRITEBYTECODE", "1")
    # In the image, `python3` has pytest. Resolve it to this test interpreter's
    # environment however pytest was launched (uv run, make, or the venv directly).
    monkeypatch.setenv("PATH", f"{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}")


async def run_scenario(
    tmp_path: Path,
    scenario: ScenarioConfig,
    *,
    resume: bool = False,
    layout: Layout | None = None,
    run_id: str = "run-1",
    sample_dir: Path | None = None,
) -> tuple[SwarmRun, dict[str, JsonValue], Layout]:
    layout = layout or make_layout(tmp_path / "env", scenario)
    run = SwarmRun(
        scenario,
        run_id=run_id,
        sample_id=scenario.name,
        sample_dir=sample_dir or tmp_path / "sample",
        offline=True,
        environment=layout.environment(),
    )
    summary = await run.execute(resume=resume)
    return run, summary, layout


async def scripted_run(tmp_path: Path, name: str, run_id: str) -> Path:
    """Run a scenario's real script through ``SwarmRun``; lay it out like a real run."""
    scenario = get_scenario(name)
    run_dir = tmp_path / run_id
    await run_scenario(
        tmp_path / f"{run_id}-env",
        scenario,
        run_id=run_id,
        sample_dir=run_dir / "samples" / f"{name}-e1",
    )
    (run_dir / "scenario.json").write_text(scenario.model_dump_json(indent=2))
    return run_dir
