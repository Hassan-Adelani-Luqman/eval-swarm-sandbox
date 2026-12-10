"""Detection and removal of orphaned sandbox resources (FR-1.5).

Only resources labelled ``swarm.harness=true`` are touched: containers carry the label
through the sandbox image, volumes through the compose topology. Each orphaned compose
project is first handed to Inspect's own ``inspect sandbox cleanup docker <project>``
(so Inspect's bookkeeping stays consistent); any labelled container or volume that
survives is then removed directly.
"""

import sys
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Final

from swarm_harness.supervisor.faults import CommandRunner, run_command

HARNESS_LABEL: Final = "swarm.harness=true"
PROJECT_LABEL: Final = "com.docker.compose.project"


def inspect_cli() -> str:
    """The ``inspect`` executable installed alongside this interpreter."""
    candidate = Path(sys.executable).with_name("inspect")
    return str(candidate) if candidate.exists() else "inspect"


@dataclass
class CleanupReport:
    """What a cleanup found and removed."""

    projects: list[str] = field(default_factory=list)
    containers: list[str] = field(default_factory=list)
    volumes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    dry_run: bool = False


async def _lines(runner: CommandRunner, argv: Sequence[str], report: CleanupReport) -> list[str]:
    code, stdout, stderr = await runner(argv)
    if code != 0:
        report.errors.append(f"{' '.join(argv[:3])}: {stderr.strip() or f'exit {code}'}")
        return []
    return [line.strip() for line in stdout.splitlines() if line.strip()]


async def cleanup_sandboxes(
    *,
    runner: CommandRunner = run_command,
    docker: str = "docker",
    inspect: str | None = None,
    dry_run: bool = False,
) -> CleanupReport:
    """Find and (unless ``dry_run``) remove labelled containers and volumes."""
    report = CleanupReport(dry_run=dry_run)
    rows = await _lines(
        runner,
        [
            docker,
            "ps",
            "--all",
            "--filter",
            f"label={HARNESS_LABEL}",
            "--format",
            f'{{{{.ID}}}} {{{{.Label "{PROJECT_LABEL}"}}}}',
        ],
        report,
    )
    for row in rows:
        container_id, _, project = row.partition(" ")
        report.containers.append(container_id)
        if project and project not in report.projects:
            report.projects.append(project)
    report.volumes = await _lines(
        runner, [docker, "volume", "ls", "--quiet", "--filter", f"label={HARNESS_LABEL}"], report
    )
    if dry_run:
        return report

    for project in report.projects:
        await _lines(
            runner, [inspect or inspect_cli(), "sandbox", "cleanup", "docker", project], report
        )
    leftover = await _lines(
        runner, [docker, "ps", "--all", "--quiet", "--filter", f"label={HARNESS_LABEL}"], report
    )
    if leftover:
        await _lines(runner, [docker, "rm", "--force", *leftover], report)
    volumes = await _lines(
        runner, [docker, "volume", "ls", "--quiet", "--filter", f"label={HARNESS_LABEL}"], report
    )
    if volumes:
        await _lines(runner, [docker, "volume", "rm", "--force", *volumes], report)
    return report
