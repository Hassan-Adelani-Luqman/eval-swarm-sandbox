"""Shared pytest configuration.

* Tests are marked by the directory they live in, so a test can never land in
  ``tests/security/`` without carrying the ``security`` marker (and therefore never
  silently drop out of ``make test-security``).
* Every test runs with internet sockets blocked (offline-first, AGENTS.md rule 3).
  Unix sockets, and therefore Docker, are unaffected; the docker CLI processes Inspect
  spawns are separate processes and never need the internet either.
* Suites that run real containers (integration, security, fault_injection) require
  Docker and the sandbox image and *fail* with instructions if either is missing
  (a silently skipped suite would read as green), and every one of their tests must
  leave zero harness containers behind.
* Benchmarks record their timings as ``nfr4_*`` test properties; the terminal summary
  prints them, so every local run and CI log keeps the measurement, pass or fail.
* CLI output is rendered as a pipe would see it, whatever terminal settings the caller
  exported: tests assert on the words a user reads, and ``FORCE_COLOR`` (set by the CI
  workflow) or ``GITHUB_ACTIONS`` (set on every hosted runner) would otherwise make
  Rich and Typer weave ANSI escape codes through them.
"""

import socket
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
from typer import rich_utils

from swarm_harness.config import SANDBOX_IMAGE

_TESTS_ROOT = Path(__file__).parent
_DIRECTORY_MARKERS: dict[str, pytest.MarkDecorator] = {
    "unit": pytest.mark.unit,
    "integration": pytest.mark.integration,
    "security": pytest.mark.security,
    "fault_injection": pytest.mark.fault_injection,
}
_CONTAINER_SUITES = frozenset({"integration", "security", "fault_injection"})
HARNESS_LABEL = "label=swarm.harness=true"
BENCHMARK_PROPERTY_PREFIX = "nfr4_"


@pytest.hookimpl(tryfirst=True)
def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Attach the suite marker (and container guards) matching each test's directory.

    Runs before pytest's own ``-m`` deselection so the markers are visible to it.
    """
    for item in items:
        top_level = item.path.relative_to(_TESTS_ROOT).parts[0]
        marker = _DIRECTORY_MARKERS.get(top_level)
        if marker is not None:
            item.add_marker(marker)
        if top_level in _CONTAINER_SUITES:
            item.add_marker(pytest.mark.usefixtures("container_suite_guards"))


def pytest_terminal_summary(terminalreporter: pytest.TerminalReporter) -> None:
    """Print every benchmark timing recorded in this session."""
    lines = [
        f"{report.nodeid}: {name} = {value}"
        for reports in terminalreporter.stats.values()
        for report in reports
        if isinstance(report, pytest.TestReport) and report.when == "call"
        for name, value in report.user_properties
        if name.startswith(BENCHMARK_PROPERTY_PREFIX)
    ]
    if lines:
        terminalreporter.section("NFR-4 benchmark timings")
        for line in lines:
            terminalreporter.write_line(line)


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any internet connection attempted from the test process."""
    original = socket.socket.connect

    def guarded(self: socket.socket, address: Any) -> None:
        if self.family in (socket.AF_INET, socket.AF_INET6):
            raise AssertionError(f"network access attempted: {address!r}")
        original(self, address)

    monkeypatch.setattr(socket.socket, "connect", guarded)


@pytest.fixture(autouse=True)
def plain_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Let Rich and Typer detect the terminal from the output stream alone.

    Rich treats output as a terminal when ``TTY_COMPATIBLE=1`` or ``FORCE_COLOR`` is set;
    removing them from ``os.environ`` also covers CLI subprocesses, which inherit it.
    Typer computes ``FORCE_TERMINAL`` once, at import, from ``GITHUB_ACTIONS``,
    ``FORCE_COLOR`` or ``PY_COLORS``, so it is reset to ``None`` (auto-detect), its value
    when none of them is set.
    """
    for name in ("FORCE_COLOR", "TTY_COMPATIBLE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(rich_utils, "FORCE_TERMINAL", None)


def docker(*args: str) -> subprocess.CompletedProcess[str]:
    """Run the docker CLI (fixed arguments) and capture its output."""
    return subprocess.run(  # noqa: S603 - fixed docker CLI arguments
        ["docker", *args],  # noqa: S607 - docker is resolved from PATH by design
        capture_output=True,
        text=True,
        check=False,
    )


def labelled_containers() -> list[str]:
    """IDs of every container carrying the harness label."""
    return docker("ps", "--all", "--quiet", "--filter", HARNESS_LABEL).stdout.split()


@pytest.fixture(scope="session")
def sandbox_image_available() -> None:
    """Docker must be reachable and the sandbox image built."""
    if docker("info").returncode != 0:
        pytest.fail("Docker is not reachable; container suites need a running Docker daemon")
    if docker("image", "inspect", SANDBOX_IMAGE).returncode != 0:
        pytest.fail(f"sandbox image {SANDBOX_IMAGE} not found: run `make build-sandbox` first")


@pytest.fixture
def container_suite_guards(sandbox_image_available: None) -> Iterator[None]:
    """The image is available, and the test leaves zero harness containers behind."""
    before = labelled_containers()
    assert before == [], f"harness containers already running before the test: {before}"
    yield
    leftover = labelled_containers()
    assert leftover == [], f"orphaned harness containers after the test: {leftover}"
