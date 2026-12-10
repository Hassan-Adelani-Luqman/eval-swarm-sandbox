"""Tests for orphaned-sandbox detection and removal."""

from collections.abc import Sequence

from swarm_harness.cleanup import cleanup_sandboxes, inspect_cli

# =========================================================================== cleanup & CLI


class FakeRunner:
    def __init__(self, responses: dict[str, tuple[int, str, str]]) -> None:
        self.responses = responses
        self.calls: list[list[str]] = []

    async def __call__(self, argv: Sequence[str]) -> tuple[int, str, str]:
        self.calls.append(list(argv))
        key = " ".join(argv[1:3]) if argv[0] == "docker" else "inspect"
        if key == "ps --all" and "--quiet" in argv:
            key = "ps --quiet"
        return self.responses.get(key, (0, "", ""))


class TestCleanup:
    async def test_dry_run_only_reports(self) -> None:
        runner = FakeRunner(
            {
                "ps --all": (0, "aaa111 proj-a\nbbb222 proj-a\nccc333 \n", ""),
                "volume ls": (0, "v1\n", ""),
            }
        )
        report = await cleanup_sandboxes(runner=runner, dry_run=True)
        assert (report.containers, report.projects, report.volumes) == (
            ["aaa111", "bbb222", "ccc333"],
            ["proj-a"],
            ["v1"],
        )
        assert len(runner.calls) == 2

    async def test_cleans_projects_then_leftovers(self) -> None:
        runner = FakeRunner(
            {
                "ps --all": (0, "aaa111 proj-a\n", ""),
                "volume ls": (0, "v1\n", ""),
                "ps --quiet": (0, "aaa111\n", ""),
                "inspect": (1, "", "no such project"),
            }
        )
        report = await cleanup_sandboxes(runner=runner, inspect="inspect")
        commands = [" ".join(call[:3]) for call in runner.calls]
        assert "inspect sandbox cleanup" in commands
        assert "docker rm --force" in commands
        assert "docker volume rm" in commands
        assert report.errors == ["inspect sandbox cleanup: no such project"]

    def test_inspect_cli_lives_next_to_the_interpreter(self) -> None:
        assert inspect_cli().endswith("inspect")
