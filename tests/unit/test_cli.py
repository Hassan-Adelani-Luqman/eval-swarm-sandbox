"""Smoke tests for the ``swarm-eval`` command-line entry point."""

import pytest
from typer.testing import CliRunner

from swarm_harness import __version__
from swarm_harness.cli import app, main

runner = CliRunner()


def test_version_flag_prints_package_version() -> None:
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0
    assert result.stdout.strip() == __version__


def test_no_arguments_shows_help() -> None:
    result = runner.invoke(app, [])

    assert "swarm-eval" in result.output
    assert "--version" in result.output


def test_main_dispatches_to_typer_app(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.argv", ["swarm-eval", "--version"])

    with pytest.raises(SystemExit) as exc_info:
        main()

    assert exc_info.value.code == 0
