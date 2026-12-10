"""Smoke tests for the ``swarm-eval`` command-line entry point."""

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from swarm_harness import __version__
from swarm_harness.bus import LEDGER_FILENAME, AuditLedger
from swarm_harness.cli import app, main
from swarm_harness.models import GENESIS_HASH, AgentRole, EventKind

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


@pytest.fixture
def run_dir(tmp_path: Path) -> Path:
    with AuditLedger(tmp_path, run_id="run-1", sample_id="s1") as ledger:
        for turn in range(3):
            ledger.append(
                kind=EventKind.TURN_START,
                agent_id="coder",
                agent_role=AgentRole.CODER,
                turn_index=turn,
                payload={"turn": turn},
            )
    return tmp_path


class TestVerifyLedger:
    def test_valid_ledger_from_run_directory(self, run_dir: Path) -> None:
        result = runner.invoke(app, ["verify-ledger", str(run_dir)])
        assert result.exit_code == 0, result.output
        assert "VALID" in result.output
        assert "3/3 verified" in result.output
        assert "consistent" in result.output

    def test_tampered_ledger_fails_with_reason(self, run_dir: Path) -> None:
        path = run_dir / LEDGER_FILENAME
        path.write_bytes(path.read_bytes().replace(b'"turn":1', b'"turn":7'))
        result = runner.invoke(app, ["verify-ledger", str(path)])
        assert result.exit_code == 1
        assert "INVALID" in result.output
        assert "first invalid seq: 1" in result.output
        assert "record modified" in result.output
        assert "sqlite mirror:     unchecked" in result.output

    def test_json_output_and_anchored_head(self, run_dir: Path) -> None:
        result = runner.invoke(
            app, ["verify-ledger", str(run_dir), "--json", "--expected-head", GENESIS_HASH]
        )
        assert result.exit_code == 1
        payload = json.loads(result.stdout)
        assert (payload["valid"], payload["first_invalid_seq"]) == (False, 3)
        assert "anchored head" in payload["reason"]
