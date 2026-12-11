"""Smoke tests for the ``swarm-eval`` command-line entry point."""

import json
import os
import signal
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import structlog
from typer.testing import CliRunner

from swarm_harness import __version__, cli
from swarm_harness.bus import LEDGER_FILENAME, AuditLedger
from swarm_harness.cli import app, main
from swarm_harness.models import GENESIS_HASH, AgentRole, EventKind
from swarm_harness.scenarios.registry import SCENARIOS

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


@pytest.fixture
def default_structlog() -> Any:
    yield
    structlog.reset_defaults()


def test_host_log_events_are_json_lines_on_stderr(
    default_structlog: None, capsys: pytest.CaptureFixture[str]
) -> None:
    """NFR-6: once any command starts, host log events are structured JSON on stderr."""
    assert runner.invoke(app, ["list-scenarios"]).exit_code == 0
    capsys.readouterr()

    structlog.get_logger("swarm_harness.test").warning("swarm.example", call_id="c-1", attempt=2)
    out, err = capsys.readouterr()

    assert out == ""
    (line,) = err.splitlines()
    record = json.loads(line)
    assert record.pop("timestamp").endswith("Z")
    assert record == {
        "event": "swarm.example",
        "level": "warning",
        "call_id": "c-1",
        "attempt": 2,
    }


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


def fake_eval_log(tmp_path: Path, status: str = "success") -> Any:
    score = SimpleNamespace(value={"outcome": 1.0}, metadata={"matches_expected": True})
    metadata = {
        "swarm": {
            "scenario": "collab_patch_success",
            "topology": "delegated_pipeline",
            "termination": {"status": "completed", "reason": "approved"},
            "turns": 4,
            "turns_per_agent": {"coder": 2},
            "faults": [{"kind": "timeout"}],
            "recovery_actions": [{"action": "continue"}],
            "policy": {"messages_sent": 4, "messages_blocked": 0},
            "ledger_events": 9,
            "ledger_head_hash": "a" * 64,
        }
    }
    sample = SimpleNamespace(metadata=metadata, scores={"swarm_scorer": score}, error=None)
    return SimpleNamespace(status=status, samples=[sample])


class TestRunCommand:
    def test_offline_run(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
        seen: dict[str, Any] = {}

        def fake_eval(task: Any, **kwargs: Any) -> list[Any]:
            seen.update(kwargs)
            return [fake_eval_log(tmp_path)]

        monkeypatch.setattr(cli, "inspect_eval", fake_eval)
        result = runner.invoke(
            app,
            [
                "run",
                "--scenario",
                "collab_patch_success",
                "--offline",
                "--runs-dir",
                str(tmp_path),
                "--run-id",
                "r1",
            ],
        )
        assert result.exit_code == 0, result.output
        assert seen["model"] == "mockllm/model"
        assert seen["log_dir"] == str(tmp_path.resolve() / "r1" / "logs")
        assert "completed: approved" in result.output
        assert "artifacts:" in result.output

    def test_failed_eval_exits_nonzero(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        log = fake_eval_log(tmp_path, status="error")
        log.samples[0].error = SimpleNamespace(message="Traceback\nRuntimeError: boom")
        log.samples[0].metadata = {}

        def failing_eval(task: Any, **kwargs: Any) -> list[Any]:
            return [log]

        monkeypatch.setattr(cli, "inspect_eval", failing_eval)
        result = runner.invoke(app, ["run", "--offline", "--runs-dir", str(tmp_path)])
        assert result.exit_code == 1
        assert "RuntimeError: boom" in result.output

    def test_resume_reads_the_scenario_from_the_run(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        run_dir = tmp_path / "r1"
        run_dir.mkdir()
        (run_dir / "scenario.json").write_text(json.dumps({"name": "timeout_hung_tool"}))
        tasks: list[Any] = []

        def recording_eval(task: Any, **kwargs: Any) -> list[Any]:
            tasks.append(task)
            return [fake_eval_log(tmp_path)]

        monkeypatch.setattr(cli, "inspect_eval", recording_eval)
        result = runner.invoke(app, ["run", "--offline", "--resume", str(run_dir)])
        assert result.exit_code == 0, result.output
        assert tasks[0].metadata["scenario"] == "timeout_hung_tool"

    @pytest.mark.parametrize(
        ("args", "message"),
        [
            (["run", "--scenario", "nope", "--offline"], "unknown scenario"),
            (["run", "--scenario", "collab_patch_success"], "needs --model"),
        ],
    )
    def test_argument_errors(
        self, args: list[str], message: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("INSPECT_EVAL_MODEL", raising=False)
        result = runner.invoke(app, args)
        assert result.exit_code == 2
        assert message in result.output


class TestOtherCommands:
    def test_list_scenarios(self) -> None:
        result = runner.invoke(app, ["list-scenarios"])
        assert result.exit_code == 0
        for name in SCENARIOS:
            assert name in result.output

    @pytest.mark.parametrize(("errors", "code"), [([], 0), (["docker down"], 1)])
    def test_cleanup(self, monkeypatch: pytest.MonkeyPatch, errors: list[str], code: int) -> None:
        async def fake_cleanup(*, dry_run: bool) -> Any:
            return SimpleNamespace(containers=["a"], projects=["p"], volumes=[], errors=errors)

        monkeypatch.setattr(cli, "cleanup_sandboxes", fake_cleanup)
        result = runner.invoke(app, ["cleanup", "--dry-run"])
        assert result.exit_code == code
        assert "would remove 1 container(s) in 1 project(s)" in result.output

    def test_sigterm_becomes_keyboard_interrupt(self) -> None:
        with pytest.raises(KeyboardInterrupt), cli._sigterm_as_interrupt():
            os.kill(os.getpid(), signal.SIGTERM)
        assert signal.getsignal(signal.SIGTERM) is signal.SIG_DFL
