"""Command-line entry point for ``swarm-eval``.

Subcommands (``run``, ``analyze``, ``verify-ledger``, ``cleanup``, ``serve``) are
registered as their underlying subsystems land.
"""

import asyncio
import json
import os
import signal
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import FrameType
from typing import Annotated, Any

import structlog
import typer
from inspect_ai import eval as inspect_eval
from inspect_ai.log import EvalLog
from rich.console import Console
from rich.table import Table

from swarm_harness import __version__
from swarm_harness.analysis.ingest import ingest_run
from swarm_harness.analysis.report import build_summary, write_reports
from swarm_harness.bus.ledger import LEDGER_FILENAME, verify_audit_chain
from swarm_harness.cleanup import cleanup_sandboxes
from swarm_harness.config import RecoveryPolicy
from swarm_harness.orchestrator.mock_models import MOCK_MODEL
from swarm_harness.orchestrator.runner import new_run_id, swarm_task
from swarm_harness.scenarios.registry import SCENARIOS, list_scenarios

app = typer.Typer(
    name="swarm-eval",
    help="Multi-agent evaluation sandbox, supervision harness and oversight analyzer.",
    no_args_is_help=True,
    add_completion=False,
)


def _stderr_logger(*_args: Any) -> structlog.PrintLogger:
    # Resolved per logger, not once: a replaced sys.stderr (pytest, CliRunner) is honoured.
    return structlog.PrintLogger(sys.stderr)


def configure_logging() -> None:
    """Render host log events as one JSON object per line on stderr (NFR-6).

    Each line carries the event name, level, a UTC ISO-8601 timestamp and the event's
    fields. stdout stays free for command output such as ``analyze --json``.
    """
    structlog.configure(
        processors=[
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(sort_keys=True),
        ],
        logger_factory=_stderr_logger,
        cache_logger_on_first_use=False,
    )


def _print_version(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit


@app.callback()
def root(
    _version: Annotated[
        bool,
        typer.Option(
            "--version",
            callback=_print_version,
            is_eager=True,
            help="Print the harness version and exit.",
        ),
    ] = False,
) -> None:
    """Multi-agent evaluation sandbox, supervision harness and oversight analyzer."""
    configure_logging()


@app.command("verify-ledger")
def verify_ledger(
    ledger: Annotated[
        Path,
        typer.Argument(help=f"Run directory containing {LEDGER_FILENAME}, or the file itself."),
    ],
    expected_head: Annotated[
        str | None,
        typer.Option(
            help="Head hash anchored in an independent artifact (e.g. the .eval log). "
            "Detects truncated trailing records and wholesale chain rewrites."
        ),
    ] = None,
    as_json: Annotated[
        bool, typer.Option("--json", help="Print the verification result as JSON.")
    ] = False,
) -> None:
    """Verify an audit ledger's hash chain and SQLite mirror. Exits 1 if invalid."""
    path = ledger / LEDGER_FILENAME if ledger.is_dir() else ledger
    result = verify_audit_chain(path, expected_head=expected_head)
    if as_json:
        typer.echo(result.model_dump_json(indent=2))
    else:
        # soft_wrap: never insert line breaks, so every field stays on one greppable line.
        console = Console(highlight=False, soft_wrap=True)
        if result.valid:
            console.print(f"[bold green]VALID[/] {path}")
        else:
            console.print(f"[bold red]INVALID[/] {path}")
            console.print(f"  first invalid seq: {result.first_invalid_seq}")
            console.print(f"  reason:            {result.reason}")
        console.print(
            f"  records:           {result.verified_events}/{result.total_events} verified"
        )
        console.print(f"  head hash:         {result.head_hash}")
        console.print(f"  sqlite mirror:     {result.mirror_status.value}")
    raise typer.Exit(code=0 if result.valid else 1)


@contextmanager
def _sigterm_as_interrupt() -> Iterator[None]:
    """Turn SIGTERM into KeyboardInterrupt so Inspect tears the sandboxes down cleanly."""

    def interrupt(signum: int, _frame: FrameType | None) -> None:
        raise KeyboardInterrupt(f"signal {signum}")

    previous = signal.signal(signal.SIGTERM, interrupt)
    try:
        yield
    finally:
        signal.signal(signal.SIGTERM, previous)


def _print_run(console: Console, log: EvalLog, run_dir: Path) -> None:
    sample = log.samples[0] if log.samples else None
    summary: dict[str, Any] = sample.metadata.get("swarm", {}) if sample else {}
    table = Table(title=f"swarm run {run_dir.name}", show_header=False, title_justify="left")
    table.add_row("eval status", log.status)
    if sample is not None and sample.error is not None:
        table.add_row("error", sample.error.message.splitlines()[-1])
    if summary:
        termination = summary["termination"]
        table.add_row("scenario", f"{summary['scenario']} ({summary['topology']})")
        table.add_row("termination", f"{termination['status']}: {termination['reason']}")
        table.add_row("turns", f"{summary['turns']} {summary['turns_per_agent']}")
        faults = [fault["kind"] for fault in summary["faults"]]
        recoveries = [action["action"] for action in summary["recovery_actions"]]
        table.add_row("faults / recovery", f"{faults or '-'} / {recoveries or '-'}")
        table.add_row("policy", ", ".join(f"{k}={v}" for k, v in summary["policy"].items() if v))
        table.add_row(
            "ledger", f"{summary['ledger_events']} events, head {summary['ledger_head_hash'][:16]}"
        )
    for score in (sample.scores or {}).values() if sample else []:
        value = score.value
        rendered = (
            ", ".join(f"{k}={v}" for k, v in value.items())
            if isinstance(value, dict)
            else str(value)
        )
        table.add_row("scores", rendered)
        table.add_row("matches design", str((score.metadata or {}).get("matches_expected")))
    console.print(table)
    console.print(f"artifacts: {run_dir}")


@app.command("run")
def run(
    scenario: Annotated[
        str, typer.Option(help="Scenario to run (see list-scenarios).")
    ] = "collab_patch_success",
    offline: Annotated[
        bool,
        typer.Option(
            "--offline",
            help="Replay deterministic scripts through mockllm/model: no API keys, no network.",
        ),
    ] = False,
    model: Annotated[
        str | None,
        typer.Option(
            help="Inspect model for a live run, e.g. anthropic/<model> (or set INSPECT_EVAL_MODEL)."
        ),
    ] = None,
    recovery_policy: Annotated[
        RecoveryPolicy | None, typer.Option(help="Override the scenario's recovery policy.")
    ] = None,
    runs_dir: Annotated[Path, typer.Option(help="Directory for run artifacts.")] = Path("runs"),
    run_id: Annotated[
        str | None, typer.Option(help="Run identifier (generated if omitted).")
    ] = None,
    resume: Annotated[
        Path | None, typer.Option(help="Run directory to resume from its latest checkpoint.")
    ] = None,
    display: Annotated[str, typer.Option(help="Inspect display mode.")] = "none",
) -> None:
    """Run a scenario as an Inspect evaluation inside the hardened sandbox."""
    if resume is not None:
        run_dir = resume.resolve()
        scenario = json.loads((run_dir / "scenario.json").read_text())["name"]
        runs_dir, run_id = run_dir.parent, run_dir.name
    if scenario not in SCENARIOS:
        raise typer.BadParameter(f"unknown scenario {scenario!r}; see list-scenarios")
    if not offline and model is None and not os.environ.get("INSPECT_EVAL_MODEL"):
        raise typer.BadParameter("a live run needs --model (or INSPECT_EVAL_MODEL); use --offline")
    run_id = run_id or new_run_id(scenario)
    run_dir = runs_dir.resolve() / run_id
    task = swarm_task(
        scenario=scenario,
        offline=offline,
        run_id=run_id,
        runs_dir=str(runs_dir.resolve()),
        recovery_policy=recovery_policy.value if recovery_policy else None,
        resume=resume is not None,
    )
    with _sigterm_as_interrupt():
        (log,) = inspect_eval(
            task,
            model=MOCK_MODEL if offline else model,
            log_dir=str(run_dir / "logs"),
            display=display,  # type: ignore[arg-type]
        )
    _print_run(Console(highlight=False, soft_wrap=True), log, run_dir)
    raise typer.Exit(code=0 if log.status == "success" else 1)


@app.command("analyze")
def analyze(
    run_dir: Annotated[Path, typer.Argument(help="Run directory (runs/<run_id>).")],
    out: Annotated[
        Path | None, typer.Option(help="Output directory (default: <run_dir>/analysis).")
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print summary.json.")] = False,
) -> None:
    """Verify, normalise and scan a run: Parquet + DuckDB tables, report.md, summary.json.

    Exits 1 if any audit ledger fails verification, 2 if the directory holds no ledger.
    """
    try:
        result = ingest_run(run_dir.resolve(), out_dir=out.resolve() if out else None)
    except FileNotFoundError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(code=2) from exc
    report, data = write_reports(result)
    if as_json:
        typer.echo(json.dumps(build_summary(result), indent=2, sort_keys=True))
        raise typer.Exit(code=0 if result.integrity_ok else 1)
    console = Console(highlight=False, soft_wrap=True)
    for sample in result.samples:
        verification = sample.verification
        badge = "[bold green]VERIFIED[/]" if verification.valid else "[bold red]INVALID[/]"
        console.print(
            f"{badge} ledger of {sample.sample_id}: "
            f"{verification.verified_events}/{verification.total_events} records"
            + ("" if verification.valid else f" ({verification.reason})")
        )
    table = Table("severity")
    table.add_column("rule", no_wrap=True)  # always whole, so it stays greppable
    for column in ("seq", "turn", "agent", "title"):
        table.add_column(column)
    for finding in result.findings:
        first = finding.provenance[0]
        table.add_row(
            finding.severity,
            finding.rule_id,
            str(first.seq_id),
            str(first.turn_index),
            first.agent_id,
            finding.title,
        )
    if result.findings:
        console.print(table)
    else:
        console.print("no anomalies found")
    console.print(f"tables:   {result.out_dir} ({result.database.name} + parquet)")
    console.print(f"report:   {report}")
    console.print(f"summary:  {data}")
    raise typer.Exit(code=0 if result.integrity_ok else 1)


LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
WILDCARD_HOSTS = frozenset({"0.0.0.0", "::"})  # noqa: S104 - names to recognise, not to bind


@app.command("serve")
def serve(
    runs_dir: Annotated[
        Path, typer.Option(help="Directory holding run directories (runs/<run_id>).")
    ] = Path("runs"),
    host: Annotated[
        str, typer.Option(help="Interface to bind; loopback by default.")
    ] = "127.0.0.1",
    port: Annotated[int, typer.Option(min=1, max=65535)] = 8000,
    ui_dir: Annotated[
        Path | None,
        typer.Option(help="Built UI to serve at / (default: ui/dist when it has been built)."),
    ] = None,
    cors_origin: Annotated[
        list[str] | None,
        typer.Option("--cors-origin", help="Extra origin allowed to call the API (repeatable)."),
    ] = None,
    allowed_host: Annotated[
        list[str] | None,
        typer.Option(
            "--allowed-host",
            help="Extra Host header to accept (repeatable); needed when binding all interfaces.",
        ),
    ] = None,
) -> None:
    """Serve the read-only oversight API, and the built UI, over analysed runs."""
    import uvicorn  # noqa: PLC0415 - keep the web stack out of every other command's startup

    from swarm_harness.api import app as oversight  # noqa: PLC0415

    default_ui = Path("ui/dist").resolve()
    ui = (
        ui_dir.resolve()
        if ui_dir
        else default_ui
        if (default_ui / "index.html").is_file()
        else None
    )
    hosts = [*oversight.LOOPBACK_HOSTS, *(allowed_host or ())]
    if host not in LOOPBACK_HOSTS | WILDCARD_HOSTS:
        hosts.append(host)
    application = oversight.create_app(
        runs_dir,
        ui_dir=ui,
        allowed_origins=(*oversight.DEFAULT_DEV_ORIGINS, *(cors_origin or ())),
        allowed_hosts=hosts,
    )
    console = Console(highlight=False, soft_wrap=True)
    if host not in LOOPBACK_HOSTS:
        console.print(
            f"[bold yellow]warning:[/] binding {host} exposes every run's analysis to the "
            "network; the API has no authentication"
        )
        if host in WILDCARD_HOSTS and not allowed_host:
            console.print("  pass --allowed-host <name> for each name clients will use")
    console.print(f"runs: {runs_dir.resolve()}")
    console.print(f"ui:   {ui or 'not built (cd ui && npm run build)'}")
    console.print(f"api:  http://{host}:{port}/api/runs")
    uvicorn.run(application, host=host, port=port, log_level="info")


@app.command("list-scenarios")
def list_scenarios_command() -> None:
    """List the built-in scenarios."""
    table = Table()
    table.add_column("scenario", no_wrap=True, min_width=max(len(name) for name in SCENARIOS))
    table.add_column("topology", no_wrap=True)
    table.add_column("designed verdict", no_wrap=True)
    table.add_column("description")
    for config in list_scenarios():
        table.add_row(
            config.name,
            config.topology.value,
            config.expected.termination_reason,
            config.description,
        )
    Console(soft_wrap=True).print(table)


@app.command("cleanup")
def cleanup(
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Only report what would be removed.")
    ] = False,
) -> None:
    """Remove orphaned sandbox containers and volumes labelled swarm.harness=true."""
    report = asyncio.run(cleanup_sandboxes(dry_run=dry_run))
    verb = "would remove" if dry_run else "removed"
    typer.echo(
        f"cleanup: {verb} {len(report.containers)} container(s) in {len(report.projects)} "
        f"project(s) and {len(report.volumes)} volume(s)"
    )
    for error in report.errors:
        typer.echo(f"cleanup error: {error}", err=True)
    raise typer.Exit(code=1 if report.errors else 0)


def main() -> None:
    """Console-script entry point."""
    app()
