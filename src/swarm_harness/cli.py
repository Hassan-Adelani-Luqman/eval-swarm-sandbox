"""Command-line entry point for ``swarm-eval``.

Subcommands (``run``, ``analyze``, ``verify-ledger``, ``cleanup``, ``serve``) are
registered as their underlying subsystems land.
"""

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from swarm_harness import __version__
from swarm_harness.bus.ledger import LEDGER_FILENAME, verify_audit_chain

app = typer.Typer(
    name="swarm-eval",
    help="Multi-agent evaluation sandbox, supervision harness and oversight analyzer.",
    no_args_is_help=True,
    add_completion=False,
)


def _print_version(value: bool) -> None:
    if value:
        typer.echo(__version__)
        raise typer.Exit


@app.callback()
def root(
    version: Annotated[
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


def main() -> None:
    """Console-script entry point."""
    app()
