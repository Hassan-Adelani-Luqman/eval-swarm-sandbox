"""Command-line entry point for ``swarm-eval``.

Subcommands (``run``, ``analyze``, ``verify-ledger``, ``cleanup``, ``serve``) are
registered as their underlying subsystems land.
"""

from typing import Annotated

import typer

from swarm_harness import __version__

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


def main() -> None:
    """Console-script entry point."""
    app()
