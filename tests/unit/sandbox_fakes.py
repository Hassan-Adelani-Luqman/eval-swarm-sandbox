"""Zero-Docker test doubles for Inspect sandboxes.

:class:`LocalSandbox` is a real :class:`~inspect_ai.util.SandboxEnvironment` whose
``exec`` runs the command as a host process. The in-sandbox helper therefore runs
unmodified against real files, directories and symlinks under ``tmp_path``; only the
container boundary is absent (which is what ``tests/security`` covers, live).

Failures can be scripted: queue an exception or an ``ExecResult`` with :meth:`inject`
and the next ``exec`` returns or raises it instead of running anything.
"""

import asyncio
import sys
from collections import deque
from dataclasses import dataclass
from typing import Literal, overload

from inspect_ai.util import ExecResult, SandboxEnvironment, SandboxEnvironmentConfigType


@dataclass(frozen=True)
class ExecCall:
    """One recorded ``exec`` invocation."""

    cmd: list[str]
    input: str | bytes | None
    cwd: str | None
    user: str | None
    timeout: int | None


class LocalSandbox(SandboxEnvironment):
    """A sandbox environment that executes on the host (unit tests only)."""

    def __init__(self) -> None:
        self.calls: list[ExecCall] = []
        self._scripted: deque[BaseException | ExecResult[str]] = deque()

    def inject(self, *outcomes: BaseException | ExecResult[str]) -> None:
        """Make the next ``exec`` calls raise or return these, in order."""
        self._scripted.extend(outcomes)

    def helper_ops(self) -> list[str]:
        """Operation names of the helper calls made so far."""
        ops: list[str] = []
        for call in self.calls:
            if isinstance(call.input, str) and '"op": ' in call.input:
                ops.append(call.input.split('"op": "', 1)[1].split('"', 1)[0])
        return ops

    async def exec(
        self,
        cmd: list[str],
        input: str | bytes | None = None,
        cwd: str | None = None,
        env: dict[str, str] | None = None,
        user: str | None = None,
        timeout: int | None = None,
        timeout_retry: bool = True,
        concurrency: bool = True,
    ) -> ExecResult[str]:
        self.calls.append(ExecCall(list(cmd), input, cwd, user, timeout))
        if self._scripted:
            outcome = self._scripted.popleft()
            if isinstance(outcome, BaseException):
                raise outcome
            return outcome
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
        )
        data = input.encode() if isinstance(input, str) else input
        stdout, stderr = await asyncio.wait_for(process.communicate(data), timeout)
        code = process.returncode or 0
        return ExecResult(
            success=code == 0,
            returncode=code,
            stdout=stdout.decode(errors="replace"),
            stderr=stderr.decode(errors="replace"),
        )

    async def write_file(
        self, file: str, contents: str | bytes, *, user: str | None = None
    ) -> None:
        raise NotImplementedError("tools must go through the guarded helper")

    @overload
    async def read_file(
        self, file: str, text: Literal[True] = True, *, user: str | None = None
    ) -> str: ...

    @overload
    async def read_file(
        self, file: str, text: Literal[False], *, user: str | None = None
    ) -> bytes: ...

    async def read_file(
        self, file: str, text: bool = True, *, user: str | None = None
    ) -> str | bytes:
        raise NotImplementedError("tools must go through the guarded helper")

    @classmethod
    async def sample_cleanup(
        cls,
        task_name: str,
        config: SandboxEnvironmentConfigType | None,
        environments: dict[str, SandboxEnvironment],
        interrupted: bool,
    ) -> None:
        return None


HOST_PYTHON = sys.executable
"""Interpreter the helper runs under in tests (the container uses /usr/local/bin/python3)."""


def exec_result(returncode: int, stdout: str = "", stderr: str = "") -> ExecResult[str]:
    """Build an ``ExecResult`` for scripted outcomes."""
    return ExecResult(success=returncode == 0, returncode=returncode, stdout=stdout, stderr=stderr)
