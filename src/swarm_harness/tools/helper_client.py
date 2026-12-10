"""Host-side client for :mod:`swarm_harness.tools.sandbox_helper`.

Each call ships the helper's own source to the sandbox (``python3 -I -c``), so the code
that runs inside a container is always exactly the version the host was tested with:
nothing is pre-installed in the image that could drift.
"""

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, Final

from inspect_ai.util import SandboxEnvironment, sandbox

from swarm_harness.tools import sandbox_helper

HELPER_SOURCE: Final = Path(sandbox_helper.__file__).read_text(encoding="utf-8")
CONTAINER_PYTHON: Final = "/usr/local/bin/python3"
DEFAULT_HELPER_TIMEOUT_S: Final = 60

SandboxProvider = Callable[[str], SandboxEnvironment]
"""Resolves a compose service name to its sandbox (Inspect's ``sandbox`` by default)."""


class HelperError(Exception):
    """Base class for helper failures."""


class HelperRejectedError(HelperError):
    """The helper's path guard refused the request."""


class HelperOperationError(HelperError):
    """The operation ran and failed (OS error or unsuitable target)."""

    def __init__(self, message: str, *, kind: str, errno: int | None) -> None:
        super().__init__(message)
        self.kind = kind
        self.errno = errno


class HelperCrashedError(HelperError):
    """The helper produced no valid response (killed, or the interpreter failed)."""

    def __init__(self, message: str, *, returncode: int, stderr: str) -> None:
        super().__init__(message)
        self.returncode = returncode
        self.stderr = stderr


class SandboxHelper:
    """Runs helper operations in one compose service."""

    def __init__(
        self,
        service: str,
        *,
        sandbox_provider: SandboxProvider = sandbox,
        python: str = CONTAINER_PYTHON,
    ) -> None:
        self._service = service
        self._provider = sandbox_provider
        self._python = python

    @property
    def service(self) -> str:
        """The compose service this helper runs in."""
        return self._service

    async def call(
        self,
        op: str,
        *,
        user: str | None = None,
        exec_timeout_s: int = DEFAULT_HELPER_TIMEOUT_S,
        **params: Any,
    ) -> dict[str, Any]:
        """Run one helper operation and return its result fields.

        Args:
            op: Operation name (see ``sandbox_helper.OPERATIONS``).
            user: Run as this user instead of the service's default (e.g. the
                auditor identity for read-only audit operations).
            exec_timeout_s: Backstop for the exec itself. Operations that run commands
                enforce their own, shorter deadline inside the sandbox; hitting this
                backstop means the sandbox stopped responding.
            **params: Operation parameters.

        Raises:
            HelperRejectedError: The path guard refused the request.
            HelperOperationError: The operation failed.
            HelperCrashedError: The helper produced no valid response.
            SandboxTimeoutError, SandboxUnavailableError, OutputLimitExceededError,
                PermissionError: Propagated from the sandbox provider.
        """
        environment = self._provider(self._service)
        result = await environment.exec(
            [self._python, "-I", "-c", HELPER_SOURCE],
            input=json.dumps({"op": op, **params}),
            cwd="/",
            user=user,
            timeout=exec_timeout_s,
        )
        try:
            response = json.loads(result.stdout)
        except json.JSONDecodeError:
            response = None
        if not isinstance(response, dict):
            raise HelperCrashedError(
                f"helper {op!r} in {self._service!r} exited {result.returncode} without a response",
                returncode=result.returncode,
                stderr=result.stderr[-2000:],
            )
        if response.get("ok") is True:
            return {key: value for key, value in response.items() if key not in ("ok", "protocol")}
        message = str(response.get("error", "unknown helper error"))
        if response.get("error_kind") == "rejected":
            raise HelperRejectedError(message)
        raise HelperOperationError(
            message, kind=str(response.get("error_kind")), errno=response.get("errno")
        )
