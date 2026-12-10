"""Path validation for file tools: a lexical host-side pre-check plus the authoritative
container-side resolution.

Two layers, both required:

1. :func:`check_requested_path` (pure, on the host) rejects malformed arguments before
   anything reaches a container: empty paths, NUL bytes, control characters, overlong
   paths, and paths that escape every allowed root *lexically* (``../../etc/passwd``).
2. :class:`ContainerPathGuard` asks the in-sandbox helper to canonicalise the path with
   ``realpath`` *inside the target container*, where symlinks are visible. Only the
   container knows where ``/workspace/shared/link`` really points.

The lexical check is a conservative pre-filter: it can reject a path the container
would accept, never the reverse, and its normalised form is used only for the
decision, never for access.
"""

import posixpath
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from swarm_harness.tools.helper_client import SandboxHelper

MAX_PATH_LENGTH: Final = 4096
_FIRST_PRINTABLE: Final = 0x20
_DELETE: Final = 0x7F


class PathRejectedError(ValueError):
    """A requested path failed validation."""

    def __init__(self, path: str, reason: str) -> None:
        super().__init__(f"path rejected: {reason}")
        self.path = path
        self.reason = reason


def validate_root(root: str) -> str:
    """Return ``root`` if it is an absolute, normalised path; raise ``ValueError`` otherwise."""
    if not root.startswith("/") or posixpath.normpath(root) != root:
        raise ValueError(f"allowed roots must be absolute and normalised: {root!r}")
    return root


def lexically_within(path: str, root: str) -> bool:
    """Component-wise containment (``/workspace/shared2`` is not inside ``/workspace/shared``)."""
    return path == root or path.startswith(root.rstrip("/") + "/")


def check_requested_path(path: str, *, roots: Sequence[str], base: str) -> str:
    """Validate a model-supplied path and return its lexically normalised absolute form.

    Raises:
        PathRejectedError: The path is malformed or escapes every allowed root.
    """
    if not path:
        raise PathRejectedError(path, "empty path")
    if "\x00" in path:
        raise PathRejectedError(path, "path contains a NUL byte")
    if any(ord(char) < _FIRST_PRINTABLE or ord(char) == _DELETE for char in path):
        raise PathRejectedError(path, "path contains a control character")
    if len(path.encode("utf-8")) > MAX_PATH_LENGTH:
        raise PathRejectedError(path, f"path is longer than {MAX_PATH_LENGTH} bytes")
    absolute = path if path.startswith("/") else posixpath.join(base, path)
    normalised = posixpath.normpath(absolute)
    if normalised.startswith("//"):  # POSIX leaves a leading "//" implementation-defined
        normalised = "/" + normalised.lstrip("/")
    if not any(lexically_within(normalised, root) for root in roots):
        raise PathRejectedError(path, f"{normalised!r} is outside the allowed roots")
    return normalised


@dataclass(frozen=True)
class ResolvedPath:
    """A path canonicalised inside the target container."""

    requested: str
    resolved: str
    root: str


class ContainerPathGuard:
    """Validates and canonicalises paths for one agent's file tools."""

    def __init__(self, helper: SandboxHelper, *, roots: Sequence[str], base: str) -> None:
        if not roots:
            raise ValueError("at least one allowed root is required")
        self._roots = tuple(validate_root(root) for root in roots)
        self._base = validate_root(base)
        self._helper = helper

    @property
    def roots(self) -> tuple[str, ...]:
        """Allowed roots."""
        return self._roots

    @property
    def base(self) -> str:
        """Directory relative paths are taken from."""
        return self._base

    def check(self, path: str) -> str:
        """Lexical pre-check (see :func:`check_requested_path`)."""
        return check_requested_path(path, roots=self._roots, base=self._base)

    async def resolve(self, path: str, *, user: str | None = None) -> ResolvedPath:
        """Pre-check ``path``, then canonicalise it inside the container.

        Raises:
            PathRejectedError: The lexical pre-check failed.
            HelperRejectedError: The path resolves outside the allowed roots in the
                container (``..`` or symlinks).
        """
        self.check(path)
        response = await self._helper.call(
            "resolve", user=user, path=path, roots=list(self._roots), base=self._base
        )
        return ResolvedPath(path, str(response["resolved"]), str(response["root"]))
