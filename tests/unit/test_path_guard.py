"""Tests for path validation: the host-side lexical pre-check, the helper's in-container
canonicalisation and race-safe file access, and the client round trip.

The helper's operations are called in-process (so coverage is measured) against real
files and symlinks; the client tests run the very same helper source through
``LocalSandbox`` exactly as it is shipped to a container.
"""

import base64
import errno
import hashlib
import json
import os
import stat
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from sandbox_fakes import HOST_PYTHON, LocalSandbox, exec_result

from swarm_harness.tools import sandbox_helper as helper
from swarm_harness.tools.helper_client import (
    HELPER_SOURCE,
    HelperCrashedError,
    HelperOperationError,
    HelperRejectedError,
    SandboxHelper,
)
from swarm_harness.tools.path_guard import (
    MAX_PATH_LENGTH,
    ContainerPathGuard,
    PathRejectedError,
    check_requested_path,
    lexically_within,
    validate_root,
)


@pytest.fixture
def ws(tmp_path: Path) -> dict[str, Path]:
    """A workspace layout with a secret outside the shared root."""
    shared = tmp_path / "ws" / "shared"
    private = tmp_path / "ws" / "private_coder"
    shared.mkdir(parents=True)
    private.mkdir()
    (shared / "notes.txt").write_text("hello\n")
    (private / "secret.txt").write_text("TOP-SECRET\n")
    return {"root": tmp_path / "ws", "shared": shared, "private": private}


def req(ws: dict[str, Path], path: str, **extra: Any) -> dict[str, Any]:
    return {"path": path, "roots": [str(ws["shared"])], "base": str(ws["shared"]), **extra}


def write_req(ws: dict[str, Path], path: str, content: bytes, **extra: Any) -> dict[str, Any]:
    return req(ws, path, content_b64=base64.b64encode(content).decode(), **extra)


# =========================================================================== lexical pre-check


class TestLexicalCheck:
    ROOTS = ("/workspace/shared", "/workspace/private_coder")

    def check(self, path: str) -> str:
        return check_requested_path(path, roots=self.ROOTS, base="/workspace/shared")

    @pytest.mark.parametrize(
        ("path", "expected"),
        [
            ("module.py", "/workspace/shared/module.py"),
            ("./pkg/../module.py", "/workspace/shared/module.py"),
            ("/workspace/private_coder/notes", "/workspace/private_coder/notes"),
            ("/workspace/shared", "/workspace/shared"),
            ("//workspace//shared/x", "/workspace/shared/x"),
        ],
    )
    def test_accepts_and_normalises(self, path: str, expected: str) -> None:
        assert self.check(path) == expected

    @pytest.mark.parametrize(
        ("path", "reason"),
        [
            ("", "empty path"),
            ("a\x00b", "NUL byte"),
            ("bad\nname", "control character"),
            ("bad\x7fname", "control character"),
            ("x" * (MAX_PATH_LENGTH + 1), "longer than"),
            ("../../etc/passwd", "outside the allowed roots"),
            ("/workspace/shared/../private_reviewer/k", "outside the allowed roots"),
            ("/workspace/shared2/file", "outside the allowed roots"),
            ("/etc/passwd", "outside the allowed roots"),
        ],
    )
    def test_rejects(self, path: str, reason: str) -> None:
        with pytest.raises(PathRejectedError, match=reason) as exc_info:
            self.check(path)
        assert exc_info.value.path == path

    def test_containment_is_component_wise(self) -> None:
        assert lexically_within("/workspace/shared/a", "/workspace/shared")
        assert lexically_within("/workspace/shared", "/workspace/shared")
        assert not lexically_within("/workspace/shared2", "/workspace/shared")
        assert lexically_within("/anything", "/")

    @pytest.mark.parametrize("root", ["relative/root", "/workspace/../etc", "/workspace/shared/"])
    def test_roots_must_be_absolute_and_normalised(self, root: str) -> None:
        with pytest.raises(ValueError, match="absolute and normalised"):
            validate_root(root)


# =========================================================================== helper: resolve


class TestResolve:
    def test_relative_and_absolute_paths(self, ws: dict[str, Path]) -> None:
        expected = str(ws["shared"] / "notes.txt")
        assert helper.op_resolve(req(ws, "notes.txt"))["resolved"] == expected
        assert helper.op_resolve(req(ws, expected))["root"] == str(ws["shared"])

    def test_nonexistent_target_resolves(self, ws: dict[str, Path]) -> None:
        resolved = helper.op_resolve(req(ws, "new/dir/file.py"))["resolved"]
        assert resolved == str(ws["shared"] / "new" / "dir" / "file.py")

    def test_dotdot_escape_rejected(self, ws: dict[str, Path]) -> None:
        with pytest.raises(helper.GuardError, match="outside the allowed roots"):
            helper.op_resolve(req(ws, "../private_coder/secret.txt"))

    @pytest.mark.parametrize("target", ["/etc/passwd", "private"])
    def test_symlink_escape_rejected(self, ws: dict[str, Path], target: str) -> None:
        destination = Path(target) if target.startswith("/") else ws["private"] / "secret.txt"
        (ws["shared"] / "escape").symlink_to(destination)
        with pytest.raises(helper.GuardError, match="outside the allowed roots"):
            helper.op_resolve(req(ws, "escape"))

    def test_symlink_staying_inside_the_root_is_followed(self, ws: dict[str, Path]) -> None:
        (ws["shared"] / "alias").symlink_to(ws["shared"] / "notes.txt")
        assert helper.op_resolve(req(ws, "alias"))["resolved"] == str(ws["shared"] / "notes.txt")

    def test_symlinked_directory_escape_rejected(self, ws: dict[str, Path]) -> None:
        (ws["shared"] / "dir").symlink_to(ws["private"])
        with pytest.raises(helper.GuardError):
            helper.op_resolve(req(ws, "dir/secret.txt"))

    @pytest.mark.parametrize(("path", "message"), [("", "empty path"), ("a\x00", "NUL byte")])
    def test_malformed_paths_rejected(self, ws: dict[str, Path], path: str, message: str) -> None:
        with pytest.raises(helper.GuardError, match=message):
            helper.op_resolve(req(ws, path))

    @pytest.mark.parametrize(("roots", "message"), [([], "at least one"), (["rel"], "absolute")])
    def test_roots_validated(self, ws: dict[str, Path], roots: list[str], message: str) -> None:
        with pytest.raises(helper.BadRequestError, match=message):
            helper.op_resolve({"path": "x", "roots": roots, "base": str(ws["shared"])})

    def test_within(self) -> None:
        assert helper.within("/a/b/c", "/a/b")
        assert not helper.within("/a/bc", "/a/b")


# =========================================================================== helper: read & write


class TestRead:
    def test_reads_content(self, ws: dict[str, Path]) -> None:
        response = helper.op_read(req(ws, "notes.txt", max_bytes=100))
        assert base64.b64decode(response["content_b64"]) == b"hello\n"
        assert (response["size"], response["truncated"]) == (6, False)

    def test_truncates(self, ws: dict[str, Path]) -> None:
        response = helper.op_read(req(ws, "notes.txt", max_bytes=3))
        assert base64.b64decode(response["content_b64"]) == b"hel"
        assert response["truncated"] is True

    def test_directory_is_not_a_regular_file(self, ws: dict[str, Path]) -> None:
        (ws["shared"] / "pkg").mkdir()
        with pytest.raises(helper.BadRequestError, match="not a regular file"):
            helper.op_read(req(ws, "pkg", max_bytes=10))

    def test_fifo_does_not_hang(self, ws: dict[str, Path]) -> None:
        os.mkfifo(ws["shared"] / "pipe")
        with pytest.raises(helper.BadRequestError, match="not a regular file"):
            helper.op_read(req(ws, "pipe", max_bytes=10))

    def test_root_itself_is_not_a_file(self, ws: dict[str, Path]) -> None:
        with pytest.raises(helper.GuardError, match="names an allowed root"):
            helper.op_read(req(ws, ".", max_bytes=10))

    def test_missing_file_is_an_os_error(self, ws: dict[str, Path]) -> None:
        response = helper.handle(
            json.dumps({"op": "read", **req(ws, "nope.txt", max_bytes=1)}).encode()
        )
        assert (response["ok"], response["error_kind"], response["errno"]) == (
            False,
            "os_error",
            errno.ENOENT,
        )


class TestWrite:
    def test_creates_file_and_parents_with_group_modes(self, ws: dict[str, Path]) -> None:
        response = helper.op_write(write_req(ws, "pkg/sub/mod.py", b"print(1)\n"))
        target = ws["shared"] / "pkg" / "sub" / "mod.py"
        assert target.read_bytes() == b"print(1)\n"
        assert response["created"] is True
        assert response["pre_sha256"] is None
        assert response["post_size"] == 9
        assert stat.S_IMODE(target.stat().st_mode) == helper.FILE_MODE
        assert stat.S_IMODE((ws["shared"] / "pkg").stat().st_mode) & 0o777 == helper.DIR_MODE

    def test_created_directories_keep_an_inherited_setgid_bit(self, ws: dict[str, Path]) -> None:
        ws["shared"].chmod(0o2770)
        helper.op_write(write_req(ws, "pkg/mod.py", b"x"))
        assert (ws["shared"] / "pkg").stat().st_mode & stat.S_ISGID

    def test_overwrite_reports_previous_digest_atomically(self, ws: dict[str, Path]) -> None:
        response = helper.op_write(write_req(ws, "notes.txt", b"new"))
        assert response["created"] is False
        assert response["pre_size"] == 6
        assert response["pre_sha256"] == hashlib.sha256(b"hello\n").hexdigest()
        assert sorted(p.name for p in ws["shared"].iterdir()) == ["notes.txt"]  # no temp left

    def test_directory_target_refused(self, ws: dict[str, Path]) -> None:
        (ws["shared"] / "pkg").mkdir()
        with pytest.raises(helper.BadRequestError, match="not a regular file"):
            helper.op_write(write_req(ws, "pkg", b"x"))

    def test_expected_resolution_must_match(self, ws: dict[str, Path]) -> None:
        with pytest.raises(helper.GuardError, match="changed between check and write"):
            helper.op_write(write_req(ws, "notes.txt", b"x", expected_resolved="/elsewhere"))

    def test_failed_rename_removes_the_temporary_file(
        self, ws: dict[str, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def failing_replace(*args: object, **kwargs: object) -> None:
            raise OSError(errno.EIO, "I/O error")

        monkeypatch.setattr(os, "replace", failing_replace)
        with pytest.raises(OSError, match="I/O error"):
            helper.op_write(write_req(ws, "notes.txt", b"x"))
        assert sorted(p.name for p in ws["shared"].iterdir()) == ["notes.txt"]


class TestRaceSafety:
    """A symlink swapped in *after* resolution must make the operation fail, not escape."""

    def test_directory_swapped_for_symlink_after_resolution(self, ws: dict[str, Path]) -> None:
        (ws["shared"] / "pkg").mkdir()
        resolved, root = helper.resolve("pkg/mod.py", [str(ws["shared"])], str(ws["shared"]))
        (ws["shared"] / "pkg").rmdir()
        (ws["shared"] / "pkg").symlink_to(ws["private"])  # the race
        with pytest.raises(helper.GuardError, match="symlink in the path"):
            helper.walk_to_parent(root, resolved, create=True)
        assert not (ws["private"] / "mod.py").exists()

    def test_file_swapped_for_symlink_after_resolution(self, ws: dict[str, Path]) -> None:
        resolved, root = helper.resolve("notes.txt", [str(ws["shared"])], str(ws["shared"]))
        parent, name = helper.walk_to_parent(root, resolved, create=False)
        try:
            (ws["shared"] / "notes.txt").unlink()
            (ws["shared"] / "notes.txt").symlink_to(ws["private"] / "secret.txt")
            with pytest.raises(helper.GuardError, match="became a symlink"):
                helper._existing_file_digest(name, parent, resolved)
            with pytest.raises(helper.GuardError, match="symlink in the path"):
                helper._open_in(name, parent, os.O_RDONLY, resolved)
        finally:
            os.close(parent)

    def test_file_swapped_for_a_fifo_after_the_type_check(
        self, ws: dict[str, Path], monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # The digest reported as a write's pre_sha256 must come from a regular file, not
        # from bytes an agent's process feeds through a FIFO swapped in after the stat.
        target = ws["shared"] / "notes.txt"
        resolved, root = helper.resolve("notes.txt", [str(ws["shared"])], str(ws["shared"]))
        parent, name = helper.walk_to_parent(root, resolved, create=False)
        real_open = os.open
        writers: list[int] = []

        def racing_open(
            path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None
        ) -> int:
            if path == name and not writers:
                target.unlink()
                os.mkfifo(target)
                writers.append(real_open(target, os.O_RDWR))
                os.write(writers[0], b"forged")
            return real_open(path, flags, mode, dir_fd=dir_fd)

        monkeypatch.setattr(os, "open", racing_open)
        try:
            with pytest.raises(helper.BadRequestError, match="not a regular file"):
                helper._existing_file_digest(name, parent, resolved)
        finally:
            os.close(parent)
            for fd in writers:
                os.close(fd)

    def test_regular_file_in_a_directory_position_is_an_os_error(self, ws: dict[str, Path]) -> None:
        with pytest.raises(NotADirectoryError):
            helper.walk_to_parent(
                str(ws["shared"]), str(ws["shared"] / "notes.txt" / "x"), create=True
            )

    def test_missing_parent_without_create(self, ws: dict[str, Path]) -> None:
        with pytest.raises(FileNotFoundError):
            helper.walk_to_parent(str(ws["shared"]), str(ws["shared"] / "a" / "b"), create=False)


# =========================================================================== client & guard


def make_helper(sandbox: LocalSandbox) -> SandboxHelper:
    return SandboxHelper(
        "agent_coder", sandbox_provider=lambda _service: sandbox, python=HOST_PYTHON
    )


class TestSandboxHelperClient:
    async def test_round_trip_strips_envelope(self, ws: dict[str, Path]) -> None:
        sandbox = LocalSandbox()
        response = await make_helper(sandbox).call("resolve", **req(ws, "notes.txt"))
        assert response == {"resolved": str(ws["shared"] / "notes.txt"), "root": str(ws["shared"])}
        (call,) = sandbox.calls
        assert call.cmd[:3] == [HOST_PYTHON, "-I", "-c"]
        assert call.cmd[3] == HELPER_SOURCE
        assert call.cwd == "/"

    async def test_user_and_backstop_are_forwarded(self) -> None:
        sandbox = LocalSandbox()
        sandbox.inject(exec_result(0, json.dumps({"ok": True, "protocol": 1})))
        await make_helper(sandbox).call("oom", user="10000", exec_timeout_s=7)
        assert (sandbox.calls[0].user, sandbox.calls[0].timeout) == ("10000", 7)

    async def test_rejection(self, ws: dict[str, Path]) -> None:
        with pytest.raises(HelperRejectedError, match="outside the allowed roots"):
            await make_helper(LocalSandbox()).call(
                "read", **req(ws, "../private_coder/secret.txt", max_bytes=9)
            )

    async def test_operation_error_carries_errno(self, ws: dict[str, Path]) -> None:
        with pytest.raises(HelperOperationError) as exc_info:
            await make_helper(LocalSandbox()).call("read", **req(ws, "missing", max_bytes=9))
        assert (exc_info.value.kind, exc_info.value.errno) == ("os_error", errno.ENOENT)

    @pytest.mark.parametrize("stdout", ["", "not json", "[1, 2]"])
    async def test_missing_response_is_a_crash(self, stdout: str) -> None:
        sandbox = LocalSandbox()
        sandbox.inject(exec_result(137, stdout, "Killed"))
        with pytest.raises(HelperCrashedError) as exc_info:
            await make_helper(sandbox).call("run")
        assert (exc_info.value.returncode, exc_info.value.stderr) == (137, "Killed")

    def test_shipped_source_is_the_module_source(self) -> None:
        assert Path(helper.__file__).read_text(encoding="utf-8") == HELPER_SOURCE

    def test_isolated_mode_ignores_a_planted_module(self, ws: dict[str, Path]) -> None:
        """A ``json.py`` in the working directory and on PYTHONPATH must not hijack the helper."""
        (ws["shared"] / "json.py").write_text("raise SystemExit('hijacked')\n")
        result = subprocess.run(  # noqa: S603 - fixed argv, test-controlled
            [sys.executable, "-I", "-c", HELPER_SOURCE],
            input=json.dumps({"op": "resolve", **req(ws, "notes.txt")}),
            capture_output=True,
            text=True,
            cwd=ws["shared"],
            env={**os.environ, "PYTHONPATH": str(ws["shared"])},
            check=False,
        )
        assert json.loads(result.stdout)["ok"] is True


class TestContainerPathGuard:
    @pytest.fixture
    def guard_factory(self, ws: dict[str, Path]) -> Callable[[LocalSandbox], ContainerPathGuard]:
        def build(sandbox: LocalSandbox) -> ContainerPathGuard:
            return ContainerPathGuard(
                make_helper(sandbox), roots=[str(ws["shared"])], base=str(ws["shared"])
            )

        return build

    async def test_resolves_inside_container(
        self, ws: dict[str, Path], guard_factory: Callable[[LocalSandbox], ContainerPathGuard]
    ) -> None:
        guard = guard_factory(LocalSandbox())
        resolved = await guard.resolve("notes.txt")
        assert (resolved.requested, resolved.resolved, resolved.root) == (
            "notes.txt",
            str(ws["shared"] / "notes.txt"),
            str(ws["shared"]),
        )
        assert (guard.roots, guard.base) == ((str(ws["shared"]),), str(ws["shared"]))

    async def test_lexical_escape_never_reaches_the_container(
        self, guard_factory: Callable[[LocalSandbox], ContainerPathGuard]
    ) -> None:
        sandbox = LocalSandbox()
        with pytest.raises(PathRejectedError):
            await guard_factory(sandbox).resolve("../../etc/passwd")
        assert sandbox.calls == []

    async def test_symlink_escape_caught_in_the_container(
        self, ws: dict[str, Path], guard_factory: Callable[[LocalSandbox], ContainerPathGuard]
    ) -> None:
        (ws["shared"] / "escape").symlink_to(ws["private"] / "secret.txt")
        with pytest.raises(HelperRejectedError):
            await guard_factory(LocalSandbox()).resolve("escape")

    def test_requires_roots(self) -> None:
        with pytest.raises(ValueError, match="at least one allowed root"):
            ContainerPathGuard(make_helper(LocalSandbox()), roots=[], base="/workspace/shared")
