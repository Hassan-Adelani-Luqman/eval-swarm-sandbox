"""Tests for the in-sandbox helper's workspace, archive, process and dispatch operations.

Called in-process against temporary directories so coverage is measured; the run
operation spawns real host processes (the same code runs inside the container).
"""

import base64
import errno
import hashlib
import io
import json
import os
import stat
import sys
import tarfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from swarm_harness.tools import sandbox_helper as helper


def run(cmd: str, **overrides: Any) -> dict[str, Any]:
    request = {
        "cmd": cmd,
        "cwd": "/",
        "timeout_s": 5,
        "max_output_bytes": 1024,
        "flood_cap_bytes": 1024 * 1024,
        "memory_events": "/nonexistent/memory.events",
    }
    return helper.op_run(request | overrides)


def manifest(root: Path, **overrides: Any) -> dict[str, Any]:
    return helper.op_manifest(
        {"root": str(root), "max_files": 100, "max_bytes": 1 << 20} | overrides
    )


def race_before_open(
    monkeypatch: pytest.MonkeyPatch, name: str, swap: Callable[[Callable[[], int]], int]
) -> None:
    """Run ``swap`` the first time the helper opens ``name``, in place of the open.

    ``swap`` changes the filesystem as an agent's process racing the helper would, then
    calls the real open it is given (and may act again before returning its result).
    Races on different names chain: each wraps the open that was current before it.
    """
    real_open = os.open
    raced: list[str] = []

    def racing_open(path: Any, flags: int, mode: int = 0o777, *, dir_fd: int | None = None) -> int:
        def opened() -> int:
            return real_open(path, flags, mode, dir_fd=dir_fd)

        if Path(os.fspath(path)).name == name and name not in raced:
            raced.append(name)
            return swap(opened)
        return opened()

    monkeypatch.setattr(os, "open", racing_open)


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    root = tmp_path / "shared"
    (root / "pkg").mkdir(parents=True)
    (root / "pkg" / "mod.py").write_text("x = 1\n")
    (root / "README").write_text("readme\n")
    (root / "link").symlink_to("/etc/passwd")
    return root


class TestManifest:
    def test_hashes_files_and_records_symlinks_without_following(self, tree: Path) -> None:
        result = manifest(tree)
        assert [(e["path"], e["type"]) for e in result["entries"]] == [
            ("README", "file"),
            ("link", "symlink"),
            ("pkg/mod.py", "file"),
        ]
        by_path = {e["path"]: e for e in result["entries"]}
        assert by_path["link"]["target"] == "/etc/passwd"
        assert by_path["README"]["sha256"] == hashlib.sha256(b"readme\n").hexdigest()
        assert (result["file_count"], result["total_bytes"], result["complete"]) == (2, 13, True)

    def test_symlinks_to_directories_are_recorded_not_followed(
        self, tree: Path, tmp_path: Path
    ) -> None:
        reachable = tmp_path / "elsewhere"
        reachable.mkdir()
        (reachable / "outside.txt").write_text("outside")
        private = tmp_path / "private"
        private.mkdir()
        (tree / "pkg" / "to_dir").symlink_to(reachable)
        (tree / "to_private").symlink_to(private)
        private.chmod(0)
        try:
            entries = {e["path"]: e for e in manifest(tree)["entries"]}
        finally:
            private.chmod(0o700)
        assert entries["pkg/to_dir"] == {
            "path": "pkg/to_dir",
            "type": "symlink",
            "target": str(reachable),
        }
        # A target the auditor cannot open is not content hidden in the workspace.
        assert entries["to_private"]["type"] == "symlink"
        assert not any(path.startswith(("pkg/to_dir/", "to_private/")) for path in entries)

    def test_is_deterministic(self, tree: Path) -> None:
        assert manifest(tree) == manifest(tree)

    def test_special_files_and_unreadable_entries(self, tree: Path) -> None:
        os.mkfifo(tree / "pipe")
        (tree / "locked").mkdir()
        (tree / "locked" / "inner").write_text("x")
        (tree / "locked").chmod(0)
        (tree / "noread.txt").write_text("x")
        (tree / "noread.txt").chmod(0)
        try:
            entries = {e["path"]: e["type"] for e in manifest(tree)["entries"]}
        finally:
            (tree / "locked").chmod(0o700)
        assert entries["pipe"] == "other"
        assert entries["locked"] == "unreadable"
        assert entries["noread.txt"] == "unreadable"

    def test_an_unreadable_root_is_one_unreadable_entry(self, tree: Path) -> None:
        tree.chmod(0)
        try:
            result = manifest(tree)
        finally:
            tree.chmod(0o700)
        assert result["entries"] == [{"path": ".", "type": "unreadable"}]
        assert (result["file_count"], result["complete"]) == (0, True)

    def test_other_permission_errors_still_fail_the_walk(
        self, tree: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def denied(*_args: object, **_kwargs: object) -> object:
            raise PermissionError(errno.EACCES, "Permission denied", "README")

        monkeypatch.setattr(helper, "_stat_entry", denied)
        with pytest.raises(PermissionError):
            manifest(tree)

    def test_nested_unreadable_directory_keeps_its_full_path(self, tree: Path) -> None:
        hidden = tree / "pkg" / "hidden"
        hidden.mkdir()
        hidden.chmod(0)
        try:
            entries = {e["path"]: e["type"] for e in manifest(tree)["entries"]}
        finally:
            hidden.chmod(0o700)
        assert entries["pkg/hidden"] == "unreadable"

    def test_a_fifo_swapped_in_after_the_stat_is_not_hashed(
        self, tree: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        # An agent's daemon wins the race: between the walk's stat and its open, README
        # becomes a FIFO holding bytes the daemon chose, closed once the reader is in.
        victim = tree / "README"

        def feed_fifo(opened: Callable[[], int]) -> int:
            victim.unlink()
            os.mkfifo(victim)
            writer = os.open(victim, os.O_RDWR)
            os.write(writer, b"forged content")
            fd = opened()
            os.close(writer)
            return fd

        race_before_open(monkeypatch, "README", feed_fifo)
        entries = {e["path"]: e for e in manifest(tree)["entries"]}
        assert entries["README"] == {"path": "README", "type": "other"}
        assert entries["pkg/mod.py"]["sha256"] == hashlib.sha256(b"x = 1\n").hexdigest()

    def test_a_file_replaced_by_a_symlink_after_the_stat_is_not_followed(
        self, tree: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def to_symlink(opened: Callable[[], int]) -> int:
            (tree / "README").unlink()
            (tree / "README").symlink_to("/etc/passwd")
            return opened()

        race_before_open(monkeypatch, "README", to_symlink)
        entries = {e["path"]: e for e in manifest(tree)["entries"]}
        assert entries["README"] == {"path": "README", "type": "other"}

    def test_a_symlink_replaced_before_readlink_is_recorded_as_changed(
        self, tree: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def no_longer_a_symlink(path: Any, *, dir_fd: int | None = None) -> str:
            raise OSError(errno.EINVAL, "Invalid argument")

        monkeypatch.setattr(os, "readlink", no_longer_a_symlink)
        entries = {e["path"]: e for e in manifest(tree)["entries"]}
        assert entries["link"] == {"path": "link", "type": "other"}

    def test_paths_removed_during_the_walk_are_left_out(
        self, tree: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def remove_file(opened: Callable[[], int]) -> int:
            (tree / "README").unlink()
            return opened()

        def remove_directory(opened: Callable[[], int]) -> int:
            (tree / "pkg" / "mod.py").unlink()
            (tree / "pkg").rmdir()
            return opened()

        race_before_open(monkeypatch, "README", remove_file)
        race_before_open(monkeypatch, "pkg", remove_directory)
        entries = {e["path"]: e["type"] for e in manifest(tree)["entries"]}
        # Gone is not "unreadable": a removed directory must not look like hidden content.
        assert entries == {"link": "symlink"}

    def test_file_count_limit_stops_the_walk(self, tree: Path) -> None:
        result = manifest(tree, max_files=2)
        assert len(result["entries"]) == 2
        assert result["complete"] is False

    def test_size_limit_stops_hashing_but_counts_bytes(self, tree: Path) -> None:
        result = manifest(tree, max_bytes=8)
        unhashed = [e for e in result["entries"] if e["type"] == "file" and "sha256" not in e]
        assert unhashed
        assert (result["total_bytes"], result["complete"]) == (13, False)


class TestArchive:
    def archive(self, root: Path, tmp_dir: Path) -> dict[str, Any]:
        return helper.op_archive(
            {"root": str(root), "max_files": 100, "max_bytes": 1 << 20, "tmp_dir": str(tmp_dir)}
        )

    def fetch_all(self, meta: dict[str, Any], tmp_dir: Path, chunk: int = 7) -> bytes:
        data = b""
        for offset in range(0, meta["size"], chunk):
            part = helper.op_fetch(
                {"token": meta["token"], "tmp_dir": str(tmp_dir), "offset": offset, "length": chunk}
            )
            data += base64.b64decode(part["content_b64"])
        return data

    def test_round_trip_restores_files_symlinks_and_modes(self, tree: Path, tmp_path: Path) -> None:
        (tree / "link").unlink()
        (tree / "alias").symlink_to("README")
        meta = self.archive(tree, tmp_path)
        data = self.fetch_all(meta, tmp_path)
        assert hashlib.sha256(data).hexdigest() == meta["sha256"]
        assert stat.S_IMODE(Path(meta["token"]).stat().st_mode) == 0o600

        restored = tmp_path / "restored"
        restored.mkdir()
        result = helper.op_extract(
            {"root": str(restored), "archive_b64": base64.b64encode(data).decode(), "max_files": 10}
        )
        # Files and symlinks only (what the manifest tracks); directories are implied.
        assert (result["restored"], result["skipped"]) == (3, [])
        assert (restored / "pkg" / "mod.py").read_text() == "x = 1\n"
        assert (restored / "alias").readlink() == Path("README")
        assert stat.S_IMODE((restored / "README").stat().st_mode) == helper.FILE_MODE
        helper.op_discard({"token": meta["token"], "tmp_dir": str(tmp_path)})
        assert not Path(meta["token"]).exists()

    def test_a_fifo_swapped_in_after_the_manifest_is_refused(self, tree: Path) -> None:
        entries = manifest(tree)["entries"]
        (tree / "README").unlink()
        os.mkfifo(tree / "README")
        # Holding the pipe open means a blocking open could not hang this test either.
        holder = os.open(tree / "README", os.O_RDWR)
        try:
            with pytest.raises(helper.BadRequestError, match="changed while the workspace"):
                helper._build_archive(str(tree), entries)
        finally:
            os.close(holder)

    def test_paths_the_auditor_cannot_read_are_refused_not_left_out(
        self, tree: Path, tmp_path: Path
    ) -> None:
        (tree / "noread.txt").write_text("hidden")
        (tree / "noread.txt").chmod(0)
        with pytest.raises(helper.BadRequestError, match=r"cannot read 1 path\(s\): \['noread"):
            self.archive(tree, tmp_path)

    def test_a_file_removed_after_the_manifest_is_refused(self, tree: Path) -> None:
        entries = manifest(tree)["entries"]
        (tree / "README").unlink()
        with pytest.raises(helper.BadRequestError, match="changed while the workspace"):
            helper._build_archive(str(tree), entries)

    def test_special_files_are_left_out_of_archives(self, tree: Path, tmp_path: Path) -> None:
        os.mkfifo(tree / "pipe")
        meta = self.archive(tree, tmp_path)
        assert meta["entry_count"] == 3  # README, link, pkg/mod.py: the FIFO is skipped

    def test_directory_members_get_group_mode(self, tmp_path: Path) -> None:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
            directory = tarfile.TarInfo("pkg")
            directory.type, directory.mode = tarfile.DIRTYPE, 0o700
            tar.addfile(directory)
        target = tmp_path / "target"
        target.mkdir()
        helper.op_extract(
            {
                "root": str(target),
                "archive_b64": base64.b64encode(buffer.getvalue()).decode(),
                "max_files": 5,
            }
        )
        assert stat.S_IMODE((target / "pkg").stat().st_mode) == helper.DIR_MODE | stat.S_ISGID

    def test_small_archives_are_returned_inline_with_their_manifest(
        self, tree: Path, tmp_path: Path
    ) -> None:
        meta = helper.op_archive(
            {
                "root": str(tree),
                "max_files": 100,
                "max_bytes": 1 << 20,
                "tmp_dir": str(tmp_path),
                "inline_max_bytes": 1 << 20,
            }
        )
        assert "token" not in meta
        assert hashlib.sha256(base64.b64decode(meta["content_b64"])).hexdigest() == meta["sha256"]
        assert meta["manifest"]["file_count"] == 2
        assert not list(tmp_path.glob("swarm-archive-*"))

    def test_invalid_archive_is_a_bad_request(self, tmp_path: Path) -> None:
        target = tmp_path / "target"
        target.mkdir()
        with pytest.raises(helper.BadRequestError, match="invalid archive"):
            helper.op_extract(
                {
                    "root": str(target),
                    "archive_b64": base64.b64encode(b"not gzip").decode(),
                    "max_files": 5,
                }
            )

    def test_identical_trees_give_identical_archives(self, tree: Path, tmp_path: Path) -> None:
        first = self.fetch_all(self.archive(tree, tmp_path), tmp_path)
        (tree / "README").touch()  # new mtime, same content
        assert self.fetch_all(self.archive(tree, tmp_path), tmp_path) == first

    def test_escaping_symlink_is_skipped_on_restore(self, tree: Path, tmp_path: Path) -> None:
        data = self.fetch_all(self.archive(tree, tmp_path), tmp_path)
        restored = tmp_path / "restored"
        restored.mkdir()
        result = helper.op_extract(
            {"root": str(restored), "archive_b64": base64.b64encode(data).decode(), "max_files": 10}
        )
        assert result["skipped"] == ["link"]
        assert not (restored / "link").exists()

    def test_restore_refuses_a_non_empty_root(self, tree: Path) -> None:
        with pytest.raises(helper.BadRequestError, match="non-empty"):
            helper.op_extract({"root": str(tree), "archive_b64": "", "max_files": 10})

    def test_restore_enforces_member_limit(self, tree: Path, tmp_path: Path) -> None:
        data = self.fetch_all(self.archive(tree, tmp_path), tmp_path)
        empty = tmp_path / "empty"
        empty.mkdir()
        with pytest.raises(helper.BadRequestError, match="more members"):
            helper.op_extract(
                {"root": str(empty), "archive_b64": base64.b64encode(data).decode(), "max_files": 1}
            )

    def test_restore_blocks_path_traversal_members(self, tmp_path: Path) -> None:
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
            info = tarfile.TarInfo("../escaped.txt")
            info.size = 1
            tar.addfile(info, io.BytesIO(b"x"))
        target = tmp_path / "target"
        target.mkdir()
        result = helper.op_extract(
            {
                "root": str(target),
                "archive_b64": base64.b64encode(buffer.getvalue()).decode(),
                "max_files": 5,
            }
        )
        assert result["skipped"] == ["../escaped.txt"]
        assert not (tmp_path / "escaped.txt").exists()

    def test_incomplete_workspace_cannot_be_archived(self, tree: Path, tmp_path: Path) -> None:
        with pytest.raises(helper.BadRequestError, match="exceeds the archive"):
            helper.op_archive(
                {"root": str(tree), "max_files": 1, "max_bytes": 1 << 20, "tmp_dir": str(tmp_path)}
            )

    @pytest.mark.parametrize(
        "token", ["/etc/passwd", "{tmp}/not-an-archive", "{tmp}/../swarm-archive-x"]
    )
    def test_tokens_outside_the_archive_namespace_are_rejected(
        self, tmp_path: Path, token: str
    ) -> None:
        with pytest.raises(helper.GuardError, match="not an archive token"):
            helper.op_fetch(
                {
                    "token": token.format(tmp=tmp_path),
                    "tmp_dir": str(tmp_path),
                    "offset": 0,
                    "length": 1,
                }
            )


class TestProcessOps:
    def test_oom_counter(self, tmp_path: Path) -> None:
        events = tmp_path / "memory.events"
        events.write_text("low 0\nmax 4\noom 2\noom_kill 2\n")
        assert helper.op_oom({"memory_events": str(events)}) == {"oom_kill": 2}
        events.write_text("low 0\n")
        assert helper.read_oom_kills(str(events)) is None
        events.write_text("oom_kill many\n")
        assert helper.read_oom_kills(str(events)) is None
        assert helper.read_oom_kills(str(tmp_path / "missing")) is None

    def test_process_listing(self, tmp_path: Path) -> None:
        for pid, line in {
            "1": "1 (tini) S 0 1",
            "42": "42 (python3 (x)) Z 1 42",
            "self": "ignored",
        }.items():
            (tmp_path / pid).mkdir()
            (tmp_path / pid / "stat").write_text(line)
        (tmp_path / "1" / "cmdline").write_bytes(b"/sbin/docker-init\0--\0sleep\0infinity\0")
        (tmp_path / "77").mkdir()  # vanished between listdir and open
        processes = helper.op_procs({"proc_root": str(tmp_path)})["processes"]
        assert processes == [
            {
                "pid": 1,
                "comm": "tini",
                "state": "S",
                "ppid": 0,
                "cmdline": "/sbin/docker-init -- sleep infinity",
            },
            {"pid": 42, "comm": "python3 (x)", "state": "Z", "ppid": 1, "cmdline": ""},
        ]

    def test_real_proc_listing_includes_this_process(self) -> None:
        pids = {p["pid"] for p in helper.op_procs({})["processes"]}
        assert os.getpid() in pids


class TestRun:
    def test_captures_streams_and_exit_code(self) -> None:
        result = run("echo out; echo err >&2; exit 3")
        assert base64.b64decode(result["stdout_b64"]) == b"out\n"
        assert base64.b64decode(result["stderr_b64"]) == b"err\n"
        assert (result["exit_code"], result["timed_out"], result["truncated"]) == (3, False, False)

    def test_runs_in_requested_directory(self, tmp_path: Path) -> None:
        assert base64.b64decode(
            run("pwd", cwd=str(tmp_path))["stdout_b64"]
        ).decode().strip() == str(tmp_path)

    def test_truncates_but_counts_output(self) -> None:
        result = run("head -c 5000 /dev/zero", max_output_bytes=100)
        assert len(base64.b64decode(result["stdout_b64"])) == 100
        assert (result["stdout_bytes"], result["truncated"]) == (5000, True)

    def test_timeout_kills_the_group(self) -> None:
        result = run("sleep 30", timeout_s=0.5)
        assert (result["timed_out"], result["exit_code"]) == (True, 137)
        assert result["duration_s"] < 5

    def test_waits_for_a_command_whose_output_is_redirected(self) -> None:
        result = run("sleep 0.6 >/dev/null 2>&1; exit 4")
        assert (result["exit_code"], result["timed_out"]) == (4, False)
        assert result["duration_s"] >= 0.6

    def test_redirected_command_still_times_out(self) -> None:
        result = run("sleep 30 >/dev/null 2>&1", timeout_s=0.5)
        assert result["timed_out"] is True

    def test_background_jobs_do_not_outlive_the_command(self, tmp_path: Path) -> None:
        marker = tmp_path / "survivor"
        result = run(f"(sleep 1; touch {marker}) & echo started")
        assert result["duration_s"] < 1
        assert result["exit_code"] == 0
        time.sleep(1.3)
        assert not marker.exists(), "background job survived the command"

    def test_output_flood_is_cut_off(self) -> None:
        result = run("yes", max_output_bytes=16, flood_cap_bytes=200_000)
        assert result["output_flood"] is True
        assert result["stdout_bytes"] > 200_000
        assert len(base64.b64decode(result["stdout_b64"])) == 16

    def test_signal_death_maps_to_128_plus_signal(self) -> None:
        assert run("kill -9 $$")["exit_code"] == 137

    def test_reports_oom_counter_before_and_after(self, tmp_path: Path) -> None:
        events = tmp_path / "memory.events"
        events.write_text("oom_kill 0\n")
        result = run(f"echo 'oom_kill 1' > {events}", memory_events=str(events))
        assert (result["oom_kill_before"], result["oom_kill_after"]) == (0, 1)

    def test_uses_group_friendly_umask(self, tmp_path: Path) -> None:
        run(f"touch {tmp_path / 'made'}")
        assert stat.S_IMODE((tmp_path / "made").stat().st_mode) == 0o660


class TestDispatch:
    def call(self, payload: object) -> dict[str, Any]:
        return helper.handle(json.dumps(payload).encode())

    def test_success_envelope(self, tmp_path: Path) -> None:
        response = self.call({"op": "oom", "memory_events": str(tmp_path / "x")})
        assert response == {"ok": True, "protocol": helper.PROTOCOL_VERSION, "oom_kill": None}

    @pytest.mark.parametrize(
        ("payload", "message"),
        [
            ([1, 2], "must be a JSON object"),
            ({"op": "format_disk"}, "unknown operation"),
            ({"op": "read"}, "KeyError"),
            ({"op": "run", "cmd": "true", "cwd": "/", "timeout_s": "soon"}, "ValueError"),
        ],
    )
    def test_bad_requests(self, payload: object, message: str) -> None:
        response = self.call(payload)
        assert (response["ok"], response["error_kind"]) == (False, "bad_request")
        assert message in response["error"]

    def test_malformed_json(self) -> None:
        assert helper.handle(b"{nope")["error_kind"] == "bad_request"

    def test_guard_rejection(self, tmp_path: Path) -> None:
        response = self.call(
            {"op": "resolve", "path": "/etc", "roots": [str(tmp_path)], "base": str(tmp_path)}
        )
        assert response["error_kind"] == "rejected"

    def test_main_reads_stdin_writes_stdout(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
    ) -> None:
        request = json.dumps({"op": "oom", "memory_events": str(tmp_path / "x")}).encode()
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(request)))
        previous = os.umask(0o022)
        try:
            assert helper.main() == 0
            assert os.umask(0o022) == helper.UMASK
        finally:
            os.umask(previous)
        assert json.loads(capsys.readouterr().out)["ok"] is True
