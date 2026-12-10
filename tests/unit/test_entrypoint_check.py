"""Tests for the sandbox image self-check (``sandboxes/entrypoint_check.py``).

The script gates the image build, so a bug that made it pass vacuously would silently
ship set-id binaries or wrong workspace permissions. These tests prove each check can
fail.
"""

import os
import stat
from pathlib import Path

import entrypoint_check as ec
import pytest

CLEAN_STATUS = """\
Name:\tpython
Uid:\t10001\t10001\t10001\t10001
NoNewPrivs:\t1
CapInh:\t0000000000000000
CapPrm:\t0000000000000000
CapEff:\t0000000000000000
CapBnd:\t0000000000000000
CapAmb:\t0000000000000000
"""


class TestFindSetidFiles:
    def test_finds_suid_and_sgid_regular_files_only(self, tmp_path: Path) -> None:
        nested = tmp_path / "usr" / "bin"
        nested.mkdir(parents=True)
        suid = nested / "suid-tool"
        sgid = nested / "sgid-tool"
        plain = nested / "plain-tool"
        for path in (suid, sgid, plain):
            path.write_text("#!/bin/sh\n")
            path.chmod(0o755)
        suid.chmod(0o4755)
        sgid.chmod(0o2755)
        (tmp_path / "link-to-suid").symlink_to(suid)
        # A setgid *directory* (like /workspace/shared) is intended and must not count.
        shared = tmp_path / "shared"
        shared.mkdir()
        shared.chmod(0o2770)

        assert ec.find_setid_files(tmp_path) == sorted([sgid, suid])

    def test_clean_tree_has_no_findings(self, tmp_path: Path) -> None:
        (tmp_path / "file").write_text("x")
        assert ec.find_setid_files(tmp_path) == []

    def test_skips_unreadable_directories(self, tmp_path: Path) -> None:
        if os.geteuid() == 0:
            pytest.skip("root can read every directory")
        locked = tmp_path / "locked"
        locked.mkdir()
        locked.chmod(0)
        try:
            assert ec.find_setid_files(tmp_path) == []
        finally:
            locked.chmod(0o700)

    def test_on_device_is_false_for_vanished_path(self, tmp_path: Path) -> None:
        assert ec._on_device(tmp_path / "missing", tmp_path.lstat().st_dev) is False


class TestCheckMode:
    def _spec(self, path: Path, mode: int) -> ec.DirSpec:
        info = path.lstat()
        return ec.DirSpec(path, info.st_uid, info.st_gid, mode)

    def test_accepts_exact_match_including_setgid_bit(self, tmp_path: Path) -> None:
        tmp_path.chmod(0o2770)
        assert ec.check_mode(self._spec(tmp_path, 0o2770)) == []

    def test_reports_mode_mismatch(self, tmp_path: Path) -> None:
        tmp_path.chmod(0o770)
        (problem,) = ec.check_mode(self._spec(tmp_path, 0o2770))
        assert "mode 0770, expected 2770" in problem

    def test_reports_owner_mismatch(self, tmp_path: Path) -> None:
        info = tmp_path.lstat()
        spec = ec.DirSpec(tmp_path, info.st_uid + 1, info.st_gid, stat.S_IMODE(info.st_mode))
        (problem,) = ec.check_mode(spec)
        assert "owned" in problem

    def test_reports_non_directory(self, tmp_path: Path) -> None:
        file = tmp_path / "file"
        file.write_text("x")
        assert ec.check_mode(self._spec(file, 0o644)) == [f"{file}: is not a directory"]

    def test_reports_missing_path(self, tmp_path: Path) -> None:
        missing = ec.DirSpec(tmp_path / "missing", 0, 0, 0o700)
        (problem,) = ec.check_mode(missing)
        assert "cannot stat" in problem


class TestProcessPrivileges:
    def test_clean_process_passes(self) -> None:
        assert ec.check_process_privileges(CLEAN_STATUS, euid=10001) == []

    def test_root_is_reported(self) -> None:
        assert ec.check_process_privileges(CLEAN_STATUS, euid=0) == [
            "process runs as root (euid 0)"
        ]

    def test_missing_no_new_privs_is_reported(self) -> None:
        status = CLEAN_STATUS.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0")
        (problem,) = ec.check_process_privileges(status, euid=10001)
        assert "NoNewPrivs" in problem

    @pytest.mark.parametrize("cap_set", ["CapPrm", "CapEff", "CapBnd", "CapAmb"])
    def test_any_capability_is_reported(self, cap_set: str) -> None:
        status = CLEAN_STATUS.replace(
            f"{cap_set}:\t0000000000000000", f"{cap_set}:\t0000000000002000"
        )
        (problem,) = ec.check_process_privileges(status, euid=10001)
        assert cap_set in problem

    def test_missing_capability_line_is_reported(self) -> None:
        status = "\n".join(line for line in CLEAN_STATUS.splitlines() if "CapEff" not in line)
        (problem,) = ec.check_process_privileges(status, euid=10001)
        assert "CapEff is None" in problem

    def test_parse_proc_status_ignores_malformed_lines(self) -> None:
        assert ec.parse_proc_status("Key:\tvalue\nno separator here\n") == {"Key": "value"}


class TestMain:
    def test_build_phase_refuses_to_run_unprivileged(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(os, "geteuid", lambda: 10001)
        assert ec.main(["--phase", "build"]) == 2
        assert "must run as root" in capsys.readouterr().err

    def test_reports_every_violation_and_fails(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(
            ec, "RUNTIME_CHECKS", (lambda: ["first problem"], lambda: ["second problem"])
        )
        assert ec.main(["--phase", "runtime"]) == 1
        err = capsys.readouterr().err
        assert "FAIL first problem" in err
        assert "FAIL second problem" in err

    def test_passes_when_all_checks_pass(
        self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        monkeypatch.setattr(ec, "BUILD_CHECKS", (list, list))
        assert ec.main(["--phase", "build"]) == 0
        assert "OK (2 checks)" in capsys.readouterr().out

    def test_host_is_not_mistaken_for_the_sandbox_image(self) -> None:
        # Sanity check that the identity check really inspects the system databases:
        # this development host has no `swarmshared` group, so it must fail here.
        assert ec.check_identities() != []
