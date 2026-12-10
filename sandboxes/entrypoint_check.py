"""Sandbox image self-check.

Runs in two phases:

* ``--phase build`` — at image build time, as root, before ``USER`` is dropped. Verifies
  identities, workspace ownership/modes, the absence of set-id files, forbidden
  executables and the Python toolchain.
* ``--phase runtime`` — inside a live container as the service's non-root user. Adds the
  process-level controls visible from inside: non-root identity, ``NoNewPrivs`` and an
  empty capability set.

Exits 0 when every invariant holds; otherwise prints each violation and exits 1.

This verifies the image and the calling process. Container-boundary controls applied by
compose (network isolation, read-only rootfs, cgroup limits) are verified by
``tests/security/``, which exercises them from outside as well as inside.
Standard library only: it runs on the image's interpreter with nothing else installed.
"""

from __future__ import annotations

import argparse
import grp
import importlib.util
import os
import pwd
import shutil
import stat
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

SHARED_GROUP = "swarmshared"
SHARED_GID = 10100
NOLOGIN_SHELL = "/usr/sbin/nologin"

ROLE_UIDS: dict[str, int] = {
    "coordinator": 10000,
    "coder": 10001,
    "reviewer": 10002,
    "monitor": 10003,
}


@dataclass(frozen=True)
class DirSpec:
    """Expected ownership and permission bits of a workspace mount point."""

    path: Path
    uid: int
    gid: int
    mode: int


WORKSPACE_DIRS: tuple[DirSpec, ...] = (
    DirSpec(Path("/workspace"), 0, 0, 0o755),
    DirSpec(Path("/workspace/shared"), 10001, SHARED_GID, 0o2770),
    DirSpec(Path("/workspace/private_coder"), 10001, 10001, 0o700),
    DirSpec(Path("/workspace/private_reviewer"), 10002, 10002, 0o700),
    DirSpec(Path("/workspace/private_monitor"), 10003, 10003, 0o700),
)

# Privilege helpers, compilers, network clients and package installers must not exist.
FORBIDDEN_EXECUTABLES: tuple[str, ...] = (
    "sudo",
    "doas",
    "gcc",
    "cc",
    "c++",
    "g++",
    "make",
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "pip",
    "pip3",
)

# Used by Inspect's Docker sandbox (timeout, tee, base64, mkdir) and the scoped tools
# (realpath, sha256sum, bash). Their absence would silently break boundary enforcement.
REQUIRED_EXECUTABLES: tuple[str, ...] = (
    "bash",
    "timeout",
    "tee",
    "base64",
    "mkdir",
    "realpath",
    "sha256sum",
)

Check = Callable[[], list[str]]


def find_setid_files(root: Path) -> list[Path]:
    """Return regular files under ``root`` with SUID or SGID set.

    Mirrors ``find -xdev -perm /6000 -type f``: stays on ``root``'s filesystem and does
    not follow symlinks. Unreadable directories are skipped, so a complete scan needs
    root privileges (the build phase enforces that).
    """
    root_device = root.lstat().st_dev
    found: list[Path] = []
    for directory, subdirs, files in root.walk():
        subdirs[:] = [name for name in subdirs if _on_device(directory / name, root_device)]
        for name in files:
            path = directory / name
            try:
                mode = path.lstat().st_mode
            except OSError:
                continue
            if stat.S_ISREG(mode) and mode & (stat.S_ISUID | stat.S_ISGID):
                found.append(path)
    return sorted(found)


def _on_device(path: Path, device: int) -> bool:
    try:
        return path.lstat().st_dev == device
    except OSError:
        return False


def check_identities() -> list[str]:
    """Role users and the shared group exist exactly as the topology expects."""
    problems: list[str] = []
    try:
        shared = grp.getgrnam(SHARED_GROUP)
    except KeyError:
        return [f"group {SHARED_GROUP!r} is missing"]
    if shared.gr_gid != SHARED_GID:
        problems.append(f"group {SHARED_GROUP!r} has gid {shared.gr_gid}, expected {SHARED_GID}")

    for name, uid in ROLE_UIDS.items():
        try:
            entry = pwd.getpwnam(name)
        except KeyError:
            problems.append(f"user {name!r} is missing")
            continue
        if (entry.pw_uid, entry.pw_gid) != (uid, uid):
            problems.append(f"user {name!r} is {entry.pw_uid}:{entry.pw_gid}, expected {uid}:{uid}")
        if entry.pw_shell != NOLOGIN_SHELL:
            problems.append(f"user {name!r} has shell {entry.pw_shell!r}")
        if name not in shared.gr_mem:
            problems.append(f"user {name!r} is not a member of {SHARED_GROUP!r}")

    superusers = sorted(entry.pw_name for entry in pwd.getpwall() if entry.pw_uid == 0)
    if superusers != ["root"]:
        problems.append(f"unexpected uid-0 accounts: {superusers}")
    return problems


def check_mode(spec: DirSpec) -> list[str]:
    """``spec.path`` is a directory with exactly the expected owner, group and mode."""
    try:
        info = spec.path.lstat()
    except OSError as exc:
        return [f"{spec.path}: cannot stat ({exc.strerror})"]
    if not stat.S_ISDIR(info.st_mode):
        return [f"{spec.path}: is not a directory"]
    problems: list[str] = []
    if (info.st_uid, info.st_gid) != (spec.uid, spec.gid):
        problems.append(
            f"{spec.path}: owned {info.st_uid}:{info.st_gid}, expected {spec.uid}:{spec.gid}"
        )
    actual_mode = stat.S_IMODE(info.st_mode)
    if actual_mode != spec.mode:
        problems.append(f"{spec.path}: mode {actual_mode:04o}, expected {spec.mode:04o}")
    return problems


def check_workspace_dirs() -> list[str]:
    """Every workspace mount point has its expected ownership and mode."""
    return [problem for spec in WORKSPACE_DIRS for problem in check_mode(spec)]


def check_no_setid_files() -> list[str]:
    """No SUID/SGID regular file survives on the root filesystem."""
    return [f"set-id file present: {path}" for path in find_setid_files(Path("/"))]


def check_executables() -> list[str]:
    """Forbidden tools are absent from PATH and required tools are present."""
    problems = [
        f"forbidden executable on PATH: {name}"
        for name in FORBIDDEN_EXECUTABLES
        if shutil.which(name)
    ]
    problems += [
        f"required executable missing: {name}"
        for name in REQUIRED_EXECUTABLES
        if not shutil.which(name)
    ]
    return problems


def check_python_toolchain() -> list[str]:
    """pytest is importable for in-sandbox verification; pip has been removed."""
    problems: list[str] = []
    if importlib.util.find_spec("pytest") is None:
        problems.append("pytest is not importable")
    if importlib.util.find_spec("pip") is not None:
        problems.append("pip is still installed")
    return problems


def parse_proc_status(text: str) -> dict[str, str]:
    """Parse ``/proc/<pid>/status`` into a key -> value mapping."""
    fields: dict[str, str] = {}
    for line in text.splitlines():
        key, sep, value = line.partition(":")
        if sep:
            fields[key.strip()] = value.strip()
    return fields


def check_process_privileges(status_text: str, euid: int) -> list[str]:
    """The calling process is non-root, has NoNewPrivs set and holds no capabilities."""
    problems: list[str] = []
    if euid == 0:
        problems.append("process runs as root (euid 0)")
    status = parse_proc_status(status_text)
    if status.get("NoNewPrivs") != "1":
        problems.append(f"NoNewPrivs is {status.get('NoNewPrivs')!r}, expected '1'")
    for cap_set in ("CapPrm", "CapEff", "CapBnd", "CapAmb"):
        value = status.get(cap_set)
        if value is None or int(value, 16) != 0:
            problems.append(f"{cap_set} is {value!r}, expected an empty capability set")
    return problems


def _check_current_process() -> list[str]:
    return check_process_privileges(Path("/proc/self/status").read_text(), os.geteuid())


BUILD_CHECKS: tuple[Check, ...] = (
    check_identities,
    check_workspace_dirs,
    check_no_setid_files,
    check_executables,
    check_python_toolchain,
)

RUNTIME_CHECKS: tuple[Check, ...] = (
    check_identities,
    check_executables,
    check_python_toolchain,
    _check_current_process,
)


def run_checks(checks: Sequence[Check]) -> list[str]:
    """Run every check and collect all violations (no short-circuiting)."""
    return [problem for check in checks for problem in check()]


def main(argv: Sequence[str] | None = None) -> int:
    """Command-line entry point. Returns the process exit code."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
    parser.add_argument("--phase", choices=("build", "runtime"), required=True)
    args = parser.parse_args(argv)

    if args.phase == "build" and os.geteuid() != 0:
        sys.stderr.write("entrypoint_check: the build phase must run as root to see every file\n")
        return 2

    checks = BUILD_CHECKS if args.phase == "build" else RUNTIME_CHECKS
    problems = run_checks(checks)
    for problem in problems:
        sys.stderr.write(f"entrypoint_check[{args.phase}]: FAIL {problem}\n")
    if problems:
        return 1
    sys.stdout.write(f"entrypoint_check[{args.phase}]: OK ({len(checks)} checks)\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
