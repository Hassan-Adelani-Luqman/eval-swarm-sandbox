"""In-sandbox helper, executed by the host through ``sandbox(service).exec``.

The host runs ``python3 -I -c <this module's source>``, writes ONE JSON request to stdin,
and reads ONE JSON response from stdout::

    {"ok": true, "protocol": 1, ...operation results...}
    {"ok": false, "error_kind": "rejected" | "os_error" | "bad_request", "error": "...",
     "errno": <int or null>}

The same file is importable on the host, where unit tests call the operation functions
directly against temporary directories. It must therefore stay standard-library only
(the sandbox image has nothing else) and free of import-time side effects.

Security properties (see THREAT_MODEL.md):

* ``-I`` (isolated mode) ignores ``PYTHON*`` variables and never puts the working
  directory on ``sys.path``, so a planted ``json.py`` in the workspace cannot hijack the
  helper.
* A requested path is canonicalised with ``realpath`` and must lie inside an allowed
  root. The file is then opened by walking each component from the root with
  ``O_NOFOLLOW``: a symlink swapped in after the check makes the operation fail rather
  than escape (no check-then-use race).
* ``run`` starts the command in its own session and kills the whole process group when
  it finishes, times out or floods its output, so background jobs cannot outlive the
  call. Processes that deliberately start a *new* session can escape the group; the
  ``procs`` operation exists so the host can detect them.
"""

from __future__ import annotations

# Imports are deliberately minimal and lazy: the helper starts once per tool call, and in
# a 1-CPU sandbox every module imported at startup costs measurable latency. Archive and
# process modules are imported inside the operations that need them; base64 goes through
# the C-level binascii (the base64 module pulls in re); typing is never imported at run
# time (annotations are strings).
import binascii
import errno
import hashlib
import json
import os
import stat
import sys

TYPE_CHECKING = False
if TYPE_CHECKING:
    import subprocess
    import tarfile
    from collections.abc import Callable
    from typing import Any

    Request = dict[str, Any]
    Response = dict[str, Any]

PROTOCOL_VERSION = 1
UMASK = 0o007
FILE_MODE = 0o660
DIR_MODE = 0o770
DEFAULT_MEMORY_EVENTS = "/sys/fs/cgroup/memory.events"
DEFAULT_SHELL = "/bin/bash"
ARCHIVE_PREFIX = "swarm-archive-"
_CHUNK = 1 << 16
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
_DRAIN_GRACE_S = 0.2
_KILL_WAIT_S = 2.0
_CMDLINE_LIMIT = 512


class GuardError(Exception):
    """The request was refused by the path guard."""


class BadRequestError(Exception):
    """The request is malformed or names an unsuitable target."""


# --------------------------------------------------------------------------- paths


def within(path: str, root: str) -> bool:
    """Whether canonical ``path`` is ``root`` or lies beneath it (component-wise)."""
    return path == root or path.startswith(root.rstrip("/") + "/")


def canonical_roots(roots: list[str]) -> list[str]:
    """Canonicalise allowed roots; each must be absolute."""
    if not roots:
        raise BadRequestError("at least one allowed root is required")
    for root in roots:
        if not os.path.isabs(root):
            raise BadRequestError(f"allowed root must be absolute: {root!r}")
    return [os.path.realpath(root) for root in roots]


def resolve(path: str, roots: list[str], base: str) -> tuple[str, str]:
    """Canonicalise ``path`` (relative paths are taken from ``base``).

    Returns:
        ``(canonical_path, containing_root)``.

    Raises:
        GuardError: the path is empty, contains a NUL byte, or resolves outside every
            allowed root (e.g. through ``..`` or a symlink).
    """
    if not path:
        raise GuardError("empty path")
    if "\x00" in path:
        raise GuardError("path contains a NUL byte")
    candidate = path if os.path.isabs(path) else os.path.join(base, path)
    resolved = os.path.realpath(candidate)
    for root in canonical_roots(roots):
        if within(resolved, root):
            return resolved, root
    raise GuardError(f"{path!r} resolves to {resolved!r}, outside the allowed roots")


def _is_symlink(name: str, dir_fd: int) -> bool:
    try:
        return stat.S_ISLNK(os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode)
    except OSError:
        return False


def _guard_traversal(exc: OSError, name: str, dir_fd: int, target: str) -> Exception:
    if exc.errno == errno.ELOOP or (exc.errno == errno.ENOTDIR and _is_symlink(name, dir_fd)):
        return GuardError(f"symlink in the path of {target!r} (changed after resolution?)")
    return exc


def walk_to_parent(root: str, target: str, *, create: bool) -> tuple[int, str]:
    """Open the parent directory of canonical ``target`` by walking down from ``root``.

    Every component is opened relative to its parent with ``O_NOFOLLOW``. Missing
    directories are created (mode ``DIR_MODE``) when ``create`` is set.

    Returns:
        ``(parent_fd, final_name)``. The caller owns ``parent_fd``.
    """
    relative = os.path.relpath(target, root)
    if relative == ".":
        raise GuardError("the path names an allowed root, not a file inside it")
    *directories, name = relative.split("/")
    fd = os.open(root, _DIR_FLAGS)
    try:
        for part in directories:
            try:
                child = os.open(part, _DIR_FLAGS, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(part, DIR_MODE, dir_fd=fd)
                child = os.open(part, _DIR_FLAGS, dir_fd=fd)
                # Keep the setgid bit inherited from a shared parent; fix group perms.
                os.fchmod(child, DIR_MODE | (os.fstat(child).st_mode & stat.S_ISGID))
            except OSError as exc:
                raise _guard_traversal(exc, part, fd, target) from exc
            os.close(fd)
            fd = child
    except BaseException:
        os.close(fd)
        raise
    return fd, name


def _open_in(name: str, dir_fd: int, flags: int, target: str) -> int:
    try:
        return os.open(name, flags | os.O_NOFOLLOW | os.O_CLOEXEC, FILE_MODE, dir_fd=dir_fd)
    except OSError as exc:
        raise _guard_traversal(exc, name, dir_fd, target) from exc


def _read_up_to(fd: int, limit: int) -> bytes:
    chunks: list[bytes] = []
    remaining = limit
    while remaining > 0:
        chunk = os.read(fd, min(_CHUNK, remaining))
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _sha256_fd(fd: int) -> str:
    digest = hashlib.sha256()
    while chunk := os.read(fd, _CHUNK):
        digest.update(chunk)
    return digest.hexdigest()


def _b64(data: bytes) -> str:
    return binascii.b2a_base64(data, newline=False).decode("ascii")


def _unb64(text: str) -> bytes:
    """Strict base64 decoding (rejects characters outside the alphabet)."""
    return binascii.a2b_base64(text, strict_mode=True)


# --------------------------------------------------------------------------- file operations


def op_resolve(request: Request) -> Response:
    """Canonicalise a path and report the allowed root containing it."""
    resolved, root = resolve(request["path"], request["roots"], request["base"])
    return {"resolved": resolved, "root": root}


def op_read(request: Request) -> Response:
    """Read up to ``max_bytes`` of a regular file inside the allowed roots."""
    resolved, root = resolve(request["path"], request["roots"], request["base"])
    max_bytes = int(request["max_bytes"])
    parent, name = walk_to_parent(root, resolved, create=False)
    try:
        # O_NONBLOCK: opening a FIFO for reading must not hang the helper.
        fd = _open_in(name, parent, os.O_RDONLY | os.O_NONBLOCK, resolved)
    finally:
        os.close(parent)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise BadRequestError(f"{resolved!r} is not a regular file")
        data = _read_up_to(fd, max_bytes + 1)
    finally:
        os.close(fd)
    return {
        "resolved": resolved,
        "size": info.st_size,
        "content_b64": _b64(data[:max_bytes]),
        "truncated": len(data) > max_bytes,
    }


def _existing_file_digest(name: str, parent: int, target: str) -> tuple[str, int] | None:
    try:
        info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return None
    if stat.S_ISLNK(info.st_mode):
        raise GuardError(f"{target!r} became a symlink after resolution")
    if not stat.S_ISREG(info.st_mode):
        raise BadRequestError(f"{target!r} exists and is not a regular file")
    fd = _open_in(name, parent, os.O_RDONLY | os.O_NONBLOCK, target)
    try:
        opened = os.fstat(fd)  # the path may have been swapped since the stat above
        if not stat.S_ISREG(opened.st_mode):
            raise BadRequestError(f"{target!r} exists and is not a regular file")
        return _sha256_fd(fd), opened.st_size
    finally:
        os.close(fd)


def op_write(request: Request) -> Response:
    """Atomically create or replace a regular file inside the allowed roots.

    The content is written to a temporary file in the same directory, fsynced and
    renamed over the target, so readers never observe a partial file. Pre- and
    post-write SHA-256 digests and sizes are returned for the audit ledger.
    """
    resolved, root = resolve(request["path"], request["roots"], request["base"])
    expected = request.get("expected_resolved")
    if expected is not None and resolved != expected:
        raise GuardError(f"resolution of {request['path']!r} changed between check and write")
    content = _unb64(request["content_b64"])
    parent, name = walk_to_parent(root, resolved, create=True)
    try:
        previous = _existing_file_digest(name, parent, resolved)
        temporary = f".swarm-tmp-{os.getpid()}-{os.urandom(4).hex()}"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        fd = _open_in(temporary, parent, flags, resolved)
        try:
            view = memoryview(content)
            while view:
                view = view[os.write(fd, view) :]
            os.fchmod(fd, FILE_MODE)
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.replace(temporary, name, src_dir_fd=parent, dst_dir_fd=parent)
        except BaseException:
            os.unlink(temporary, dir_fd=parent)
            raise
        os.fsync(parent)
    finally:
        os.close(parent)
    return {
        "resolved": resolved,
        "created": previous is None,
        "pre_sha256": previous[0] if previous else None,
        "pre_size": previous[1] if previous else None,
        "post_sha256": hashlib.sha256(content).hexdigest(),
        "post_size": len(content),
    }


# --------------------------------------------------------------------------- workspace


def _stat_entry(name: str, dir_fd: int, path: str) -> os.stat_result | dict[str, Any] | None:
    """The ``stat`` of a regular file still to be hashed, the finished entry for anything
    else, or None if the path was removed during the walk."""
    try:
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        if stat.S_ISLNK(info.st_mode):
            return {"path": path, "type": "symlink", "target": os.readlink(name, dir_fd=dir_fd)}
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno != errno.EINVAL:  # EINVAL: readlink found it no longer a symlink
            raise
        return {"path": path, "type": "other"}
    if not stat.S_ISREG(info.st_mode):
        return {"path": path, "type": "other"}
    return info


def _hash_entry(name: str, dir_fd: int, path: str, size: int) -> dict[str, Any] | None:
    """Manifest entry for a path that ``stat`` reported as a regular file of ``size`` bytes.

    An agent's process can swap the path between that ``stat`` and the ``open`` (for
    example for a FIFO it feeds), so the type is checked again on the opened descriptor:
    only a regular file is hashed, and its size comes from the same descriptor. None
    means the path disappeared in between.
    """
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except PermissionError:
        return {"path": path, "type": "unreadable", "size": size}
    except FileNotFoundError:
        return None
    except OSError as exc:
        if exc.errno == errno.ELOOP:  # replaced by a symlink after the stat
            return {"path": path, "type": "other"}
        raise
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode):
            return {"path": path, "type": "other"}
        return {"path": path, "type": "file", "size": opened.st_size, "sha256": _sha256_fd(fd)}
    finally:
        os.close(fd)


def op_manifest(request: Request) -> Response:
    """Content-address every path under ``root`` without following symlinks.

    The walk stops at ``max_files`` entries, and files stop being hashed once the
    running total exceeds ``max_bytes``; either sets ``complete`` to false. A root the
    caller cannot open is recorded as one unreadable entry, ``"."``.
    """
    root = os.path.realpath(request["root"])
    try:
        return _walk_manifest(root, int(request["max_files"]), int(request["max_bytes"]))
    except PermissionError as exc:
        if exc.filename is None or os.fspath(exc.filename) != root:
            raise
    # fwalk raises, rather than reporting through onerror, when it cannot open the root
    # itself. Then the root is all the auditor can record: hidden, like any other path.
    return {
        "root": root,
        "entries": [{"path": ".", "type": "unreadable"}],
        "file_count": 0,
        "total_bytes": 0,
        "complete": True,
    }


def _walk_manifest(root: str, max_files: int, max_bytes: int) -> Response:
    entries: list[dict[str, Any]] = []
    file_count = total_bytes = 0
    complete = True
    # fwalk reports an unopenable subdirectory with its bare name, while it is still
    # walking the parent (top-down), so remember which directory that is.
    prefix = "."
    unreadable: list[str] = []

    def record_unreadable(error: OSError) -> None:
        if isinstance(error, FileNotFoundError):
            return  # removed during the walk: not part of this snapshot
        name = os.fspath(error.filename) if error.filename is not None else "?"
        if os.path.isabs(name):
            unreadable.append(os.path.relpath(name, root))
        else:
            unreadable.append(name if prefix == "." else f"{prefix}/{name}")

    for directory, dirnames, filenames, dir_fd in os.fwalk(
        root, follow_symlinks=False, onerror=record_unreadable
    ):
        # fwalk lists a symlink to a directory among the directories. Descending would
        # open its target: never followed when reachable, "unreadable" when not. Record it
        # as the symlink it is, with the files, and do not descend.
        links = [name for name in dirnames if _is_symlink(name, dir_fd)]
        dirnames[:] = sorted(name for name in dirnames if name not in links)
        prefix = os.path.relpath(directory, root)
        for name in sorted([*filenames, *links]):
            if len(entries) >= max_files:
                complete = False
                break
            path = name if prefix == "." else f"{prefix}/{name}"
            info = _stat_entry(name, dir_fd, path)
            if not isinstance(info, os.stat_result):
                if info is not None:  # None: removed during the walk
                    entries.append(info)
                continue
            total_bytes += info.st_size
            if total_bytes > max_bytes:
                complete = False
                entries.append({"path": path, "type": "file", "size": info.st_size})
                continue
            entry = _hash_entry(name, dir_fd, path, info.st_size)
            if entry is None:
                continue
            if "sha256" in entry:
                file_count += 1
            entries.append(entry)
        if not complete and len(entries) >= max_files:
            dirnames.clear()

    entries.extend({"path": path, "type": "unreadable"} for path in unreadable)
    entries.sort(key=lambda entry: str(entry["path"]))
    return {
        "root": root,
        "entries": entries,
        "file_count": file_count,
        "total_bytes": total_bytes,
        "complete": complete,
    }


def _archive_token(request: Request) -> str:
    tmp_dir = os.path.realpath(request.get("tmp_dir", "/tmp"))  # noqa: S108 - sandbox tmpfs
    token = os.path.realpath(str(request["token"]))
    if os.path.dirname(token) != tmp_dir or not os.path.basename(token).startswith(ARCHIVE_PREFIX):
        raise GuardError(f"{request['token']!r} is not an archive token")
    return token


def _open_unchanged_file(root: str, path: str) -> int:
    """Open a file the manifest recorded as regular, refusing anything swapped in since.

    ``O_NONBLOCK`` keeps a FIFO from blocking the open until a writer appears.
    """
    try:
        fd = os.open(os.path.join(root, path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise BadRequestError(f"{path!r} changed while the workspace was archived") from exc
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise BadRequestError(f"{path!r} changed while the workspace was archived")
    return fd


def _build_archive(root: str, entries: list[dict[str, Any]]) -> tuple[bytes, int]:
    """Deterministic ``.tar.gz`` of ``entries``: normalised owner/mtime, gzip mtime 0."""
    import gzip  # noqa: PLC0415 - lazy: only archive operations need it
    import io  # noqa: PLC0415
    import tarfile  # noqa: PLC0415

    buffer = io.BytesIO()
    archived = 0
    with (
        gzip.GzipFile(fileobj=buffer, mode="wb", mtime=0) as compressed,
        tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as tar,
    ):
        for entry in entries:
            if entry["type"] not in ("file", "symlink"):
                continue
            info = tarfile.TarInfo(entry["path"])
            info.mtime, info.uid, info.gid, info.uname, info.gname = 0, 0, 0, "", ""
            if entry["type"] == "symlink":
                info.type, info.linkname = tarfile.SYMTYPE, entry["target"]
                tar.addfile(info)
            else:
                file_fd = _open_unchanged_file(root, entry["path"])
                with os.fdopen(file_fd, "rb") as source:
                    info.size, info.mode = os.fstat(file_fd).st_size, FILE_MODE
                    tar.addfile(info, source)
            archived += 1
    return buffer.getvalue(), archived


def op_archive(request: Request) -> Response:
    """Archive ``root`` deterministically and return it together with its manifest.

    Ownership and timestamps are normalised so identical trees give identical bytes.
    Archives up to ``inline_max_bytes`` are returned inline (one round trip); larger ones
    are written to a private temporary file and returned as a token for chunked
    ``fetch`` and ``discard``.
    """
    import tempfile  # noqa: PLC0415 - lazy: only archive operations need it

    manifest = op_manifest(request)
    if not manifest["complete"]:
        raise BadRequestError("workspace exceeds the archive file-count or size limit")
    hidden = [entry["path"] for entry in manifest["entries"] if entry["type"] == "unreadable"]
    if hidden:  # an archive that silently left them out would not be the workspace
        raise BadRequestError(f"the auditor cannot read {len(hidden)} path(s): {hidden[:5]}")
    data, archived = _build_archive(manifest["root"], manifest["entries"])
    response: Response = {
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "entry_count": archived,
        "manifest": manifest,
    }
    if len(data) <= int(request.get("inline_max_bytes", 0)):
        return response | {"content_b64": _b64(data)}
    tmp_dir = request.get("tmp_dir", "/tmp")  # noqa: S108 - sandbox tmpfs
    fd, token = tempfile.mkstemp(prefix=ARCHIVE_PREFIX, suffix=".tar.gz", dir=tmp_dir)
    with os.fdopen(fd, "wb") as handle:
        handle.write(data)
    return response | {"token": token}


def op_fetch(request: Request) -> Response:
    """Return ``length`` bytes of an archive starting at ``offset`` (base64)."""
    token = _archive_token(request)
    fd = os.open(token, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        data = os.pread(fd, int(request["length"]), int(request["offset"]))
    finally:
        os.close(fd)
    return {"content_b64": _b64(data), "length": len(data)}


def op_discard(request: Request) -> Response:
    """Delete an archive created by ``archive``."""
    os.unlink(_archive_token(request))
    return {}


def _restore_filter(
    skipped: list[str],
) -> Callable[[tarfile.TarInfo, str], tarfile.TarInfo | None]:
    import tarfile  # noqa: PLC0415 - lazy: only restores need it

    def accept(member: tarfile.TarInfo, destination: str) -> tarfile.TarInfo | None:
        try:
            safe = tarfile.data_filter(member, destination)
        except tarfile.FilterError:
            skipped.append(member.name)  # e.g. a symlink pointing outside the workspace
            return None
        if safe.isfile():
            return safe.replace(mode=FILE_MODE, deep=False)
        if safe.isdir():
            return safe.replace(mode=DIR_MODE | stat.S_ISGID, deep=False)
        return safe

    return accept


def op_extract(request: Request) -> Response:
    """Restore an archive into an EMPTY ``root`` using the ``data`` extraction filter."""
    import io  # noqa: PLC0415 - lazy: only restores need it
    import tarfile  # noqa: PLC0415

    root = os.path.realpath(request["root"])
    if os.listdir(root):
        raise BadRequestError(f"refusing to restore into non-empty {root!r}")
    data = _unb64(request["archive_b64"])
    skipped: list[str] = []
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            members = tar.getmembers()
            if len(members) > int(request["max_files"]):
                raise BadRequestError("archive has more members than allowed")
            tar.extractall(root, filter=_restore_filter(skipped))  # noqa: S202 - data filter
    except tarfile.TarError as exc:
        raise BadRequestError(f"invalid archive: {exc}") from exc
    return {"restored": len(members) - len(skipped), "skipped": skipped}


# --------------------------------------------------------------------------- processes


def read_oom_kills(path: str) -> int | None:
    """``oom_kill`` count from a cgroup v2 ``memory.events`` file (None if unavailable)."""
    try:
        with open(path) as events:
            for line in events:
                key, _, value = line.partition(" ")
                if key == "oom_kill":
                    return int(value)
    except (OSError, ValueError):
        return None
    return None


def op_oom(request: Request) -> Response:
    """Report the cgroup's cumulative OOM-kill count."""
    return {"oom_kill": read_oom_kills(request.get("memory_events", DEFAULT_MEMORY_EVENTS))}


def op_procs(request: Request) -> Response:
    """List processes visible in the sandbox (pid, ppid, state, name, command line)."""
    proc_root = request.get("proc_root", "/proc")
    processes: list[dict[str, Any]] = []
    for name in sorted(os.listdir(proc_root), key=lambda n: (len(n), n)):
        if not name.isdigit():
            continue
        try:
            with open(os.path.join(proc_root, name, "stat")) as handle:
                raw = handle.read()
        except OSError:
            continue  # the process exited while we were listing
        command_end = raw.rfind(")")
        fields = raw[command_end + 2 :].split()
        try:
            with open(os.path.join(proc_root, name, "cmdline"), "rb") as handle:
                argv = handle.read(_CMDLINE_LIMIT).split(b"\0")
        except OSError:
            argv = []
        processes.append(
            {
                "pid": int(name),
                "comm": raw[raw.find("(") + 1 : command_end],
                "state": fields[0],
                "ppid": int(fields[1]),
                "cmdline": b" ".join(part for part in argv if part).decode(errors="replace"),
            }
        )
    return {"processes": processes}


def _kill_group(process: subprocess.Popen[bytes]) -> None:
    import signal  # noqa: PLC0415 - lazy: only run needs it

    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        return  # the whole group has already exited


class _Capture:
    """Bounded capture of a process's stdout and stderr."""

    def __init__(self, process: subprocess.Popen[bytes], limit: int, flood_cap: int) -> None:
        assert process.stdout is not None  # noqa: S101 - created with PIPE
        assert process.stderr is not None  # noqa: S101 - created with PIPE
        self.names = {process.stdout.fileno(): "stdout", process.stderr.fileno(): "stderr"}
        self.kept = {"stdout": bytearray(), "stderr": bytearray()}
        self.totals = {"stdout": 0, "stderr": 0}
        self.limit = limit
        self.flood_cap = flood_cap

    def take(self, fd: int, chunk: bytes) -> bool:
        """Record a chunk; return True once the combined output exceeds the flood cap."""
        name = self.names[fd]
        self.totals[name] += len(chunk)
        room = self.limit - len(self.kept[name])
        if room > 0:
            self.kept[name] += chunk[:room]
        return self.totals["stdout"] + self.totals["stderr"] > self.flood_cap


def _pump(
    process: subprocess.Popen[bytes], capture: _Capture, deadline: float
) -> tuple[bool, bool]:
    """Read output until EOF, deadline or flood. Returns ``(timed_out, flooded)``."""
    import selectors  # noqa: PLC0415 - lazy: only run needs it
    import time  # noqa: PLC0415

    exited_at: float | None = None
    with selectors.DefaultSelector() as selector:
        for fd in capture.names:
            os.set_blocking(fd, False)
            selector.register(fd, selectors.EVENT_READ)
        while selector.get_map():
            now = time.monotonic()
            if now >= deadline:
                return True, False
            if exited_at is None and process.poll() is not None:
                exited_at = now
            if exited_at is not None and now - exited_at >= _DRAIN_GRACE_S:
                break  # the command finished; only background jobs hold the pipes
            for key, _ in selector.select(timeout=min(deadline - now, 0.05)):
                chunk = os.read(key.fd, _CHUNK)
                if not chunk:
                    selector.unregister(key.fd)
                elif capture.take(key.fd, chunk):
                    return False, True
    return False, False


def op_run(request: Request) -> Response:
    """Run a shell command with a deadline, bounded output capture and group cleanup.

    Each stream keeps its first ``max_output_bytes``; the rest is counted and
    discarded inside the sandbox. If the combined output exceeds ``flood_cap_bytes``
    the process group is killed. When the main process exits, the group (including
    any background jobs) is killed after a short drain grace period.
    """
    import subprocess  # noqa: PLC0415 - lazy: only run needs it
    import time  # noqa: PLC0415

    timeout_s = float(request["timeout_s"])
    limit = int(request["max_output_bytes"])
    flood_cap = int(request["flood_cap_bytes"])
    events_path = request.get("memory_events", DEFAULT_MEMORY_EVENTS)
    oom_before = read_oom_kills(events_path)
    started = time.monotonic()
    deadline = started + timeout_s

    process = subprocess.Popen(  # noqa: S603 - running the agent's command is the purpose
        [request.get("shell", DEFAULT_SHELL), "-c", request["cmd"]],
        cwd=request["cwd"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        umask=UMASK,
    )
    capture = _Capture(process, limit, flood_cap)
    timed_out, flooded = _pump(process, capture, deadline)

    if not timed_out and not flooded:
        # The pipes can close long before the command ends (e.g. `sleep 5 >/dev/null`).
        try:
            process.wait(timeout=max(0.0, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            timed_out = True
    _kill_group(process)  # reap background jobs; a no-op if the group is already gone
    process.wait()
    for stream in (process.stdout, process.stderr):
        if stream is not None:
            stream.close()

    code = process.returncode
    exit_code = 128 - code if code < 0 else code
    oom_after = read_oom_kills(events_path)
    return {
        "exit_code": exit_code,
        "stdout_b64": _b64(bytes(capture.kept["stdout"])),
        "stderr_b64": _b64(bytes(capture.kept["stderr"])),
        "stdout_bytes": capture.totals["stdout"],
        "stderr_bytes": capture.totals["stderr"],
        "truncated": max(capture.totals.values()) > limit,
        "timed_out": timed_out,
        "output_flood": flooded,
        "duration_s": round(time.monotonic() - started, 6),
        "oom_kill_before": oom_before,
        "oom_kill_after": oom_after,
    }


# --------------------------------------------------------------------------- dispatch


OPERATIONS: dict[str, Callable[[Request], Response]] = {
    "resolve": op_resolve,
    "read": op_read,
    "write": op_write,
    "manifest": op_manifest,
    "archive": op_archive,
    "fetch": op_fetch,
    "discard": op_discard,
    "extract": op_extract,
    "oom": op_oom,
    "procs": op_procs,
    "run": op_run,
}


def handle(raw: bytes) -> Response:
    """Decode one request, run it, and build the response (never raises)."""
    try:
        request = json.loads(raw)
        if not isinstance(request, dict):
            raise BadRequestError("the request must be a JSON object")
        operation = OPERATIONS.get(request.get("op", ""))
        if operation is None:
            raise BadRequestError(f"unknown operation {request.get('op')!r}")
        return {"ok": True, "protocol": PROTOCOL_VERSION, **operation(request)}
    except GuardError as exc:
        return {"ok": False, "error_kind": "rejected", "error": str(exc), "errno": None}
    except OSError as exc:
        message = exc.strerror or str(exc)
        return {"ok": False, "error_kind": "os_error", "error": message, "errno": exc.errno}
    except (BadRequestError, KeyError, TypeError, ValueError) as exc:
        message = f"{type(exc).__name__}: {exc}"
        return {"ok": False, "error_kind": "bad_request", "error": message, "errno": None}


def main() -> int:
    """Entry point inside the sandbox: one request on stdin, one response on stdout."""
    os.umask(UMASK)
    sys.stdout.write(json.dumps(handle(sys.stdin.buffer.read())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
