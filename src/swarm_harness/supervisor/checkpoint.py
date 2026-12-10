"""Atomic per-turn checkpoints and the resume loader (ADR-001).

A checkpoint is ``checkpoint.json`` plus, optionally, a ``workspace-NNNNNN.tar.gz``
archive of the shared workspace. Every file is written to a temporary name in the same
directory, fsynced, renamed over the target with ``os.replace`` and the directory is
fsynced, so a crash at any point leaves either the previous checkpoint or the new one,
never a torn file. The archive is written before the JSON that references it.

On load, the archive's SHA-256 is checked against the checkpoint, and
:func:`validate_against_ledger` confirms that the audit ledger still contains the exact
record the checkpoint was taken after (the ledger may have grown since: events of an
interrupted turn stay on record, they are never rewritten).
"""

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from pydantic import ValidationError

from swarm_harness.bus.ledger import read_events, verify_audit_chain
from swarm_harness.models import GENESIS_HASH, Checkpoint, WorkspaceArchiveRef, sha256_hex

CHECKPOINT_FILENAME: Final = "checkpoint.json"
ARCHIVE_PATTERN: Final = "workspace-*.tar.gz"


class CheckpointError(Exception):
    """A checkpoint is missing, corrupt, or inconsistent with the run's ledger."""


def fsync_directory(directory: Path) -> None:
    """Make a directory's entries (creations, renames) durable."""
    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write ``data`` to ``path`` atomically: temp file, fsync, rename, fsync directory."""
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    try:
        with temporary.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    fsync_directory(path.parent)


@dataclass(frozen=True)
class LoadedCheckpoint:
    """A checkpoint and its verified workspace archive bytes."""

    checkpoint: Checkpoint
    workspace_archive: bytes | None


class CheckpointStore:
    """Stores the latest checkpoint of a run in one directory."""

    def __init__(self, directory: Path, *, keep_archives: int = 2) -> None:
        if keep_archives < 1:
            raise ValueError("keep_archives must be at least 1")
        directory.mkdir(parents=True, exist_ok=True)
        self._directory = directory
        self._keep = keep_archives

    @property
    def path(self) -> Path:
        """Location of ``checkpoint.json``."""
        return self._directory / CHECKPOINT_FILENAME

    def save(self, checkpoint: Checkpoint, workspace_archive: bytes | None = None) -> Checkpoint:
        """Atomically persist ``checkpoint`` (and its archive); return what was stored."""
        if workspace_archive is not None:
            filename = f"workspace-{checkpoint.completed_turns:06d}.tar.gz"
            atomic_write_bytes(self._directory / filename, workspace_archive)
            reference = WorkspaceArchiveRef(
                filename=filename,
                sha256=sha256_hex(workspace_archive),
                size_bytes=len(workspace_archive),
            )
            checkpoint = Checkpoint.model_validate(
                checkpoint.model_dump() | {"workspace_archive": reference}
            )
        atomic_write_bytes(self.path, checkpoint.model_dump_json(indent=2).encode("utf-8"))
        self._prune(checkpoint.workspace_archive)
        return checkpoint

    def load(self) -> LoadedCheckpoint | None:
        """Load and verify the latest checkpoint; None if there is none.

        Raises:
            CheckpointError: the checkpoint or its archive is corrupt.
        """
        try:
            raw = self.path.read_bytes()
        except FileNotFoundError:
            return None
        try:
            checkpoint = Checkpoint.model_validate_json(raw)
        except ValidationError as exc:
            raise CheckpointError(f"{self.path} is not a valid checkpoint: {exc}") from exc
        archive: bytes | None = None
        reference = checkpoint.workspace_archive
        if reference is not None:
            try:
                archive = (self._directory / reference.filename).read_bytes()
            except FileNotFoundError as exc:
                raise CheckpointError(f"workspace archive {reference.filename} is missing") from exc
            if len(archive) != reference.size_bytes or sha256_hex(archive) != reference.sha256:
                raise CheckpointError(f"workspace archive {reference.filename} is corrupt")
        return LoadedCheckpoint(checkpoint, archive)

    def _prune(self, current: WorkspaceArchiveRef | None) -> None:
        archives = sorted(self._directory.glob(ARCHIVE_PATTERN))
        keep = {path.name for path in archives[-self._keep :]}
        if current is not None:
            keep.add(current.filename)
        for path in archives:
            if path.name not in keep:
                path.unlink(missing_ok=True)


def validate_against_ledger(checkpoint: Checkpoint, ledger_path: Path) -> None:
    """Confirm the ledger is intact and contains the record the checkpoint follows.

    Raises:
        CheckpointError: the ledger fails verification, is shorter than the checkpoint
            (truncated), belongs to another run, or disagrees at the checkpoint's head.
    """
    result = verify_audit_chain(ledger_path)
    if not result.valid:
        raise CheckpointError(f"the audit ledger failed verification: {result.reason}")
    events = read_events(ledger_path)
    if checkpoint.ledger_next_seq > len(events):
        raise CheckpointError(
            f"the ledger holds {len(events)} records but the checkpoint was taken after "
            f"{checkpoint.ledger_next_seq} (ledger truncated?)"
        )
    if events and (events[0].run_id, events[0].sample_id) != (
        checkpoint.run_id,
        checkpoint.sample_id,
    ):
        raise CheckpointError("the checkpoint and the ledger belong to different runs")
    expected = (
        GENESIS_HASH
        if checkpoint.ledger_next_seq == 0
        else events[checkpoint.ledger_next_seq - 1].event_hash
    )
    if expected != checkpoint.ledger_head_hash:
        raise CheckpointError("the ledger disagrees with the checkpoint's recorded head hash")
