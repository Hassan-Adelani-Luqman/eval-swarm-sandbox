"""Tests for atomic checkpoints, the checkpoint store and ledger consistency checks."""

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from swarm_harness.bus.ledger import AuditLedger
from swarm_harness.models import (
    GENESIS_HASH,
    AgentRole,
    BudgetUsage,
    Checkpoint,
    EventKind,
    WorkspaceManifest,
)
from swarm_harness.supervisor.checkpoint import (
    CHECKPOINT_FILENAME,
    CheckpointError,
    CheckpointStore,
    atomic_write_bytes,
    validate_against_ledger,
)

EMPTY = WorkspaceManifest(root="/w")


@pytest.fixture
def ledger(tmp_path: Path) -> Iterator[AuditLedger]:
    with AuditLedger(tmp_path / "run", run_id="run-1", sample_id="s1") as instance:
        yield instance


def record_turns(ledger: AuditLedger, count: int) -> None:
    for index in range(count):
        ledger.append(
            kind=EventKind.TURN_START,
            agent_id="coder",
            agent_role=AgentRole.CODER,
            turn_index=index,
            payload={"turn": index},
        )


# =========================================================================== checkpoints


def checkpoint(**overrides: Any) -> Checkpoint:
    fields: dict[str, Any] = {
        "run_id": "run-1",
        "sample_id": "s1",
        "completed_turns": 1,
        "created_at": datetime(2026, 12, 10, tzinfo=UTC),
        "ledger_next_seq": 0,
        "ledger_head_hash": GENESIS_HASH,
        "budget_usage": BudgetUsage(),
        "workspace_manifest": EMPTY,
        "conversations": {"coder": [{"role": "user", "content": "hi"}]},
        "orchestrator_state": {"next_agent": "reviewer", "script_cursor": {"coder": 2}},
    }
    return Checkpoint(**(fields | overrides))


class TestAtomicWrite:
    def test_writes_and_replaces(self, tmp_path: Path) -> None:
        target = tmp_path / "state.json"
        atomic_write_bytes(target, b"one")
        atomic_write_bytes(target, b"two")
        assert target.read_bytes() == b"two"
        assert [p.name for p in tmp_path.iterdir()] == ["state.json"]

    def test_crash_before_rename_keeps_the_previous_file(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "state.json"
        atomic_write_bytes(target, b"previous")

        def crash(self: Path, target: Path) -> Path:
            raise OSError("power loss")

        monkeypatch.setattr(Path, "replace", crash)
        with pytest.raises(OSError, match="power loss"):
            atomic_write_bytes(target, b"next")
        monkeypatch.undo()
        assert target.read_bytes() == b"previous"
        assert [p.name for p in tmp_path.iterdir()] == ["state.json"]


class TestCheckpointStore:
    def test_round_trip_with_archive(self, tmp_path: Path) -> None:
        store = CheckpointStore(tmp_path)
        saved = store.save(checkpoint(), b"tar-bytes")
        assert saved.workspace_archive is not None
        assert saved.workspace_archive.filename == "workspace-000001.tar.gz"
        loaded = store.load()
        assert loaded is not None
        assert loaded.checkpoint == saved
        assert loaded.workspace_archive == b"tar-bytes"
        assert store.path == tmp_path / CHECKPOINT_FILENAME

    def test_without_archive(self, tmp_path: Path) -> None:
        store = CheckpointStore(tmp_path)
        store.save(checkpoint())
        loaded = store.load()
        assert loaded is not None
        assert loaded.workspace_archive is None

    def test_no_checkpoint_yet(self, tmp_path: Path) -> None:
        assert CheckpointStore(tmp_path).load() is None

    def test_corrupt_json_is_an_error(self, tmp_path: Path) -> None:
        (tmp_path / CHECKPOINT_FILENAME).write_text("{")
        with pytest.raises(CheckpointError, match="not a valid checkpoint"):
            CheckpointStore(tmp_path).load()

    def test_corrupt_or_missing_archive_is_an_error(self, tmp_path: Path) -> None:
        store = CheckpointStore(tmp_path)
        saved = store.save(checkpoint(), b"tar-bytes")
        assert saved.workspace_archive is not None
        archive = tmp_path / saved.workspace_archive.filename
        archive.write_bytes(b"tar-bytez")
        with pytest.raises(CheckpointError, match="corrupt"):
            store.load()
        archive.unlink()
        with pytest.raises(CheckpointError, match="missing"):
            store.load()

    def test_prunes_old_archives(self, tmp_path: Path) -> None:
        store = CheckpointStore(tmp_path, keep_archives=2)
        for turns in range(1, 5):
            store.save(checkpoint(completed_turns=turns), f"archive-{turns}".encode())
        assert sorted(p.name for p in tmp_path.glob("workspace-*")) == [
            "workspace-000003.tar.gz",
            "workspace-000004.tar.gz",
        ]

    def test_keep_archives_must_be_positive(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="at least 1"):
            CheckpointStore(tmp_path, keep_archives=0)


class TestValidateAgainstLedger:
    def test_consistent_checkpoint(self, ledger: AuditLedger) -> None:
        validate_against_ledger(checkpoint(), ledger.path)  # empty ledger, genesis head
        record_turns(ledger, 2)
        taken = checkpoint(ledger_next_seq=ledger.next_seq, ledger_head_hash=ledger.head_hash)
        record_turns(ledger, 2)  # the ledger may grow after a checkpoint
        validate_against_ledger(taken, ledger.path)

    def test_truncated_ledger(self, ledger: AuditLedger) -> None:
        with pytest.raises(CheckpointError, match="truncated"):
            validate_against_ledger(checkpoint(ledger_next_seq=3), ledger.path)

    def test_head_mismatch(self, ledger: AuditLedger) -> None:
        record_turns(ledger, 2)
        with pytest.raises(CheckpointError, match="disagrees"):
            validate_against_ledger(
                checkpoint(ledger_next_seq=1, ledger_head_hash="c" * 64), ledger.path
            )

    def test_other_run(self, ledger: AuditLedger) -> None:
        record_turns(ledger, 1)
        with pytest.raises(CheckpointError, match="different runs"):
            validate_against_ledger(checkpoint(run_id="run-2"), ledger.path)

    def test_tampered_ledger(self, ledger: AuditLedger) -> None:
        record_turns(ledger, 1)
        ledger.path.write_bytes(ledger.path.read_bytes().replace(b"turn_start", b"turn_starT"))
        with pytest.raises(CheckpointError, match="failed verification"):
            validate_against_ledger(checkpoint(), ledger.path)
