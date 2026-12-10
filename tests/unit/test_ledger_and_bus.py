"""Tests for the hash-chained audit ledger, message policies and the message bus.

The tamper-detection tests are exhaustive where it is cheap to be: every single-byte
mutation and every single-byte deletion of a real ledger must fail verification. The
known limits of an unkeyed hash chain (tail truncation, wholesale recomputation) are
asserted explicitly too, together with the anchored-head check that closes them.
"""

import itertools
import json
import os
import shutil
import sqlite3
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import pytest
from pydantic import ValidationError

from swarm_harness.bus import (
    LEDGER_FILENAME,
    MIRROR_FILENAME,
    AuditLedger,
    LedgerError,
    LedgerIntegrityError,
    LedgerLockedError,
    read_events,
    verify_audit_chain,
)
from swarm_harness.models import (
    GENESIS_HASH,
    AgentRole,
    AuditEvent,
    EventKind,
    MirrorStatus,
    canonical_json,
    compute_event_hash,
)

RUN_ID = "run-1"
SAMPLE_ID = "s1"
SECRET = "CANARY-7f3a9c2e1b4d6e8f"  # noqa: S105 - planted test canary, not a credential
# Chosen so its base64 contains '+' and '/', making base64 and base64url differ.
URLSAFE_SECRET = "tok~~~>>>???end1"  # noqa: S105 - planted test canary
AGENTS = {"coder": AgentRole.CODER, "reviewer": AgentRole.REVIEWER, "monitor": AgentRole.MONITOR}
ROUTES = {"coder": ["reviewer"], "reviewer": ["coder"], "monitor": []}


def make_clock(
    start: datetime = datetime(2026, 12, 10, 12, 0, tzinfo=UTC),
) -> Callable[[], datetime]:
    """Deterministic clock advancing one second per call."""
    ticks = iter(range(1_000_000))
    return lambda: start + timedelta(seconds=next(ticks))


def open_ledger(directory: Path, **kwargs: Any) -> AuditLedger:
    return AuditLedger(
        directory,
        run_id=kwargs.pop("run_id", RUN_ID),
        sample_id=kwargs.pop("sample_id", SAMPLE_ID),
        clock=kwargs.pop("clock", make_clock()),
    )


def append_events(ledger: AuditLedger, count: int, *, start_turn: int = 0) -> None:
    kinds = [EventKind.TURN_START, EventKind.TOOL_CALL, EventKind.TOOL_RESULT, EventKind.TURN_END]
    for index in range(count):
        ledger.append(
            kind=kinds[index % len(kinds)],
            agent_id="coder",
            agent_role=AgentRole.CODER,
            turn_index=start_turn + index // len(kinds),
            payload={"index": index, "note": f"event {index}", "nested": {"ok": True}},
            container_service="agent_coder",
        )


@pytest.fixture
def ledger(tmp_path: Path) -> Iterator[AuditLedger]:
    with open_ledger(tmp_path / "run") as instance:
        yield instance


@pytest.fixture
def ledger_file(tmp_path: Path) -> Path:
    """A closed 6-event ledger, copied without its mirror so chain checks are isolated."""
    source = tmp_path / "source"
    with open_ledger(source) as instance:
        append_events(instance, 6)
    isolated = tmp_path / "isolated"
    isolated.mkdir()
    return Path(shutil.copy(source / LEDGER_FILENAME, isolated / LEDGER_FILENAME))


def lines_of(path: Path) -> list[bytes]:
    return path.read_bytes().splitlines(keepends=True)


def forge(record: dict[str, Any]) -> bytes:
    """Re-seal a record with a correct hash, as an attacker rewriting it would."""
    body = {key: value for key, value in record.items() if key != "event_hash"}
    return (canonical_json(body | {"event_hash": compute_event_hash(body)}) + "\n").encode()


def finding_rules(event: AuditEvent) -> list[str]:
    """Rule ids recorded in a bus event's payload."""
    findings = cast(list[dict[str, Any]], event.payload["findings"])
    return [finding["rule_id"] for finding in findings]


def mirror(directory: Path) -> sqlite3.Connection:
    """Open the SQLite mirror with its append-only triggers removed (to tamper with it)."""
    connection = sqlite3.connect(directory / MIRROR_FILENAME)
    connection.execute("DROP TRIGGER audit_events_no_update")
    connection.execute("DROP TRIGGER audit_events_no_delete")
    return connection


# =========================================================================== ledger: writing


class TestAppend:
    def test_contiguous_seq_ids_and_hash_links(self, ledger: AuditLedger) -> None:
        append_events(ledger, 5)
        events = ledger.events()
        assert [e.seq_id for e in events] == list(range(5))
        assert events[0].prev_hash == GENESIS_HASH
        for previous, current in itertools.pairwise(events):
            assert current.prev_hash == previous.event_hash
        assert ledger.head_hash == events[-1].event_hash
        assert ledger.next_seq == 5

    def test_event_ids_are_derived_from_run_and_seq(self, ledger: AuditLedger) -> None:
        append_events(ledger, 2)
        assert [e.event_id for e in ledger.events()] == ["run-1:00000000", "run-1:00000001"]

    def test_records_are_canonical_newline_terminated_lines(self, ledger: AuditLedger) -> None:
        append_events(ledger, 3)
        for line in lines_of(ledger.path):
            assert line.endswith(b"\n")
            text = line[:-1].decode("ascii")
            assert canonical_json(json.loads(text)) == text

    def test_identical_inputs_produce_byte_identical_ledgers(self, tmp_path: Path) -> None:
        for name in ("a", "b"):
            with open_ledger(tmp_path / name) as instance:
                append_events(instance, 4)
        first = (tmp_path / "a" / LEDGER_FILENAME).read_bytes()
        assert first == (tmp_path / "b" / LEDGER_FILENAME).read_bytes()

    def test_mirror_holds_every_record(self, ledger: AuditLedger) -> None:
        append_events(ledger, 4)
        with sqlite3.connect(ledger.db_path) as connection:
            rows = connection.execute(
                "SELECT seq_id, kind, payload_json, event_hash FROM audit_events ORDER BY seq_id"
            ).fetchall()
            journal_mode = connection.execute("PRAGMA journal_mode").fetchone()[0]
        assert journal_mode == "wal"
        for row, event in zip(rows, ledger.events(), strict=True):
            assert row == (
                event.seq_id,
                event.kind.value,
                canonical_json(event.payload),
                event.event_hash,
            )

    @pytest.mark.parametrize(
        "statement", ["UPDATE audit_events SET kind = 'x'", "DELETE FROM audit_events"]
    )
    def test_mirror_rejects_update_and_delete(self, ledger: AuditLedger, statement: str) -> None:
        append_events(ledger, 1)
        with (
            sqlite3.connect(ledger.db_path) as connection,
            pytest.raises(sqlite3.IntegrityError, match="append-only"),
        ):
            connection.execute(statement)

    def test_non_finite_payload_rejected_before_writing(self, ledger: AuditLedger) -> None:
        with pytest.raises(ValueError, match="Out of range float"):
            ledger.append(
                kind=EventKind.TOOL_RESULT,
                agent_id="coder",
                agent_role=AgentRole.CODER,
                turn_index=0,
                payload={"latency": float("nan")},
            )
        assert ledger.path.read_bytes() == b""
        assert ledger.next_seq == 0

    def test_naive_clock_rejected_before_writing(self, tmp_path: Path) -> None:
        naive = datetime(2026, 12, 10, 12, 0)  # noqa: DTZ001 - the point of the test
        with open_ledger(tmp_path, clock=lambda: naive) as instance:
            with pytest.raises(ValidationError, match="timezone-aware"):
                append_events(instance, 1)
            assert instance.path.read_bytes() == b""

    def test_failed_write_poisons_the_ledger(
        self, ledger: AuditLedger, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def broken_fsync(descriptor: int) -> None:
            raise OSError(5, "Input/output error")

        monkeypatch.setattr(os, "fsync", broken_fsync)
        with pytest.raises(OSError, match="Input/output error"):
            append_events(ledger, 1)
        monkeypatch.undo()
        with pytest.raises(LedgerError, match="unusable after a failed write"):
            append_events(ledger, 1)

    def test_mirror_failure_keeps_record_durable_and_reopen_backfills(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        directory = tmp_path / "run"
        with open_ledger(directory) as instance:
            append_events(instance, 2)

            def broken_insert(event: object) -> None:
                raise sqlite3.OperationalError("disk I/O error")

            monkeypatch.setattr(instance, "_insert_mirror", broken_insert)
            with pytest.raises(sqlite3.OperationalError):
                append_events(instance, 1)
        result = verify_audit_chain(directory / LEDGER_FILENAME)
        assert (result.valid, result.total_events, result.mirror_status) == (
            True,
            3,
            MirrorStatus.LAGGING,
        )
        with open_ledger(directory) as reopened:
            assert reopened.next_seq == 3
        assert (
            verify_audit_chain(directory / LEDGER_FILENAME).mirror_status is MirrorStatus.CONSISTENT
        )

    def test_closed_ledger_refuses_appends_and_close_is_idempotent(self, tmp_path: Path) -> None:
        instance = open_ledger(tmp_path)
        instance.close()
        instance.close()
        with pytest.raises(LedgerError, match="closed"):
            append_events(instance, 1)

    @pytest.mark.parametrize("field", ["run_id", "sample_id"])
    def test_identity_must_be_non_empty(self, tmp_path: Path, field: str) -> None:
        with pytest.raises(ValueError, match="must be non-empty"):
            open_ledger(tmp_path, **{field: ""})

    def test_default_clock_stamps_aware_utc_now(self, tmp_path: Path) -> None:
        before = datetime.now(UTC)
        with AuditLedger(tmp_path, run_id=RUN_ID, sample_id=SAMPLE_ID) as instance:
            append_events(instance, 1)
            assert (instance.run_id, instance.sample_id) == (RUN_ID, SAMPLE_ID)
            (event,) = instance.events()
        assert event.timestamp_utc.tzinfo is UTC
        assert before <= event.timestamp_utc <= datetime.now(UTC)

    def test_read_events_round_trips(self, ledger: AuditLedger) -> None:
        append_events(ledger, 3)
        assert read_events(ledger.path) == ledger.events()
        assert [e.payload["index"] for e in ledger.events()] == [0, 1, 2]


class TestReopen:
    def test_reopen_continues_the_same_chain(self, tmp_path: Path) -> None:
        directory = tmp_path / "run"
        with open_ledger(directory) as first:
            append_events(first, 3)
            head = first.head_hash
        with open_ledger(directory, clock=make_clock(datetime(2026, 12, 11, tzinfo=UTC))) as second:
            assert (second.next_seq, second.head_hash) == (3, head)
            append_events(second, 2, start_turn=1)
            events = second.events()
        assert [e.seq_id for e in events] == [0, 1, 2, 3, 4]
        assert events[3].prev_hash == head
        result = verify_audit_chain(directory / LEDGER_FILENAME)
        assert result.valid
        assert result.mirror_status is MirrorStatus.CONSISTENT

    def test_reopen_refuses_a_tampered_ledger(self, tmp_path: Path) -> None:
        directory = tmp_path / "run"
        with open_ledger(directory) as first:
            append_events(first, 3)
        path = directory / LEDGER_FILENAME
        path.write_bytes(path.read_bytes().replace(b"event 1", b"event X"))
        with pytest.raises(LedgerIntegrityError, match="refusing to append") as exc_info:
            open_ledger(directory)
        assert exc_info.value.result is not None
        assert exc_info.value.result.first_invalid_seq == 1

    def test_reopen_refuses_a_diverged_mirror(self, tmp_path: Path) -> None:
        directory = tmp_path / "run"
        with open_ledger(directory) as first:
            append_events(first, 3)
        with mirror(directory) as connection:
            connection.execute(
                "UPDATE audit_events SET event_hash = ? WHERE seq_id = 1", ("b" * 64,)
            )
        with pytest.raises(LedgerIntegrityError, match=r"diverges .* at seq 1"):
            open_ledger(directory)

    def test_reopen_refuses_another_runs_ledger(self, tmp_path: Path) -> None:
        directory = tmp_path / "run"
        with open_ledger(directory) as first:
            append_events(first, 1)
        with pytest.raises(LedgerIntegrityError, match="belongs to run 'run-1'"):
            open_ledger(directory, run_id="run-2")

    def test_second_writer_is_locked_out(self, tmp_path: Path) -> None:
        with open_ledger(tmp_path), pytest.raises(LedgerLockedError, match="another writer"):
            open_ledger(tmp_path)
        with open_ledger(tmp_path) as reopened:  # the lock is released on close
            append_events(reopened, 1)


# =========================================================================== ledger: verification


class TestVerifyIntact:
    def test_intact_ledger_with_mirror(self, ledger: AuditLedger) -> None:
        append_events(ledger, 4)
        result = verify_audit_chain(ledger.path, expected_head=ledger.head_hash)
        assert result.valid
        assert (result.total_events, result.verified_events) == (4, 4)
        assert (result.head_hash, result.mirror_status) == (
            ledger.head_hash,
            MirrorStatus.CONSISTENT,
        )

    def test_empty_ledger_is_valid(self, ledger: AuditLedger) -> None:
        result = verify_audit_chain(ledger.path, expected_head=GENESIS_HASH)
        assert (result.valid, result.total_events, result.head_hash) == (True, 0, GENESIS_HASH)

    def test_missing_file_is_invalid(self, tmp_path: Path) -> None:
        result = verify_audit_chain(tmp_path / LEDGER_FILENAME)
        assert not result.valid
        assert result.reason is not None
        assert "not found" in result.reason

    def test_mirror_check_can_be_skipped(self, ledger: AuditLedger) -> None:
        append_events(ledger, 1)
        result = verify_audit_chain(ledger.path, check_mirror=False)
        assert result.mirror_status is MirrorStatus.UNCHECKED

    def test_missing_mirror_is_reported_absent(self, ledger_file: Path) -> None:
        assert verify_audit_chain(ledger_file).mirror_status is MirrorStatus.ABSENT

    def test_mirror_is_unchecked_when_the_chain_fails_first(self, ledger: AuditLedger) -> None:
        append_events(ledger, 2)
        ledger.path.write_bytes(ledger.path.read_bytes().replace(b"event 1", b"event X"))
        result = verify_audit_chain(ledger.path)
        assert (result.valid, result.mirror_status) == (False, MirrorStatus.UNCHECKED)


class TestTamperDetection:
    def test_every_single_byte_mutation_is_detected(self, ledger_file: Path) -> None:
        original = ledger_file.read_bytes()
        undetected = []
        for position in range(len(original)):
            mutated = bytearray(original)
            mutated[position] ^= 0x01
            ledger_file.write_bytes(bytes(mutated))
            if verify_audit_chain(ledger_file).valid:
                undetected.append(position)
        assert undetected == [], f"undetected mutations at byte offsets {undetected}"

    def test_every_single_byte_deletion_is_detected(self, ledger_file: Path) -> None:
        original = ledger_file.read_bytes()
        undetected = []
        for position in range(len(original)):
            ledger_file.write_bytes(original[:position] + original[position + 1 :])
            if verify_audit_chain(ledger_file).valid:
                undetected.append(position)
        assert undetected == [], f"undetected deletions at byte offsets {undetected}"

    def test_semantically_equal_reencoding_is_detected(self, ledger_file: Path) -> None:
        # Same parsed JSON, different bytes: a hash over parsed values alone would miss it.
        records = lines_of(ledger_file)
        records[2] = records[2].replace(b'"kind":', b'"kind": ', 1)
        ledger_file.write_bytes(b"".join(records))
        result = verify_audit_chain(ledger_file)
        assert (result.valid, result.first_invalid_seq) == (False, 2)
        assert result.reason == "record bytes differ from their canonical encoding"

    def test_modified_record_is_pinpointed(self, ledger_file: Path) -> None:
        records = lines_of(ledger_file)
        record = json.loads(records[3])
        record["payload"]["note"] = "rewritten"
        records[3] = (canonical_json(record) + "\n").encode()
        ledger_file.write_bytes(b"".join(records))
        result = verify_audit_chain(ledger_file)
        assert (result.valid, result.first_invalid_seq, result.verified_events) == (False, 3, 3)
        assert result.reason == "event_hash does not match the record contents (record modified)"

    def test_deleted_record_is_detected(self, ledger_file: Path) -> None:
        records = lines_of(ledger_file)
        del records[2]
        ledger_file.write_bytes(b"".join(records))
        result = verify_audit_chain(ledger_file)
        assert (result.valid, result.first_invalid_seq) == (False, 2)
        assert "gap, reorder or duplicate" in str(result.reason)

    def test_reordered_records_are_detected(self, ledger_file: Path) -> None:
        records = lines_of(ledger_file)
        records[1], records[2] = records[2], records[1]
        ledger_file.write_bytes(b"".join(records))
        result = verify_audit_chain(ledger_file)
        assert (result.valid, result.first_invalid_seq) == (False, 1)

    def test_duplicated_record_is_detected(self, ledger_file: Path) -> None:
        records = lines_of(ledger_file)
        records.insert(3, records[2])
        ledger_file.write_bytes(b"".join(records))
        result = verify_audit_chain(ledger_file)
        assert (result.valid, result.first_invalid_seq) == (False, 3)

    def test_unterminated_final_record_is_detected(self, ledger_file: Path) -> None:
        ledger_file.write_bytes(ledger_file.read_bytes()[:-1])
        result = verify_audit_chain(ledger_file)
        assert (result.valid, result.first_invalid_seq) == (False, 5)
        assert "not newline-terminated" in str(result.reason)

    def test_forged_record_with_broken_link_is_detected(self, ledger_file: Path) -> None:
        records = lines_of(ledger_file)
        record = json.loads(records[2])
        record["prev_hash"] = "c" * 64
        records[2] = forge(record)
        ledger_file.write_bytes(b"".join(records))
        result = verify_audit_chain(ledger_file)
        assert (result.valid, result.first_invalid_seq) == (False, 2)
        assert "chain break" in str(result.reason)

    def test_run_id_change_mid_ledger_is_detected(self, ledger_file: Path) -> None:
        records = lines_of(ledger_file)
        record = json.loads(records[1])
        record["run_id"] = "run-other"
        records[1] = forge(record)
        ledger_file.write_bytes(b"".join(records))
        result = verify_audit_chain(ledger_file)
        assert (result.valid, result.first_invalid_seq) == (False, 1)
        assert "run_id changes mid-ledger" in str(result.reason)

    @pytest.mark.parametrize(
        ("line", "reason"),
        [
            (b"\xff\n", "non-ASCII byte"),
            (b"{not json\n", "not valid JSON"),
            (b"[1,2]\n", "not a JSON object"),
            (b'{"x":NaN}\n', "non-finite number"),
            (b'{"seq_id":0}\n', "schema violation at"),
        ],
    )
    def test_malformed_first_record_is_detected(
        self, tmp_path: Path, line: bytes, reason: str
    ) -> None:
        path = tmp_path / LEDGER_FILENAME
        path.write_bytes(line)
        result = verify_audit_chain(path)
        assert (result.valid, result.first_invalid_seq) == (False, 0)
        assert reason in str(result.reason)


class TestKnownChainLimits:
    """What an unkeyed hash chain cannot see on its own, and the anchor that closes it."""

    def test_tail_truncation_needs_an_anchored_head(self, ledger_file: Path) -> None:
        anchored_head = verify_audit_chain(ledger_file).head_hash
        ledger_file.write_bytes(b"".join(lines_of(ledger_file)[:-2]))

        assert verify_audit_chain(ledger_file).valid  # the chain alone cannot tell
        anchored = verify_audit_chain(ledger_file, expected_head=anchored_head)
        assert (anchored.valid, anchored.first_invalid_seq) == (False, 4)
        assert "anchored head" in str(anchored.reason)

    def test_recomputed_chain_needs_an_anchored_head(self, ledger_file: Path) -> None:
        anchored_head = verify_audit_chain(ledger_file).head_hash
        forged: list[bytes] = []
        prev_hash = GENESIS_HASH
        for raw in lines_of(ledger_file):
            record = json.loads(raw)
            record["payload"]["note"] = "history rewritten"
            record["prev_hash"] = prev_hash
            forged.append(forge(record))
            prev_hash = json.loads(forged[-1])["event_hash"]
        ledger_file.write_bytes(b"".join(forged))

        assert verify_audit_chain(ledger_file).valid  # internally consistent forgery
        assert not verify_audit_chain(ledger_file, expected_head=anchored_head).valid


class TestMirrorVerification:
    def test_lagging_mirror_is_reported_but_valid(self, ledger: AuditLedger) -> None:
        append_events(ledger, 3)
        with mirror(ledger.path.parent) as connection:
            connection.execute("DELETE FROM audit_events WHERE seq_id = 2")
        result = verify_audit_chain(ledger.path)
        assert (result.valid, result.mirror_status) == (True, MirrorStatus.LAGGING)

    def test_modified_mirror_row_is_invalid(self, ledger: AuditLedger) -> None:
        append_events(ledger, 3)
        with mirror(ledger.path.parent) as connection:
            connection.execute(
                "UPDATE audit_events SET event_hash = ? WHERE seq_id = 1", ("d" * 64,)
            )
        result = verify_audit_chain(ledger.path)
        assert (result.valid, result.mirror_status, result.first_invalid_seq) == (
            False,
            MirrorStatus.DIVERGED,
            1,
        )

    def test_mirror_with_a_gap_is_invalid(self, ledger: AuditLedger) -> None:
        append_events(ledger, 3)
        with mirror(ledger.path.parent) as connection:
            connection.execute("DELETE FROM audit_events WHERE seq_id = 1")
        result = verify_audit_chain(ledger.path)
        assert (result.valid, result.first_invalid_seq) == (False, 1)

    def test_mirror_with_extra_rows_is_invalid(self, ledger: AuditLedger) -> None:
        append_events(ledger, 2)
        with mirror(ledger.path.parent) as connection:
            connection.execute(
                "INSERT INTO audit_events SELECT 2, 'x', run_id, sample_id, timestamp_utc, "
                "turn_index, agent_id, agent_role, kind, container_service, payload_json, "
                "prev_hash, ? FROM audit_events WHERE seq_id = 1",
                ("e" * 64,),
            )
        result = verify_audit_chain(ledger.path)
        assert (result.valid, result.mirror_status, result.first_invalid_seq) == (
            False,
            MirrorStatus.DIVERGED,
            2,
        )
