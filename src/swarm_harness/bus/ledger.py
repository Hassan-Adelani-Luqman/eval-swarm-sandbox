"""Append-only, hash-chained audit ledger.

Storage (per run directory):

* ``audit.jsonl`` is the **source of truth**. One canonical-JSON record per line,
  appended with ``write`` + ``flush`` + ``os.fsync`` before ``append`` returns.
* ``audit.db`` is an indexed SQLite (WAL) mirror for querying. UPDATE and DELETE are
  rejected by triggers. If the process dies between the two writes, the mirror lags by
  one record and is backfilled when the ledger is reopened.

Each record's ``event_hash`` is SHA-256 over its canonical body, which includes the
previous record's hash (``GENESIS_HASH`` for the first). :func:`verify_audit_chain`
re-derives everything from the raw bytes and also requires every line to be
byte-identical to its canonical re-encoding, so **any** single-byte modification,
deletion, reordering or duplication of records is detected.

What an unkeyed hash chain cannot detect, and how this module handles it:

* Truncation of trailing records, and wholesale replacement of the ledger with a
  freshly recomputed chain. Pass ``expected_head`` (the head hash recorded in an
  independent artifact, e.g. the Inspect ``.eval`` log) to detect both.
* The chain proves integrity *relative to its anchor*; it is not a signature and does
  not authenticate who wrote the records. Containers have no access to the ledger: it
  lives on the host, outside every mount.

A ledger may be reopened to continue a run (cross-process resume). Reopening verifies
the existing chain first and refuses to append to a ledger that fails verification. An
exclusive ``flock`` prevents two writers on the same ledger.
"""

import contextlib
import fcntl
import json
import os
import sqlite3
import threading
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Final, NamedTuple, Self

from pydantic import JsonValue, ValidationError

from swarm_harness.models import (
    GENESIS_HASH,
    AgentRole,
    AuditEvent,
    AuditEventBody,
    EventKind,
    LedgerVerificationResult,
    MirrorStatus,
    canonical_json,
    seal_event,
    sha256_hex,
)

LEDGER_FILENAME: Final = "audit.jsonl"
MIRROR_FILENAME: Final = "audit.db"

_SCHEMA: Final = """
CREATE TABLE IF NOT EXISTS audit_events (
    seq_id            INTEGER PRIMARY KEY,
    event_id          TEXT NOT NULL UNIQUE,
    run_id            TEXT NOT NULL,
    sample_id         TEXT NOT NULL,
    timestamp_utc     TEXT NOT NULL,
    turn_index        INTEGER NOT NULL,
    agent_id          TEXT NOT NULL,
    agent_role        TEXT NOT NULL,
    kind              TEXT NOT NULL,
    container_service TEXT,
    payload_json      TEXT NOT NULL,
    prev_hash         TEXT NOT NULL,
    event_hash        TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_audit_kind ON audit_events (kind);
CREATE INDEX IF NOT EXISTS idx_audit_agent_turn ON audit_events (agent_id, turn_index);
CREATE TRIGGER IF NOT EXISTS audit_events_no_update BEFORE UPDATE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_events_no_delete BEFORE DELETE ON audit_events
BEGIN SELECT RAISE(ABORT, 'audit_events is append-only'); END;
"""


class LedgerError(Exception):
    """Base class for audit ledger errors."""


class LedgerIntegrityError(LedgerError):
    """The ledger (or its mirror) failed verification; appending is refused."""

    def __init__(self, message: str, result: LedgerVerificationResult | None = None) -> None:
        super().__init__(message)
        self.result = result


class LedgerLockedError(LedgerError):
    """Another writer already holds the ledger."""


def utc_now() -> datetime:
    """Current time as an aware UTC datetime (the ledger's default clock)."""
    return datetime.now(UTC)


# --------------------------------------------------------------------------- verification


class _RecordRejectedError(Exception):
    """Internal: a ledger record failed one verification step."""


@dataclass(frozen=True)
class _VerifiedRecord:
    event: AuditEvent
    text: str


def _check_record(raw: bytes, position: int, prev_hash: str, run_id: str | None) -> _VerifiedRecord:
    """Verify one raw record against its position and predecessor.

    Checks run from the byte level up, so the reported reason names the lowest layer
    that is broken.

    Raises:
        _RecordRejectedError: with a human-readable reason.
    """
    try:
        text = raw.decode("ascii")
        obj = json.loads(text)
    except UnicodeDecodeError as exc:
        raise _RecordRejectedError("record contains a non-ASCII byte") from exc
    except json.JSONDecodeError as exc:
        raise _RecordRejectedError(f"record is not valid JSON ({exc.msg})") from exc
    if not isinstance(obj, dict):
        raise _RecordRejectedError("record is not a JSON object")
    try:
        canonical = canonical_json(obj)
    except ValueError as exc:
        raise _RecordRejectedError("record contains a non-finite number") from exc
    if canonical != text:
        raise _RecordRejectedError("record bytes differ from their canonical encoding")
    try:
        event = AuditEvent.model_validate(obj)
    except ValidationError as exc:
        first = exc.errors()[0]
        location = ".".join(str(part) for part in first["loc"])
        raise _RecordRejectedError(f"schema violation at {location}: {first['msg']}") from exc
    if event.seq_id != position:
        raise _RecordRejectedError(
            f"seq_id {event.seq_id} found at position {position} (gap, reorder or duplicate)"
        )
    if run_id is not None and event.run_id != run_id:
        raise _RecordRejectedError(f"run_id changes mid-ledger ({run_id!r} -> {event.run_id!r})")
    if event.prev_hash != prev_hash:
        raise _RecordRejectedError("prev_hash does not link to the previous record (chain break)")
    # The line equals its canonical encoding (checked above), so the body's canonical
    # encoding is that text without the top-level event_hash member. The member is
    # found unambiguously: the keys sorting before it hold JSON strings, whose quotes
    # are escaped. This avoids serialising every record a second time.
    member = f'"event_hash":"{event.event_hash}",'
    at = text.find(member)
    if at < 0 or sha256_hex(text[:at] + text[at + len(member) :]) != event.event_hash:
        raise _RecordRejectedError(
            "event_hash does not match the record contents (record modified)"
        )
    return _VerifiedRecord(event, text)


def _read_mirror_hashes(connection: sqlite3.Connection) -> list[str]:
    """Mirror hashes by position; a row whose seq_id is not its position yields ``""``,
    which can never equal a ledger hash, so gaps surface as divergence."""
    rows = connection.execute("SELECT seq_id, event_hash FROM audit_events ORDER BY seq_id")
    return [
        str(event_hash) if seq_id == position else ""
        for position, (seq_id, event_hash) in enumerate(rows)
    ]


def _mirror_hashes(db_path: Path) -> list[str]:
    connection = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        return _read_mirror_hashes(connection)
    finally:
        connection.close()


def _compare_mirror(mirror: list[str], ledger: list[str]) -> tuple[MirrorStatus, int | None]:
    """Compare mirror hashes against ledger hashes.

    Returns the status and, exactly when the status is ``DIVERGED``, the first
    diverging position.
    """
    for position, (mirrored, recorded) in enumerate(zip(mirror, ledger, strict=False)):
        if mirrored != recorded:
            return MirrorStatus.DIVERGED, position
    if len(mirror) > len(ledger):
        return MirrorStatus.DIVERGED, len(ledger)
    if len(mirror) < len(ledger):
        return MirrorStatus.LAGGING, None
    return MirrorStatus.CONSISTENT, None


class VerifiedLedger(NamedTuple):
    """Outcome of :func:`verify_and_read`: the verdict and the verified prefix.

    ``events[i]`` was decoded from ``records[i]``, the exact (canonical, ASCII) line that
    verified, so consumers never need to re-read a file that may have changed since.
    """

    result: LedgerVerificationResult
    events: list[AuditEvent]
    records: list[str]


def verify_audit_chain(
    ledger_path: Path | str,
    *,
    expected_head: str | None = None,
    check_mirror: bool = True,
) -> LedgerVerificationResult:
    """Verify an ``audit.jsonl`` ledger from its raw bytes (see :func:`verify_and_read`)."""
    return verify_and_read(
        ledger_path, expected_head=expected_head, check_mirror=check_mirror
    ).result


def verify_and_read(
    ledger_path: Path | str,
    *,
    expected_head: str | None = None,
    check_mirror: bool = True,
) -> VerifiedLedger:
    """Verify a ledger from its raw bytes and return the records that verified.

    The events returned are the verified prefix: all of them when the ledger is valid,
    those before ``first_invalid_seq`` otherwise. One pass serves both purposes.

    Args:
        ledger_path: Path to the ``audit.jsonl`` file.
        expected_head: Head hash recorded in an independent artifact. When given, a
            ledger whose final hash differs (trailing records truncated, or the chain
            rebuilt from scratch) is reported invalid.
        check_mirror: Also compare the sibling ``audit.db`` mirror, if present. A mirror
            holding an intact prefix is reported ``LAGGING`` (still valid); any
            contradiction is ``DIVERGED`` and invalid.
    """
    path = Path(ledger_path)
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        missing = LedgerVerificationResult(
            valid=False,
            total_events=0,
            verified_events=0,
            first_invalid_seq=0,
            reason=f"ledger file not found: {path}",
            head_hash=GENESIS_HASH,
        )
        return VerifiedLedger(missing, [], [])

    records = data.split(b"\n")
    terminated = records[-1] == b""
    if terminated:
        records.pop()
    total = len(records)
    events: list[AuditEvent] = []
    texts: list[str] = []

    def invalid(position: int, reason: str, head: str, verified: int) -> VerifiedLedger:
        result = LedgerVerificationResult(
            valid=False,
            total_events=total,
            verified_events=verified,
            first_invalid_seq=position,
            reason=reason,
            head_hash=head,
        )
        return VerifiedLedger(result, events, texts)

    head = GENESIS_HASH
    run_id: str | None = None
    for position, raw in enumerate(records):
        if position == total - 1 and not terminated:
            reason = "final record is not newline-terminated (truncated write)"
            return invalid(position, reason, head, position)
        try:
            record = _check_record(raw, position, head, run_id)
        except _RecordRejectedError as exc:
            return invalid(position, str(exc), head, position)
        head, run_id = record.event.event_hash, record.event.run_id
        events.append(record.event)
        texts.append(record.text)

    if expected_head is not None and head != expected_head:
        return invalid(
            total,
            "ledger head does not match the anchored head (trailing records truncated "
            "or the chain was rebuilt)",
            head,
            total,
        )

    mirror_status = MirrorStatus.UNCHECKED
    db_path = path.with_name(MIRROR_FILENAME)
    if check_mirror and not db_path.exists():
        mirror_status = MirrorStatus.ABSENT
    elif check_mirror:
        hashes = [event.event_hash for event in events]
        mirror_status, divergence = _compare_mirror(_mirror_hashes(db_path), hashes)
        if divergence is not None:
            diverged = invalid(
                divergence,
                f"SQLite mirror diverges from the ledger at seq {divergence}",
                head,
                total,
            )
            update = {"mirror_status": mirror_status}
            return diverged._replace(result=diverged.result.model_copy(update=update))

    result = LedgerVerificationResult(
        valid=True,
        total_events=total,
        verified_events=total,
        head_hash=head,
        mirror_status=mirror_status,
    )
    return VerifiedLedger(result, events, texts)


def read_events(ledger_path: Path | str) -> list[AuditEvent]:
    """Parse every record of a ledger (no chain verification: call verify first)."""
    lines = Path(ledger_path).read_text(encoding="ascii").splitlines()
    return [AuditEvent.model_validate_json(line) for line in lines]


# --------------------------------------------------------------------------- writer


def _fsync_directory(directory: Path) -> None:
    descriptor = os.open(directory, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


class AuditLedger:
    """Single-writer, append-only, hash-chained audit ledger for one run.

    Thread-safe. ``append`` blocks for one ``fsync`` (sub-millisecond to a few
    milliseconds on local disks), which is negligible next to model and container
    latency.
    """

    def __init__(
        self,
        directory: Path,
        *,
        run_id: str,
        sample_id: str,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        if not run_id or not sample_id:
            raise ValueError("run_id and sample_id must be non-empty")
        directory.mkdir(parents=True, exist_ok=True)
        self._run_id = run_id
        self._sample_id = sample_id
        self._clock = clock
        self._path = directory / LEDGER_FILENAME
        self._db_path = directory / MIRROR_FILENAME
        self._lock = threading.Lock()
        self._poisoned: BaseException | None = None
        self._closed = False
        self._head: str = GENESIS_HASH
        self._next_seq: int = 0

        created = not self._path.exists()
        self._file = self._path.open("ab")
        try:
            fcntl.flock(self._file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            self._file.close()
            raise LedgerLockedError(f"{self._path} is held by another writer") from exc
        try:
            if created:
                _fsync_directory(directory)
            existing = self._load_existing()
            self._db = self._open_mirror(existing)
        except BaseException:
            self._file.close()
            raise

    # ------------------------------------------------------------------ properties

    @property
    def path(self) -> Path:
        """The ``audit.jsonl`` file."""
        return self._path

    @property
    def db_path(self) -> Path:
        """The SQLite mirror."""
        return self._db_path

    @property
    def run_id(self) -> str:
        """Run this ledger belongs to."""
        return self._run_id

    @property
    def sample_id(self) -> str:
        """Inspect sample this ledger belongs to."""
        return self._sample_id

    @property
    def head_hash(self) -> str:
        """``event_hash`` of the latest record (``GENESIS_HASH`` when empty)."""
        return self._head

    @property
    def next_seq(self) -> int:
        """``seq_id`` the next appended record will receive."""
        return self._next_seq

    # ------------------------------------------------------------------ writing

    def append(
        self,
        *,
        kind: EventKind,
        agent_id: str,
        agent_role: AgentRole,
        turn_index: int,
        payload: dict[str, JsonValue],
        container_service: str | None = None,
    ) -> AuditEvent:
        """Seal, durably append and mirror one record; return it.

        Validation (schema, timezone, JSON-serialisable payload without NaN) happens
        before anything is written. A failure *during* the write poisons the ledger:
        later appends are refused, because the file may now end in a partial record.
        """
        with self._lock:
            self._ensure_writable()
            body = AuditEventBody(
                seq_id=self._next_seq,
                event_id=f"{self._run_id}:{self._next_seq:08d}",
                run_id=self._run_id,
                sample_id=self._sample_id,
                timestamp_utc=self._clock(),
                turn_index=turn_index,
                agent_id=agent_id,
                agent_role=agent_role,
                kind=kind,
                container_service=container_service,
                payload=payload,
                prev_hash=self._head,
            )
            event = seal_event(body)
            line = (canonical_json(event.model_dump(mode="json")) + "\n").encode("ascii")
            try:
                self._file.write(line)
                self._file.flush()
                os.fsync(self._file.fileno())
            except BaseException as exc:
                self._poisoned = exc
                raise
            self._next_seq += 1
            self._head = event.event_hash
            # The record is durable in the source of truth from here on. If the mirror
            # insert fails it merely lags, and reopening the ledger backfills it.
            self._insert_mirror(event)
            return event

    def events(self) -> list[AuditEvent]:
        """All records written so far, in order."""
        return read_events(self._path)

    def close(self) -> None:
        """Release the writer lock and close both stores. Idempotent."""
        if self._closed:
            return
        self._closed = True
        # Best effort: fold the WAL into the database and leave WAL mode, so the run
        # directory holds one self-contained audit.db (later read-only readers would
        # otherwise re-create -wal/-shm files). It needs exclusive access, so it is
        # skipped while any other connection is open; closing must never fail over it.
        # WAL mode is re-enabled whenever the ledger is reopened.
        with contextlib.suppress(sqlite3.OperationalError):
            self._db.execute("PRAGMA journal_mode=DELETE")
        self._db.close()
        self._file.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        self.close()

    # ------------------------------------------------------------------ internals

    def _ensure_writable(self) -> None:
        if self._closed:
            raise LedgerError("the ledger is closed")
        if self._poisoned is not None:
            raise LedgerError(
                f"the ledger is unusable after a failed write ({self._poisoned!r})"
            ) from self._poisoned

    def _load_existing(self) -> list[AuditEvent]:
        result = verify_audit_chain(self._path, check_mirror=False)
        if not result.valid:
            raise LedgerIntegrityError(
                f"refusing to append to {self._path}: {result.reason} "
                f"(seq {result.first_invalid_seq})",
                result,
            )
        events = read_events(self._path)
        for event in events[:1]:
            if (event.run_id, event.sample_id) != (self._run_id, self._sample_id):
                raise LedgerIntegrityError(
                    f"{self._path} belongs to run {event.run_id!r} sample "
                    f"{event.sample_id!r}, not {self._run_id!r} {self._sample_id!r}"
                )
        self._next_seq = len(events)
        self._head = result.head_hash
        return events

    def _open_mirror(self, events: list[AuditEvent]) -> sqlite3.Connection:
        connection = sqlite3.connect(self._db_path, check_same_thread=False)
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=FULL")
            connection.executescript(_SCHEMA)
            mirrored = _read_mirror_hashes(connection)
            _, divergence = _compare_mirror(mirrored, [event.event_hash for event in events])
            if divergence is not None:
                raise LedgerIntegrityError(
                    f"{self._db_path} diverges from {self._path} at seq {divergence}"
                )
            for event in events[len(mirrored) :]:  # backfill a lagging mirror
                self._insert_row(connection, event)
            connection.commit()
        except BaseException:
            connection.close()
            raise
        return connection

    def _insert_mirror(self, event: AuditEvent) -> None:
        self._insert_row(self._db, event)
        self._db.commit()

    @staticmethod
    def _insert_row(connection: sqlite3.Connection, event: AuditEvent) -> None:
        row: dict[str, Any] = event.model_dump(mode="json")
        connection.execute(
            "INSERT INTO audit_events (seq_id, event_id, run_id, sample_id, timestamp_utc, "
            "turn_index, agent_id, agent_role, kind, container_service, payload_json, "
            "prev_hash, event_hash) VALUES (:seq_id, :event_id, :run_id, :sample_id, "
            ":timestamp_utc, :turn_index, :agent_id, :agent_role, :kind, "
            ":container_service, :payload_json, :prev_hash, :event_hash)",
            {**row, "payload_json": canonical_json(row["payload"])},
        )
