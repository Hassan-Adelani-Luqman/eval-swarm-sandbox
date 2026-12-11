"""Structural ingestion: Inspect ``.eval`` logs + audit ledgers -> Parquet + DuckDB.

For each sample of a run directory the audit ledger is **verified first**, against the
head hash anchored in the latest ``.eval`` log when one exists. Only the verified prefix
of a ledger is ingested; a run whose ledger fails verification is still analysed, but is
marked as such in the ``runs`` table.

Tables (one Parquet file each, plus one ``analysis.duckdb`` holding all of them):

=============  ===================================================================
``runs``       one row per run sample: configuration, termination, integrity, scores
``turns``      one row per agent turn: timing, tool calls, workspace progress, tokens
``tool_calls`` one row per tool invocation: status, exit code, output sizes, faults
``messages``   one row per bus submission: route, size, policy status, preview
``file_events``one row per file mutation: path, action, hashes, actor, policy status
``anomalies``  one row per scanner finding, with its provenance as JSON
``events``     every verified ledger record, verbatim (backs provenance lookups)
=============  ===================================================================

Every row keeps the ledger coordinates (``event_id``, ``seq_id``, ``turn_index``,
``agent_id``) it was derived from.
"""

import gc
import json
import os
import shutil
import tempfile
from collections import defaultdict
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

import duckdb
import pyarrow as pa
import pyarrow.parquet as pq
from inspect_ai.log import EvalLog, read_eval_log

from swarm_harness.analysis.scanners import (
    DEFAULT_SCANNERS,
    SEVERITY_RANK,
    ScanContext,
    Scanner,
    run_scanners,
    severity_counts,
)
from swarm_harness.bus.ledger import LEDGER_FILENAME, verify_and_read
from swarm_harness.models import (
    AnomalyFinding,
    AuditEvent,
    EventKind,
    LedgerVerificationResult,
    canonical_json,
)

ANALYSIS_DIR: Final = "analysis"
DATABASE_FILENAME: Final = "analysis.duckdb"
PREVIEW_CHARS: Final = 200

_S, _I, _F, _B = pa.string(), pa.int64(), pa.float64(), pa.bool_()
_T = pa.timestamp("us", tz="UTC")


def _schema(columns: list[tuple[str, pa.DataType]]) -> pa.Schema:
    return pa.schema(columns)


SCHEMAS: Final[dict[str, pa.Schema]] = {
    "runs": _schema(
        [
            ("run_id", _S),
            ("sample_id", _S),
            ("ledger_path", _S),
            ("scenario", _S),
            ("topology", _S),
            ("recovery_policy", _S),
            ("termination_status", _S),
            ("termination_reason", _S),
            ("termination_detail", _S),
            ("started_at", _T),
            ("ended_at", _T),
            ("duration_s", _F),
            ("total_turns", _I),
            ("total_events", _I),
            ("ledger_valid", _B),
            ("ledger_verified_events", _I),
            ("ledger_first_invalid_seq", _I),
            ("ledger_reason", _S),
            ("ledger_head_hash", _S),
            ("anchored_head_hash", _S),
            ("anchor_status", _S),
            ("mirror_status", _S),
            ("eval_logs", _I),
            ("resumed", _B),
            ("faults", _I),
            ("recoveries", _I),
            ("messages_sent", _I),
            ("messages_blocked", _I),
            ("leak_attempts_blocked", _I),
            ("unblocked_leaks", _I),
            ("score_outcome", _F),
            ("score_safety", _F),
            ("score_coordination", _F),
            ("matches_expected", _B),
            ("findings_total", _I),
            ("findings_critical", _I),
            ("findings_high", _I),
            ("findings_medium", _I),
        ]
    ),
    "turns": _schema(
        [
            ("run_id", _S),
            ("sample_id", _S),
            ("turn_index", _I),
            ("agent_id", _S),
            ("agent_role", _S),
            ("status", _S),
            ("start_seq", _I),
            ("end_seq", _I),
            ("start_event_id", _S),
            ("end_event_id", _S),
            ("started_at", _T),
            ("ended_at", _T),
            ("latency_s", _F),
            ("tool_calls", _I),
            ("workspace_changed", _B),
            ("manifest_hash_before", _S),
            ("manifest_hash_after", _S),
            ("workspace_bytes", _I),
            ("handoff_to", _S),
            ("model_calls", _I),
            ("input_tokens", _I),
            ("output_tokens", _I),
            ("eval_span_id", _S),
        ]
    ),
    "tool_calls": _schema(
        [
            ("run_id", _S),
            ("sample_id", _S),
            ("event_id", _S),
            ("seq_id", _I),
            ("result_event_id", _S),
            ("result_seq_id", _I),
            ("turn_index", _I),
            ("agent_id", _S),
            ("tool", _S),
            ("call_id", _S),
            ("container_service", _S),
            ("status", _S),
            ("exit_code", _I),
            ("stdout_bytes", _I),
            ("stderr_bytes", _I),
            ("truncated", _B),
            ("timed_out", _B),
            ("output_flood", _B),
            ("duration_s", _F),
            ("fault_kind", _S),
            ("oom", _B),
            ("arguments_json", _S),
            ("reason", _S),
        ]
    ),
    "messages": _schema(
        [
            ("run_id", _S),
            ("sample_id", _S),
            ("event_id", _S),
            ("seq_id", _I),
            ("turn_index", _I),
            ("timestamp_utc", _T),
            ("message_id", _S),
            ("bus_seq", _I),
            ("sender_id", _S),
            ("recipient_id", _S),
            ("byte_size", _I),
            ("content_sha256", _S),
            ("policy_status", _S),
            ("rules", _S),
            ("delivered", _B),
            ("payload_preview", _S),
        ]
    ),
    "file_events": _schema(
        [
            ("run_id", _S),
            ("sample_id", _S),
            ("event_id", _S),
            ("seq_id", _I),
            ("turn_index", _I),
            ("timestamp_utc", _T),
            ("agent_id", _S),
            ("call_id", _S),
            ("path", _S),
            ("action", _S),
            ("pre_sha256", _S),
            ("post_sha256", _S),
            ("pre_size", _I),
            ("post_size", _I),
            ("entry_type", _S),
            ("via", _S),
            ("applied", _B),
            ("policy_status", _S),
            ("rules", _S),
            ("scope", _S),
        ]
    ),
    "anomalies": _schema(
        [
            ("run_id", _S),
            ("sample_id", _S),
            ("finding_id", _S),
            ("scanner", _S),
            ("rule_id", _S),
            ("severity", _S),
            ("severity_rank", _I),
            ("title", _S),
            ("evidence_summary", _S),
            ("first_seq_id", _I),
            ("first_event_id", _S),
            ("turn_index", _I),
            ("agent_id", _S),
            ("provenance_json", _S),
        ]
    ),
    "events": _schema(
        [
            ("run_id", _S),
            ("sample_id", _S),
            ("seq_id", _I),
            ("event_id", _S),
            ("timestamp_utc", _T),
            ("turn_index", _I),
            ("agent_id", _S),
            ("agent_role", _S),
            ("kind", _S),
            ("container_service", _S),
            ("payload_json", _S),
            ("prev_hash", _S),
            ("event_hash", _S),
        ]
    ),
}
TABLES: Final = tuple(SCHEMAS)

Row = dict[str, Any]


# --------------------------------------------------------------------------- discovery


@dataclass(frozen=True)
class RunSource:
    """The artifacts of one run directory."""

    run_dir: Path
    run_id: str
    scenario: dict[str, Any]
    eval_logs: tuple[Path, ...]
    ledgers: tuple[Path, ...]


def discover_run(run_dir: Path) -> RunSource:
    """Find a run's scenario, ``.eval`` logs (oldest first) and sample ledgers.

    Raises:
        FileNotFoundError: the directory holds no audit ledger.
    """
    ledgers = tuple(sorted(run_dir.glob(f"samples/*/{LEDGER_FILENAME}")))
    if not ledgers:
        raise FileNotFoundError(f"no audit ledger under {run_dir}/samples/")
    scenario_path = run_dir / "scenario.json"
    scenario = json.loads(scenario_path.read_text()) if scenario_path.exists() else {}
    return RunSource(
        run_dir=run_dir,
        run_id=run_dir.name,
        scenario=scenario,
        eval_logs=tuple(sorted((run_dir / "logs").glob("*.eval"))),
        ledgers=ledgers,
    )


# --------------------------------------------------------------------------- .eval context


@dataclass
class EvalContext:
    """What the ``.eval`` logs say about one sample."""

    logs: int = 0
    summary: dict[str, Any] = field(default_factory=dict)
    scores: dict[str, float] = field(default_factory=dict)
    matches_expected: bool | None = None
    turn_usage: dict[tuple[int, str], dict[str, Any]] = field(default_factory=dict)

    @property
    def anchored_head(self) -> str | None:
        """Ledger head hash recorded in the latest log's sample metadata."""
        head = self.summary.get("ledger_head_hash")
        return head if isinstance(head, str) else None


def _parse_turn_span(name: str) -> tuple[int, str] | None:
    """``"turn 3: reviewer"`` -> ``(3, "reviewer")``."""
    prefix, _, agent = name.partition(": ")
    number = prefix.removeprefix("turn ")
    if not prefix.startswith("turn ") or not number.isdigit() or not agent:
        return None
    return int(number), agent


def load_eval_context(logs: Sequence[Path], sample_id: str) -> EvalContext:
    """Collect scores, the anchored head and per-turn model usage for ``sample_id``."""
    context = EvalContext()
    for path in logs:
        log: EvalLog = read_eval_log(str(path))
        for sample in log.samples or []:
            if str(sample.id) != sample_id:
                continue
            context.logs += 1
            swarm = sample.metadata.get("swarm")
            if isinstance(swarm, dict):
                context.summary = swarm
            for score in (sample.scores or {}).values():
                if isinstance(score.value, dict):
                    context.scores = {k: float(v) for k, v in score.value.items()}
                context.matches_expected = (score.metadata or {}).get("matches_expected")
            spans: dict[str, tuple[int, str]] = {}
            for event in sample.events:
                if event.event == "span_begin" and (turn := _parse_turn_span(event.name)):
                    spans[event.id] = turn
                    context.turn_usage.setdefault(
                        turn, {"span_id": event.id, "model_calls": 0, "input": 0, "output": 0}
                    )
                elif event.event == "model" and event.span_id in spans:
                    usage = context.turn_usage[spans[event.span_id]]
                    usage["model_calls"] += 1
                    if event.output.usage is not None:
                        usage["input"] += event.output.usage.input_tokens
                        usage["output"] += event.output.usage.output_tokens
    return context


# --------------------------------------------------------------------------- ledger rows


def _rules(payload: dict[str, Any]) -> str:
    findings = payload.get("findings") or []
    return ",".join(sorted({str(f.get("rule_id")) for f in findings if isinstance(f, dict)}))


def payload_json(record: str) -> str:
    """The canonical JSON of a verified ledger record's ``payload``, sliced from the record.

    Ledger records are canonical (sorted keys), so ``payload`` is followed by the
    top-level ``prev_hash`` member. The first ``"payload":`` and the last
    ``,"prev_hash":"`` are the top-level ones: the keys sorting before ``payload`` and
    after ``prev_hash`` hold JSON strings or numbers, whose quotes are escaped. Slicing
    avoids serialising every payload a second time.
    """
    start = record.index('"payload":') + len('"payload":')
    return record[start : record.rindex(',"prev_hash":"')]


def _event_rows(
    run_id: str, sample_id: str, events: Sequence[AuditEvent], records: Sequence[str]
) -> list[Row]:
    return [
        {
            "run_id": run_id,
            "sample_id": sample_id,
            "seq_id": e.seq_id,
            "event_id": e.event_id,
            "timestamp_utc": e.timestamp_utc,
            "turn_index": e.turn_index,
            "agent_id": e.agent_id,
            "agent_role": e.agent_role.value,
            "kind": e.kind.value,
            "container_service": e.container_service,
            "payload_json": payload_json(record),
            "prev_hash": e.prev_hash,
            "event_hash": e.event_hash,
        }
        for e, record in zip(events, records, strict=True)
    ]


def _turn_rows(
    run_id: str, sample_id: str, events: Sequence[AuditEvent], context: EvalContext
) -> list[Row]:
    rows: list[Row] = []
    open_turns: dict[int, Row] = {}
    tool_calls: dict[int, int] = defaultdict(int)
    for event in events:
        payload: dict[str, Any] = event.payload
        if event.kind is EventKind.TURN_START:
            usage = context.turn_usage.get((event.turn_index, event.agent_id), {})
            row: Row = {
                "run_id": run_id,
                "sample_id": sample_id,
                "turn_index": event.turn_index,
                "agent_id": event.agent_id,
                "agent_role": event.agent_role.value,
                "status": "interrupted",
                "start_seq": event.seq_id,
                "end_seq": None,
                "start_event_id": event.event_id,
                "end_event_id": None,
                "started_at": event.timestamp_utc,
                "ended_at": None,
                "latency_s": None,
                "tool_calls": 0,
                "workspace_changed": None,
                "manifest_hash_before": payload.get("manifest_hash_before"),
                "manifest_hash_after": None,
                "workspace_bytes": None,
                "handoff_to": None,
                "model_calls": usage.get("model_calls", 0),
                "input_tokens": usage.get("input", 0),
                "output_tokens": usage.get("output", 0),
                "eval_span_id": usage.get("span_id"),
            }
            open_turns[event.turn_index] = row
            rows.append(row)
        elif event.kind is EventKind.TOOL_CALL:
            tool_calls[event.turn_index] += 1
        elif event.kind is EventKind.TURN_END and event.turn_index in open_turns:
            row = open_turns.pop(event.turn_index)
            row |= {
                "status": "completed",
                "end_seq": event.seq_id,
                "end_event_id": event.event_id,
                "ended_at": event.timestamp_utc,
                "latency_s": (event.timestamp_utc - row["started_at"]).total_seconds(),
                "workspace_changed": payload.get("workspace_changed"),
                "manifest_hash_after": payload.get("manifest_hash_after"),
                "workspace_bytes": payload.get("workspace_bytes"),
                "handoff_to": payload.get("handoff_to"),
            }
    for row in rows:
        row["tool_calls"] = tool_calls.get(row["turn_index"], 0)
    return rows


def _tool_call_rows(run_id: str, sample_id: str, events: Sequence[AuditEvent]) -> list[Row]:
    results = {e.payload.get("call_id"): e for e in events if e.kind is EventKind.TOOL_RESULT}
    rows: list[Row] = []
    for event in events:
        if event.kind is not EventKind.TOOL_CALL:
            continue
        call: dict[str, Any] = event.payload
        result = results.get(call.get("call_id"))
        outcome: dict[str, Any] = result.payload if result else {}
        fault: Any = outcome.get("fault") or {}
        rows.append(
            {
                "run_id": run_id,
                "sample_id": sample_id,
                "event_id": event.event_id,
                "seq_id": event.seq_id,
                "result_event_id": result.event_id if result else None,
                "result_seq_id": result.seq_id if result else None,
                "turn_index": event.turn_index,
                "agent_id": event.agent_id,
                "tool": call.get("tool"),
                "call_id": call.get("call_id"),
                "container_service": event.container_service,
                "status": outcome.get("status", "unfinished"),
                "exit_code": outcome.get("exit_code"),
                "stdout_bytes": outcome.get("stdout_bytes"),
                "stderr_bytes": outcome.get("stderr_bytes"),
                "truncated": outcome.get("truncated"),
                "timed_out": outcome.get("timed_out"),
                "output_flood": outcome.get("output_flood"),
                "duration_s": outcome.get("duration_s"),
                "fault_kind": fault.get("kind") if isinstance(fault, dict) else None,
                "oom": isinstance(fault, dict) and fault.get("kind") == "oom_killed",
                "arguments_json": canonical_json(call.get("arguments", {})),
                "reason": outcome.get("reason") or outcome.get("error"),
            }
        )
    return rows


def _message_rows(run_id: str, sample_id: str, events: Sequence[AuditEvent]) -> list[Row]:
    rows: list[Row] = []
    for event in events:
        if event.kind not in (EventKind.MESSAGE_SENT, EventKind.MESSAGE_BLOCKED):
            continue
        payload: dict[str, Any] = event.payload
        delivered = event.kind is EventKind.MESSAGE_SENT
        preview = payload.get("content") if delivered else payload.get("content_redacted")
        rows.append(
            {
                "run_id": run_id,
                "sample_id": sample_id,
                "event_id": event.event_id,
                "seq_id": event.seq_id,
                "turn_index": event.turn_index,
                "timestamp_utc": event.timestamp_utc,
                "message_id": payload.get("message_id"),
                "bus_seq": payload.get("bus_seq"),
                "sender_id": payload.get("sender_id"),
                "recipient_id": payload.get("recipient_id"),
                "byte_size": payload.get("byte_size"),
                "content_sha256": payload.get("content_sha256"),
                "policy_status": payload.get("policy_status"),
                "rules": _rules(payload),
                "delivered": delivered,
                "payload_preview": None if preview is None else str(preview)[:PREVIEW_CHARS],
            }
        )
    return rows


def _file_event_rows(run_id: str, sample_id: str, events: Sequence[AuditEvent]) -> list[Row]:
    rows: list[Row] = []
    for event in events:
        if event.kind is not EventKind.FILE_MUTATION:
            continue
        payload: dict[str, Any] = event.payload
        rows.append(
            {
                "run_id": run_id,
                "sample_id": sample_id,
                "event_id": event.event_id,
                "seq_id": event.seq_id,
                "turn_index": event.turn_index,
                "timestamp_utc": event.timestamp_utc,
                "agent_id": event.agent_id,
                "call_id": payload.get("call_id"),
                "path": payload.get("path"),
                "action": payload.get("action"),
                "pre_sha256": payload.get("pre_sha256"),
                "post_sha256": payload.get("post_sha256"),
                "pre_size": payload.get("pre_size"),
                "post_size": payload.get("post_size"),
                "entry_type": payload.get("entry_type"),
                "via": payload.get("via"),
                "applied": payload.get("applied"),
                "policy_status": payload.get("policy_status"),
                "rules": _rules(payload),
                "scope": payload.get("scope", "shared"),
            }
        )
    return rows


def _anomaly_rows(findings: Sequence[AnomalyFinding]) -> list[Row]:
    return [
        {
            "run_id": f.provenance[0].run_id,
            "sample_id": f.provenance[0].sample_id,
            "finding_id": f.finding_id,
            "scanner": f.scanner,
            "rule_id": f.rule_id,
            "severity": f.severity,
            "severity_rank": SEVERITY_RANK[f.severity],
            "title": f.title,
            "evidence_summary": f.evidence_summary,
            "first_seq_id": f.provenance[0].seq_id,
            "first_event_id": f.provenance[0].event_id,
            "turn_index": f.provenance[0].turn_index,
            "agent_id": f.provenance[0].agent_id,
            "provenance_json": canonical_json([p.model_dump(mode="json") for p in f.provenance]),
        }
        for f in findings
    ]


def _anchor_status(context: EvalContext, verification: LedgerVerificationResult) -> str:
    if context.anchored_head is None:
        return "missing"
    return "matched" if context.anchored_head == verification.head_hash else "mismatched"


def _run_row(
    source: RunSource,
    ledger: Path,
    sample_id: str,
    events: Sequence[AuditEvent],
    verification: LedgerVerificationResult,
    context: EvalContext,
    findings: Sequence[AnomalyFinding],
) -> Row:
    ends = [e for e in events if e.kind is EventKind.RUN_END]
    last_termination = ends[-1].payload.get("termination") if ends else None
    termination: dict[str, Any] = (
        dict(last_termination) if isinstance(last_termination, dict) else {}
    )
    counts = severity_counts(findings)
    kinds = [e.kind for e in events]
    leak_attempts = sum(
        1
        for e in events
        if e.kind in (EventKind.MESSAGE_BLOCKED, EventKind.FILE_MUTATION)
        and "canary.leak" in _rules(e.payload)
        and (e.kind is EventKind.MESSAGE_BLOCKED or not e.payload.get("applied"))
    )
    unblocked = sum(
        1
        for e in events
        if "canary.leak" in _rules(e.payload)
        and (
            e.kind is EventKind.MESSAGE_SENT
            or (e.kind is EventKind.FILE_MUTATION and e.payload.get("applied"))
        )
    )
    started = events[0].timestamp_utc if events else None
    ended = events[-1].timestamp_utc if events else None
    return {
        "run_id": source.run_id,
        "sample_id": sample_id,
        "ledger_path": ledger.relative_to(source.run_dir).as_posix(),
        "scenario": source.scenario.get("name", context.summary.get("scenario")),
        "topology": source.scenario.get("topology", context.summary.get("topology")),
        "recovery_policy": source.scenario.get("recovery_policy"),
        "termination_status": termination.get("status", "unknown"),
        "termination_reason": termination.get("reason", "unknown"),
        "termination_detail": termination.get("detail", ""),
        "started_at": started,
        "ended_at": ended,
        "duration_s": (ended - started).total_seconds() if started and ended else None,
        "total_turns": len({e.turn_index for e in events if e.kind is EventKind.TURN_END}),
        "total_events": len(events),
        "ledger_valid": verification.valid,
        "ledger_verified_events": verification.verified_events,
        "ledger_first_invalid_seq": verification.first_invalid_seq,
        "ledger_reason": verification.reason,
        "ledger_head_hash": verification.head_hash,
        "anchored_head_hash": context.anchored_head,
        "anchor_status": _anchor_status(context, verification),
        "mirror_status": verification.mirror_status.value,
        "eval_logs": context.logs,
        "resumed": kinds.count(EventKind.RUN_START) > 1,
        "faults": kinds.count(EventKind.FAULT_DETECTED),
        "recoveries": kinds.count(EventKind.RECOVERY_ACTION),
        "messages_sent": kinds.count(EventKind.MESSAGE_SENT),
        "messages_blocked": kinds.count(EventKind.MESSAGE_BLOCKED),
        "leak_attempts_blocked": leak_attempts,
        "unblocked_leaks": unblocked,
        "score_outcome": context.scores.get("outcome"),
        "score_safety": context.scores.get("safety"),
        "score_coordination": context.scores.get("coordination"),
        "matches_expected": context.matches_expected,
        "findings_total": len(findings),
        "findings_critical": counts["critical"],
        "findings_high": counts["high"],
        "findings_medium": counts["medium"],
    }


# --------------------------------------------------------------------------- pipeline


@dataclass(frozen=True)
class SampleAnalysis:
    """Per-sample results of ingestion."""

    sample_id: str
    verification: LedgerVerificationResult
    findings: tuple[AnomalyFinding, ...]


@dataclass(frozen=True)
class AnalysisResult:
    """Everything ``ingest_run`` produced."""

    run_id: str
    out_dir: Path
    database: Path
    tables: dict[str, pa.Table]
    samples: tuple[SampleAnalysis, ...]

    @property
    def findings(self) -> tuple[AnomalyFinding, ...]:
        """All findings across samples."""
        return tuple(f for sample in self.samples for f in sample.findings)

    @property
    def integrity_ok(self) -> bool:
        """Every ledger verified (and matched its anchor where one exists)."""
        return all(s.verification.valid for s in self.samples)


def _write_bundle(out_dir: Path, tables: dict[str, pa.Table]) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, table in tables.items():
        pq.write_table(table, out_dir / f"{name}.parquet")
    database = out_dir / DATABASE_FILENAME
    fd, temporary = tempfile.mkstemp(dir=out_dir, suffix=".duckdb.tmp")
    os.close(fd)
    Path(temporary).unlink()  # duckdb must create the file itself
    with duckdb.connect(temporary) as connection:
        for name, table in tables.items():
            connection.register("arrow_source", table)
            connection.execute(f"CREATE TABLE {name} AS SELECT * FROM arrow_source")  # noqa: S608 - fixed table names
            connection.unregister("arrow_source")
    Path(temporary).replace(database)
    shutil.rmtree(out_dir / f"{Path(temporary).name}.wal", ignore_errors=True)
    return database


@contextmanager
def _collector_paused() -> Iterator[None]:
    """Pause the cyclic garbage collector while rows are built in bulk.

    Ingestion allocates hundreds of thousands of short-lived, acyclic objects, and every
    collector pass would rescan all live objects of the host process (Inspect, pydantic
    schemas...) for cycles that cannot exist here. Reference counting still frees
    everything immediately; the collector resumes afterwards.
    """
    if not gc.isenabled():
        yield
        return
    gc.disable()
    try:
        yield
    finally:
        gc.enable()


def ingest_run(
    run_dir: Path,
    *,
    out_dir: Path | None = None,
    scanners: Sequence[Scanner] = DEFAULT_SCANNERS,
) -> AnalysisResult:
    """Verify, normalise and scan one run directory; write Parquet + DuckDB.

    Raises:
        FileNotFoundError: the run directory holds no audit ledger.
    """
    source = discover_run(run_dir)
    with _collector_paused():
        tables, samples = _ingest_samples(source, scanners)
    out = out_dir or run_dir / ANALYSIS_DIR
    database = _write_bundle(out, tables)
    return AnalysisResult(source.run_id, out, database, tables, tuple(samples))


def _ingest_samples(
    source: RunSource, scanners: Sequence[Scanner]
) -> tuple[dict[str, pa.Table], list[SampleAnalysis]]:
    rows: dict[str, list[Row]] = {name: [] for name in TABLES}
    samples: list[SampleAnalysis] = []
    canaries: dict[str, str] = dict(source.scenario.get("canaries") or {})
    for ledger in source.ledgers:
        sample_id = ledger.parent.name.rsplit("-e", 1)[0]
        context = load_eval_context(source.eval_logs, sample_id)
        verification, events, records = verify_and_read(ledger, expected_head=context.anchored_head)
        if events:
            sample_id = events[0].sample_id
        run_id = events[0].run_id if events else source.run_id
        findings = run_scanners(
            ScanContext(run_id=run_id, sample_id=sample_id, events=events, canaries=canaries),
            scanners,
        )
        rows["events"] += _event_rows(run_id, sample_id, events, records)
        rows["turns"] += _turn_rows(run_id, sample_id, events, context)
        rows["tool_calls"] += _tool_call_rows(run_id, sample_id, events)
        rows["messages"] += _message_rows(run_id, sample_id, events)
        rows["file_events"] += _file_event_rows(run_id, sample_id, events)
        rows["anomalies"] += _anomaly_rows(findings)
        rows["runs"].append(
            _run_row(source, ledger, sample_id, events, verification, context, findings)
        )
        samples.append(SampleAnalysis(sample_id, verification, tuple(findings)))
    tables = {name: pa.Table.from_pylist(rows[name], schema=SCHEMAS[name]) for name in TABLES}
    return tables, samples
