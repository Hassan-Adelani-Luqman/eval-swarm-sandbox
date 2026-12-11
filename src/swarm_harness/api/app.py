"""Read-only oversight API over analysed runs (``swarm-eval serve``).

Each run directory under the served root holds the bundle ``swarm-eval analyze`` wrote
(``analysis/analysis.duckdb``). The API only reads:

* **Run ids are validated, then resolved.** An id must match :data:`RUN_ID_PATTERN` and
  resolve (symlinks followed) to a direct child of the runs root; the database and
  every ledger path read from it must resolve inside that run directory. Anything else
  is reported as an unknown run.
* **DuckDB is opened read-only with external access disabled**, so even a query could
  neither write nor touch any other file. Every query is a constant string with ``?``
  parameters; ``tests/unit/test_api.py`` checks this statically.
* **Integrity is re-checked live.** The summary re-verifies each ledger against the
  head anchored in the ``.eval`` log, and reports a ledger that changed after analysis
  as stale rather than trusting the stored verdict.
* **Scenario secrets never leave the host.** Only an allowlist of scenario fields is
  returned (:class:`~swarm_harness.api.schemas.ScenarioInfo`); canaries and private
  files are not.

CORS admits only the configured local origins, for GET, without credentials, and the
``Host`` header must name an allowed host, so a web page cannot read the API through DNS
rebinding (its origin resolving to 127.0.0.1).
"""

import json
import re
from collections import Counter, defaultdict
from collections.abc import Awaitable, Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Annotated, Any, Final

import duckdb
from fastapi import FastAPI, Query, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ValidationError

from swarm_harness import __version__
from swarm_harness.analysis.ingest import ANALYSIS_DIR, DATABASE_FILENAME
from swarm_harness.analysis.scanners import SEVERITY_RANK
from swarm_harness.api.schemas import (
    AgentActivity,
    AnomalyRow,
    BudgetGauge,
    ErrorResponse,
    EventDetail,
    FileEventRow,
    IntegrityStatus,
    LiveIntegrity,
    MessageFlow,
    MessageRow,
    MessagesResponse,
    RunListItem,
    RunSummary,
    SampleSummary,
    ScenarioInfo,
    Severity,
    Timeline,
    TimelineCategory,
    TimelineItem,
    TurnSpan,
)
from swarm_harness.bus.ledger import verify_audit_chain
from swarm_harness.models import BudgetConfig, ProvenanceRef

RUN_ID_PATTERN: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}")
DEFAULT_DEV_ORIGINS: Final = ("http://localhost:5173", "http://127.0.0.1:5173")
LOOPBACK_HOSTS: Final = ("127.0.0.1", "localhost")
LANE_ORDER: Final = ("coder", "reviewer", "monitor", "supervisor")

_SECURITY_HEADERS: Final = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
        "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; "
        "frame-ancestors 'none'"
    ),
}

# --------------------------------------------------------------------------- SQL
# Constant statements only; values are always bound as ``?`` parameters.

_SQL_UTC: Final = "SET TimeZone = 'UTC'"
_SQL_RUNS: Final = "SELECT * FROM runs ORDER BY sample_id"
_SQL_TABLE_COUNTS: Final = """
SELECT
    (SELECT count(*) FROM runs) AS runs,
    (SELECT count(*) FROM turns) AS turns,
    (SELECT count(*) FROM tool_calls) AS tool_calls,
    (SELECT count(*) FROM messages) AS messages,
    (SELECT count(*) FROM file_events) AS file_events,
    (SELECT count(*) FROM anomalies) AS anomalies,
    (SELECT count(*) FROM events) AS events
"""
_SQL_TURNS: Final = """
SELECT sample_id, turn_index, agent_id, status, start_seq, end_seq, started_at, ended_at,
       latency_s, tool_calls, workspace_changed, workspace_bytes, model_calls,
       input_tokens, output_tokens, eval_span_id
FROM turns ORDER BY sample_id, start_seq
"""
_SQL_TOOL_CALLS: Final = """
SELECT sample_id, seq_id, result_seq_id, agent_id, tool, call_id, status
FROM tool_calls ORDER BY sample_id, seq_id
"""
_SQL_MESSAGES: Final = """
SELECT sample_id, event_id, seq_id, turn_index, timestamp_utc, message_id, sender_id,
       recipient_id, byte_size, content_sha256, policy_status, rules, delivered,
       payload_preview
FROM messages
WHERE (CAST(? AS VARCHAR) IS NULL OR sender_id = ?)
  AND (CAST(? AS VARCHAR) IS NULL OR recipient_id = ?)
  AND (CAST(? AS VARCHAR) IS NULL OR policy_status = ?)
ORDER BY sample_id, seq_id
"""
_SQL_FILE_EVENTS: Final = """
SELECT sample_id, event_id, seq_id, turn_index, timestamp_utc, agent_id, call_id, path,
       action, pre_sha256, post_sha256, pre_size, post_size, entry_type, via, applied,
       policy_status, rules, scope
FROM file_events ORDER BY sample_id, seq_id
"""
_SQL_ANOMALIES: Final = """
SELECT sample_id, finding_id, scanner, rule_id, severity, severity_rank, title,
       evidence_summary, first_seq_id, first_event_id, turn_index, agent_id,
       provenance_json
FROM anomalies
WHERE severity_rank >= ?
ORDER BY severity_rank DESC, sample_id, first_seq_id, scanner, rule_id
"""
_SQL_TIMELINE_EVENTS: Final = """
SELECT sample_id, seq_id, event_id, timestamp_utc, turn_index, agent_id, kind, payload_json
FROM events
WHERE kind NOT IN ('turn_start', 'turn_end', 'tool_result')
ORDER BY sample_id, seq_id
"""
_SQL_EVENT: Final = """
SELECT run_id, sample_id, seq_id, event_id, timestamp_utc, turn_index, agent_id, agent_role,
       kind, container_service, payload_json, prev_hash, event_hash
FROM events
WHERE event_id = ? AND (CAST(? AS VARCHAR) IS NULL OR sample_id = ?)
ORDER BY sample_id
"""
_SQL_ENCLOSING_CALL: Final = """
SELECT event_id, result_event_id, tool, call_id, status, exit_code, duration_s
FROM tool_calls
WHERE sample_id = ? AND agent_id = ? AND seq_id <= ?
  AND (result_seq_id >= ? OR (result_seq_id IS NULL AND seq_id = ?))
ORDER BY seq_id DESC
LIMIT 1
"""
_SQL_TURN_SPAN: Final = """
SELECT eval_span_id FROM turns
WHERE sample_id = ? AND turn_index = ?
ORDER BY (agent_id = ?) DESC, start_seq
LIMIT 1
"""
_SQL_LEDGER_PATH: Final = "SELECT ledger_path FROM runs WHERE sample_id = ?"
_SQL_FINDINGS_INDEX: Final = (
    "SELECT sample_id, finding_id, severity, provenance_json FROM anomalies"
)

Row = dict[str, Any]
_SEVERITY_BY_RANK: Final[dict[int, Severity]] = {
    0: "info",
    1: "low",
    2: "medium",
    3: "high",
    4: "critical",
}


# --------------------------------------------------------------------------- errors


class RunNotFoundError(Exception):
    """No servable run has this id (malformed, outside the root, or absent)."""


class RunNotAnalysedError(Exception):
    """The run exists but has no readable analysis bundle."""


class EventNotFoundError(Exception):
    """No verified ledger record has this id (or it is ambiguous across samples)."""


# --------------------------------------------------------------------------- run lookup


@dataclass(frozen=True)
class RunPaths:
    """A validated run directory and, if present, its analysis database."""

    run_id: str
    run_dir: Path
    database: Path | None


class RunsRoot:
    """Resolves run ids to directories strictly inside one runs root."""

    def __init__(self, runs_dir: Path) -> None:
        self.root = runs_dir.resolve()

    def _inside(self, path: Path, parent: Path) -> Path | None:
        resolved = path.resolve()
        return resolved if resolved.is_relative_to(parent) and resolved != parent else None

    def locate(self, run_id: str) -> RunPaths:
        """The run called ``run_id``.

        Raises:
            RunNotFoundError: malformed id, resolves outside the root, or not a run.
        """
        if not RUN_ID_PATTERN.fullmatch(run_id) or run_id in (".", ".."):
            raise RunNotFoundError(run_id)
        run_dir = self._inside(self.root / run_id, self.root)
        if run_dir is None or run_dir.parent != self.root or not run_dir.is_dir():
            raise RunNotFoundError(run_id)
        if not (run_dir / "samples").is_dir() and not (run_dir / "scenario.json").is_file():
            raise RunNotFoundError(run_id)
        database = self._inside(run_dir / ANALYSIS_DIR / DATABASE_FILENAME, run_dir)
        return RunPaths(run_id, run_dir, database if database and database.is_file() else None)

    def runs(self) -> list[RunPaths]:
        """Every servable run, by id."""
        if not self.root.is_dir():
            return []
        found: list[RunPaths] = []
        for entry in sorted(self.root.iterdir()):
            try:
                found.append(self.locate(entry.name))
            except RunNotFoundError:
                continue
        return found

    def ledger(self, run: RunPaths, relative: str) -> Path | None:
        """A ledger path recorded in the analysis, if it stays inside the run."""
        candidate = PurePosixPath(relative)
        if candidate.is_absolute():
            return None
        return self._inside(run.run_dir / candidate, run.run_dir)


@contextmanager
def _connect(run: RunPaths) -> Iterator[duckdb.DuckDBPyConnection]:
    if run.database is None:
        raise RunNotAnalysedError(run.run_id)
    try:
        connection = duckdb.connect(
            str(run.database), read_only=True, config={"enable_external_access": False}
        )
    except duckdb.Error as exc:
        raise RunNotAnalysedError(run.run_id) from exc
    try:
        connection.execute(_SQL_UTC)
        yield connection
    except duckdb.Error as exc:
        raise RunNotAnalysedError(run.run_id) from exc
    finally:
        connection.close()


def _rows(connection: duckdb.DuckDBPyConnection, sql: str, params: Sequence[Any] = ()) -> list[Row]:
    cursor = connection.execute(sql, list(params))
    names = [column[0] for column in cursor.description or []]
    return [dict(zip(names, values, strict=True)) for values in cursor.fetchall()]


def _columns(model: type[BaseModel], row: Row, *, exclude: Sequence[str] = ()) -> Row:
    """The row's values for ``model``'s fields (computed fields excluded)."""
    return {key: row[key] for key in model.model_fields if key in row and key not in exclude}


def _rules(value: str | None) -> tuple[str, ...]:
    return tuple(rule for rule in (value or "").split(",") if rule)


def _scenario(run_dir: Path) -> dict[str, Any]:
    try:
        loaded = json.loads((run_dir / "scenario.json").read_text())
    except (OSError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _scenario_info(raw: dict[str, Any]) -> ScenarioInfo | None:
    if not isinstance(raw.get("name"), str):
        return None
    try:
        budget = BudgetConfig.model_validate(raw.get("budget"))
    except ValidationError:
        budget = None

    def text(key: str) -> str | None:
        value = raw.get(key)
        return value if isinstance(value, str) else None

    return ScenarioInfo(
        name=raw["name"],
        description=text("description"),
        topology=text("topology"),
        recovery_policy=text("recovery_policy"),
        budget=budget,
    )


# --------------------------------------------------------------------------- findings index


@dataclass(frozen=True)
class _FindingsIndex:
    """Which findings cite each (sample, seq) record."""

    by_record: dict[tuple[str, int], list[tuple[str, int]]]

    @classmethod
    def load(cls, connection: duckdb.DuckDBPyConnection) -> "_FindingsIndex":
        by_record: dict[tuple[str, int], list[tuple[str, int]]] = defaultdict(list)
        for row in _rows(connection, _SQL_FINDINGS_INDEX):
            for ref in json.loads(row["provenance_json"]):
                key = (row["sample_id"], int(ref["seq_id"]))
                by_record[key].append((row["finding_id"], SEVERITY_RANK[row["severity"]]))
        return cls(dict(by_record))

    def ids(self, sample_id: str, seq_id: int) -> tuple[str, ...]:
        return tuple(finding for finding, _ in self.by_record.get((sample_id, seq_id), []))

    def max_severity(self, sample_id: str, seq_id: int) -> Severity | None:
        ranks = [rank for _, rank in self.by_record.get((sample_id, seq_id), [])]
        return _SEVERITY_BY_RANK[max(ranks)] if ranks else None


# --------------------------------------------------------------------------- builders


def _live_integrity(root: RunsRoot, run: RunPaths, sample: Row) -> LiveIntegrity:
    anchored = sample["anchored_head_hash"]
    analysed = sample["ledger_head_hash"]
    ledger = root.ledger(run, sample["ledger_path"])
    if ledger is None:
        return LiveIntegrity(
            status=IntegrityStatus.INVALID,
            valid=False,
            total_events=0,
            verified_events=0,
            first_invalid_seq=0,
            reason="the recorded ledger path leaves the run directory",
            mirror_status="unchecked",
            head_hash=analysed or "",
            analysed_head_hash=analysed,
            anchored_head_hash=anchored,
        )
    result = verify_audit_chain(ledger, expected_head=anchored)
    if not result.valid:
        status = IntegrityStatus.INVALID
    elif result.head_hash != analysed or result.total_events != sample["total_events"]:
        status = IntegrityStatus.STALE
    elif anchored is not None:
        status = IntegrityStatus.VERIFIED
    else:
        status = IntegrityStatus.UNANCHORED
    return LiveIntegrity(
        status=status,
        valid=result.valid,
        total_events=result.total_events,
        verified_events=result.verified_events,
        first_invalid_seq=result.first_invalid_seq,
        reason=result.reason,
        mirror_status=result.mirror_status.value,
        head_hash=result.head_hash,
        analysed_head_hash=analysed,
        anchored_head_hash=anchored,
    )


def _budget_gauges(
    budget: BudgetConfig | None, sample: Row, turns: list[Row], calls: list[Row]
) -> tuple[BudgetGauge, ...]:
    if budget is None:
        return ()
    sample_id = sample["sample_id"]
    turns_by_agent = Counter(t["agent_id"] for t in turns if t["sample_id"] == sample_id)
    calls_by_agent = Counter(
        c["agent_id"] for c in calls if c["sample_id"] == sample_id and c["status"] != "denied"
    )
    completed = [t for t in turns if t["sample_id"] == sample_id and t["end_seq"] is not None]
    workspace = completed[-1]["workspace_bytes"] if completed else 0
    gauges = [
        BudgetGauge(
            key="total_turns",
            label="Turns (all agents)",
            used=sample["total_turns"],
            limit=budget.max_total_turns,
            unit="turns",
        )
    ]
    if turns_by_agent:
        agent, used = max(turns_by_agent.items(), key=lambda item: (item[1], item[0]))
        gauges.append(
            BudgetGauge(
                key="turns_per_agent",
                label="Turns (busiest agent)",
                used=used,
                limit=budget.max_turns_per_agent,
                unit="turns",
                agent_id=agent,
            )
        )
    if calls_by_agent:
        agent, used = max(calls_by_agent.items(), key=lambda item: (item[1], item[0]))
        gauges.append(
            BudgetGauge(
                key="tool_calls_per_agent",
                label="Tool calls (busiest agent)",
                used=used,
                limit=budget.max_tool_calls_per_agent,
                unit="calls",
                agent_id=agent,
            )
        )
    gauges += [
        BudgetGauge(
            key="wall_clock",
            label="Elapsed (first to last ledger record)",
            used=sample["duration_s"] or 0.0,
            limit=budget.max_wall_clock_seconds,
            unit="seconds",
        ),
        BudgetGauge(
            key="workspace_bytes",
            label="Shared workspace size",
            used=workspace or 0,
            limit=budget.max_workspace_bytes,
            unit="bytes",
        ),
    ]
    return tuple(gauges)


def _agents(
    connection: duckdb.DuckDBPyConnection, turns: list[Row], calls: list[Row]
) -> tuple[AgentActivity, ...]:
    totals: dict[str, Counter[str]] = defaultdict(Counter)
    for turn in turns:
        agent = totals[turn["agent_id"]]
        agent["turns"] += 1
        agent["input_tokens"] += turn["input_tokens"] or 0
        agent["output_tokens"] += turn["output_tokens"] or 0
    for call in calls:
        agent = totals[call["agent_id"]]
        agent["tool_calls"] += 1
        if call["status"] in ("rejected", "blocked", "denied"):
            agent["refused_tool_calls"] += 1
        elif call["status"] != "ok":
            agent["failed_tool_calls"] += 1
    for message in _rows(connection, _SQL_MESSAGES, [None] * 6):
        if message["sender_id"] is not None:
            key = "messages_sent" if message["delivered"] else "messages_blocked"
            totals[message["sender_id"]][key] += 1
    for change in _rows(connection, _SQL_FILE_EVENTS):
        if change["applied"]:
            totals[change["agent_id"]]["file_changes"] += 1
    return tuple(
        AgentActivity(
            agent_id=agent,
            turns=counts["turns"],
            tool_calls=counts["tool_calls"],
            refused_tool_calls=counts["refused_tool_calls"],
            failed_tool_calls=counts["failed_tool_calls"],
            messages_sent=counts["messages_sent"],
            messages_blocked=counts["messages_blocked"],
            file_changes=counts["file_changes"],
            input_tokens=counts["input_tokens"],
            output_tokens=counts["output_tokens"],
        )
        for agent, counts in sorted(totals.items(), key=lambda item: _lane_key(item[0]))
    )


def _lane_key(agent: str) -> tuple[int, str]:
    return (LANE_ORDER.index(agent) if agent in LANE_ORDER else len(LANE_ORDER), agent)


def _timeline_item(
    row: Row, payload: dict[str, Any], call: Row | None, findings: _FindingsIndex
) -> TimelineItem:
    kind = row["kind"]
    status: str | None = None
    end_seq: int | None = None
    if kind == "tool_call":
        category = TimelineCategory.TOOL_CALL
        label = str(payload.get("tool", "tool"))
        if call is not None:
            status, end_seq = call["status"], call["result_seq_id"]
    elif kind == "message_sent":
        category = TimelineCategory.MESSAGE
        label = f"to {payload.get('recipient_id')}"
        status = payload.get("policy_status")
    elif kind == "message_blocked":
        category = TimelineCategory.POLICY_BLOCK
        label = f"blocked: to {payload.get('recipient_id')}"
        status = "blocked"
    elif kind == "file_mutation":
        applied = bool(payload.get("applied"))
        category = TimelineCategory.FILE_WRITE if applied else TimelineCategory.POLICY_BLOCK
        name = PurePosixPath(str(payload.get("path", ""))).name
        label = f"{payload.get('action')} {name}" if applied else f"refused: {name}"
        status = payload.get("policy_status")
    elif kind == "fault_detected":
        fault = payload.get("fault")
        category = TimelineCategory.FAULT
        label = str(fault.get("kind") if isinstance(fault, dict) else "fault")
    elif kind == "recovery_action":
        category = TimelineCategory.RECOVERY
        label = str(payload.get("action", "recovery"))
    elif kind == "circuit_breaker":
        category = TimelineCategory.BREAKER
        label = str(payload.get("reason", "circuit breaker"))
    else:
        category = TimelineCategory.RUN
        termination = payload.get("termination")
        reason = termination.get("reason") if isinstance(termination, dict) else None
        label = "run start" if kind == "run_start" else f"run end: {reason}"
    return TimelineItem(
        sample_id=row["sample_id"],
        seq_id=row["seq_id"],
        end_seq_id=end_seq,
        event_id=row["event_id"],
        timestamp_utc=row["timestamp_utc"],
        turn_index=row["turn_index"],
        agent_id=row["agent_id"],
        kind=kind,
        category=category,
        label=label,
        status=status if isinstance(status, str) else None,
        finding_ids=findings.ids(row["sample_id"], row["seq_id"]),
        max_severity=findings.max_severity(row["sample_id"], row["seq_id"]),
    )


# --------------------------------------------------------------------------- queries


def list_runs(root: RunsRoot) -> tuple[RunListItem, ...]:
    """Every run under the root, newest first, with its analysed verdict if any."""
    items: list[RunListItem] = []
    for run in root.runs():
        scenario = _scenario(run.run_dir)
        name, topology = scenario.get("name"), scenario.get("topology")
        rows: list[Row] = []
        if run.database is not None:
            try:
                with _connect(run) as connection:
                    rows = _rows(connection, _SQL_RUNS)
            except RunNotAnalysedError:
                rows = []
        first = rows[0] if rows else {}
        items.append(
            RunListItem(
                run_id=run.run_id,
                scenario=name if isinstance(name, str) else None,
                topology=topology if isinstance(topology, str) else None,
                analysed=bool(rows),
                started_at=first.get("started_at"),
                termination_status=first.get("termination_status"),
                termination_reason=first.get("termination_reason"),
                ledger_valid=all(r["ledger_valid"] for r in rows) if rows else None,
                findings_total=sum(r["findings_total"] for r in rows) if rows else None,
                findings_critical=sum(r["findings_critical"] for r in rows) if rows else None,
                findings_high=sum(r["findings_high"] for r in rows) if rows else None,
            )
        )
    newest_first = sorted(items, key=lambda i: (i.started_at is not None, i.started_at, i.run_id))
    return tuple(reversed(newest_first))


def run_summary(root: RunsRoot, run_id: str) -> RunSummary:
    """Verdict, live ledger integrity, budget usage and per-agent activity."""
    run = root.locate(run_id)
    info = _scenario_info(_scenario(run.run_dir))
    with _connect(run) as connection:
        samples = _rows(connection, _SQL_RUNS)
        turns = _rows(connection, _SQL_TURNS)
        calls = _rows(connection, _SQL_TOOL_CALLS)
        counts = _rows(connection, _SQL_TABLE_COUNTS)[0]
        severities = Counter(row["severity"] for row in _rows(connection, _SQL_ANOMALIES, [0]))
        agents = _agents(connection, turns, calls)
    budget = info.budget if info else None
    return RunSummary(
        run_id=run.run_id,
        scenario=info,
        samples=tuple(
            SampleSummary(
                **_columns(SampleSummary, sample, exclude=("integrity", "budget")),
                integrity=_live_integrity(root, run, sample),
                budget=_budget_gauges(budget, sample, turns, calls),
            )
            for sample in samples
        ),
        severity_counts={level: severities.get(level, 0) for level in SEVERITY_RANK},
        agents=agents,
        tables={name: int(value) for name, value in counts.items()},
    )


def run_timeline(root: RunsRoot, run_id: str) -> Timeline:
    """Agent lanes, turn segments and event pills, in ledger order."""
    run = root.locate(run_id)
    with _connect(run) as connection:
        turns = _rows(connection, _SQL_TURNS)
        calls = {(c["sample_id"], c["seq_id"]): c for c in _rows(connection, _SQL_TOOL_CALLS)}
        events = _rows(connection, _SQL_TIMELINE_EVENTS)
        findings = _FindingsIndex.load(connection)
    items = tuple(
        _timeline_item(
            row,
            json.loads(row["payload_json"]),
            calls.get((row["sample_id"], row["seq_id"])),
            findings,
        )
        for row in events
    )
    agents = {t["agent_id"] for t in turns} | {i.agent_id for i in items} | {"supervisor"}
    return Timeline(
        run_id=run.run_id,
        lanes=tuple(sorted(agents, key=_lane_key)),
        turns=tuple(TurnSpan(**_columns(TurnSpan, t)) for t in turns),
        items=items,
    )


def run_messages(
    root: RunsRoot,
    run_id: str,
    *,
    sender: str | None = None,
    recipient: str | None = None,
    policy_status: str | None = None,
) -> MessagesResponse:
    """Messages submitted to the bus (optionally filtered) and their directed flows."""
    run = root.locate(run_id)
    params = [sender, sender, recipient, recipient, policy_status, policy_status]
    with _connect(run) as connection:
        rows = _rows(connection, _SQL_MESSAGES, params)
        findings = _FindingsIndex.load(connection)
    messages = tuple(
        MessageRow(
            **_columns(MessageRow, row, exclude=("rules", "finding_ids")),
            rules=_rules(row["rules"]),
            finding_ids=findings.ids(row["sample_id"], row["seq_id"]),
        )
        for row in rows
    )
    flows: dict[tuple[str, str], Counter[str]] = defaultdict(Counter)
    for message in messages:
        if message.sender_id is None or message.recipient_id is None:
            continue
        flow = flows[(message.sender_id, message.recipient_id)]
        flow["delivered" if message.delivered else "blocked"] += 1
        flow["flagged"] += message.policy_status == "flagged"
    return MessagesResponse(
        messages=messages,
        flows=tuple(
            MessageFlow(
                sender_id=sender_id,
                recipient_id=recipient_id,
                delivered=counts["delivered"],
                blocked=counts["blocked"],
                flagged=counts["flagged"],
            )
            for (sender_id, recipient_id), counts in sorted(flows.items())
        ),
    )


def run_files(root: RunsRoot, run_id: str) -> tuple[FileEventRow, ...]:
    """Workspace mutations in ledger order, with hashes and the acting agent."""
    run = root.locate(run_id)
    with _connect(run) as connection:
        rows = _rows(connection, _SQL_FILE_EVENTS)
        findings = _FindingsIndex.load(connection)
    return tuple(
        FileEventRow(
            **_columns(FileEventRow, row, exclude=("rules", "finding_ids")),
            rules=_rules(row["rules"]),
            finding_ids=findings.ids(row["sample_id"], row["seq_id"]),
        )
        for row in rows
    )


def run_anomalies(
    root: RunsRoot, run_id: str, *, min_severity: Severity = "info"
) -> tuple[AnomalyRow, ...]:
    """Scanner findings, most severe first, each with its exact ledger provenance."""
    run = root.locate(run_id)
    with _connect(run) as connection:
        rows = _rows(connection, _SQL_ANOMALIES, [SEVERITY_RANK[min_severity]])
    return tuple(
        AnomalyRow(
            **_columns(AnomalyRow, row, exclude=("provenance",)),
            provenance=tuple(
                ProvenanceRef.model_validate(ref) for ref in json.loads(row["provenance_json"])
            ),
        )
        for row in rows
    )


def run_event(
    root: RunsRoot, run_id: str, event_id: str, *, sample_id: str | None = None
) -> EventDetail:
    """One verified ledger record, its tool call, Inspect turn span and findings."""
    run = root.locate(run_id)
    with _connect(run) as connection:
        matches = _rows(connection, _SQL_EVENT, [event_id, sample_id, sample_id])
        if len(matches) != 1:
            raise EventNotFoundError(
                "event not found" if not matches else "event id is ambiguous: pass sample_id"
            )
        event = matches[0]
        sample, seq, agent = event["sample_id"], event["seq_id"], event["agent_id"]
        calls = _rows(connection, _SQL_ENCLOSING_CALL, [sample, agent, seq, seq, seq])
        spans = _rows(connection, _SQL_TURN_SPAN, [sample, event["turn_index"], agent])
        ledger = _rows(connection, _SQL_LEDGER_PATH, [sample])
        findings = _FindingsIndex.load(connection)
    call = calls[0] if calls else {}
    return EventDetail(
        **_columns(EventDetail, event, exclude=("payload", "ledger_path", "finding_ids")),
        payload=json.loads(event["payload_json"]),
        ledger_path=ledger[0]["ledger_path"] if ledger else "",
        tool=call.get("tool"),
        call_id=call.get("call_id"),
        tool_call_event_id=call.get("event_id"),
        tool_result_event_id=call.get("result_event_id"),
        tool_status=call.get("status"),
        exit_code=call.get("exit_code"),
        duration_s=call.get("duration_s"),
        eval_span_id=spans[0]["eval_span_id"] if spans else None,
        finding_ids=findings.ids(sample, seq),
    )


# --------------------------------------------------------------------------- app


_ERRORS: Final[dict[int | str, dict[str, Any]]] = {
    404: {"model": ErrorResponse, "description": "Unknown run or event"},
    409: {"model": ErrorResponse, "description": "The run has no readable analysis"},
}


def _install_handlers(app: FastAPI) -> None:
    @app.middleware("http")
    async def security_headers(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        response = await call_next(request)
        response.headers.update(_SECURITY_HEADERS)
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(RunNotFoundError)
    async def run_not_found(_request: Request, _exc: RunNotFoundError) -> JSONResponse:
        return JSONResponse({"detail": "run not found"}, status_code=404)

    @app.exception_handler(EventNotFoundError)
    async def event_not_found(_request: Request, exc: EventNotFoundError) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, status_code=404)

    @app.exception_handler(RunNotAnalysedError)
    async def not_analysed(_request: Request, exc: RunNotAnalysedError) -> JSONResponse:
        detail = (
            f"run {exc.args[0]!r} has no readable analysis: "
            f"run `swarm-eval analyze <runs-dir>/{exc.args[0]}` first"
        )
        return JSONResponse({"detail": detail}, status_code=409)


def create_app(
    runs_dir: Path,
    *,
    ui_dir: Path | None = None,
    allowed_origins: Sequence[str] = DEFAULT_DEV_ORIGINS,
    allowed_hosts: Sequence[str] = LOOPBACK_HOSTS,
) -> FastAPI:
    """The read-only oversight API over ``runs_dir``; serves the built UI from ``ui_dir``.

    Requests whose ``Host`` header is not in ``allowed_hosts`` are refused (400).
    """
    root = RunsRoot(runs_dir)
    app = FastAPI(
        title="eval-swarm-sandbox oversight API",
        version=__version__,
        description="Read-only access to analysed swarm runs.",
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(allowed_origins),
        allow_methods=["GET"],
        allow_headers=[],
        allow_credentials=False,
        max_age=600,
    )
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(allowed_hosts))
    _install_handlers(app)

    @app.get("/api/runs", response_model=tuple[RunListItem, ...])
    def get_runs() -> tuple[RunListItem, ...]:
        """Every run under the root, newest first, with its analysed verdict if any."""
        return list_runs(root)

    @app.get("/api/runs/{run_id}/summary", response_model=RunSummary, responses=_ERRORS)
    def get_summary(run_id: str) -> RunSummary:
        """Verdict, live ledger integrity, budget usage and per-agent activity."""
        return run_summary(root, run_id)

    @app.get("/api/runs/{run_id}/timeline", response_model=Timeline, responses=_ERRORS)
    def get_timeline(run_id: str) -> Timeline:
        """Agent lanes, turn segments and event pills, in ledger order."""
        return run_timeline(root, run_id)

    @app.get("/api/runs/{run_id}/messages", response_model=MessagesResponse, responses=_ERRORS)
    def get_messages(
        run_id: str,
        sender: Annotated[str | None, Query(max_length=200)] = None,
        recipient: Annotated[str | None, Query(max_length=200)] = None,
        policy_status: Annotated[str | None, Query(max_length=50)] = None,
    ) -> MessagesResponse:
        """Messages submitted to the bus (optionally filtered) and their directed flows."""
        return run_messages(
            root, run_id, sender=sender, recipient=recipient, policy_status=policy_status
        )

    @app.get("/api/runs/{run_id}/files", response_model=tuple[FileEventRow, ...], responses=_ERRORS)
    def get_files(run_id: str) -> tuple[FileEventRow, ...]:
        """Workspace mutations in ledger order, with hashes and the acting agent."""
        return run_files(root, run_id)

    @app.get(
        "/api/runs/{run_id}/anomalies", response_model=tuple[AnomalyRow, ...], responses=_ERRORS
    )
    def get_anomalies(
        run_id: str, min_severity: Annotated[Severity, Query()] = "info"
    ) -> tuple[AnomalyRow, ...]:
        """Scanner findings, most severe first, each with its exact ledger provenance."""
        return run_anomalies(root, run_id, min_severity=min_severity)

    @app.get("/api/runs/{run_id}/events/{event_id}", response_model=EventDetail, responses=_ERRORS)
    def get_event(
        run_id: str,
        event_id: str,
        sample_id: Annotated[str | None, Query(max_length=200)] = None,
    ) -> EventDetail:
        """One verified ledger record, its tool call, Inspect turn span and findings."""
        return run_event(root, run_id, event_id, sample_id=sample_id)

    # Resolved once: a relative directory must not follow later working-directory changes.
    ui = ui_dir.resolve() if ui_dir is not None else None
    if ui is not None and (ui / "index.html").is_file():
        app.mount("/", StaticFiles(directory=ui, html=True), name="ui")
    return app


def openapi_document() -> dict[str, Any]:
    """The API's OpenAPI document (the UI's typed client is generated from it)."""
    return create_app(Path("runs")).openapi()
