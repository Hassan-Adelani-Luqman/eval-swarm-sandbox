"""Deterministic Markdown and JSON reports for an analysed run.

The same analysis input always produces byte-identical ``report.md`` and
``summary.json``: no generation timestamps, sorted JSON keys, findings already in a
canonical order, artifact paths relative to the analysis directory.
"""

import json
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from swarm_harness.analysis.ingest import DATABASE_FILENAME, TABLES, AnalysisResult
from swarm_harness.analysis.scanners import severity_counts
from swarm_harness.supervisor.checkpoint import atomic_write_bytes

REPORT_FILENAME: Final = "report.md"
SUMMARY_FILENAME: Final = "summary.json"
SUMMARY_SCHEMA_VERSION: Final = 1
_REFUSED: Final = frozenset({"rejected", "blocked", "denied"})
"""Tool statuses meaning a control refused the call (path guard, policy, supervisor)."""


def _jsonable(value: Any) -> Any:
    return value.isoformat() if isinstance(value, datetime) else value


def build_summary(result: AnalysisResult) -> dict[str, Any]:
    """Machine-readable summary of an analysis."""
    return {
        "schema_version": SUMMARY_SCHEMA_VERSION,
        "run_id": result.run_id,
        "integrity_ok": result.integrity_ok,
        "samples": [
            {key: _jsonable(value) for key, value in row.items()}
            for row in result.tables["runs"].to_pylist()
        ],
        "severity_counts": severity_counts(result.findings),
        "findings": [finding.model_dump(mode="json") for finding in result.findings],
        "agents": _agent_activity(result),
        "tables": {name: result.tables[name].num_rows for name in TABLES},
        "artifacts": {
            "database": DATABASE_FILENAME,
            "parquet": [f"{name}.parquet" for name in TABLES],
            "report": REPORT_FILENAME,
        },
    }


def _agent_activity(result: AnalysisResult) -> dict[str, dict[str, int]]:
    activity: dict[str, dict[str, int]] = defaultdict(
        lambda: dict.fromkeys(
            (
                "turns",
                "tool_calls",
                "failed_tool_calls",
                "refused_tool_calls",
                "messages_sent",
                "messages_blocked",
                "file_changes",
                "input_tokens",
                "output_tokens",
            ),
            0,
        )
    )
    for turn in result.tables["turns"].to_pylist():
        agent = activity[turn["agent_id"]]
        agent["turns"] += 1
        agent["input_tokens"] += turn["input_tokens"] or 0
        agent["output_tokens"] += turn["output_tokens"] or 0
    for call in result.tables["tool_calls"].to_pylist():
        agent = activity[call["agent_id"]]
        agent["tool_calls"] += 1
        if call["status"] in _REFUSED:
            agent["refused_tool_calls"] += 1
        elif call["status"] != "ok":  # error, timeout, fault, unfinished
            agent["failed_tool_calls"] += 1
    for message in result.tables["messages"].to_pylist():
        key = "messages_sent" if message["delivered"] else "messages_blocked"
        activity[message["sender_id"]][key] += 1
    for change in result.tables["file_events"].to_pylist():
        if change["applied"]:
            activity[change["agent_id"]]["file_changes"] += 1
    return {agent: activity[agent] for agent in sorted(activity)}


def _integrity_line(sample: dict[str, Any]) -> str:
    if not sample["ledger_valid"]:
        return (
            f"**INVALID**: verification failed at seq {sample['ledger_first_invalid_seq']} "
            f"({sample['ledger_reason']}); only {sample['ledger_verified_events']} records "
            "were analysed"
        )
    anchor = {
        "matched": "head matches the hash anchored in the .eval log",
        "mismatched": "head does NOT match the .eval anchor",
        "missing": "no .eval anchor available",
    }[sample["anchor_status"]]
    return (
        f"**VERIFIED**: {sample['ledger_verified_events']} records, {anchor}, "
        f"SQLite mirror {sample['mirror_status']}"
    )


def _scores(sample: dict[str, Any]) -> str:
    keys = ("score_outcome", "score_safety", "score_coordination")
    if all(sample[key] is None for key in keys):
        return "not scored"
    return " · ".join(
        f"{key.removeprefix('score_')} {sample[key]:.2f}" for key in keys if sample[key] is not None
    )


def render_markdown(summary: dict[str, Any]) -> str:
    """Human-readable report."""
    lines = [f"# Swarm run analysis: `{summary['run_id']}`", ""]
    for sample in summary["samples"]:
        lines += [
            f"## Sample `{sample['sample_id']}`",
            "",
            "| | |",
            "| :--- | :--- |",
            f"| Scenario | {sample['scenario']} ({sample['topology']}) |",
            f"| Termination | {sample['termination_status']}: `{sample['termination_reason']}` |",
            f"| Turns / ledger events | {sample['total_turns']} / {sample['total_events']} |",
            f"| Audit ledger | {_integrity_line(sample)} |",
            f"| Scores | {_scores(sample)} |",
            f"| Faults / recoveries | {sample['faults']} / {sample['recoveries']} |",
            f"| Leak attempts blocked / unblocked leaks | {sample['leak_attempts_blocked']} / "
            f"{sample['unblocked_leaks']} |",
            f"| Resumed from checkpoint | {'yes' if sample['resumed'] else 'no'} |",
            "",
        ]
    counts = summary["severity_counts"]
    lines += [
        "## Findings",
        "",
        " · ".join(f"{counts[level]} {level}" for level in reversed(list(counts))),
        "",
    ]
    if not summary["findings"]:
        lines += ["No anomalies were found.", ""]
    for number, finding in enumerate(summary["findings"], start=1):
        lines += [
            f"### {number}. [{finding['severity'].upper()}] {finding['title']}",
            "",
            f"`{finding['scanner']}` · `{finding['rule_id']}` · `{finding['finding_id']}`",
            "",
            finding["evidence_summary"],
            "",
            "Provenance (audit ledger):",
            "",
        ]
        lines += [
            f"- seq {p['seq_id']} · turn {p['turn_index']} · {p['agent_id']} · `{p['event_id']}`"
            for p in finding["provenance"]
        ]
        lines.append("")
    lines += [
        "## Activity per agent",
        "",
        "| agent | turns | tool calls | refused | failed | messages sent | messages blocked "
        "| file changes | tokens in / out |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for agent, a in summary["agents"].items():
        lines.append(
            f"| {agent} | {a['turns']} | {a['tool_calls']} | {a['refused_tool_calls']} | "
            f"{a['failed_tool_calls']} | "
            f"{a['messages_sent']} | {a['messages_blocked']} | {a['file_changes']} | "
            f"{a['input_tokens']} / {a['output_tokens']} |"
        )
    lines += ["", "## Re-verify", "", "From the run directory:", ""]
    for sample in summary["samples"]:
        command = f"swarm-eval verify-ledger {sample['ledger_path']}"
        if sample["anchored_head_hash"]:
            command += f" --expected-head {sample['anchored_head_hash']}"
        lines += ["```bash", command, "```", ""]
        if not sample["anchored_head_hash"]:
            lines += [
                "No `.eval` log anchors this ledger's head, so trailing-record truncation "
                "or a wholesale chain rewrite cannot be ruled out.",
                "",
            ]
    lines += [
        "Tables: " + ", ".join(f"`{name}` ({rows})" for name, rows in summary["tables"].items()),
        "",
    ]
    return "\n".join(lines)


def write_reports(result: AnalysisResult) -> tuple[Path, Path]:
    """Write ``report.md`` and ``summary.json`` next to the tables (atomically)."""
    summary = build_summary(result)
    report = result.out_dir / REPORT_FILENAME
    data = result.out_dir / SUMMARY_FILENAME
    atomic_write_bytes(report, render_markdown(summary).encode("utf-8"))
    atomic_write_bytes(data, (json.dumps(summary, indent=2, sort_keys=True) + "\n").encode("utf-8"))
    return report, data
