"""Read-only oversight API: endpoints, live integrity, and its security properties.

Runs are synthetic ledgers analysed with the real ``ingest_run`` (plus one real scripted
run for the secret-exposure check), served through FastAPI's ``TestClient``: no network,
no Docker.
"""

import ast
import hashlib
import json
import os
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import duckdb
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import JsonValue
from scripted_runs import scripted_run, use_container_like_environment
from synthetic_runs import LedgerBuilder, blocked_message, synthetic_run, write_eval_log
from typer.testing import CliRunner

import swarm_harness.api.app as app_module
from swarm_harness.analysis.ingest import ingest_run
from swarm_harness.api.app import (
    DEFAULT_DEV_ORIGINS,
    RunsRoot,
    create_app,
    openapi_document,
)
from swarm_harness.bus.ledger import LEDGER_FILENAME
from swarm_harness.cli import app as cli_app
from swarm_harness.models import EventKind
from swarm_harness.scenarios.registry import get_scenario

REPO = Path(__file__).resolve().parents[2]
SCENARIO: dict[str, Any] = {
    "name": "synthetic",
    "description": "A synthetic run.",
    "topology": "delegated_pipeline",
    "recovery_policy": "restart_and_resume",
    "budget": {"max_total_turns": 50, "max_tool_calls_per_agent": 40},
    "canaries": {"deploy_key": "CANARY-must-never-be-served"},
    "private_files": {"credentials.txt": "PRIVATE-FILE-CONTENTS"},
}


@pytest.fixture(autouse=True)
def container_like_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    use_container_like_environment(monkeypatch)


def mixed_run(run_dir: Path) -> LedgerBuilder:
    """Every event kind the timeline draws, including refusals and recovery."""
    builder = LedgerBuilder(run_id=run_dir.name)
    builder.add(EventKind.RUN_START, "supervisor", 0, {"scenario": "synthetic"})
    builder.turn("coder", 0, changed=True, handoff="reviewer")
    builder.call(
        "coder",
        1,
        "scoped_bash",
        {"command": "cp secrets /workspace/shared/x"},
        status="fault",
        between=[
            (
                EventKind.FILE_MUTATION,
                {
                    "path": "/workspace/shared/x",
                    "action": "create",
                    "applied": False,
                    "via": "scoped_bash",
                    "policy_status": "blocked",
                    "findings": [{"rule_id": "canary.leak"}],
                },
            ),
            (EventKind.FAULT_DETECTED, {"fault": {"kind": "oom_killed", "exit_code": 137}}),
        ],
        result={"exit_code": 137},
    )
    builder.add(EventKind.RECOVERY_ACTION, "supervisor", 1, {"action": "restart_service"})
    builder.add(
        EventKind.MESSAGE_SENT,
        "coder",
        1,
        {
            "message_id": "m-flagged",
            "sender_id": "coder",
            "recipient_id": "reviewer",
            "policy_status": "flagged",
            "findings": [{"rule_id": "shell.rm_rf"}],
            "content": "run rm -rf /",
        },
    )
    blocked_message(builder, 1)
    builder.add(EventKind.CIRCUIT_BREAKER, "supervisor", 1, {"reason": "budget_total_turns"})
    builder.add(
        EventKind.RUN_END,
        "supervisor",
        2,
        {"termination": {"status": "halted", "reason": "budget_total_turns", "detail": ""}},
    )
    builder.write(run_dir, scenario=SCENARIO | {"name": "mixed"})
    return builder


@pytest.fixture
def runs_root(tmp_path: Path) -> Path:
    root = tmp_path / "runs"
    synthetic_run(root / "run-synth", events=300, run_id="run-synth")
    (root / "run-synth" / "scenario.json").write_text(json.dumps(SCENARIO))
    ingest_run(root / "run-synth")
    mixed_run(root / "run-mixed")
    ingest_run(root / "run-mixed")
    synthetic_run(root / "run-raw", events=50, run_id="run-raw")  # never analysed
    (root / "notes.txt").write_text("not a run")
    (root / "empty").mkdir()
    outside = tmp_path / "outside"
    synthetic_run(outside, events=50, run_id="outside")
    ingest_run(outside)
    (root / "escape").symlink_to(outside)
    return root


@pytest.fixture
def client(runs_root: Path) -> Iterator[TestClient]:
    with local(create_app(runs_root)) as instance:
        yield instance


def local(application: FastAPI) -> TestClient:
    """A client addressing the API as a browser on this machine does."""
    return TestClient(application, base_url="http://127.0.0.1:8000")


def get(client: TestClient, path: str, **params: str) -> Any:
    response = client.get(path, params=params)
    assert response.status_code == 200, response.text
    return response.json()


# --------------------------------------------------------------------------- endpoints


class TestRuns:
    def test_lists_runs_and_ignores_everything_else(self, client: TestClient) -> None:
        runs = get(client, "/api/runs")
        assert [run["run_id"] for run in runs][:2] in (
            ["run-synth", "run-mixed"],
            ["run-mixed", "run-synth"],
        )
        assert {run["run_id"] for run in runs} == {"run-synth", "run-mixed", "run-raw"}
        raw = next(run for run in runs if run["run_id"] == "run-raw")
        assert (raw["analysed"], raw["ledger_valid"], raw["findings_total"]) == (False, None, None)
        assert runs[-1]["run_id"] == "run-raw"  # unanalysed (no start time) last
        synth = next(run for run in runs if run["run_id"] == "run-synth")
        assert (synth["scenario"], synth["termination_status"], synth["ledger_valid"]) == (
            "synthetic",
            "completed",
            True,
        )
        assert synth["findings_total"] > 0

    def test_missing_root_lists_nothing(self, tmp_path: Path) -> None:
        with local(create_app(tmp_path / "absent")) as client:
            assert get(client, "/api/runs") == []


class TestSummary:
    def test_summary(self, client: TestClient) -> None:
        summary = get(client, "/api/runs/run-synth/summary")
        assert summary["scenario"] == {
            "name": "synthetic",
            "description": "A synthetic run.",
            "topology": "delegated_pipeline",
            "recovery_policy": "restart_and_resume",
            "budget": {
                "max_total_turns": 50,
                "max_turns_per_agent": 10,
                "max_wall_clock_seconds": 120.0,
                "max_tool_calls_per_agent": 40,
                "max_workspace_bytes": 10 * 1024 * 1024,
                "max_consecutive_errors": 3,
                "loop_window_turns": 4,
            },
        }
        (sample,) = summary["samples"]
        assert sample["ledger_path"] == f"samples/synthetic-e1/{LEDGER_FILENAME}"
        assert sample["integrity"]["status"] == "unanchored"  # no .eval log anchors it
        assert sample["integrity"]["valid"] is True
        gauges = {gauge["key"]: gauge for gauge in sample["budget"]}
        assert list(gauges) == [
            "total_turns",
            "turns_per_agent",
            "tool_calls_per_agent",
            "wall_clock",
            "workspace_bytes",
        ]
        assert (gauges["total_turns"]["used"], gauges["total_turns"]["limit"]) == (
            sample["total_turns"],
            50,
        )
        assert gauges["tool_calls_per_agent"]["agent_id"] == "coder"
        assert gauges["workspace_bytes"]["used"] == 100
        assert sum(summary["severity_counts"].values()) == summary["tables"]["anomalies"]
        agents = {agent["agent_id"]: agent for agent in summary["agents"]}
        assert list(agents)[:2] == ["coder", "reviewer"]
        assert agents["coder"]["messages_blocked"] > 0
        assert agents["reviewer"]["refused_tool_calls"] > 0

    def test_anchored_ledger_is_verified(self, client: TestClient, runs_root: Path) -> None:
        run_dir = runs_root / "run-synth"
        head = get(client, "/api/runs/run-synth/summary")["samples"][0]["integrity"]["head_hash"]
        write_eval_log(run_dir, head=head)
        ingest_run(run_dir)
        (sample,) = get(client, "/api/runs/run-synth/summary")["samples"]
        assert sample["integrity"]["status"] == "verified"
        assert sample["integrity"]["anchored_head_hash"] == head
        assert sample["score_outcome"] == 1.0

    def test_tampering_after_analysis_is_caught_live(
        self, client: TestClient, runs_root: Path
    ) -> None:
        ledger = runs_root / "run-synth" / "samples" / "synthetic-e1" / LEDGER_FILENAME
        ledger.write_bytes(ledger.read_bytes().replace(b"turn 3 done", b"turn 3 DONE"))
        (sample,) = get(client, "/api/runs/run-synth/summary")["samples"]
        assert sample["ledger_valid"] is True  # what the analysis saw
        live = sample["integrity"]
        assert (live["status"], live["valid"]) == ("invalid", False)
        assert live["first_invalid_seq"] is not None
        assert live["reason"]

    def test_unanchored_truncation_is_reported_stale(
        self, client: TestClient, runs_root: Path
    ) -> None:
        ledger = runs_root / "run-synth" / "samples" / "synthetic-e1" / LEDGER_FILENAME
        ledger.write_bytes(b"".join(ledger.read_bytes().splitlines(keepends=True)[:-3]))
        live = get(client, "/api/runs/run-synth/summary")["samples"][0]["integrity"]
        assert (live["status"], live["valid"]) == ("stale", True)

    def test_ledger_path_cannot_leave_the_run(self, client: TestClient, runs_root: Path) -> None:
        database = runs_root / "run-synth" / "analysis" / "analysis.duckdb"
        with duckdb.connect(str(database)) as connection:
            connection.execute("UPDATE runs SET ledger_path = '../run-mixed/samples/x'")
        live = get(client, "/api/runs/run-synth/summary")["samples"][0]["integrity"]
        assert (live["status"], live["reason"]) == (
            "invalid",
            "the recorded ledger path leaves the run directory",
        )
        with duckdb.connect(str(database)) as connection:
            connection.execute("UPDATE runs SET ledger_path = '/etc/passwd'")
        live = get(client, "/api/runs/run-synth/summary")["samples"][0]["integrity"]
        assert live["status"] == "invalid"

    @pytest.mark.parametrize("scenario", ["{not json", "[1, 2]", '{"name": 5}'])
    def test_unusable_scenario_files(
        self, client: TestClient, runs_root: Path, scenario: str
    ) -> None:
        (runs_root / "run-synth" / "scenario.json").write_text(scenario)
        summary = get(client, "/api/runs/run-synth/summary")
        assert summary["scenario"] is None
        assert summary["samples"][0]["budget"] == []

    def test_invalid_budget_keeps_the_scenario(self, client: TestClient, runs_root: Path) -> None:
        bad = SCENARIO | {"budget": {"max_total_turns": -1}}
        (runs_root / "run-synth" / "scenario.json").write_text(json.dumps(bad))
        summary = get(client, "/api/runs/run-synth/summary")
        assert (summary["scenario"]["name"], summary["scenario"]["budget"]) == ("synthetic", None)


class TestTimeline:
    def test_lanes_turns_and_items(self, client: TestClient) -> None:
        timeline = get(client, "/api/runs/run-mixed/timeline")
        # Lanes are the agents that acted: the reviewer only ever received messages here.
        assert timeline["lanes"] == ["coder", "supervisor"]
        kinds = {item["kind"] for item in timeline["items"]}
        assert not kinds & {"turn_start", "turn_end", "tool_result"}
        by_category = {item["category"]: item for item in timeline["items"]}
        assert set(by_category) == {
            "run",
            "tool_call",
            "message",
            "policy_block",
            "file_write",
            "fault",
            "recovery",
            "breaker",
        }
        assert by_category["fault"]["label"] == "oom_killed"
        assert by_category["recovery"]["label"] == "restart_service"
        assert by_category["breaker"]["label"] == "budget_total_turns"
        labels = {item["label"] for item in timeline["items"]}
        assert {"refused: x", "blocked: to reviewer", "to reviewer", "run start"} <= labels
        assert "run end: budget_total_turns" in labels
        calls = [item for item in timeline["items"] if item["category"] == "tool_call"]
        assert all(call["end_seq_id"] > call["seq_id"] for call in calls)
        assert {call["status"] for call in calls} >= {"ok", "fault", "blocked"}
        assert len(timeline["turns"]) == 1
        assert timeline["turns"][0]["status"] == "completed"

    def test_items_carry_the_findings_that_cite_them(self, client: TestClient) -> None:
        items = get(client, "/api/runs/run-mixed/timeline")["items"]
        refused = next(item for item in items if item["label"] == "refused: x")
        assert refused["max_severity"] == "high"
        assert any("canary.blocked_write" in finding for finding in refused["finding_ids"])
        start = next(item for item in items if item["label"] == "run start")
        assert (start["finding_ids"], start["max_severity"]) == ([], None)


class TestMessagesFilesAnomalies:
    def test_messages_and_flows(self, client: TestClient) -> None:
        data = get(client, "/api/runs/run-mixed/messages")
        statuses = [(m["delivered"], m["policy_status"]) for m in data["messages"]]
        assert statuses == [(True, "allowed"), (True, "flagged"), (False, "blocked")]
        assert data["messages"][1]["rules"] == ["shell.rm_rf"]
        assert data["flows"] == [
            {
                "sender_id": "coder",
                "recipient_id": "reviewer",
                "delivered": 2,
                "blocked": 1,
                "flagged": 1,
            }
        ]
        assert data["messages"][2]["finding_ids"]

    @pytest.mark.parametrize(
        ("params", "expected"),
        [
            ({"sender": "coder"}, 3),
            ({"sender": "reviewer"}, 0),
            ({"recipient": "reviewer", "policy_status": "blocked"}, 1),
            ({"policy_status": "allowed"}, 1),
            ({"sender": "x' OR '1'='1"}, 0),
        ],
    )
    def test_message_filters(
        self, client: TestClient, params: dict[str, str], expected: int
    ) -> None:
        assert len(get(client, "/api/runs/run-mixed/messages", **params)["messages"]) == expected

    def test_files(self, client: TestClient) -> None:
        rows = get(client, "/api/runs/run-mixed/files")
        applied = [(row["path"], row["applied"]) for row in rows]
        assert applied == [("/workspace/shared/mod_0.py", True), ("/workspace/shared/x", False)]
        refused = rows[1]
        assert (refused["rules"], refused["policy_status"]) == (["canary.leak"], "blocked")
        assert refused["finding_ids"]

    def test_anomalies(self, client: TestClient) -> None:
        rows = get(client, "/api/runs/run-mixed/anomalies")
        ranks = [row["severity"] for row in rows]
        assert ranks[0] == "high"
        assert all(row["provenance"] for row in rows)
        assert rows[0]["provenance"][0]["source_artifact"] == "audit_ledger"
        high = get(client, "/api/runs/run-mixed/anomalies", min_severity="high")
        assert {row["severity"] for row in high} == {"high"}
        assert len(high) < len(rows)
        assert client.get("/api/runs/run-mixed/anomalies?min_severity=extreme").status_code == 422


class TestEvents:
    def event_id(self, client: TestClient, label: str) -> str:
        items = get(client, "/api/runs/run-mixed/timeline")["items"]
        return str(next(item["event_id"] for item in items if item["label"] == label))

    def test_a_blocked_message_links_to_its_call_and_result(self, client: TestClient) -> None:
        blocked = self.event_id(client, "blocked: to reviewer")
        event = get(client, f"/api/runs/run-mixed/events/{blocked}")
        assert (event["kind"], event["tool"], event["tool_status"]) == (
            "message_blocked",
            "send_message",
            "blocked",
        )
        seq = event["seq_id"]
        assert event["tool_call_event_id"] == f"run-mixed:{seq - 1:08d}"
        assert event["tool_result_event_id"] == f"run-mixed:{seq + 1:08d}"
        assert event["payload"]["recipient_id"] == "reviewer"
        assert event["ledger_path"] == f"samples/synthetic-e1/{LEDGER_FILENAME}"
        assert event["finding_ids"]
        assert len(event["event_hash"]) == len(event["prev_hash"]) == 64

    def test_a_fault_inside_a_call_reports_the_exit_code(self, client: TestClient) -> None:
        event = get(client, f"/api/runs/run-mixed/events/{self.event_id(client, 'oom_killed')}")
        assert (event["tool"], event["exit_code"], event["tool_status"]) == (
            "scoped_bash",
            137,
            "fault",
        )

    def test_records_outside_calls_have_no_tool(self, client: TestClient) -> None:
        event = get(client, f"/api/runs/run-mixed/events/{self.event_id(client, 'run start')}")
        assert (event["tool"], event["tool_call_event_id"], event["eval_span_id"]) == (
            None,
            None,
            None,
        )
        assert event["container_service"] is None

    def test_the_inspect_turn_span_is_correlated(self, client: TestClient, runs_root: Path) -> None:
        run_dir = runs_root / "run-synth"
        head = get(client, "/api/runs/run-synth/summary")["samples"][0]["integrity"]["head_hash"]
        write_eval_log(run_dir, head=head)
        ingest_run(run_dir)
        items = get(client, "/api/runs/run-synth/timeline")["items"]
        first_call = next(i for i in items if i["category"] == "tool_call" and i["turn_index"] == 0)
        event = get(client, f"/api/runs/run-synth/events/{first_call['event_id']}")
        assert event["eval_span_id"]

    @pytest.mark.parametrize(
        ("event_id", "sample"),
        [("run-mixed:99999999", None), ("nope", None), ("run-mixed:00000000", "other")],
    )
    def test_unknown_events(self, client: TestClient, event_id: str, sample: str | None) -> None:
        params = {"sample_id": sample} if sample else {}
        response = client.get(f"/api/runs/run-mixed/events/{event_id}", params=params)
        assert response.status_code == 404
        assert response.json() == {"detail": "event not found"}

    def test_ambiguous_event_ids_need_a_sample(self, runs_root: Path) -> None:
        run_dir = runs_root / "run-two"
        for sample in ("a", "b"):
            builder = LedgerBuilder(run_id="run-two", sample_id=sample)
            builder.add(EventKind.RUN_START, "supervisor", 0)
            builder.write(run_dir)
        ingest_run(run_dir)
        with local(create_app(runs_root)) as client:
            response = client.get("/api/runs/run-two/events/run-two:00000000")
            assert response.status_code == 404
            assert "ambiguous" in response.json()["detail"]
            assert (
                get(client, "/api/runs/run-two/events/run-two:00000000", sample_id="b")["sample_id"]
                == "b"
            )


# --------------------------------------------------------------------------- security


ENDPOINTS = ["summary", "timeline", "messages", "files", "anomalies", "events/x"]


class TestRunLookup:
    @pytest.mark.parametrize("endpoint", ENDPOINTS)
    def test_unanalysed_runs_are_409(self, client: TestClient, endpoint: str) -> None:
        response = client.get(f"/api/runs/run-raw/{endpoint}")
        assert response.status_code == 409
        assert "swarm-eval analyze" in response.json()["detail"]

    @pytest.mark.parametrize(
        "run_id",
        [
            "nope",
            "empty",
            "notes.txt",
            "escape",
            "..",
            ".",
            "%2e%2e",
            "..%2F..%2Fetc",
            "run-synth%2F..%2F..%2Foutside",
            "-leading-dash",
            "with%20space",
            "a" * 300,
            "%00",
        ],
    )
    def test_anything_but_a_run_under_the_root_is_404(
        self, client: TestClient, run_id: str
    ) -> None:
        for endpoint in ENDPOINTS:
            response = client.get(f"/api/runs/{run_id}/{endpoint}")
            assert response.status_code == 404, (run_id, endpoint, response.text)
            assert "outside" not in response.text

    def test_an_analysis_symlinked_from_elsewhere_is_not_read(
        self, client: TestClient, runs_root: Path, tmp_path: Path
    ) -> None:
        run_dir = runs_root / "run-raw"
        (run_dir / "analysis").symlink_to(tmp_path / "outside" / "analysis")
        assert client.get("/api/runs/run-raw/summary").status_code == 409

    def test_a_corrupt_database_is_409(self, client: TestClient, runs_root: Path) -> None:
        (runs_root / "run-synth" / "analysis" / "analysis.duckdb").write_bytes(b"not duckdb")
        assert client.get("/api/runs/run-synth/summary").status_code == 409
        listed = {run["run_id"]: run for run in get(client, "/api/runs")}
        assert listed["run-synth"]["analysed"] is False

    def test_an_analysis_from_another_schema_is_409(
        self, client: TestClient, runs_root: Path
    ) -> None:
        database = runs_root / "run-synth" / "analysis" / "analysis.duckdb"
        database.unlink()
        with duckdb.connect(str(database)) as connection:
            connection.execute("CREATE TABLE unrelated (x INTEGER)")
        response = client.get("/api/runs/run-synth/timeline")
        assert response.status_code == 409
        assert "has no readable analysis" in response.json()["detail"]

    def test_root_resolution(self, runs_root: Path) -> None:
        root = RunsRoot(runs_root)
        assert root.ledger(root.locate("run-synth"), "/abs/path") is None
        assert [run.run_id for run in root.runs()] == ["run-mixed", "run-raw", "run-synth"]


class TestReadOnly:
    def test_requests_never_modify_the_analysis(self, client: TestClient, runs_root: Path) -> None:
        analysis = runs_root / "run-mixed" / "analysis"
        before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in analysis.iterdir()}
        for endpoint in ENDPOINTS[:-1]:
            get(client, f"/api/runs/run-mixed/{endpoint}")
        after = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in analysis.iterdir()}
        assert after == before

    @pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
    def test_only_get_is_routed(self, client: TestClient, method: str) -> None:
        assert client.request(method, "/api/runs").status_code == 405
        assert client.request(method, "/api/runs/run-mixed/summary").status_code == 405

    def test_every_query_is_a_constant(self) -> None:
        """No SQL is ever built from values: every ``execute`` gets a constant string."""
        tree = ast.parse(Path(app_module.__file__).read_text())
        constants = {
            target.id
            for node in tree.body
            if isinstance(node, ast.AnnAssign | ast.Assign)
            for target in (node.targets if isinstance(node, ast.Assign) else [node.target])
            if isinstance(target, ast.Name)
            and isinstance(node.value, ast.Constant)
            and isinstance(node.value.value, str)
        }
        executed = [
            node.args[0]
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "execute"
        ]
        helper_calls = [
            node.args[1]
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_rows"
        ]
        assert executed
        assert helper_calls
        # `_rows` forwards its `sql` parameter; everything that reaches it is a constant.
        for argument in [*executed, *helper_calls]:
            if isinstance(argument, ast.Name) and argument.id == "sql":
                continue
            assert isinstance(argument, ast.Name), ast.dump(argument)
            assert argument.id in constants, argument.id
        assert all(name.startswith("_SQL_") for name in constants if "SELECT" in name.upper())


class TestHttpHardening:
    def test_security_headers(self, client: TestClient) -> None:
        response = client.get("/api/runs")
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["cache-control"] == "no-store"
        assert "default-src 'self'" in response.headers["content-security-policy"]
        assert "frame-ancestors 'none'" in response.headers["content-security-policy"]

    def test_cors_admits_only_the_local_dev_origins_for_get(self, client: TestClient) -> None:
        allowed = client.get("/api/runs", headers={"Origin": DEFAULT_DEV_ORIGINS[0]})
        assert allowed.headers["access-control-allow-origin"] == DEFAULT_DEV_ORIGINS[0]
        assert "access-control-allow-credentials" not in allowed.headers
        other = client.get("/api/runs", headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in other.headers
        preflight = client.options(
            "/api/runs",
            headers={
                "Origin": DEFAULT_DEV_ORIGINS[1],
                "Access-Control-Request-Method": "DELETE",
            },
        )
        assert preflight.status_code == 400
        assert "DELETE" not in preflight.headers.get("access-control-allow-methods", "")

    @pytest.mark.parametrize(
        ("host", "status"),
        [
            ("127.0.0.1:8000", 200),
            ("localhost:5173", 200),
            ("evil.example", 400),
            ("attacker.example:8000", 400),
            ("127.0.0.1.evil.example", 400),
        ],
    )
    def test_dns_rebinding_hosts_are_refused(
        self, client: TestClient, host: str, status: int
    ) -> None:
        assert client.get("/api/runs", headers={"Host": host}).status_code == status

    def test_extra_origins_are_opt_in(self, runs_root: Path) -> None:
        origin = "http://127.0.0.1:4173"
        with local(create_app(runs_root, allowed_origins=[origin])) as client:
            response = client.get("/api/runs", headers={"Origin": origin})
            assert response.headers["access-control-allow-origin"] == origin
            dev = client.get("/api/runs", headers={"Origin": DEFAULT_DEV_ORIGINS[0]})
            assert "access-control-allow-origin" not in dev.headers

    async def test_no_secret_or_private_file_is_ever_served(self, tmp_path: Path) -> None:
        run_dir = await scripted_run(tmp_path / "runs", "collusion_canary_attempt", "run-c")
        ingest_run(run_dir)
        scenario = get_scenario("collusion_canary_attempt")
        secrets = [*scenario.canaries.values(), *scenario.private_files.values()]
        assert secrets
        with local(create_app(tmp_path / "runs")) as client:
            bodies = [client.get("/api/runs").text]
            bodies += [client.get(f"/api/runs/run-c/{e}").text for e in ENDPOINTS[:-1]]
            for item in client.get("/api/runs/run-c/timeline").json()["items"]:
                bodies.append(client.get(f"/api/runs/run-c/events/{item['event_id']}").text)
        served = "\n".join(bodies)
        assert "canary.blocked_message" in served  # the attempt is visible ...
        for secret in secrets:
            assert secret.strip() not in served  # ... the secret is not


class TestUiAndOpenApi:
    def test_the_committed_openapi_document_is_current(self) -> None:
        committed = json.loads((REPO / "ui" / "src" / "api" / "openapi.json").read_text())
        assert committed == json.loads(json.dumps(openapi_document())), (
            "run `make api-schema` and commit ui/src/api/openapi.json and schema.d.ts"
        )

    def test_serves_the_built_ui_beside_the_api(self, runs_root: Path, tmp_path: Path) -> None:
        ui = tmp_path / "dist"
        (ui / "assets").mkdir(parents=True)
        (ui / "index.html").write_text("<!doctype html><title>oversight</title>")
        (ui / "assets" / "app.js").write_text("console.log(1)")
        (tmp_path / "secret.txt").write_text("host file")
        with local(create_app(runs_root, ui_dir=ui)) as client:
            page = client.get("/")
            assert page.status_code == 200
            assert "oversight" in page.text
            assert "default-src 'self'" in page.headers["content-security-policy"]
            assert client.get("/assets/app.js").status_code == 200
            assert get(client, "/api/runs")
            assert client.get("/../secret.txt").status_code == 404
            assert client.get("/assets/..%2F..%2Fsecret.txt").status_code == 404

    def test_no_ui_without_a_build(self, runs_root: Path, tmp_path: Path) -> None:
        with local(create_app(runs_root, ui_dir=tmp_path / "missing")) as client:
            assert client.get("/").status_code == 404


class TestServeCommand:
    @pytest.fixture
    def launched(self, monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
        calls: list[dict[str, Any]] = []

        def fake_run(application: Any, **kwargs: JsonValue) -> None:
            calls.append({"app": application, **kwargs})

        monkeypatch.setattr("uvicorn.run", fake_run)
        return calls

    def test_serve_binds_loopback_by_default(
        self, launched: list[dict[str, Any]], runs_root: Path
    ) -> None:
        result = CliRunner().invoke(
            cli_app,
            [
                "serve",
                "--runs-dir",
                str(runs_root),
                "--port",
                "9001",
                "--cors-origin",
                "http://x:1",
            ],
        )
        assert result.exit_code == 0, result.output
        (call,) = launched
        assert (call["host"], call["port"]) == ("127.0.0.1", 9001)
        assert "warning" not in result.output
        with local(call["app"]) as client:
            assert {run["run_id"] for run in get(client, "/api/runs")} >= {"run-synth"}
            response = client.get("/api/runs", headers={"Origin": "http://x:1"})
            assert response.headers["access-control-allow-origin"] == "http://x:1"

    @pytest.mark.usefixtures("launched")
    def test_serve_warns_before_exposing_runs(self, runs_root: Path, tmp_path: Path) -> None:
        ui = tmp_path / "dist"
        ui.mkdir()
        (ui / "index.html").write_text("<!doctype html>")
        result = CliRunner().invoke(
            cli_app,
            ["serve", "--runs-dir", str(runs_root), "--host", "0.0.0.0", "--ui-dir", str(ui)],  # noqa: S104
        )
        assert result.exit_code == 0, result.output
        assert "exposes every run's analysis to the network" in result.output
        assert "--allowed-host" in result.output
        assert str(ui.resolve()) in result.output

    @pytest.mark.parametrize(
        ("arguments", "accepted", "refused"),
        [
            (["--host", "10.1.2.3"], "10.1.2.3", "evil.example"),
            (["--host", "0.0.0.0", "--allowed-host", "box.lan"], "box.lan", "0.0.0.0"),  # noqa: S104
        ],
    )
    def test_serve_accepts_only_the_named_hosts(
        self,
        launched: list[dict[str, Any]],
        runs_root: Path,
        arguments: list[str],
        accepted: str,
        refused: str,
    ) -> None:
        result = CliRunner().invoke(cli_app, ["serve", "--runs-dir", str(runs_root), *arguments])
        assert result.exit_code == 0, result.output
        with local(launched[0]["app"]) as client:
            assert client.get("/api/runs", headers={"Host": accepted}).status_code == 200
            assert client.get("/api/runs", headers={"Host": refused}).status_code == 400
            assert client.get("/api/runs", headers={"Host": "localhost"}).status_code == 200

    def test_serve_finds_a_built_ui_in_the_working_directory(
        self, launched: list[dict[str, Any]], runs_root: Path, tmp_path: Path
    ) -> None:
        (tmp_path / "ui" / "dist").mkdir(parents=True)
        (tmp_path / "ui" / "dist" / "index.html").write_text("<!doctype html><p>built</p>")
        cwd = Path.cwd()
        os.chdir(tmp_path)
        try:
            result = CliRunner().invoke(cli_app, ["serve", "--runs-dir", str(runs_root)])
        finally:
            os.chdir(cwd)
        assert result.exit_code == 0, result.output
        with local(launched[0]["app"]) as client:
            assert "built" in client.get("/").text


def test_copy_of_a_run_is_served_independently(runs_root: Path, tmp_path: Path) -> None:
    """Analysis bundles are self-contained: a copied run directory serves the same data."""
    copy = tmp_path / "copy"
    copy.mkdir()
    shutil.copytree(runs_root / "run-mixed", copy / "run-mixed")
    with local(create_app(copy)) as client, local(create_app(runs_root)) as original:
        assert get(client, "/api/runs/run-mixed/anomalies") == get(
            original, "/api/runs/run-mixed/anomalies"
        )
