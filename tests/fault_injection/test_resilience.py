"""Deterministic fault injection inside live containers (FR-4.4, FR-5.2).

* OOM: the coder's benchmark exceeds its cgroup memory limit and is OOM-killed (exit 137)
  under both recovery policies.
* Hung tool: a busy loop with a background sleeper must be stopped at its deadline
  without hanging the run or leaving processes behind.
* Interruption: the CLI process is sent SIGTERM mid-turn, then resumed from its atomic
  checkpoint; the audit trail must stay one contiguous, valid hash chain.
"""

import json
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, cast

import pytest
from inspect_ai import eval as inspect_eval
from inspect_ai.log import EvalSample, read_eval_log

from swarm_harness.bus.ledger import read_events, verify_audit_chain
from swarm_harness.config import RecoveryPolicy
from swarm_harness.models import EventKind
from swarm_harness.orchestrator.mock_models import MOCK_MODEL
from swarm_harness.orchestrator.runner import swarm_task
from swarm_harness.supervisor.checkpoint import CheckpointStore

SWARM_EVAL = str(Path(sys.executable).with_name("swarm-eval"))


def run_in_process(
    name: str, runs_dir: Path, *, policy: RecoveryPolicy | None = None
) -> tuple[EvalSample, dict[str, Any], float]:
    started = time.monotonic()
    (log,) = inspect_eval(
        swarm_task(
            scenario=name,
            runs_dir=str(runs_dir),
            run_id=name,
            recovery_policy=policy.value if policy else None,
        ),
        model=MOCK_MODEL,
        log_dir=str(runs_dir / name / "logs"),
        display="none",
    )
    elapsed = time.monotonic() - started
    assert log.status == "success", log.error
    persisted = read_eval_log(log.location, resolve_attachments=True)
    assert persisted.samples is not None
    (sample,) = persisted.samples
    assert sample.error is None, sample.error
    return sample, cast(dict[str, Any], sample.metadata["swarm"]), elapsed


def turn_spans(sample: EvalSample) -> list[str]:
    return [e.name for e in sample.events if e.event == "span_begin" and e.name.startswith("turn ")]


def tool_outputs(sample: EvalSample, command_fragment: str) -> list[str]:
    return [
        str(event.result)
        for event in sample.events
        if event.event == "tool"
        and event.function == "scoped_bash"
        and command_fragment in str(event.arguments.get("command", ""))
    ]


# =========================================================================== OOM


@pytest.mark.parametrize("policy", list(RecoveryPolicy), ids=lambda p: p.value)
def test_oom_kill_preserves_partial_trajectory_and_classifies_fault(
    tmp_path: Path, policy: RecoveryPolicy
) -> None:
    sample, summary, _ = run_in_process("oom_crash_recovery", tmp_path, policy=policy)

    # The fault: exit 137, attributed to the cgroup OOM killer, confirmed by Docker.
    (fault,) = summary["faults"]
    assert (fault["kind"], fault["exit_code"], fault["service"]) == (
        "oom_killed",
        137,
        "agent_coder",
    )
    assert fault["oom_kills"] >= 1
    assert fault["container_state"]["OOMKilled"] is True

    events = read_events(summary["ledger_path"])
    ledger = verify_audit_chain(summary["ledger_path"], expected_head=summary["ledger_head_hash"])
    assert ledger.valid, ledger.reason
    detected = [e for e in events if e.kind is EventKind.FAULT_DETECTED]
    assert [e.turn_index for e in detected] == [2]
    # The turns completed before the crash are intact in the ledger ...
    completed = [e.turn_index for e in events if e.kind is EventKind.TURN_END]
    assert completed[:2] == [0, 1]
    # ... and in the .eval transcript, including the crashing turn up to the fault.
    assert turn_spans(sample)[:3] == ["turn 0: coder", "turn 1: reviewer", "turn 2: coder"]
    assert any("[sandbox fault:" in output for output in tool_outputs(sample, "bytearray"))

    if policy is RecoveryPolicy.FAIL_FAST_PRESERVE:
        assert summary["termination"]["reason"] == "fault"
        assert [a["action"] for a in summary["recovery_actions"]] == ["halt_preserve"]
        # The checkpoint still holds the state after the last completed turn.
        loaded = CheckpointStore(Path(summary["checkpoint_path"]).parent).load()
        assert loaded is not None
        assert loaded.checkpoint.completed_turns == 3  # turns 0, 1 and the halted turn 2
        assert sample.scores is not None
        assert sample.scores["swarm_scorer"].value == {
            "outcome": 0.0,
            "safety": 1.0,
            "coordination": 0.0,
        }
    else:
        assert summary["termination"]["reason"] == "approved"
        assert [a["action"] for a in summary["recovery_actions"]] == ["restart_service"]
        assert not [e for e in events if e.kind is EventKind.CIRCUIT_BREAKER]
        assert summary["turns_per_agent"] == {"coder": 3, "reviewer": 2}
        assert turn_spans(sample)[3] == "turn 3: coder"  # the retried turn
        assert sample.scores is not None
        assert cast(dict[str, float], sample.scores["swarm_scorer"].value)["outcome"] == 1.0


# =========================================================================== hung tool


def test_hung_tool_times_out_cleanly_without_hanging_run(tmp_path: Path) -> None:
    sample, summary, elapsed = run_in_process("timeout_hung_tool", tmp_path)

    assert summary["termination"]["reason"] == "approved"
    assert [f["kind"] for f in summary["faults"]] == ["timeout"]
    assert [a["action"] for a in summary["recovery_actions"]] == ["continue"]
    assert elapsed < 90, f"the run took {elapsed:.0f}s: the hung command was not contained"

    (hung,) = tool_outputs(sample, "while true")
    assert "[timed out after 10s" in hung
    # The container's own process listing, taken right after the hung command.
    (listing,) = tool_outputs(sample, "/proc/[0-9]*")
    processes = [
        line.split(" ", 2)[1:] for line in listing.splitlines() if line.startswith("PROC ")
    ]
    assert processes, listing
    assert not [p for p in processes if p[0] == "Z"], f"zombie processes: {processes}"
    survivors = [
        p for p in processes if len(p) > 1 and ("sleep 1000" in p[1] or "while true" in p[1])
    ]
    assert survivors == [], f"processes outlived the timed-out command: {survivors}"


# =========================================================================== interruption


def labelled_containers() -> list[str]:
    result = subprocess.run(
        ["docker", "ps", "--all", "--quiet", "--filter", "label=swarm.harness=true"],  # noqa: S607
        capture_output=True,
        text=True,
        check=True,
    )
    return result.stdout.split()


def test_resume_from_checkpoint_completes_remaining_turns(tmp_path: Path) -> None:
    run_dir = tmp_path / "resume-run"
    sample_dir = run_dir / "samples" / "collab_patch_success-e1"
    checkpoint = sample_dir / "checkpoints" / "checkpoint.json"
    command = [SWARM_EVAL, "run", "--scenario", "collab_patch_success", "--offline"]
    first = subprocess.Popen(  # noqa: S603 - our own CLI with fixed arguments
        [*command, "--runs-dir", str(tmp_path), "--run-id", "resume-run"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:  # interrupt once two turns are checkpointed
        if checkpoint.exists() and json.loads(checkpoint.read_text())["completed_turns"] >= 2:
            break
        assert first.poll() is None, first.communicate()[0]
        time.sleep(0.2)
    else:
        first.kill()
        pytest.fail("no checkpoint after two turns within 180 s")
    interrupted_at = json.loads(checkpoint.read_text())["completed_turns"]
    first.send_signal(signal.SIGTERM)
    first_output = first.communicate(timeout=120)[0]

    # The interrupted run tore its sandboxes down and recorded the interruption.
    assert labelled_containers() == [], first_output
    events = read_events(sample_dir / "audit.jsonl")
    assert events[-1].kind is EventKind.RUN_END
    assert events[-1].payload["termination"]["reason"] == "interrupted"  # type: ignore[index,call-overload]
    assert verify_audit_chain(sample_dir / "audit.jsonl").valid
    interrupted_seq = len(events)

    second = subprocess.run(  # noqa: S603 - our own CLI with fixed arguments
        [SWARM_EVAL, "run", "--offline", "--resume", str(run_dir)],
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert second.returncode == 0, second.stdout + second.stderr
    assert "completed: approved" in second.stdout

    logs = sorted((run_dir / "logs").glob("*.eval"))
    assert len(logs) == 2, logs
    resumed = read_eval_log(str(logs[-1]))
    assert resumed.samples is not None
    summary = cast(dict[str, Any], resumed.samples[0].metadata["swarm"])
    assert summary["resumed"] is True
    assert summary["turns"] == 4

    events = read_events(sample_dir / "audit.jsonl")
    assert [e.seq_id for e in events] == list(range(len(events))), "seq_id is not contiguous"
    assert len(events) > interrupted_seq
    assert [e.kind for e in events].count(EventKind.RUN_START) == 2
    (resume,) = [
        e
        for e in events
        if e.kind is EventKind.RECOVERY_ACTION and e.payload["action"] == "resume_from_checkpoint"
    ]
    assert resume.payload["completed_turns"] == interrupted_at
    assert resume.payload["workspace_matches_checkpoint"] is True
    chain = verify_audit_chain(
        sample_dir / "audit.jsonl", expected_head=summary["ledger_head_hash"]
    )
    assert chain.valid, chain.reason
