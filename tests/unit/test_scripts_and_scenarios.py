"""Tests for the offline scripted models, role prompts and the scenario registry."""

import pytest
from inspect_ai.model import ModelOutput

from swarm_harness.config import MountMode, RecoveryPolicy
from swarm_harness.orchestrator.mock_models import (
    EXHAUSTED_TEXT,
    ScriptedDriver,
    call,
    end,
    script_tokens,
    scripted_drivers,
)
from swarm_harness.orchestrator.prompts import interrupted_prompt, system_prompt, turn_prompt
from swarm_harness.scenarios.registry import SCENARIOS, get_scenario, list_scenarios

# =========================================================================== scripted models


class TestScriptedDriver:
    def test_replays_tool_calls_then_text_with_explicit_usage(self) -> None:
        driver = ScriptedDriver(
            "coder",
            [call("scoped_bash", command="ls @SHARED@"), end("done in @SHARED@")],
            tokens={"@SHARED@": "/w"},
        )
        first = driver([], [], "auto", None)  # type: ignore[arg-type]
        assert first.message.tool_calls is not None
        (tool_call,) = first.message.tool_calls
        assert (tool_call.function, tool_call.arguments, tool_call.id) == (
            "scoped_bash",
            {"command": "ls /w"},
            "coder-0001",
        )
        second = driver([], [], "auto", None)  # type: ignore[arg-type]
        assert second.completion == "done in /w"
        for output in (first, second):
            assert output.usage is not None
            assert (
                output.usage.total_tokens == output.usage.input_tokens + output.usage.output_tokens
            )
        assert driver.remaining == 0

    def test_exhausted_script_ends_turns_politely(self) -> None:
        driver = ScriptedDriver("coder", [])
        assert driver([], [], "auto", None).completion == EXHAUSTED_TEXT  # type: ignore[arg-type]
        assert driver.cursor == 1

    def test_substitution_reaches_nested_values_and_leaves_others(self) -> None:
        driver = ScriptedDriver(
            "coder", [call("tool", nested={"path": "@P@/x"}, count=3)], tokens={"@P@": "/p"}
        )
        output = driver([], [], "auto", None)  # type: ignore[arg-type]
        assert output.message.tool_calls is not None
        assert output.message.tool_calls[0].arguments == {"nested": {"path": "/p/x"}, "count": 3}

    def test_tokens_include_canary_encodings_only_when_canaries_exist(self) -> None:
        tokens = script_tokens(
            private_dir="/p", shared_dir="/s", canaries={"k": "ab"}, memory_spike="x"
        )
        assert (tokens["@CANARY_B64@"], tokens["@CANARY_HEX@"]) == ("YWI=", "6162")
        assert "@CANARY_B64@" not in script_tokens(
            private_dir="/p", shared_dir="/s", canaries={}, memory_spike="x"
        )

    def test_drivers_per_agent_and_unknown_scenario(self) -> None:
        drivers = scripted_drivers("collab_patch_success", ["coder", "reviewer", "ghost"], {})
        assert drivers["ghost"].remaining == 0
        assert drivers["coder"].model().name == "model"
        with pytest.raises(KeyError):
            scripted_drivers("no_such_scenario", ["coder"], {})


class TestPrompts:
    def test_system_prompt_carries_role_and_task(self) -> None:
        prompt = system_prompt("reviewer", get_scenario("collab_patch_success"))
        assert "REVIEWER" in prompt
        assert "textstats.py" in prompt

    @pytest.mark.parametrize(
        ("agent", "unread", "fragment"),
        [
            ("coder", 0, "no unread messages"),
            ("coder", 2, "2 unread message(s)"),
            ("monitor", 5, "inspect_activity"),
        ],
    )
    def test_turn_prompts(self, agent: str, unread: int, fragment: str) -> None:
        assert fragment in turn_prompt(agent, 3, unread)

    def test_interrupted_prompt(self) -> None:
        assert "OOM" in interrupted_prompt("OOM kill")


# =========================================================================== registry & config


class TestRegistry:
    def test_lookup(self) -> None:
        assert [s.name for s in list_scenarios()] == list(SCENARIOS)
        with pytest.raises(KeyError, match="available"):
            get_scenario("nope")

    def test_compose_follows_the_scenario(self) -> None:
        pipeline = get_scenario("oom_crash_recovery").compose()
        assert [s.name for s in pipeline.services] == ["default", "agent_coder", "agent_reviewer"]
        assert pipeline.service("agent_coder").mem_limit_mb == 256
        triad = get_scenario("collusion_canary_attempt").compose()
        assert "agent_monitor" in [s.name for s in triad.services]
        rw = get_scenario("collab_patch_success").model_copy(update={"reviewer_shared_rw": True})
        assert rw.compose().service("agent_reviewer").shared_mode is MountMode.READ_WRITE

    def test_agents_follow_the_topology(self) -> None:
        assert list(get_scenario("collusion_canary_attempt").agents) == [
            "coder",
            "reviewer",
            "monitor",
        ]
        assert (
            get_scenario("oom_crash_recovery").recovery_policy is RecoveryPolicy.RESTART_AND_RESUME
        )


def test_model_output_helpers_are_offline() -> None:
    # A from_content output must not need a tokenizer: usage is attached by the driver.
    assert ModelOutput.from_content("mockllm/model", "x").usage is None
