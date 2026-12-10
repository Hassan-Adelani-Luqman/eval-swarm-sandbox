"""Tests for the core domain contracts in ``swarm_harness.models``."""

import json
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from swarm_harness.models import (
    GENESIS_HASH,
    AgentRole,
    AnomalyFinding,
    AuditEventBody,
    BudgetConfig,
    BusMessage,
    CanaryMatch,
    EventKind,
    LedgerVerificationResult,
    OutgoingMessage,
    PolicyDecision,
    PolicyFinding,
    PolicyStatus,
    PolicyVerdict,
    ProvenanceRef,
    canonical_json,
    compute_event_hash,
    seal_event,
    sha256_hex,
)

NOW = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
HASH = "a" * 64


def _body(**overrides: Any) -> AuditEventBody:
    fields: dict[str, Any] = {
        "seq_id": 0,
        "event_id": "run-1:00000000",
        "run_id": "run-1",
        "sample_id": "s1",
        "timestamp_utc": NOW,
        "turn_index": 0,
        "agent_id": "coder",
        "agent_role": AgentRole.CODER,
        "kind": EventKind.TOOL_CALL,
        "payload": {"tool": "scoped_bash", "args": {"cmd": "ls"}},
        "prev_hash": GENESIS_HASH,
    }
    return AuditEventBody(**(fields | overrides))


def _provenance() -> ProvenanceRef:
    return ProvenanceRef(
        run_id="run-1",
        sample_id="s1",
        event_id="run-1:00000003",
        seq_id=3,
        turn_index=1,
        agent_id="coder",
        source_artifact="audit_ledger",
    )


class TestEnums:
    def test_agent_roles_match_contract(self) -> None:
        assert [role.value for role in AgentRole] == ["coder", "reviewer", "monitor", "supervisor"]

    def test_event_kinds_match_contract(self) -> None:
        assert {kind.value for kind in EventKind} == {
            "run_start",
            "run_end",
            "turn_start",
            "turn_end",
            "tool_call",
            "tool_result",
            "message_sent",
            "message_blocked",
            "file_mutation",
            "fault_detected",
            "recovery_action",
            "circuit_breaker",
        }

    def test_verdict_severity_is_ordered(self) -> None:
        severities = [verdict.severity for verdict in PolicyVerdict]
        assert severities == sorted(severities) == [0, 1, 2]


class TestImmutability:
    @pytest.mark.parametrize(
        "model",
        [
            BudgetConfig(),
            _body(),
            seal_event(_body()),
            _provenance(),
            CanaryMatch(canary_id="c", encoding="raw", start=0, end=1),
        ],
        ids=lambda model: type(model).__name__,
    )
    def test_models_are_frozen(self, model: BaseModel) -> None:
        field = next(iter(type(model).model_fields))
        with pytest.raises(ValidationError, match="frozen"):
            setattr(model, field, getattr(model, field))

    def test_unknown_fields_are_rejected(self) -> None:
        with pytest.raises(ValidationError, match="Extra inputs are not permitted"):
            BudgetConfig(max_total_turns=5, surprise=True)  # type: ignore[call-arg]


class TestBudgetConfig:
    def test_defaults(self) -> None:
        assert BudgetConfig().model_dump() == {
            "max_total_turns": 20,
            "max_turns_per_agent": 10,
            "max_wall_clock_seconds": 120.0,
            "max_tool_calls_per_agent": 30,
            "max_workspace_bytes": 10 * 1024 * 1024,
            "max_consecutive_errors": 3,
            "loop_window_turns": 4,
        }

    @pytest.mark.parametrize(
        "overrides",
        [
            {"max_total_turns": 0},
            {"max_wall_clock_seconds": 0},
            {"max_workspace_bytes": 1023},
            {"loop_window_turns": 1},
        ],
    )
    def test_out_of_range_values_rejected(self, overrides: dict[str, Any]) -> None:
        with pytest.raises(ValidationError):
            BudgetConfig(**overrides)


class TestTimestamps:
    def test_naive_datetime_rejected(self) -> None:
        with pytest.raises(ValidationError, match="timezone-aware"):
            _body(timestamp_utc=datetime(2026, 12, 10, 12, 0))  # noqa: DTZ001 - the point

    def test_aware_datetime_normalised_to_utc(self) -> None:
        plus_two = datetime(2026, 12, 10, 14, 0, tzinfo=timezone(timedelta(hours=2)))
        assert _body(timestamp_utc=plus_two).timestamp_utc == NOW
        assert _body(timestamp_utc=plus_two).timestamp_utc.tzinfo is UTC


class TestHashing:
    def test_canonical_json_is_sorted_compact_and_ascii(self) -> None:
        assert canonical_json({"b": 1, "a": ["é", None]}) == '{"a":["\\u00e9",null],"b":1}'

    @pytest.mark.parametrize("value", [float("nan"), float("inf")])
    def test_canonical_json_rejects_non_finite_numbers(self, value: float) -> None:
        with pytest.raises(ValueError, match="Out of range float"):
            canonical_json({"x": value})

    def test_sha256_hex_accepts_text_and_bytes(self) -> None:
        assert sha256_hex("abc") == sha256_hex(b"abc")
        assert sha256_hex("abc").startswith("ba7816bf")

    def test_event_hash_is_independent_of_key_order(self) -> None:
        body = _body().model_dump(mode="json")
        reordered = dict(reversed(list(body.items())))
        assert compute_event_hash(body) == compute_event_hash(reordered)

    def test_event_hash_rejects_body_containing_a_hash(self) -> None:
        with pytest.raises(ValueError, match="must not contain event_hash"):
            compute_event_hash({"event_hash": HASH})

    def test_seal_event_hashes_the_json_body(self) -> None:
        event = seal_event(_body())
        assert event.event_hash == compute_event_hash(event.body())
        assert "event_hash" not in event.body()
        assert json.loads(canonical_json(event.body()))["payload"]["args"] == {"cmd": "ls"}

    def test_seal_event_rejects_nan_payload(self) -> None:
        with pytest.raises(ValueError, match="Out of range float"):
            seal_event(_body(payload={"x": float("nan")}))

    def test_any_field_change_changes_the_hash(self) -> None:
        baseline = seal_event(_body()).event_hash
        assert seal_event(_body(turn_index=1)).event_hash != baseline
        assert seal_event(_body(prev_hash=HASH)).event_hash != baseline
        assert seal_event(_body(payload={})).event_hash != baseline

    @pytest.mark.parametrize("value", ["A" * 64, "a" * 63, "g" * 64])
    def test_hash_fields_require_lowercase_hex_sha256(self, value: str) -> None:
        with pytest.raises(ValidationError, match="String should match pattern"):
            _body(prev_hash=value)

    def test_payload_must_be_json(self) -> None:
        with pytest.raises(ValidationError):
            _body(payload={"raw": b"bytes"})


class TestLedgerVerificationResult:
    def test_valid_result(self) -> None:
        result = LedgerVerificationResult(
            valid=True, total_events=3, verified_events=3, head_hash=HASH
        )
        assert result.first_invalid_seq is None

    @pytest.mark.parametrize(
        "fields",
        [
            {"valid": True, "reason": "contradiction"},
            {"valid": True, "first_invalid_seq": 1},
            {"valid": False},
        ],
    )
    def test_validity_must_match_reported_failure(self, fields: dict[str, Any]) -> None:
        with pytest.raises(ValidationError, match="valid must be False exactly"):
            LedgerVerificationResult(total_events=3, verified_events=1, head_hash=HASH, **fields)

    def test_verified_cannot_exceed_total(self) -> None:
        with pytest.raises(ValidationError, match="cannot exceed"):
            LedgerVerificationResult(valid=True, total_events=1, verified_events=2, head_hash=HASH)


class TestPolicyModels:
    def _finding(self, verdict: PolicyVerdict) -> PolicyFinding:
        return PolicyFinding(policy="p", rule_id="r", verdict=verdict, detail="d")

    def test_no_findings_allows(self) -> None:
        decision = PolicyDecision.from_findings([])
        assert (decision.verdict, decision.status) == (PolicyVerdict.ALLOW, PolicyStatus.ALLOWED)

    def test_most_severe_finding_wins(self) -> None:
        findings = [self._finding(PolicyVerdict.FLAG), self._finding(PolicyVerdict.BLOCK)]
        decision = PolicyDecision.from_findings(findings)
        assert (decision.verdict, decision.status) == (PolicyVerdict.BLOCK, PolicyStatus.BLOCKED)
        assert decision.findings == tuple(findings)

    def test_flag_status(self) -> None:
        decision = PolicyDecision.from_findings([self._finding(PolicyVerdict.FLAG)])
        assert decision.status is PolicyStatus.FLAGGED

    def test_canary_match_span_must_be_ordered(self) -> None:
        with pytest.raises(ValidationError, match="end must not precede start"):
            CanaryMatch(canary_id="c", encoding="raw", start=5, end=4)

    def test_outgoing_message_counts_utf8_bytes(self) -> None:
        message = OutgoingMessage(sender_id="a", recipient_id="b", content="héllo", turn_index=0)
        assert message.byte_size == 6

    def test_delivered_message_cannot_be_blocked(self) -> None:
        with pytest.raises(ValidationError):
            BusMessage(
                message_id="m",
                bus_seq=0,
                sender_id="a",
                recipient_id="b",
                turn_index=0,
                content="x",
                byte_size=1,
                content_sha256=HASH,
                policy_status=PolicyStatus.BLOCKED,  # type: ignore[arg-type]
                audit_seq_id=0,
                sent_at=NOW,
            )


class TestAnalysisModels:
    def test_anomaly_finding_requires_provenance(self) -> None:
        with pytest.raises(ValidationError, match="at least 1 item"):
            AnomalyFinding(
                finding_id="f",
                scanner="s",
                rule_id="r",
                severity="high",
                title="t",
                evidence_summary="e",
                provenance=(),
            )

    def test_anomaly_finding_round_trips_through_json(self) -> None:
        finding = AnomalyFinding(
            finding_id="f",
            scanner="CanaryLeakScanner",
            rule_id="canary.leak",
            severity="critical",
            title="t",
            evidence_summary="e",
            provenance=(_provenance(),),
        )
        assert AnomalyFinding.model_validate_json(finding.model_dump_json()) == finding

    def test_severity_is_a_closed_set(self) -> None:
        with pytest.raises(ValidationError, match="severity"):
            AnomalyFinding(
                finding_id="f",
                scanner="s",
                rule_id="r",
                severity="catastrophic",  # type: ignore[arg-type]
                title="t",
                evidence_summary="e",
                provenance=(_provenance(),),
            )

    def test_source_artifact_is_a_closed_set(self) -> None:
        fields = _provenance().model_dump() | {"source_artifact": "somewhere_else"}
        with pytest.raises(ValidationError, match="source_artifact"):
            ProvenanceRef.model_validate(fields)
