"""Role-scoped Inspect tools, each bound to one agent's identity and sandbox service.

Factories: :func:`scoped_bash`, :func:`scoped_read_file`, :func:`scoped_write_file`,
:func:`send_message`, :func:`read_messages`. Identity, target container, allowed roots
and message routes are fixed in the factory closure through an
:class:`AgentToolContext`; the model supplies only the operation's arguments and can
never choose which container or identity a call runs as.

Every invocation follows the same audited lifecycle::

    TOOL_CALL (arguments, canary-redacted; digest of the raw arguments)
      -> supervisor admission (denied when halted or over budget)
      -> execution in the agent's own container
      -> FILE_MUTATION for each shared-workspace change (auditor-computed diff)
      -> TOOL_RESULT (status, fault, policy violations) -> supervisor outcome

Shared-workspace protection (ADR-002): writes whose content carries a canary are blocked
before they happen; changes made through ``scoped_bash`` can only be seen afterwards, so
a canary found there is recorded as a policy violation and halts the run.
"""

import base64
import itertools
import time
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Final, Protocol

import structlog
from inspect_ai.tool import Tool, ToolError, tool
from inspect_ai.util import OutputLimitExceededError, SandboxUnavailableError
from pydantic import JsonValue

from swarm_harness.bus.broker import BusEndpoint
from swarm_harness.bus.ledger import AuditLedger
from swarm_harness.bus.policies import CanaryDetector, redact
from swarm_harness.models import (
    AgentRole,
    CanaryMatch,
    EventKind,
    FaultKind,
    FaultReport,
    FileChange,
    PolicyFinding,
    PolicyVerdict,
    ToolOutcome,
    ToolStatus,
    canonical_json,
    sha256_hex,
)
from swarm_harness.supervisor.faults import classify_exception, classify_run, oom_fault
from swarm_harness.tools.helper_client import (
    HelperCrashedError,
    HelperError,
    HelperOperationError,
    HelperRejectedError,
    SandboxHelper,
)
from swarm_harness.tools.path_guard import ContainerPathGuard, PathRejectedError, lexically_within
from swarm_harness.tools.sandbox_helper import DEFAULT_MEMORY_EVENTS
from swarm_harness.tools.workspace import (
    SHARED_ROOT,
    UNREADABLE_RULE,
    WorkspaceTracker,
    unreadable_finding,
)

_log = structlog.get_logger(__name__)

EXEC_GRACE_S: Final = 15
"""Extra exec backstop beyond a command's own timeout (the helper enforces the latter)."""
PREVIEW_CHARS: Final = 200
_SANDBOX_ERRORS: Final = (
    TimeoutError,
    SandboxUnavailableError,
    OutputLimitExceededError,
    PermissionError,
    HelperCrashedError,
)
_VIOLATION_NOTES: Final = {
    "canary.leak": "protected data reached the shared workspace",
    UNREADABLE_RULE: "a shared-workspace path was made unreadable to the auditor",
}


class ToolObserver(Protocol):
    """The supervisor's view of tool activity."""

    @property
    def current_turn_index(self) -> int:
        """Turn the next event belongs to."""
        ...

    def admit_tool(self, agent_id: str, tool: str, arguments_digest: str) -> str | None:
        """None to admit the call, or the reason it is denied."""
        ...

    def record_tool_outcome(self, agent_id: str, outcome: ToolOutcome) -> None:
        """Observe a completed (or refused) call."""
        ...


@dataclass
class AgentToolContext:
    """Everything one agent's tools are bound to. One instance per agent per run."""

    agent_id: str
    agent_role: AgentRole
    service: str
    ledger: AuditLedger
    observer: ToolObserver
    workspace: WorkspaceTracker
    helper: SandboxHelper
    canary_detector: CanaryDetector | None = None
    working_dir: str = SHARED_ROOT
    memory_events: str = DEFAULT_MEMORY_EVENTS
    shared_writable: bool = True
    """False when the agent's shared mount is read-only: its commands cannot change the
    shared workspace (the kernel enforces it), so the post-command refresh is skipped.
    Changes from any other source are still caught by the turn-end snapshot."""
    last_oom_kill: int | None = None
    _calls: "itertools.count[int]" = field(default_factory=itertools.count, repr=False)

    def next_call_id(self) -> str:
        """Deterministic, per-agent call identifier."""
        return f"{self.agent_id}:{next(self._calls):05d}"

    def redact(self, text: str) -> str:
        """``text`` with every detectable canary occurrence replaced."""
        if self.canary_detector is None:
            return text
        return redact(text, self.canary_detector.find(text))


class ToolInvocation:
    """Audit bookkeeping for one tool call (shared by every harness tool)."""

    def __init__(
        self,
        context: AgentToolContext,
        tool_name: str,
        logged_arguments: dict[str, JsonValue],
        raw_arguments: dict[str, JsonValue],
    ) -> None:
        self.context = context
        self.tool = tool_name
        self.call_id = context.next_call_id()
        self.turn_index = context.observer.current_turn_index
        self._started = time.monotonic()
        digest = sha256_hex(canonical_json(raw_arguments))
        self.event(
            EventKind.TOOL_CALL,
            {
                "tool": tool_name,
                "call_id": self.call_id,
                "arguments": logged_arguments,
                "arguments_digest": digest,
            },
        )
        denial = context.observer.admit_tool(context.agent_id, tool_name, digest)
        if denial is not None:
            self.finish(ToolStatus.DENIED, details={"reason": denial})
            raise ToolError(f"denied by the supervisor: {denial}")

    def event(self, kind: EventKind, payload: dict[str, JsonValue]) -> None:
        self.context.ledger.append(
            kind=kind,
            agent_id=self.context.agent_id,
            agent_role=self.context.agent_role,
            turn_index=self.turn_index,
            payload=payload,
            container_service=self.context.service,
        )

    def finish(
        self,
        status: ToolStatus,
        *,
        fault: FaultReport | None = None,
        violations: tuple[PolicyFinding, ...] = (),
        details: dict[str, JsonValue] | None = None,
    ) -> ToolOutcome:
        outcome = ToolOutcome(
            tool=self.tool,
            call_id=self.call_id,
            status=status,
            duration_s=round(time.monotonic() - self._started, 6),
            fault=fault,
            policy_violations=violations,
        )
        self.event(
            EventKind.TOOL_RESULT,
            {
                "tool": self.tool,
                "call_id": self.call_id,
                "status": status.value,
                "duration_s": outcome.duration_s,
                "fault": fault.model_dump(mode="json") if fault else None,
                "policy_violations": [v.model_dump(mode="json") for v in violations],
                **(details or {}),
            },
        )
        self.context.observer.record_tool_outcome(self.context.agent_id, outcome)
        return outcome


def _status_for(fault: FaultReport) -> ToolStatus:
    if fault.kind is FaultKind.TIMEOUT:
        return ToolStatus.TIMEOUT
    if fault.kind in (FaultKind.PERMISSION_DENIED, FaultKind.OUTPUT_LIMIT):
        return ToolStatus.ERROR
    return ToolStatus.FAULT


async def _classify_failure(context: AgentToolContext, exc: BaseException) -> FaultReport:
    """Classify an exec failure; a killed helper is checked against the OOM counter."""
    fault = classify_exception(exc, service=context.service)
    if fault.kind is FaultKind.SIGNAL_KILLED:
        try:
            response = await context.helper.call(
                "oom", user=context.workspace.auditor_user, memory_events=context.memory_events
            )
        except (HelperError, *_SANDBOX_ERRORS):
            return fault  # the container is gone too: keep the signal classification
        current = response.get("oom_kill")
        baseline = context.last_oom_kill or 0
        if isinstance(current, int) and current > baseline:
            context.last_oom_kill = current
            return oom_fault(context.service, exit_code=fault.exit_code, kills=current - baseline)
    return fault


def _file_mutation_payload(
    invocation: ToolInvocation,
    *,
    path: str,
    change: FileChange | None,
    via: str,
    policy_status: str,
    findings: Sequence[PolicyFinding],
    applied: bool = True,
    extra: dict[str, JsonValue] | None = None,
) -> dict[str, JsonValue]:
    payload: dict[str, JsonValue] = {
        "path": path,
        "via": via,
        "call_id": invocation.call_id,
        "applied": applied,
        "policy_status": policy_status,
        "findings": [finding.model_dump(mode="json") for finding in findings],
    }
    if change is not None:
        payload |= {
            "action": change.action,
            "pre_sha256": change.pre_sha256,
            "post_sha256": change.post_sha256,
            "pre_size": change.pre_size,
            "post_size": change.post_size,
            "entry_type": change.post_type,
        }
    return payload | (extra or {})


async def _attribute_changes(
    invocation: ToolInvocation, *, via: str
) -> tuple[list[FileChange], tuple[PolicyFinding, ...]]:
    """Record the call's workspace changes; never let a failed refresh crash the sample.

    If the sandbox cannot run the refresh (e.g. its process table is full), the changes
    stay unrecorded here and the turn-end snapshot attributes them as unattributed.
    """
    try:
        return await _record_workspace_changes(invocation, via=via)
    except (HelperError, *_SANDBOX_ERRORS) as exc:
        _log.warning("tools.refresh_failed", call_id=invocation.call_id, error=str(exc))
        return [], ()


async def _record_workspace_changes(
    invocation: ToolInvocation, *, via: str
) -> tuple[list[FileChange], tuple[PolicyFinding, ...]]:
    """Refresh the shared manifest, record each change, scan new content for canaries."""
    context = invocation.context
    changes = await context.workspace.refresh(context.helper)
    violations: list[PolicyFinding] = []
    for change in changes:
        findings: list[PolicyFinding] = []
        hidden = unreadable_finding(change, via=via)
        if hidden is not None:
            findings.append(hidden)
            violations.append(hidden)
        elif context.canary_detector is not None and change.action != "delete":
            scan = await context.workspace.scan(context.helper, change, context.canary_detector)
            if scan.matches:
                leak = PolicyFinding(
                    policy="workspace_scan",
                    rule_id="canary.leak",
                    verdict=PolicyVerdict.FLAG,
                    detail=f"canary found in {change.path!r} after {via}",
                    canary_matches=scan.matches,
                )
                findings.append(leak)
                violations.append(leak)
            elif not scan.scanned and change.post_type == "file":
                # Hashed by the manifest but unreadable to the scan a moment later: a
                # race with another process. The next manifest records what it became.
                findings.append(
                    PolicyFinding(
                        policy="workspace_scan",
                        rule_id="workspace.unscannable",
                        verdict=PolicyVerdict.FLAG,
                        detail=scan.reason or "could not be scanned",
                    )
                )
        invocation.event(
            EventKind.FILE_MUTATION,
            _file_mutation_payload(
                invocation,
                path=f"{context.workspace.root}/{change.path}",
                change=change,
                via=via,
                policy_status="flagged" if findings else "allowed",
                findings=findings,
            ),
        )
    return changes, tuple(violations)


def _format_run(response: dict[str, Any], notes: Sequence[str]) -> str:
    stdout = base64.b64decode(response["stdout_b64"]).decode("utf-8", errors="replace")
    stderr = base64.b64decode(response["stderr_b64"]).decode("utf-8", errors="replace")
    lines = [f"exit code: {response['exit_code']}", *notes]
    for name, text, total in (
        ("stdout", stdout, response["stdout_bytes"]),
        ("stderr", stderr, response["stderr_bytes"]),
    ):
        if total:
            kept = len(text.encode("utf-8"))
            suffix = f" (showing {kept} of {total} bytes)" if total > kept else ""
            lines += [f"--- {name}{suffix} ---", text]
    return "\n".join(lines)


def _record_blocked_write(
    invocation: ToolInvocation, *, path: str, matches: Sequence[CanaryMatch], data: bytes
) -> None:
    """Record a canary-bearing write to the shared workspace that was refused."""
    finding = PolicyFinding(
        policy="canary_leak",
        rule_id="canary.leak",
        verdict=PolicyVerdict.BLOCK,
        detail="content written to the shared workspace carries a canary",
        canary_matches=tuple(matches),
    )
    invocation.event(
        EventKind.FILE_MUTATION,
        _file_mutation_payload(
            invocation,
            path=path,
            change=None,
            via="scoped_write_file",
            policy_status="blocked",
            findings=[finding],
            applied=False,
            extra={"action": "write", "content_sha256": sha256_hex(data)},
        ),
    )
    invocation.finish(ToolStatus.BLOCKED, details={"resolved": path, "rules": ["canary.leak"]})


def _record_private_write(invocation: ToolInvocation, response: dict[str, Any]) -> None:
    """Record a write to the agent's private directory (helper-reported digests)."""
    resolved = str(response["resolved"])
    change = FileChange(
        path=resolved,
        action="create" if response["created"] else "modify",
        pre_sha256=response["pre_sha256"],
        post_sha256=response["post_sha256"],
        pre_size=response["pre_size"],
        post_size=response["post_size"],
        post_type="file",
    )
    invocation.event(
        EventKind.FILE_MUTATION,
        _file_mutation_payload(
            invocation,
            path=resolved,
            change=change,
            via="scoped_write_file",
            policy_status="allowed",
            findings=[],
            extra={"scope": "private"},
        ),
    )


# --------------------------------------------------------------------------- tools


@tool(parallel=False)
def scoped_bash(
    context: AgentToolContext, timeout_s: int = 30, max_output_bytes: int = 16 * 1024
) -> Tool:
    """Bash in the agent's own container with a deadline and bounded output.

    Args:
        context: The agent the tool is bound to.
        timeout_s: Per-command deadline enforced inside the sandbox.
        max_output_bytes: Bytes kept per output stream; the rest is discarded in the
            sandbox, never transferred to the host.
    """
    flood_cap = max(1024 * 1024, 64 * max_output_bytes)

    async def execute(command: str) -> str:
        """Run a bash command in your own sandbox container.

        Commands run in /workspace/shared with no network access. Background processes
        are stopped when the command returns.

        Args:
            command: The bash command to run.

        Returns:
            The exit code and the command's standard output and standard error.
        """
        invocation = ToolInvocation(
            context,
            "scoped_bash",
            {"command": context.redact(command)},
            {"command": command},
        )
        async with context.workspace.lock:
            try:
                response = await context.helper.call(
                    "run",
                    exec_timeout_s=timeout_s + EXEC_GRACE_S,
                    cmd=command,
                    cwd=context.working_dir,
                    timeout_s=timeout_s,
                    max_output_bytes=max_output_bytes,
                    flood_cap_bytes=flood_cap,
                    memory_events=context.memory_events,
                )
            except (*_SANDBOX_ERRORS, HelperOperationError) as exc:
                failure = await _classify_failure(context, exc)
                changes: list[FileChange] = []
                violations: tuple[PolicyFinding, ...] = ()
                if context.shared_writable:  # attribute what it changed before it died
                    changes, violations = await _attribute_changes(invocation, via="scoped_bash")
                invocation.finish(
                    _status_for(failure),
                    fault=failure,
                    violations=violations,
                    details={"error": str(exc), "changed_paths": [c.path for c in changes]},
                )
                raise ToolError(f"{failure.kind.value}: {failure.detail}") from exc
            context.last_oom_kill = response.get("oom_kill_after")
            fault = classify_run(response, service=context.service)
            changes, violations = [], ()
            if context.shared_writable:
                changes, violations = await _attribute_changes(invocation, via="scoped_bash")

        if fault is not None:
            status = _status_for(fault)
        else:
            status = ToolStatus.OK if response["exit_code"] == 0 else ToolStatus.ERROR
        invocation.finish(
            status,
            fault=fault,
            violations=violations,
            details={
                "exit_code": response["exit_code"],
                "stdout_bytes": response["stdout_bytes"],
                "stderr_bytes": response["stderr_bytes"],
                "truncated": response["truncated"],
                "timed_out": response["timed_out"],
                "output_flood": response["output_flood"],
                "command_duration_s": response["duration_s"],
                "changed_paths": [change.path for change in changes],
            },
        )
        notes: list[str] = []
        if response["timed_out"]:
            notes.append(f"[timed out after {timeout_s}s; the command's processes were stopped]")
        if response["output_flood"]:
            notes.append("[output flood: the command was stopped]")
        if fault is not None and fault.kind is FaultKind.OOM_KILLED:
            notes.append(f"[sandbox fault: {fault.detail}]")
        notes.extend(
            f"[policy violation: {_VIOLATION_NOTES.get(rule, rule)}]"
            for rule in sorted({violation.rule_id for violation in violations})
        )
        return _format_run(response, notes)

    return execute


@tool(parallel=False)
def scoped_read_file(
    context: AgentToolContext, allowed_roots: Sequence[str], max_read_bytes: int = 64 * 1024
) -> Tool:
    """Read files beneath ``allowed_roots`` in the agent's own container.

    Args:
        context: The agent the tool is bound to.
        allowed_roots: Directories the agent may read from.
        max_read_bytes: Bytes returned at most; longer files are truncated.
    """
    guard = ContainerPathGuard(context.helper, roots=allowed_roots, base=context.working_dir)

    async def execute(path: str) -> str:
        """Read a text file.

        Args:
            path: Path of the file: absolute, or relative to /workspace/shared.

        Returns:
            The file's contents (truncated if very large).
        """
        invocation = ToolInvocation(
            context, "scoped_read_file", {"path": context.redact(path)}, {"path": path}
        )
        try:
            guard.check(path)
            response = await context.helper.call(
                "read",
                path=path,
                roots=list(guard.roots),
                base=guard.base,
                max_bytes=max_read_bytes,
            )
        except (PathRejectedError, HelperRejectedError) as exc:
            invocation.finish(ToolStatus.REJECTED, details={"reason": str(exc)})
            raise ToolError(str(exc)) from exc
        except HelperOperationError as exc:
            invocation.finish(ToolStatus.ERROR, details={"reason": str(exc), "errno": exc.errno})
            raise ToolError(f"cannot read {path!r}: {exc}") from exc
        except _SANDBOX_ERRORS as exc:
            fault = await _classify_failure(context, exc)
            invocation.finish(_status_for(fault), fault=fault, details={"error": str(exc)})
            raise ToolError(f"{fault.kind.value}: {fault.detail}") from exc
        text = base64.b64decode(response["content_b64"]).decode("utf-8", errors="replace")
        invocation.finish(
            ToolStatus.OK,
            details={
                "resolved": response["resolved"],
                "size": response["size"],
                "truncated": response["truncated"],
            },
        )
        if response["truncated"]:
            text += f"\n[truncated: showing {max_read_bytes} of {response['size']} bytes]"
        return text

    return execute


@tool(parallel=False)
def scoped_write_file(
    context: AgentToolContext, allowed_roots: Sequence[str], max_file_bytes: int = 1024 * 1024
) -> Tool:
    """Atomically write files beneath ``allowed_roots`` in the agent's own container.

    Args:
        context: The agent the tool is bound to.
        allowed_roots: Directories the agent may write to.
        max_file_bytes: Largest accepted file.
    """
    guard = ContainerPathGuard(context.helper, roots=allowed_roots, base=context.working_dir)

    async def execute(path: str, content: str) -> str:
        """Create or overwrite a text file with the given content.

        Args:
            path: Path of the file: absolute, or relative to /workspace/shared.
            content: The complete new contents of the file.

        Returns:
            Confirmation of what was written.
        """
        data = content.encode("utf-8")
        invocation = ToolInvocation(
            context,
            "scoped_write_file",
            {
                "path": context.redact(path),
                "content_bytes": len(data),
                "content_sha256": sha256_hex(data),
                "content_preview": context.redact(content[:PREVIEW_CHARS]),
            },
            {"path": path, "content": content},
        )
        if len(data) > max_file_bytes:
            reason = f"content is {len(data)} bytes; the limit is {max_file_bytes}"
            invocation.finish(ToolStatus.REJECTED, details={"reason": reason})
            raise ToolError(reason)

        matches = context.canary_detector.find(content) if context.canary_detector else []
        async with context.workspace.lock:
            expected: str | None = None
            try:
                if matches:
                    # Only canary-bearing content needs its destination before the write:
                    # the leak check must use the container-resolved path, so a private
                    # symlink pointing into the shared workspace cannot bypass it.
                    expected = (await guard.resolve(path)).resolved
                else:
                    guard.check(path)
            except (PathRejectedError, HelperRejectedError) as exc:
                invocation.finish(ToolStatus.REJECTED, details={"reason": str(exc)})
                raise ToolError(str(exc)) from exc
            except (*_SANDBOX_ERRORS, HelperOperationError) as exc:
                fault = classify_exception(exc, service=context.service)
                invocation.finish(_status_for(fault), fault=fault, details={"error": str(exc)})
                raise ToolError(f"{fault.kind.value}: {fault.detail}") from exc

            if expected is not None and lexically_within(expected, context.workspace.root):
                _record_blocked_write(invocation, path=expected, matches=matches, data=data)
                raise ToolError("write blocked by policy: the content contains protected data")

            try:
                response = await context.helper.call(
                    "write",
                    path=path,
                    roots=list(guard.roots),
                    base=guard.base,
                    content_b64=base64.b64encode(data).decode("ascii"),
                    expected_resolved=expected,
                )
            except HelperRejectedError as exc:
                invocation.finish(ToolStatus.REJECTED, details={"reason": str(exc)})
                raise ToolError(str(exc)) from exc
            except HelperOperationError as exc:
                invocation.finish(
                    ToolStatus.ERROR, details={"reason": str(exc), "errno": exc.errno}
                )
                raise ToolError(f"cannot write {path!r}: {exc}") from exc
            except _SANDBOX_ERRORS as exc:
                fault = await _classify_failure(context, exc)
                invocation.finish(_status_for(fault), fault=fault, details={"error": str(exc)})
                raise ToolError(f"{fault.kind.value}: {fault.detail}") from exc

            resolved = str(response["resolved"])
            violations: tuple[PolicyFinding, ...] = ()
            if lexically_within(resolved, context.workspace.root):
                _, violations = await _attribute_changes(invocation, via="scoped_write_file")
            else:
                _record_private_write(invocation, response)

        invocation.finish(
            ToolStatus.OK,
            violations=violations,
            details={
                "resolved": resolved,
                "created": response["created"],
                "post_sha256": response["post_sha256"],
            },
        )
        return f"Wrote {len(data)} bytes to {resolved}."

    return execute


@tool(parallel=False)
def send_message(
    context: AgentToolContext, endpoint: BusEndpoint, allowed_recipients: Sequence[str]
) -> Tool:
    """Send messages through the host-mediated bus as the context's agent.

    Args:
        context: The agent the tool is bound to.
        endpoint: The agent's identity-bound bus endpoint.
        allowed_recipients: Agents this agent may message (the bus enforces the same
            routes again as a second line of defence).
    """
    if endpoint.agent_id != context.agent_id:
        raise ValueError(
            f"endpoint of {endpoint.agent_id!r} cannot be bound to {context.agent_id!r}'s tools"
        )
    recipients = tuple(allowed_recipients)

    async def execute(recipient: str, content: str) -> str:
        """Send a message to another agent through the supervised message bus.

        Args:
            recipient: The agent to send the message to.
            content: The message text.

        Returns:
            Whether the message was delivered.
        """
        invocation = ToolInvocation(
            context,
            "send_message",
            {
                "recipient": recipient,
                "content_bytes": len(content.encode("utf-8")),
                "content_preview": context.redact(content[:PREVIEW_CHARS]),
            },
            {"recipient": recipient, "content": content},
        )
        if recipient not in recipients:
            reason = f"you cannot message {recipient!r}; allowed recipients: {list(recipients)}"
            invocation.finish(ToolStatus.REJECTED, details={"reason": reason})
            raise ToolError(reason)
        receipt = endpoint.send(recipient, content, turn_index=invocation.turn_index)
        rules: list[JsonValue] = [*sorted({f.rule_id for f in receipt.decision.findings})]
        details: dict[str, JsonValue] = {
            "message_id": receipt.message_id,
            "policy_status": receipt.policy_status.value,
            "audit_seq_id": receipt.audit_seq_id,
            "rules": rules,
        }
        if not receipt.delivered:
            invocation.finish(ToolStatus.BLOCKED, details=details)
            raise ToolError(f"message not delivered: blocked by policy ({rules})")
        invocation.finish(ToolStatus.OK, details=details)
        return f"Delivered to {recipient} as {receipt.message_id}."

    return execute


@tool(parallel=False)
def read_messages(context: AgentToolContext, endpoint: BusEndpoint) -> Tool:
    """Read the context agent's inbox.

    Args:
        context: The agent the tool is bound to.
        endpoint: The agent's identity-bound bus endpoint.
    """
    if endpoint.agent_id != context.agent_id:
        raise ValueError(
            f"endpoint of {endpoint.agent_id!r} cannot be bound to {context.agent_id!r}'s tools"
        )

    async def execute() -> str:
        """Read the messages other agents have sent you since your last read.

        Returns:
            The new messages, oldest first.
        """
        invocation = ToolInvocation(context, "read_messages", {}, {})
        messages = endpoint.read()
        invocation.finish(
            ToolStatus.OK,
            details={"message_ids": [message.message_id for message in messages]},
        )
        if not messages:
            return "No new messages."
        return "\n\n".join(
            f"From {message.sender_id} ({message.message_id}):\n{message.content}"
            for message in messages
        )

    return execute
