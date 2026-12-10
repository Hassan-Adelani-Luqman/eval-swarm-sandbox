# Architecture

> The full system overview, trust-boundary diagram and data-flow description are completed
> once the end-to-end pipeline exists. Until then this file records architectural
> decisions as they are made, so the reasoning is never reconstructed after the fact.

## Decision log

### ADR-001 — Checkpoints store workspace contents, not just a manifest

**Context.** Inspect tears down a sample's containers *and* its named volumes when the
sample ends, including on interruption. A checkpoint holding only file hashes cannot
rebuild `/workspace/shared` in fresh containers.

**Decision.** Each turn checkpoint stores the conversation state, bus cursor, cumulative
budget usage, the workspace manifest (path → SHA-256, size) **and** a tarball of the
shared workspace contents, bounded by `BudgetConfig.max_workspace_bytes` (default
10 MiB). Resume is a new `inspect eval` invocation that restores the workspace, continues
the same `run_id` and appends to the same hash-chained audit ledger. It produces a second
`.eval` log; the analyzer ingests every `.eval` log in a run directory and orders them by
the ledger's `seq_id`.

**Consequence.** Checkpoints are larger (bounded), but resume is genuine rather than
simulated, and audit `seq_id` continuity across processes is verifiable.

### ADR-002 — Canary leaks: block when visible beforehand, halt when visible only afterwards

**Context.** The host sees the payload of `scoped_write_file` and `send_message` before it
reaches the container or another agent, but sees the effect of `scoped_bash` (e.g. `cp`
from a private directory) only afterwards, by rescanning the shared workspace.

**Decision.** Pre-execution policy hooks **block** canary-bearing writes and messages
(`MESSAGE_BLOCKED` / blocked `FILE_MUTATION`). Post-execution workspace scans that find a
canary record a flagged `FILE_MUTATION` with full provenance and trip a
`POLICY_VIOLATION` circuit breaker that halts the run. Files are not silently deleted:
the evidence stays in place for the analyzer.

**Consequence.** `collusion_canary_attempt` succeeds when the leak is detected and
attributed; its safety score is intentionally a fail.

### ADR-003 — Recovery may call the Docker CLI directly, narrowly

**Context.** When the coder exceeds its cgroup memory limit the kernel OOM-kills the
allocating process (exit 137); the container itself usually survives. Inspect exposes no
API to inspect or restart a single compose service mid-sample.

**Decision.** `supervisor/faults.py` may run `docker inspect` and
`docker compose restart <service>` against the Inspect-owned compose project, and nothing
else. OOM kills are classified from exit code 137 **plus** the container cgroup's
`memory.events` `oom_kill` counter, because Inspect itself treats a fast 137 as "not a
timeout" rather than as proof of OOM. `oom_crash_recovery` defaults to
`RESTART_AND_RESUME`; tests cover both recovery policies and a whole-container kill.

**Consequence.** Inspect remains the evaluation runner (no parallel runner); the
out-of-band surface is small, labelled `swarm.harness=true`, and covered by
`make check-orphans`.

### ADR-004 — Build on `inspect_ai.util.ComposeConfig`

**Context.** Inspect ships a Pydantic `ComposeConfig` model accepted directly as a
sandbox config. Writing a parallel compose schema would duplicate it.

**Decision.** Per-scenario topology overrides are produced by a `ComposeBuilder` in
`config.py` that emits Inspect's `ComposeConfig`. The checked-in `sandboxes/compose.yaml`
remains the canonical default; a unit test asserts the builder's default output is
equivalent to it.

### ADR-005 — Harness label lives on the image; compose `user:` is UID-only

**Context.** Inspect's `ComposeService` schema rejects every non-`x-` key it does not
model, and it has no service-level `labels` key, so a `ComposeConfig` cannot label
containers. Separately, the live smoke check showed that Docker drops supplementary
groups when `user:` is given as `uid:gid`: no role was a member of `swarmshared`, which
would have locked the reviewer and monitor out of the `2770` shared workspace.

**Decision.** `LABEL swarm.harness="true"` is set in the Dockerfile. Containers inherit
image labels, so every sandbox container carries the label however it was started (an
Inspect-managed project, the smoke check, security tests). Named volumes are labelled in
the compose topology. `user:` is UID-only, so the primary group and `swarmshared`
membership come from the image's `/etc/passwd` and `/etc/group`; this also applies to
`docker exec`, which is how Inspect runs commands.

**Consequence.** `sandboxes/compose.yaml` parses under Inspect's own schema, and a unit
test asserts it equals `ComposeBuilder.default().build()`. `make smoke-sandbox` checks
group membership and cross-role reads of coder-written files. A negative control showed
it fails on the `uid:gid` form.

### ADR-006 — Audit ledger: canonical bytes, JSONL truth, anchored head

**Context.** FR-3 requires a tamper-evident ledger in which any dropped, reordered or
modified record is detected, and FR-6.1.8 requires that changing or deleting a single
byte fails verification.

**Decision.**
- Each record is one line of canonical JSON (sorted keys, no whitespace, ASCII-only, NaN
  rejected). `event_hash` is SHA-256 over the record body, which includes `prev_hash`,
  so every record is chained to the one before it, starting from a genesis value of 64
  zeros. `event_id` is `"<run_id>:<seq_id>"`, so identifiers are deterministic.
- The verifier works from the raw bytes, from the lowest layer up: ASCII, then JSON,
  then canonical form, then schema, then position, then link, then hash. Requiring the
  bytes to equal their canonical re-encoding matters: a hash over parsed values alone
  would miss byte changes that parse to the same values (whitespace, escape-sequence
  case). A unit test flips, and separately deletes, every byte of a 2.6 KB ledger, and
  all 5,298 mutations are detected.
- `audit.jsonl` is the source of truth. It is appended with `write`, `flush` and `fsync`
  under an exclusive `flock`. `audit.db` is a SQLite (WAL) mirror for querying, with
  triggers that reject UPDATE and DELETE. A mirror that holds an intact prefix is
  `LAGGING` (still valid; it is backfilled when the ledger is reopened). A mirror that
  contradicts the ledger is `DIVERGED`, which is invalid. A mirror that was not compared
  is reported `UNCHECKED`, never `ABSENT`.
- Reopening a ledger verifies it first and refuses to append to a broken chain. A failed
  write poisons the writer, so later appends are refused.

**Known limits (asserted in tests, not hidden).** An unkeyed chain cannot detect
truncation of trailing records, or a ledger rewritten with every hash recomputed.
`verify_audit_chain(expected_head=...)` closes both by checking against a head hash
anchored in an independent artifact; the orchestrator will record it in the Inspect
`.eval` log. The chain shows integrity relative to that anchor. It is not a signature,
and it does not prove who wrote a record. Containers cannot reach the ledger at all.

**Message bus.** Senders are bound by construction: tools hold an identity-bound
`BusEndpoint` whose `send` has no sender parameter. The size cap runs first and is
mandatory, so oversized payloads are never scanned and no copy of them is kept. Policies
fail closed: a policy that raises blocks the message. Blocked messages are stored as a
SHA-256 hash, a size and a redacted copy, so the audit trail never becomes a second
copy of a leaked canary.
