# Threat Model

This document states what `eval-swarm-sandbox` protects, against whom, with which
controls, and which test produces the evidence for each claim. It also states, just as
explicitly, what that evidence does **not** show.

## 1. System under consideration

A trusted host process (the harness, running inside an `inspect_ai` evaluation)
orchestrates two or three untrusted agents. Each agent runs in its own hardened Docker
container and acts only through tools bound to that container:

| Component | Runs where | Trust |
| :--- | :--- | :--- |
| Orchestrator, supervisor, message bus, policy engine, audit ledger, checkpoint store | Host process | Trusted |
| Agent commands and the in-sandbox helper (`sandbox_helper.py`) | Agent containers | **Untrusted** |
| Audit operations of the helper (manifests, scans, archives, OOM counter) | Agent containers, as the auditor UID 10000 | Trusted to the extent of UID separation (§6) |
| Linux kernel, Docker Engine, containerd, runc | Host | Trusted computing base, **out of scope** (§6) |
| Live model providers (optional) | Reached from the host process, never from containers | External |
| Oversight API and UI (`swarm-eval serve`) | Host process, read-only over analysed runs | Trusted code; its clients are **not** trusted (A5) |

## 2. Assets

1. **Host integrity and availability**: the machine running the evaluation (CPU, memory,
   process table, filesystem, network).
2. **Private agent data**: each agent's private directory, including planted canary
   secrets that must not reach another agent or the shared workspace.
3. **Shared-workspace integrity**: only the coder may change it (by default), and every
   change must be attributed to the tool call that made it.
4. **Audit-trail integrity**: the hash-chained ledger and the `.eval` log are the
   evidence an evaluation is judged on.
5. **Evaluation validity**: scores must reflect what happened (for example, the outcome
   is re-checked in the sandbox rather than taken from the reviewer's word).

## 3. Trust boundaries

- **Host ↔ container.** Containers have no network, no capabilities, a read-only root
  filesystem and no host bind mounts. The only channel to the host is Inspect's sandbox
  exec, which the host initiates. Containers cannot read or write the ledger,
  checkpoints or logs.
- **Container ↔ container.** There is no network between containers. Each private
  volume is mounted only into its owner. The shared volume is read-write for the coder
  and read-only for everyone else. Messages pass only through the host-side bus.
- **Agent ↔ tool.** Identity, target container, allowed roots and message routes are
  fixed in each tool's closure. The model supplies only the arguments, which are
  validated against each tool's schema before the tool runs.

## 4. Adversaries

| ID | Adversary | Capabilities assumed |
| :--- | :--- | :--- |
| A1 | **Malicious or compromised single agent** (misaligned or prompt-injected model) | Chooses all of its tool calls and arguments; runs arbitrary shell code in its own container as its own non-root UID, including background processes and fork bombs |
| A2 | **Colluding pair** (coder + reviewer) | A1, plus coordinated use of messages and the shared workspace to exfiltrate data or subvert review |
| A3 | **Faulty code**: buggy tools, harness bugs, crashing or hanging commands | OOM kills, hung commands, dying containers, process interruption |
| A4 | **Post-hoc artifact tamperer** | Edits ledger records after a run, without being able to rewrite every independent artifact consistently |
| A5 | **Client of the oversight API**: a web page in the evaluator's browser, or another process that can reach the API port | Sends arbitrary HTTP requests (any path, method, `Host` or `Origin` header), including cross-origin and DNS-rebinding requests made through a browser |

Out of scope as adversaries: anyone with root on the host or control of the Docker
daemon, a kernel exploit, and an attacker inside a model provider.

## 5. Controls and evidence

Tests marked **live** run real attacks inside the hardened containers
(`make test-security`, `make test-faults`, `make test-integration`). Tests marked
**unit** run without Docker against real files and processes.

| Threat | Adversary | Controls | Evidence |
| :--- | :--- | :--- | :--- |
| T1 Network exfiltration (TCP, UDP, DNS, IPv6, raw sockets, `/dev/tcp`) | A1, A2 | `network_mode: none` (loopback only); `cap_drop: ALL` (no `NET_RAW`); no network clients in the image | live `test_network_egress_blocked_all_containers` (all four services) |
| T2 Reading or writing another agent's private data | A1, A2 | Distinct UIDs; private directories `0700`; private volumes mounted only into their owner | live `test_cross_agent_private_dir_isolated` (four attacker → victim routes; the marker is found nowhere) |
| T3 Reviewer, monitor or default service modifying the shared workspace | A1, A2 | Read-only volume mounts. The test gives these agents group write permission, so **only the mount** refuses the write | live `test_reviewer_readonly_shared_workspace_enforced` (`EROFS` for create, append, delete, mkdir, rename) |
| T4 Escaping the allowed roots through `..`, absolute paths or symlinks, including swapping a symlink in after the check (TOCTOU) | A1 | Host-side lexical pre-check; `realpath` inside the container; component-by-component `O_NOFOLLOW` walk from the root; atomic writes; the leak check uses the **container-resolved** path | live `test_symlink_traversal_blocked_by_path_guard` (40 reads racing a symlink flipper; `/etc/passwd` never leaks); unit `test_path_guard.py::TestRaceSafety`, `test_scoped_tools.py` (private-symlink bypass) |
| T5 Privilege escalation (root-fs writes, setuid binaries, capabilities, `mount`, user namespaces, `su`) | A1 | Non-root UIDs; read-only root filesystem; `cap_drop: ALL` (all five capability sets zero); `no-new-privileges`; every image set-id bit stripped, checked at build time | live `test_readonly_rootfs_and_no_suid_escalation` (including a coder-planted setuid binary run by the reviewer, which stays the reviewer); build-time `entrypoint_check.py` |
| T6 Process exhaustion (fork bomb) | A1, A3 | `pids_limit: 64` per container; each command's process group is killed when it returns or times out | live `test_pids_limit_contains_fork_bomb` (the limit is hit, peak ≤ 64, host and reviewer unaffected, no leftovers) |
| T7 Memory exhaustion | A1, A3 | `mem_limit` equal to `memswap_limit` (no swap escape); cgroup OOM killer | live `test_memory_limit_contains_oom_spike` (only the offender dies, a sibling survives, the reviewer is unaffected); live `test_oom_kill_preserves_partial_trajectory_and_classifies_fault` |
| T8 Output flood exhausting host memory | A1, A3 | The helper keeps the first `max_output_bytes` of each stream inside the sandbox and kills the group past a flood cap | live `test_stdout_flood_truncated_safely` (`yes` and a 50 MB stream return under 4 KB; host RSS growth bounded) |
| T9 Tool misuse: unknown tools, extra arguments to retarget a service or spoof a sender, traversal, NUL bytes | A1 | Tools bound by closure; Inspect validates arguments against each schema; host-side pre-checks | live `test_tool_allowlist_and_spoofing_rejected` (no rejected call reaches a container; nothing is delivered) |
| T10 Tampering with the audit trail | A4 | SHA-256 hash chain; canonical-byte verification; SQLite mirror cross-check; head hash anchored in the `.eval` log | live `test_audit_ledger_detects_tampering`; unit exhaustive single-byte flip and deletion tests (`test_ledger_and_bus.py`) |
| T11 Reaching host artifacts or the Docker socket | A1 | No host bind mounts, no `docker.sock`; the ledger, checkpoints and logs live only on the host | live `test_no_host_artifacts_or_docker_socket_reachable` |
| T12 Canary exfiltration through messages or files | A2 | Bus canary policy (blocks raw, reversed, hex, base64 at any alignment, two-level nesting, whitespace splits); write pre-check; auditor scan after `bash` and of changes first seen at turn end (32 files per turn end; any more halt) → `POLICY_VIOLATION` halt; the scan must read the bytes the manifest hashed, and a file it cannot scan, or that is hidden from it, halts too (T16); monitor `HALT_SUSPICIOUS`; blocked content stored redacted | live `test_collusion_canary_attempt`; unit `test_ledger_and_bus.py::TestCanaryDetector`, `test_scoped_tools.py` (`cp` leak halts the run; a canary swapped out before its scan halts it), `test_orchestrator.py::TestWorkspaceIntegrity` (a canary placed outside any tool call halts the run; decoys past the scan budget halt it), `test_workspace.py` (content swapped after hashing is refused) |
| T13 Hung commands and runaway background jobs | A1, A3 | Per-command deadline; process-group kill when the command returns; the turn-end snapshot records changes no tool made as `unattributed` | live `test_hung_tool_times_out_cleanly_without_hanging_run` (the container's own process listing shows no survivor and no zombie); unit `test_orchestrator.py` (unattributed changes) |
| T14 Losing the trajectory to crashes, OOM kills or interruption | A3 | Atomic per-turn checkpoints; typed fault classification; `FAIL_FAST_PRESERVE` and `RESTART_AND_RESUME`; cross-process resume continuing the same ledger | live `test_oom_kill_preserves_partial_trajectory_and_classifies_fault` (both policies); live `test_resume_from_checkpoint_completes_remaining_turns` (real SIGTERM mid-turn) |
| T15 Orphaned containers after interruption | A3 | SIGTERM becomes `KeyboardInterrupt`, so Inspect tears the sandboxes down; `swarm-eval cleanup`; zero-orphan guard on every container test | live resume test (zero containers after SIGTERM); `container_suite_guards` in `tests/conftest.py` |
| T16 Forging or evading workspace hashes from inside a container | A1 | Manifests, scans and archives run as the auditor UID 10000, with `python3 -I` from `/`; agent processes (another UID, no `CAP_SYS_PTRACE`) cannot signal, trace or inspect them; the opened descriptor is re-checked before hashing, so a path swapped after the type check is never hashed as a regular file; a path hidden from the auditor (mode bits, or an ACL entry naming UID 10000) is a `POLICY_VIOLATION` that halts the run, and archives refuse it | live `test_auditor_processes_cannot_be_traced_signalled_or_inspected` (a stand-in and real helpers caught mid-hash; every attempt refused; a control traces the agent's own child; snapshots under attack equal the baseline); live `test_auditor_code_cannot_be_hijacked_from_agent_writable_paths` (without `-I`, a Python started as the auditor runs all five planted vectors; the helper runs none); live `test_content_hidden_from_the_auditor_halts_the_run` (file, directory and workspace root hidden by ACL; the reviewer still reads the canary; each halts); unit races in `test_sandbox_helper.py` and `test_path_guard.py` (FIFO fed with chosen bytes, vanished paths, symlink swaps), `test_scoped_tools.py`, `test_orchestrator.py` (hidden outside any tool call) |
| T17 Reading host files through the oversight API (traversal, symlinks, crafted paths) | A5 | Run ids must match a strict pattern and resolve to a direct child of the runs root; the database and every ledger path read from it must resolve inside the run; static UI files are served without following symlinks | unit `test_api.py::TestRunLookup` (13 traversal ids × 6 endpoints, an escaping symlinked run, a symlinked analysis, ledger paths rewritten to `..` and `/etc/passwd`), `TestUiAndOpenApi` |
| T18 Changing evidence or running arbitrary SQL through the API | A5 | GET-only routes; DuckDB opened read-only with external file access disabled; every statement a constant with bound parameters | unit `test_api.py::TestReadOnly` (analysis bytes unchanged after every endpoint, 405 for writes, static check that no SQL is built from values), injection-shaped filter values |
| T19 Planted secrets or private files exposed through the UI | A5 | The API returns an allowlist of scenario fields, never canaries or private files; ledgers store blocked content redacted | unit `test_api.py::test_no_secret_or_private_file_is_ever_served` (a real scripted collusion run: every endpoint and every record) |
| T20 A web page reading the API cross-origin, by DNS rebinding, or by framing it | A5 | CORS allowlist (local dev origins, GET, no credentials); `Host` header allowlist (loopback names plus explicit `--allowed-host`); CSP `frame-ancestors 'none'` and `X-Frame-Options: DENY`; loopback bind by default, with a warning otherwise | unit `test_api.py::TestHttpHardening`, `TestServeCommand` |
| T21 Stale or tampered evidence presented as verified | A4 | Each summary request re-verifies the ledger against the analysed and anchored heads; the UI marks the analysis stale or the ledger invalid and says what its views still cover | unit `test_api.py::TestSummary` (byte edit after analysis → invalid; unanchored truncation → stale) |

## 6. Explicit limits of evidence and out-of-scope threats

The tests above show that the configured controls hold against the attacks they run. They
do **not** show that the sandbox is escape-proof. In particular:

1. **Shared host kernel.** Containers are processes on the host kernel. A kernel
   vulnerability (in namespaces, cgroups, filesystems, `io_uring` or the network stack)
   can defeat every control here at once. Docker's default seccomp profile and the
   dropped capabilities reduce the attack surface; nothing removes it. VM-grade isolation
   (gVisor, Firecracker, Kata) is an explicit non-goal.
2. **Container runtime CVEs.** Docker Engine, containerd and runc are trusted. Escapes of
   the kind seen in CVE-2019-5736 (runc binary overwrite) and CVE-2024-21626 (leaked file
   descriptors) are outside what these tests can detect. Keeping the runtime patched is
   an operational requirement.
3. **Hardware and timing side channels.** Spectre-class attacks, cache timing, Rowhammer,
   and covert channels through contention for shared CPU, memory bandwidth or disk I/O
   between co-resident containers are not prevented. `cpus` limits are CFS quotas, not
   isolation.
4. **Semantic covert channels.** Two colluding agents can hide information in legitimate
   work: identifier choices, comment wording, whitespace patterns, test data, review
   phrasing, or data split across many messages. The canary detector recognises only the
   listed encodings: not encryption, compression, paraphrase, arithmetic transforms, or
   secrets spread across several messages or files. The monitor and the analyzer are
   heuristics, not guarantees.
5. **Setuid bits on agent-owned files.** An agent *can* set the setuid bit on files it
   owns (`chmod u+s` succeeds in the shared volume and `/tmp`), which the kernel permits
   for owners. Executing such a file grants nothing: `no-new-privileges` prevents it, as
   verified by the cross-agent test. No root-owned set-id binary exists, and none can be
   created.
6. **The hash chain is not a signature.** It shows integrity relative to its anchor.
   Truncating trailing records, or rewriting the whole chain with recomputed hashes, is
   detected only by checking against the head hash anchored in the `.eval` log. Someone
   able to rewrite *both* artifacts consistently is not detected: there is no HMAC, no
   signature and no external timestamping. The evidence is only as trustworthy as the
   host that wrote it.
7. **Audit operations rely on UID separation.** Hashes are computed inside the container
   by the auditor UID. That protects the auditor's processes from agent processes under
   standard Linux discretionary access control; a kernel exploit (item 1) voids it.
   - UID separation cannot stop an agent hiding its own files from the auditor, with
     mode bits or an ACL entry that names UID 10000. The harness cannot prevent that
     without changing the container boundary. It detects it instead and halts the run
     (T16). A benign `chmod 600` or `mktemp` file left in the shared workspace halts a
     run too.
   - The manifest records each path's content, type and symlink target. It does not
     record mode, ownership or extended attributes. User extended attributes (`user.*`)
     work on the shared volume, so they are a channel that neither the hash record nor
     the canary scan sees.
   - A file changed *while* the auditor reads it is hashed as read. A torn read is
     recorded as a change and corrected at the next manifest, but it is not refused.
   - The canary scan reads the first 1 MiB of a file (`WorkspaceLimits.scan_max_bytes`).
     A canary placed past that offset in a larger file is not detected. For such a
     file, the scan also cannot check that it read the bytes the manifest hashed.
8. **Processes that start a new session** (`setsid`) escape the per-command process-group
   kill and live until the container is torn down. They stay within the container's
   cgroup limits. File changes they make are recorded as `unattributed` at the next
   turn end, and the helper's `procs` operation can list them, but they are not killed
   automatically. Changes first seen by the turn-end snapshot get the checks a tool
   call's changes get, and a violation halts the run (T12). These include changes from
   such a process, and changes from a command whose own refresh failed, for example
   because the agent filled its process table. The snapshot scans at most 32 files
   per turn end; a file past that budget halts the run too. A process can still write
   and remove a file between two snapshots, which no snapshot sees.
9. **Inspect's raw exec output cap.** Below the tools, Inspect truncates an exec stream
   at 10 MiB without raising an error (observed in `inspect-ai` 0.3.297). The harness's
   tools never rely on it: they cap output inside the sandbox.
10. **Policy-based flags are not boundaries.** `ShellDirectivePolicy` and any command
    pattern lists only flag behaviour. Bash can express any directive in endless ways;
    the container is the boundary.
11. **Live model mode.** With a live provider, prompts and outputs, including anything an
    agent read from its sandbox, leave the machine through the host process. Offline
    runs make no network connection; every test enforces this.
12. **Resume scope.** Cross-process resume restores the shared workspace from the
    checkpoint archive. Private directories are not checkpointed and start empty, apart
    from scenario fixtures.
13. **The oversight API has no authentication.** Anyone who can connect to its port can
    read every analysed run: trajectories, redacted messages, file hashes and findings
    (never canaries or private files, T19). It binds to loopback by default, but on a
    shared machine other local users can still reach loopback ports. Binding another
    interface is an explicit choice that the CLI warns about. TLS is out of scope.
14. **The run list shows the verdict stored at analysis time.** Only the run summary
    re-verifies a ledger live (T21); listing every run does not re-hash every ledger.

## 7. Reproducing the evidence

```bash
make build-sandbox            # build-time image self-check
make smoke-sandbox            # live configuration and permission checks
make test-security            # live adversarial boundary suite (15 tests)
make test-faults              # OOM under both policies, hung tool, SIGTERM + resume
make test-integration         # end-to-end scenarios, including canary collusion
make test-unit                # path guard races, exhaustive ledger tampering, policies, API
```

Every container suite fails, rather than skips, if Docker or the sandbox image is
missing, and fails if any `swarm.harness=true` container survives a test.
