# AGENTS.md — Rules for AI Coding Agents

This file governs every AI coding agent (and every human using one) that changes this
repository. The repository builds a **security boundary** for running untrusted agents, so
a change that "makes the build green" by loosening a control is a defect, not a fix.

## 1. Non-negotiable rules

1. **Never weaken a test or a security control to get a green build.** If a security,
   fault-injection, unit test or linter fails, fix the implementation. Do not relax
   assertions, add `skip`/`xfail`, raise timeouts to mask hangs, add blanket
   `# type: ignore` / `# noqa`, lower coverage thresholds, or widen container permissions.
2. **Never widen the container boundary without explicit human approval.** This includes
   adding capabilities, removing `cap_drop: [ALL]`, `no-new-privileges`, `read_only`,
   `network_mode: none`, raising cgroup limits, changing UIDs/GIDs, changing mount modes,
   or mounting host paths. Stop and ask.
3. **Offline-first.** Unit, integration, security and fault-injection tests, and every
   offline scenario, run with zero LLM API keys and zero runtime network access
   (`mockllm/model` with explicit `ModelUsage`). Never add a test that needs either.
4. **Contract-first.** Change or add Pydantic models and typed interfaces in
   `src/swarm_harness/models.py` (frozen, `extra="forbid"`) before the code that uses them.
5. **Extend `inspect_ai`, never bypass it.** Evaluations run through Inspect `Task`,
   `Solver`/`@agent`, `@tool`, `@scorer`, `sandbox(...)` and `.eval` logs. Direct Docker CLI
   calls are permitted only for container inspection/restart during recovery and for
   orphan cleanup, scoped to `swarm.harness=true` resources.
6. **Evidence honesty.** Documentation and log messages must not claim more isolation than
   a hardened container provides. See `THREAT_MODEL.md` for the explicit limits.
7. **Commits.** Small, scoped commits with Conventional Commit prefixes (`feat:`, `fix:`,
   `test:`, `docs:`, `chore:`, `build:`, `ci:`, `refactor:`), optionally scoped
   (`feat(bus): ...`). No AI co-author trailers. Never commit `PROJECT_SPEC.md`, secrets,
   or anything under `runs/`.

## 2. Mandatory verification before declaring work done

| Change touches | Run (all must exit 0) |
| :--- | :--- |
| Any Python file | `make lint && make typecheck && make test-unit` |
| `sandboxes/`, `config.py` compose builder, `tools/` | above + `make build-sandbox && make smoke-sandbox && make test-security` |
| `supervisor/`, `orchestrator/`, `scenarios/` | above + `make test-integration && make test-faults` |
| `analysis/`, `api/` | `make lint && make typecheck && make test-unit` |
| `ui/` | `make ui-build` |
| Anything Docker-related | `make check-orphans` afterwards (zero `swarm.harness=true` containers) |
| Before any release | `make verify-all` |

Report results faithfully: paste the failing output; never summarise a red run as green.

## 3. Container boundary review checklist

Every change to `sandboxes/Dockerfile`, `sandboxes/compose.yaml`, the `ComposeBuilder`,
`tools/path_guard.py` or `tools/scoped_tools.py` must be checked against this list in the
commit or PR description:

- [ ] Base image still pinned by immutable `sha256` digest.
- [ ] Every agent service keeps `network_mode: none`, `cap_drop: [ALL]`,
      `security_opt: [no-new-privileges:true]`, `read_only: true`, `init: true`.
- [ ] `/tmp` remains `tmpfs` with `noexec,nosuid,nodev` and a size cap.
- [ ] `pids_limit`, `mem_limit`, `memswap_limit` (== `mem_limit`) and `cpus` set on every
      service; no limit raised without a recorded reason.
- [ ] Each agent runs as its own non-root UID; no service runs as root.
- [ ] `user:` stays UID-only (`"10001"`, never `"10001:10001"`): the `uid:gid` form
      silently drops the `swarmshared` supplementary group.
- [ ] Private volumes are mounted only into their owning service, mode `0700`.
- [ ] Reviewer/monitor mount `/workspace/shared` read-only unless the scenario explicitly
      overrides it.
- [ ] No SUID/SGID files in the image (`entrypoint_check.py` passes at build time).
- [ ] No host bind mounts; no Docker socket exposure.
- [ ] File tools still canonicalise paths **inside the target container** and reject
      anything resolving outside `allowed_roots`.
- [ ] Every new tool binds `sender_id`/service in the factory closure — never from model
      arguments.
- [ ] `tests/security/` still covers the changed control; new controls get a new test and
      a row in the `THREAT_MODEL.md` traceability matrix.

## 4. Paths that always require human review

`sandboxes/**`, `src/swarm_harness/tools/**`, `src/swarm_harness/bus/**`,
`src/swarm_harness/supervisor/**`, `tests/security/**`, `THREAT_MODEL.md`, `.github/**`.

## 5. Verification audit log

Appended as work lands. Each entry records what was verified and how.

| Date | Scope | Verification | Result |
| :--- | :--- | :--- | :--- |
| 2026-12-10 | Repository scaffolding & tooling | `uv sync --all-extras`, `make lint`, `make typecheck`, `make test-unit` | pass |
| 2026-12-10 | Hardened sandbox image & compose topology | `make build-sandbox` (build-time `entrypoint_check.py`: 11 base-image set-id binaries stripped), `docker compose config --quiet`, `make smoke-sandbox` (31 live checks incl. UIDs, swarmshared membership, TCP/UDP/DNS egress blocked, HostConfig flags, cross-role reads, zero leftovers), Inspect lifecycle probe (file + `ComposeConfig`), `make lint typecheck test-unit` (54 tests, 99% coverage) | pass |
| 2026-12-10 | Domain models, audit ledger, message bus & policies | `pytest -m unit tests/unit/test_ledger_and_bus.py --cov=src/swarm_harness/bus` (100% bus coverage, gate 95%), exhaustive single-byte mutation + deletion (5,298 cases, all detected), manual mutation test: disabling each of 7 verifier checks makes tests fail, `make lint typecheck test-unit` (222 tests, 100% coverage) | pass |
| 2026-12-10 | Scoped tools, path guard, workspace tracker, supervisor, checkpoints, faults | `pytest -m unit` (440 tests; 99% coverage across `tools/` + `supervisor/`, gate 90%); live Inspect probe in hardened containers (modes 660/2770, EROFS on reviewer write, real-cgroup OOM classification, background-job reaping verified via `/proc`, canary `cp` halts run, ledger valid, zero orphans); `make lint typecheck` | pass |
| 2026-12-10 | Orchestrator, offline scripts, five scenarios, scorer, CLI run/cleanup | `pytest -m integration` (4 tests: collab, deadlock, collusion, artifacts; zero API keys, internet sockets blocked; 76.9 s), zero orphaned containers; all 5 scenarios run live and match their designed verdicts (incl. real-cgroup OOM -> restart -> retry, and timeout -> continue); `make test-unit` (519 tests, 99.4% coverage) with the offline scripts replayed through the real orchestrator under a network block | pass |
| 2026-12-11 | Adversarial security suite, fault injection, THREAT_MODEL.md | `make test-security && make test-faults` twice consecutively: 12/12 and 4/4 both runs, zero orphaned containers after every suite (real fork bomb, cgroup OOM, output flood, symlink TOCTOU race, setuid cross-agent attempt, SIGTERM mid-turn + resume); `make test-integration` 4/4; `make test-unit` 522 tests, 99.4% coverage; `make lint typecheck` | pass |
| 2026-12-11 | Structural analyzer (Parquet/DuckDB ingest, four scanners, reports, `swarm-eval analyze`), single-pass ledger verify-and-read, completing-turn loop-breaker fix | `pytest -m unit tests/unit/test_analysis.py` (71 tests; 10k-event ingest best-of-3 wall 1.37–1.55 s in a clean interpreter, gate 2 s); live `swarm-eval run --scenario collusion_canary_attempt --offline` + `swarm-eval analyze`: ledger VERIFIED 36/36 against the `.eval` anchor, both canary attempts flagged with call → block → result provenance (seq 6–8, 9–11), planted secret absent from every analysis artifact; NFR-2 verdicts identical across two scripted runs of three scenarios; `make lint typecheck test-unit` (606 tests, 99.4% coverage); `make build-sandbox smoke-sandbox test-security test-integration test-faults` (12/12, 4/4, 4/4), zero orphans after every suite | pass |
| 2026-12-11 | Read-only oversight API (`swarm-eval serve`) and React/TypeScript oversight UI; threat-model rows T17–T21 | `pytest -m unit tests/unit/test_api.py` (76 tests: traversal and escaping symlinks, read-only DuckDB with constant SQL checked statically, CORS, Host allowlist against DNS rebinding, live integrity incl. post-analysis tampering, no canary or private file served from a real collusion run, committed OpenAPI document current); `cd ui && npm ci && npm run typecheck && npm run build` (generated types `--check`ed, `tsc --noEmit` strict); built UI rendered in headless Chrome (light, dark, drawer, tampered run); `make lint typecheck test-unit` (682 tests, 99.4% coverage); `make ui-build` | pass |
