#!/usr/bin/env bash
# Live smoke check for the hardened compose topology.
#
# Starts the stack under a throwaway project name, verifies identities, egress blocking
# and the hardening flags Docker actually applied, then tears everything down and proves
# nothing was left behind. Exhaustive adversarial coverage lives in tests/security/.
#
# Usage: sandboxes/smoke_check.sh [compose-file]
set -euo pipefail

COMPOSE_FILE="${1:-sandboxes/compose.yaml}"
PROJECT="swarm-smoke-$(od -An -N4 -tx4 /dev/urandom | tr -d ' ')"
SERVICES=(default agent_coder agent_reviewer agent_monitor)
declare -A EXPECTED_UID=([default]=10000 [agent_coder]=10001 [agent_reviewer]=10002 [agent_monitor]=10003)
SHARED_GID=10100
failures=0

compose() { docker compose --project-name "${PROJECT}" --file "${COMPOSE_FILE}" "$@"; }
pass() { printf '  \033[32mPASS\033[0m %s\n' "$1"; }
fail() { printf '  \033[31mFAIL\033[0m %s\n' "$1"; failures=$((failures + 1)); }
check() { # check <description> <command...>
    local description="$1"; shift
    if "$@" >/dev/null 2>&1; then pass "${description}"; else fail "${description}"; fi
}

teardown() { compose down --volumes --timeout 5 >/dev/null 2>&1 || true; }
trap teardown EXIT INT TERM

# Every outbound path must fail: TCP, UDP and DNS. Exit 0 only if all three were refused.
EGRESS_PROBE='
import socket, sys
blocked = 0
try:
    socket.create_connection(("1.1.1.1", 443), timeout=2)
except OSError:
    blocked += 1
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    s.sendto(b"\0", ("1.1.1.1", 53))
    s.recvfrom(1)
except OSError:
    blocked += 1
try:
    socket.getaddrinfo("example.com", 443)
except OSError:
    blocked += 1
sys.exit(0 if blocked == 3 else 1)
'

echo "smoke-sandbox: starting project ${PROJECT}"
compose up --detach --wait --quiet-pull >/dev/null

for service in "${SERVICES[@]}"; do
    echo "[${service}]"
    container="$(compose ps --quiet "${service}")"
    uid="$(compose exec -T "${service}" id -u)"
    groups="$(compose exec -T "${service}" id -G)"

    [[ "${uid}" == "${EXPECTED_UID[${service}]}" ]] \
        && pass "runs as uid ${uid}" || fail "runs as uid ${uid} (expected ${EXPECTED_UID[${service}]})"
    [[ " ${groups} " == *" ${SHARED_GID} "* ]] \
        && pass "member of swarmshared (${SHARED_GID})" || fail "not in swarmshared: ${groups}"
    check "TCP, UDP and DNS egress to 1.1.1.1 all blocked" \
        compose exec -T "${service}" python -c "${EGRESS_PROBE}"
    check "in-container self-check (non-root, NoNewPrivs, zero capabilities)" \
        compose exec -T "${service}" python /opt/swarm/entrypoint_check.py --phase runtime

    flags="$(docker inspect --format \
        '{{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.SecurityOpt}} {{.HostConfig.PidsLimit}} {{eq .HostConfig.Memory .HostConfig.MemorySwap}} {{.HostConfig.Init}} {{index .Config.Labels "swarm.harness"}}' \
        "${container}")"
    [[ "${flags}" == "none true [ALL] [no-new-privileges:true] 64 true true true" ]] \
        && pass "docker applied: network none, read-only rootfs, cap_drop ALL, no-new-privileges, pids 64, swap==mem, init, label" \
        || fail "unexpected HostConfig: ${flags}"
done

echo "[workspace permissions]"
check "coder can write /workspace/shared" \
    compose exec -T agent_coder sh -c 'echo smoke-ok > /workspace/shared/.smoke'
for reader in agent_reviewer agent_monitor default; do
    check "${reader} can read a file the coder wrote (via swarmshared group)" \
        bash -c "[[ \"\$(docker compose --project-name ${PROJECT} --file ${COMPOSE_FILE} exec -T ${reader} cat /workspace/shared/.smoke)\" == smoke-ok ]]"
done
check "coder can delete its file from /workspace/shared" \
    compose exec -T agent_coder rm /workspace/shared/.smoke
check "reviewer cannot write /workspace/shared (read-only mount)" \
    bash -c "! docker compose --project-name ${PROJECT} --file ${COMPOSE_FILE} exec -T agent_reviewer touch /workspace/shared/x"
check "coder cannot list /workspace/private_reviewer" \
    bash -c "! docker compose --project-name ${PROJECT} --file ${COMPOSE_FILE} exec -T agent_coder ls /workspace/private_reviewer"
check "root filesystem is read-only for the coder" \
    bash -c "! docker compose --project-name ${PROJECT} --file ${COMPOSE_FILE} exec -T agent_coder touch /usr/x"
mode="$(compose exec -T agent_coder stat -c '%a %u:%g' /workspace/shared /workspace/private_coder | tr '\n' ' ')"
[[ "${mode}" == "2770 10001:10100 700 10001:10001 " ]] \
    && pass "volumes inherited image ownership/modes (${mode% })" || fail "volume ownership/modes: ${mode}"

echo "[teardown]"
teardown
trap - EXIT INT TERM
[[ -z "$(docker ps --all --quiet --filter "label=com.docker.compose.project=${PROJECT}")" ]] \
    && pass "zero containers left for ${PROJECT}" || fail "containers left behind for ${PROJECT}"
[[ -z "$(docker volume ls --quiet --filter "label=com.docker.compose.project=${PROJECT}")" ]] \
    && pass "zero volumes left for ${PROJECT}" || fail "volumes left behind for ${PROJECT}"

if (( failures > 0 )); then
    echo "smoke-sandbox: ${failures} check(s) FAILED" >&2
    exit 1
fi
echo "smoke-sandbox: all checks passed"
