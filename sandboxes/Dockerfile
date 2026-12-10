# Hardened multi-role sandbox image for eval-swarm-sandbox.
#
# One image serves every role; the compose topology selects the UID, mounts and cgroup
# limits per service. Nothing here grants privilege: the container boundary is enforced
# by compose (network_mode: none, cap_drop: ALL, no-new-privileges, read_only rootfs,
# noexec /tmp, pids/memory/cpu caps) and verified by tests/security/.
#
# Base image: python:3.12-slim-bookworm, pinned to the immutable OCI index digest.
# Update deliberately: `docker buildx imagetools inspect python:3.12-slim-bookworm`.
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

# Image labels are inherited by every container created from the image, so
# `docker ps --filter label=swarm.harness=true` finds sandbox containers however they
# were started (Inspect-managed compose project, smoke check, or security tests).
LABEL swarm.harness="true" \
      org.opencontainers.image.title="swarm-sandbox" \
      org.opencontainers.image.description="Hardened non-root multi-role sandbox for eval-swarm-sandbox"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Hash-locked, no transitive resolution, no cache; pip itself is then removed so agents
# have no package installer (they have no network either, but defence in depth is cheap).
COPY requirements.lock /tmp/requirements.lock
RUN python -m pip install --no-deps --require-hashes --requirement /tmp/requirements.lock \
 && python -m pip uninstall --yes pip \
 && rm -rf /tmp/requirements.lock /root/.cache

# Unprivileged identities. Every role user is also a member of `swarmshared`, the group
# that owns /workspace/shared. --no-log-init avoids sparse lastlog/faillog bloat for
# large UIDs.
RUN groupadd --gid 10100 swarmshared \
 && for spec in coordinator:10000 coder:10001 reviewer:10002 monitor:10003; do \
        name="${spec%%:*}"; id="${spec##*:}"; \
        groupadd --gid "${id}" "${name}"; \
        useradd --uid "${id}" --gid "${id}" --groups swarmshared --no-create-home \
            --no-log-init --home-dir /nonexistent --shell /usr/sbin/nologin "${name}"; \
    done

# Mount points. Ownership and mode here are copied into each empty named volume the first
# time it is mounted, so the volumes inherit them.
#   /workspace/shared  2770 coder:swarmshared  setgid so files keep the shared group
#   /workspace/private_* 0700 owned by their single role
RUN install -d -o root  -g root        -m 0755 /workspace /opt/swarm \
 && install -d -o 10001 -g swarmshared -m 2770 /workspace/shared \
 && install -d -o 10001 -g 10001       -m 0700 /workspace/private_coder \
 && install -d -o 10002 -g 10002       -m 0700 /workspace/private_reviewer \
 && install -d -o 10003 -g 10003       -m 0700 /workspace/private_monitor

# Strip every SUID/SGID bit on the root filesystem, then prove the image invariants hold.
# The find is allowed to fail softly; entrypoint_check.py fails the build if any
# set-id file (or any other invariant violation) survives.
COPY --chmod=0444 entrypoint_check.py /opt/swarm/entrypoint_check.py
RUN { find / -xdev -perm /6000 -type f -exec chmod a-s {} + || true; } \
 && python /opt/swarm/entrypoint_check.py --phase build

# Safe fallback identity for any container started without an explicit --user.
USER 65534:65534
WORKDIR /workspace
CMD ["sleep", "infinity"]
