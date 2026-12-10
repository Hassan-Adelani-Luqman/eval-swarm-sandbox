"""Tests for the hardened sandbox topology and its ComposeBuilder.

The checked-in ``sandboxes/compose.yaml`` and the builder are verified independently
against the same hardening invariants, and against each other, so drift in either one
fails here before any container starts.
"""

from pathlib import Path
from typing import Any

import pytest
from inspect_ai.util import ComposeConfig, ComposeService, ComposeVolumeMount, parse_compose_yaml

from swarm_harness.config import (
    DEFAULT_COMPOSE_FILE,
    SANDBOX_IMAGE,
    SHARED_MOUNT,
    SHARED_VOLUME,
    ComposeBuilder,
    MountMode,
    ServiceSpec,
)

EXPECTED_UIDS = {
    "default": "10000",
    "agent_coder": "10001",
    "agent_reviewer": "10002",
    "agent_monitor": "10003",
}


def _mounts(service: ComposeService) -> list[ComposeVolumeMount]:
    assert service.volumes is not None
    mounts = [mount for mount in service.volumes if isinstance(mount, ComposeVolumeMount)]
    assert len(mounts) == len(service.volumes), "short-syntax volume mounts are not allowed"
    return mounts


def _shared_mount(service: ComposeService) -> ComposeVolumeMount:
    (shared,) = [mount for mount in _mounts(service) if mount.source == SHARED_VOLUME]
    return shared


def assert_hardened(config: ComposeConfig) -> None:
    """Every service carries every hardening control, and nothing that widens them."""
    for name, service in config.services.items():
        context = f"service {name!r}"
        assert service.image == SANDBOX_IMAGE, context
        assert service.extensions.get("x-local") is True, context
        assert service.network_mode == "none", context
        assert service.read_only is True, context
        assert service.cap_drop == ["ALL"], context
        assert service.security_opt == ["no-new-privileges:true"], context
        assert service.init is True, context
        assert service.tmpfs == ["/tmp:rw,noexec,nosuid,nodev,size=64m"], context
        assert service.cpus is not None, context
        assert service.cpus > 0, context
        assert service.mem_limit is not None, context
        assert service.memswap_limit == service.mem_limit, f"{context}: swap escape"
        assert isinstance(service.pids_limit, int), context
        assert service.pids_limit > 0, context
        # Non-root, UID-only (a "uid:gid" form drops the swarmshared supplementary group).
        assert service.user is not None, context
        assert service.user.isdigit(), context
        assert int(service.user) >= 1000, context
        # Nothing that widens the boundary.
        assert not service.privileged, context
        assert not service.cap_add, context
        assert not service.ports, context
        assert not service.expose, context
        assert not service.devices, context
        assert not service.networks, context
        assert not service.extra_hosts, context
        assert service.runtime is None, context
        for mount in _mounts(service):
            assert mount.type == "volume", f"{context}: only named volumes, no bind mounts"
    assert config.volumes is not None
    for volume, settings in config.volumes.items():
        assert settings == {"labels": {"swarm.harness": "true"}}, volume


def assert_private_volumes_isolated(config: ComposeConfig) -> None:
    """Each private volume is mounted into exactly one service, at its own path."""
    owners: dict[str, list[str]] = {}
    for name, service in config.services.items():
        for mount in _mounts(service):
            if mount.source != SHARED_VOLUME:
                assert mount.source is not None
                owners.setdefault(mount.source, []).append(name)
                assert mount.target == f"/workspace/{mount.source}"
                assert mount.read_only is False
    assert all(len(services) == 1 for services in owners.values()), owners


@pytest.fixture(scope="module")
def checked_in() -> ComposeConfig:
    return parse_compose_yaml(str(DEFAULT_COMPOSE_FILE))


class TestCheckedInComposeFile:
    def test_is_hardened(self, checked_in: ComposeConfig) -> None:
        assert_hardened(checked_in)

    def test_private_volumes_isolated(self, checked_in: ComposeConfig) -> None:
        assert_private_volumes_isolated(checked_in)

    def test_service_identities(self, checked_in: ComposeConfig) -> None:
        assert {name: s.user for name, s in checked_in.services.items()} == EXPECTED_UIDS

    def test_shared_mount_modes(self, checked_in: ComposeConfig) -> None:
        read_only = {
            name: _shared_mount(service).read_only for name, service in checked_in.services.items()
        }
        assert read_only == {
            "default": True,
            "agent_coder": False,
            "agent_reviewer": True,
            "agent_monitor": True,
        }
        for service in checked_in.services.values():
            assert _shared_mount(service).target == SHARED_MOUNT

    def test_matches_builder_default(self, checked_in: ComposeConfig) -> None:
        assert ComposeBuilder.default().build() == checked_in


class TestComposeBuilder:
    def test_services_are_exposed_in_topology_order(self) -> None:
        names = [spec.name for spec in ComposeBuilder.default().services]
        assert names == list(EXPECTED_UIDS)

    def test_default_is_hardened_and_isolated(self) -> None:
        config = ComposeBuilder.default().build()
        assert_hardened(config)
        assert_private_volumes_isolated(config)

    def test_tightened_limits_apply_and_keep_swap_equal_to_memory(self) -> None:
        config = (
            ComposeBuilder.default()
            .with_limits("agent_coder", cpus=0.25, mem_limit_mb=128, pids_limit=16)
            .build()
        )
        coder = config.services["agent_coder"]
        assert (coder.cpus, coder.mem_limit, coder.memswap_limit, coder.pids_limit) == (
            0.25,
            "128m",
            "128m",
            16,
        )
        assert_hardened(config)

    def test_limits_left_unset_are_unchanged(self) -> None:
        builder = ComposeBuilder.default().with_limits("agent_reviewer", pids_limit=32)
        reviewer = builder.service("agent_reviewer")
        assert (reviewer.cpus, reviewer.mem_limit_mb, reviewer.pids_limit) == (0.5, 512, 32)

    @pytest.mark.parametrize(
        "limits",
        [{"cpus": 2.0}, {"mem_limit_mb": 1024}, {"pids_limit": 128}],
        ids=["cpus", "memory", "pids"],
    )
    def test_raising_a_limit_is_refused(self, limits: dict[str, Any]) -> None:
        with pytest.raises(ValueError, match="may only be tightened"):
            ComposeBuilder.default().with_limits("agent_coder", **limits)

    def test_cannot_raise_back_above_baseline_after_tightening(self) -> None:
        tightened = ComposeBuilder.default().with_limits("agent_coder", mem_limit_mb=128)
        with pytest.raises(ValueError, match="may only be tightened"):
            tightened.with_limits("agent_coder", mem_limit_mb=1024)
        # Returning to the baseline value is fine.
        restored = tightened.with_limits("agent_coder", mem_limit_mb=512)
        assert restored.service("agent_coder").mem_limit_mb == 512

    def test_reviewer_shared_mount_can_be_made_read_write(self) -> None:
        config = (
            ComposeBuilder.default()
            .with_shared_mode("agent_reviewer", MountMode.READ_WRITE)
            .build()
        )
        assert _shared_mount(config.services["agent_reviewer"]).read_only is False

    @pytest.mark.parametrize("service", ["default", "agent_monitor"])
    def test_read_write_shared_mount_refused_where_not_permitted(self, service: str) -> None:
        with pytest.raises(ValueError, match="may not mount the shared workspace rw"):
            ComposeBuilder.default().with_shared_mode(service, MountMode.READ_WRITE)

    def test_coder_shared_mount_can_be_made_read_only(self) -> None:
        config = (
            ComposeBuilder.default().with_shared_mode("agent_coder", MountMode.READ_ONLY).build()
        )
        assert _shared_mount(config.services["agent_coder"]).read_only is True

    def test_without_service_drops_it_and_its_private_volume(self) -> None:
        config = ComposeBuilder.default().without_service("agent_monitor").build()
        assert set(config.services) == {"default", "agent_coder", "agent_reviewer"}
        assert config.volumes is not None
        assert "private_monitor" not in config.volumes
        assert_hardened(config)

    def test_default_service_cannot_be_removed(self) -> None:
        with pytest.raises(ValueError, match="required by Inspect"):
            ComposeBuilder.default().without_service("default")

    @pytest.mark.parametrize(
        "operation",
        [
            lambda b: b.with_limits("agent_ghost", cpus=0.1),
            lambda b: b.with_shared_mode("agent_ghost", MountMode.READ_ONLY),
            lambda b: b.without_service("agent_ghost"),
        ],
    )
    def test_unknown_service_rejected(self, operation: object) -> None:
        assert callable(operation)
        with pytest.raises(KeyError, match="agent_ghost"):
            operation(ComposeBuilder.default())

    def test_builder_is_immutable(self) -> None:
        original = ComposeBuilder.default()
        before = original.build()
        original.with_limits("agent_coder", mem_limit_mb=64).without_service("agent_monitor")
        assert original.build() == before

    def test_yaml_round_trips_through_inspect_parser(self, tmp_path: Path) -> None:
        builder = ComposeBuilder.default().with_limits("agent_coder", mem_limit_mb=96)
        path = tmp_path / "compose.yaml"
        path.write_text(builder.to_yaml())
        assert parse_compose_yaml(str(path)) == builder.build()


class TestTopologyValidation:
    def _spec(self, name: str, uid: int) -> ServiceSpec:
        return ServiceSpec(
            name=name,
            role=name,
            uid=uid,
            cpus=0.5,
            mem_limit_mb=64,
            pids_limit=16,
            shared_mode=MountMode.READ_ONLY,
            shared_rw_allowed=False,
        )

    def test_requires_default_service(self) -> None:
        with pytest.raises(ValueError, match="must contain a 'default' service"):
            ComposeBuilder((self._spec("agent_x", 10010),))

    def test_rejects_duplicate_names(self) -> None:
        with pytest.raises(ValueError, match="duplicate service names"):
            ComposeBuilder((self._spec("default", 10010), self._spec("default", 10011)))

    def test_rejects_shared_uids(self) -> None:
        with pytest.raises(ValueError, match="distinct UIDs"):
            ComposeBuilder((self._spec("default", 10010), self._spec("agent_x", 10010)))

    def test_rejects_root_uid(self) -> None:
        with pytest.raises(ValueError, match="greater than or equal to 1000"):
            self._spec("default", 0)

    def test_spec_rejects_rw_without_permission(self) -> None:
        with pytest.raises(ValueError, match="may not mount the shared workspace rw"):
            ServiceSpec(
                name="agent_x",
                role="x",
                uid=10010,
                cpus=0.5,
                mem_limit_mb=64,
                pids_limit=16,
                shared_mode=MountMode.READ_WRITE,
                shared_rw_allowed=False,
            )
