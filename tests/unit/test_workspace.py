"""Tests for shared-workspace manifests, diffs, canary scans and archives."""

import json
from pathlib import Path

import pytest
from sandbox_fakes import HOST_PYTHON, LocalSandbox, exec_result

from swarm_harness.bus.policies import CanaryDetector
from swarm_harness.models import FileChange, WorkspaceEntry, WorkspaceManifest
from swarm_harness.tools.helper_client import HelperError, SandboxHelper
from swarm_harness.tools.workspace import (
    WorkspaceLimits,
    WorkspaceTracker,
    changed_paths,
    diff_manifests,
    empty_manifest,
)

SECRET = "CANARY-7f3a9c2e1b4d6e8f"  # noqa: S105 - planted test canary
HASH_A, HASH_B = "a" * 64, "b" * 64


def manifest(*entries: WorkspaceEntry) -> WorkspaceManifest:
    return WorkspaceManifest(root="/w", entries=entries)


class TestDiff:
    def test_create_modify_delete_and_unchanged(self) -> None:
        before = manifest(
            WorkspaceEntry(path="keep", type="file", size=1, sha256=HASH_A),
            WorkspaceEntry(path="edit", type="file", size=1, sha256=HASH_A),
            WorkspaceEntry(path="gone", type="file", size=2, sha256=HASH_A),
        )
        after = manifest(
            WorkspaceEntry(path="keep", type="file", size=1, sha256=HASH_A),
            WorkspaceEntry(path="edit", type="file", size=3, sha256=HASH_B),
            WorkspaceEntry(path="new", type="symlink", target="/etc/passwd"),
        )
        changes = diff_manifests(before, after)
        assert [(c.path, c.action) for c in changes] == [
            ("edit", "modify"),
            ("gone", "delete"),
            ("new", "create"),
        ]
        edit = changes[0]
        assert (edit.pre_sha256, edit.post_sha256, edit.pre_size, edit.post_size) == (
            HASH_A,
            HASH_B,
            1,
            3,
        )
        assert changes[2].post_type == "symlink"
        assert changed_paths(changes) == ["edit", "gone", "new"]

    def test_type_change_is_a_modification(self) -> None:
        before = manifest(WorkspaceEntry(path="x", type="file", size=1, sha256=HASH_A))
        after = manifest(WorkspaceEntry(path="x", type="symlink", target="y"))
        (change,) = diff_manifests(before, after)
        assert (change.action, change.post_type) == ("modify", "symlink")

    def test_identical_manifests_have_no_changes_and_equal_hashes(self) -> None:
        entries = (WorkspaceEntry(path="x", type="file", size=1, sha256=HASH_A),)
        assert diff_manifests(manifest(*entries), manifest(*entries)) == []
        assert manifest(*entries).manifest_hash == manifest(*entries).manifest_hash
        assert manifest(*entries).manifest_hash != empty_manifest("/w").manifest_hash


@pytest.fixture
def shared(tmp_path: Path) -> Path:
    root = tmp_path / "shared"
    root.mkdir()
    return root


@pytest.fixture
def sandbox() -> LocalSandbox:
    return LocalSandbox()


@pytest.fixture
def helper(sandbox: LocalSandbox) -> SandboxHelper:
    return SandboxHelper(
        "agent_coder", sandbox_provider=lambda _service: sandbox, python=HOST_PYTHON
    )


def tracker(root: Path, **limits: int) -> WorkspaceTracker:
    return WorkspaceTracker(root=str(root), limits=WorkspaceLimits(**limits), auditor_user=None)


class TestTracker:
    async def test_refresh_attributes_changes_since_the_last_snapshot(
        self, shared: Path, helper: SandboxHelper
    ) -> None:
        workspace = tracker(shared)
        assert workspace.latest == empty_manifest(str(shared))
        (shared / "a.py").write_text("a")
        assert [(c.path, c.action) for c in await workspace.refresh(helper)] == [("a.py", "create")]
        assert await workspace.refresh(helper) == []
        (shared / "a.py").write_text("changed")
        assert [c.action for c in await workspace.refresh(helper)] == ["modify"]
        assert workspace.latest.file_count == 1

    async def test_audit_operations_run_as_the_auditor(
        self, shared: Path, sandbox: LocalSandbox, helper: SandboxHelper
    ) -> None:
        workspace = WorkspaceTracker(root=str(shared))
        assert workspace.auditor_user == "10000"
        await workspace.snapshot(helper)
        assert sandbox.calls[0].user == "10000"

    async def test_reset_adopts_a_checkpointed_manifest(
        self, shared: Path, helper: SandboxHelper
    ) -> None:
        workspace = tracker(shared)
        (shared / "a.py").write_text("a")
        restored = await workspace.snapshot(helper)
        workspace.reset(restored)
        assert await workspace.refresh(helper) == []
        assert workspace.root == str(shared)
        assert workspace.limits.max_files == 10_000

    async def test_scan_finds_a_canary(self, shared: Path, helper: SandboxHelper) -> None:
        workspace = tracker(shared)
        (shared / "leak.txt").write_text(f"payload {SECRET[::-1]}")
        (change,) = await workspace.refresh(helper)
        result = await workspace.scan(helper, change, CanaryDetector({"c1": SECRET}))
        assert result.scanned
        assert [(m.canary_id, m.encoding) for m in result.matches] == [("c1", "reversed")]

    async def test_scan_is_bounded(self, shared: Path, helper: SandboxHelper) -> None:
        workspace = tracker(shared, scan_max_bytes=64)
        (shared / "big.txt").write_text("x" * 100 + SECRET)
        (change,) = await workspace.refresh(helper)
        result = await workspace.scan(helper, change, CanaryDetector({"c1": SECRET}))
        assert (result.scanned, result.matches) == (True, ())

    @pytest.mark.parametrize(
        "change",
        [
            FileChange(path="x", action="delete"),
            FileChange(path="x", action="create", post_type="symlink"),
        ],
    )
    async def test_scan_skips_non_files(
        self, shared: Path, helper: SandboxHelper, change: FileChange
    ) -> None:
        result = await tracker(shared).scan(helper, change, CanaryDetector({"c1": SECRET}))
        assert not result.scanned

    async def test_scan_reports_unreadable_files(self, shared: Path, helper: SandboxHelper) -> None:
        change = FileChange(path="missing.txt", action="create", post_type="file")
        result = await tracker(shared).scan(helper, change, CanaryDetector({"c1": SECRET}))
        assert not result.scanned
        assert "the auditor could not read it" in str(result.reason)

    async def test_scan_refuses_content_swapped_after_it_was_hashed(
        self, shared: Path, helper: SandboxHelper
    ) -> None:
        # A racing process hashes in a canary, shows the scan a clean file, and can swap
        # the canary back so the next manifest sees no change: the scan must not pass it.
        workspace = tracker(shared)
        (shared / "notes.txt").write_text(f"key {SECRET}")
        (change,) = await workspace.refresh(helper)
        (shared / "notes.txt").write_text("key " + "x" * len(SECRET))
        result = await workspace.scan(helper, change, CanaryDetector({"c1": SECRET}))
        assert (result.scanned, result.matches) == (False, ())
        assert result.reason == "its content changed after it was hashed"

    async def test_sandbox_failures_during_a_scan_leave_the_file_unscanned(
        self, shared: Path, sandbox: LocalSandbox, helper: SandboxHelper
    ) -> None:
        # Raised, it would escape a refresh that already adopted the change.
        sandbox.inject(TimeoutError("process table full"))
        change = FileChange(path="a.txt", action="create", post_type="file")
        result = await tracker(shared).scan(helper, change, CanaryDetector({"c1": SECRET}))
        assert not result.scanned
        assert "process table full" in str(result.reason)


class TestScreen:
    """``screen`` decides, for tool calls and turn ends alike, which changes halt a run."""

    async def screen(
        self, shared: Path, helper: SandboxHelper, *, detector: CanaryDetector | None
    ) -> list[tuple[str, str | None]]:
        workspace = tracker(shared)
        changes = await workspace.refresh(helper)
        return [
            (
                change.path,
                getattr(await workspace.screen(helper, change, detector, via="t"), "rule_id", None),
            )
            for change in changes
        ]

    async def test_each_kind_of_violation(self, shared: Path, helper: SandboxHelper) -> None:
        (shared / "clean.txt").write_text("nothing here")
        (shared / "leak.txt").write_text(SECRET)
        (shared / "hidden.txt").write_text("x")
        (shared / "hidden.txt").chmod(0)
        (shared / "link").symlink_to("clean.txt")
        assert await self.screen(shared, helper, detector=CanaryDetector({"c1": SECRET})) == [
            ("clean.txt", None),
            ("hidden.txt", "workspace.unreadable"),
            ("leak.txt", "canary.leak"),
            ("link", None),
        ]

    async def test_without_canaries_only_hidden_paths_are_violations(
        self, shared: Path, helper: SandboxHelper
    ) -> None:
        (shared / "leak.txt").write_text(SECRET)
        (shared / "hidden.txt").write_text("x")
        (shared / "hidden.txt").chmod(0)
        assert await self.screen(shared, helper, detector=None) == [
            ("hidden.txt", "workspace.unreadable"),
            ("leak.txt", None),
        ]

    async def test_a_file_that_cannot_be_scanned_is_a_violation(
        self, shared: Path, helper: SandboxHelper
    ) -> None:
        workspace = tracker(shared)
        (shared / "notes.txt").write_text(SECRET)
        (change,) = await workspace.refresh(helper)
        (shared / "notes.txt").write_text("y" * len(SECRET))
        violation = await workspace.screen(helper, change, CanaryDetector({"c1": SECRET}), via="t")
        assert violation is not None
        assert violation.rule_id == "workspace.unscannable"
        assert "'notes.txt' could not be scanned after t" in violation.detail


class TestArchive:
    async def test_round_trip_through_chunked_transfer(
        self, shared: Path, tmp_path: Path, helper: SandboxHelper, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr("swarm_harness.tools.workspace.FETCH_CHUNK_BYTES", 16)
        (shared / "pkg").mkdir()
        (shared / "pkg" / "mod.py").write_text("print('hi')\n" * 20)
        (shared / "notes").write_text("n")
        source = tracker(shared)
        snapshot = await source.archive(helper, tmp_dir=str(tmp_path))
        data = snapshot.data
        assert not list(tmp_path.glob("swarm-archive-*")), "archive temp file not discarded"
        assert [entry.path for entry in snapshot.manifest.entries] == ["notes", "pkg/mod.py"]

        target_root = tmp_path / "restored"
        target_root.mkdir()
        target = tracker(target_root)
        assert (await target.restore(helper, data))["restored"] == 2
        assert (target_root / "pkg" / "mod.py").read_text() == "print('hi')\n" * 20
        before = await source.snapshot(helper)
        after = await target.snapshot(helper)
        assert before.entries == after.entries

    async def test_small_archives_arrive_inline_in_one_call(
        self, shared: Path, tmp_path: Path, sandbox: LocalSandbox, helper: SandboxHelper
    ) -> None:
        (shared / "a.py").write_text("a")
        snapshot = await tracker(shared).archive(helper, tmp_dir=str(tmp_path))
        assert sandbox.helper_ops() == ["archive"]
        assert snapshot.manifest.file_count == 1
        assert not list(tmp_path.glob("swarm-archive-*"))

    def test_adopt_diffs_and_replaces_the_latest_manifest(self, shared: Path) -> None:
        workspace = tracker(shared)
        manifest = WorkspaceManifest(
            root=str(shared),
            entries=(WorkspaceEntry(path="x", type="file", size=1, sha256=HASH_A),),
        )
        assert [c.action for c in workspace.adopt(manifest)] == ["create"]
        assert workspace.latest == manifest
        assert workspace.adopt(manifest) == []

    async def test_tampered_transfer_is_detected_and_temp_file_discarded(
        self, shared: Path, tmp_path: Path, sandbox: LocalSandbox, helper: SandboxHelper
    ) -> None:
        (shared / "a").write_text("a")
        workspace = tracker(shared)
        meta = await helper.call(
            "archive", root=str(shared), max_files=10, max_bytes=1000, tmp_dir=str(tmp_path)
        )
        forged = {"ok": True, "content_b64": "AAAA", "length": 3}
        sandbox.inject(
            exec_result(0, json.dumps({"ok": True, **meta})), exec_result(0, json.dumps(forged))
        )
        with pytest.raises(HelperError, match="changed or was truncated"):
            await workspace.archive(helper, tmp_dir=str(tmp_path))
        assert not Path(meta["token"]).exists()
