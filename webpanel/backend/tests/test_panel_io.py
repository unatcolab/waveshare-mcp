import errno
import hashlib
import json
import os
import stat
from io import BytesIO
from pathlib import Path

import pytest

from bench_panel import audit_tail, workspace

_DBC = b'''VERSION ""

NS_ :

BS_:

BU_: ECU

BO_ 291 EngineData: 4 ECU
 SG_ RPM : 0|16@1+ (1,0) [0|10000] "rpm" Vector__XXX
'''
_AUDIT_ID = "11111111-1111-4111-8111-111111111111"


class _ShortReadUpload(BytesIO):
    def read(self, size: int = -1) -> bytes:
        return super().read(len(_DBC) if size < 0 else min(size, len(_DBC)))


@pytest.mark.parametrize(
    ("suffix", "limit", "error_status"),
    [(b"\n", len(_DBC) + 1, None), (b"BO_ invalid\n", 1024, 400), (b"\n\n", len(_DBC) + 1, 413)],
    ids=["complete-at-limit", "invalid-tail", "oversized-tail"],
)
def test_dbc_upload_validates_entire_short_read_stream(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, suffix: bytes, limit: int, error_status: int | None
) -> None:
    monkeypatch.setattr(workspace, "MAX_UPLOAD_DBC_BYTES", limit)
    payload = _DBC + suffix
    stream = _ShortReadUpload(payload)
    target = tmp_path / "bus.dbc"
    if error_status is not None:
        with pytest.raises(workspace.WorkspaceAccessError) as failure:
            workspace.save_uploaded_stream(tmp_path, target.name, stream)
        assert failure.value.status_code == error_status
        assert not list(tmp_path.iterdir())
    else:
        saved = workspace.save_uploaded_stream(tmp_path, target.name, stream)
        assert target.read_bytes() == payload
        assert saved["size_bytes"] == len(payload)
        assert saved["sha256"] == hashlib.sha256(payload).hexdigest()


def test_upload_publishes_synced_inode_if_draft_name_is_replaced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = b"validated upload"
    target = tmp_path / "image.bin"
    moved = tmp_path / ".moved-draft"
    fsync = os.fsync

    def replace_draft_after_sync(fd: int) -> None:
        fsync(fd)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return
        (draft,) = tmp_path.iterdir()
        draft.rename(moved)
        draft.write_bytes(b"not the upload")

    monkeypatch.setattr(workspace.os, "fsync", replace_draft_after_sync)
    saved = workspace.save_uploaded_stream(tmp_path, target.name, BytesIO(payload))
    assert target.read_bytes() == payload
    assert target.samefile(moved)
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert saved["sha256"] == hashlib.sha256(payload).hexdigest()
    (replacement,) = set(tmp_path.iterdir()) - {target, moved}
    assert replacement.read_bytes() == b"not the upload"


def test_upload_rolls_back_after_directory_sync_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "image.bin"
    fsync = os.fsync
    directory_syncs = 0

    def fail_first_directory_sync(fd: int) -> None:
        nonlocal directory_syncs
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            directory_syncs += 1
            if directory_syncs == 1:
                assert target.read_bytes() == b"new bytes"
                raise OSError(errno.ENOSPC, os.strerror(errno.ENOSPC))
        fsync(fd)

    monkeypatch.setattr(workspace.os, "fsync", fail_first_directory_sync)
    with pytest.raises(workspace.WorkspaceAccessError) as failure:
        workspace.save_uploaded_stream(tmp_path, target.name, BytesIO(b"new bytes"))
    assert failure.value.status_code == 507
    assert list(tmp_path.iterdir()) == []
    assert directory_syncs == 2


def test_upload_does_not_claim_or_remove_replaced_destination(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "image.bin"
    moved = tmp_path / "moved.bin"
    fsync = os.fsync

    def replace_destination(fd: int) -> None:
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            target.rename(moved)
            target.write_bytes(b"other publication")
        fsync(fd)

    monkeypatch.setattr(workspace.os, "fsync", replace_destination)
    with pytest.raises(workspace.WorkspaceAccessError, match="Published upload .* changed") as failure:
        workspace.save_uploaded_stream(tmp_path, target.name, BytesIO(b"new bytes"))
    assert failure.value.status_code == 409
    assert target.read_bytes() == b"other publication"
    assert moved.read_bytes() == b"new bytes"
    assert set(tmp_path.iterdir()) == {target, moved}


def _row(phase: str, **extras: str) -> bytes:
    return json.dumps({"audit_id": _AUDIT_ID, "phase": phase, **extras}).encode() + b"\n"


def test_audit_verifies_prefix_across_short_reads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tailer = audit_tail.ReadOnlyAuditTailer(tmp_path)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()
    ledger.write_bytes(_row("started", note="long " * 80))
    read = os.read

    def short_read(fd: int, length: int) -> bytes:
        return read(fd, min(length, 13))

    monkeypatch.setattr(audit_tail.os, "read", short_read)
    revision, started = tailer.summary()
    assert started["read_unavailable"] is False
    assert started["unresolved_ids"] == [_AUDIT_ID]

    with ledger.open("ab") as writer:
        writer.write(_row("completed"))
    updated = tailer.summary_since(revision)
    assert updated is not None
    _, completed = updated
    assert completed["total_records"] == 2
    assert completed["latched"] is False


def test_audit_does_not_clear_marker_against_older_ledger_sample(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tailer = audit_tail.ReadOnlyAuditTailer(tmp_path)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()
    ledger.touch()
    marker = ledger.parent / f".write_audit.outstanding.{_AUDIT_ID}"
    marker.touch()
    revision, initial = tailer.summary()
    assert initial["outstanding_markers"] == [_AUDIT_ID]
    poll_ledger = tailer._poll_ledger

    def poll_before_marker_removal(fd: int, opened: os.stat_result) -> audit_tail._LedgerUpdate | None:
        sampled = poll_ledger(fd, opened)
        with ledger.open("ab") as writer:
            writer.write(_row("operator_cleared"))
        marker.unlink()
        return sampled

    with monkeypatch.context() as patch:
        patch.setattr(tailer, "_poll_ledger", poll_before_marker_removal)
        intervening = tailer.summary_since(revision)
    assert intervening is not None
    revision, audit = intervening
    assert audit["read_unavailable"] is True
    assert audit["latched"] is True
    assert audit["outstanding_markers"] == [_AUDIT_ID]
    recovered = tailer.summary_since(revision)
    assert recovered is not None
    _, audit = recovered
    assert audit["total_records"] == 1
    assert audit["read_unavailable"] is False
    assert audit["latched"] is False


def test_audit_reports_markers_when_ledger_is_unreadable(tmp_path: Path) -> None:
    tailer = audit_tail.ReadOnlyAuditTailer(tmp_path)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()
    ledger.symlink_to("unreadable")
    (ledger.parent / f".write_audit.outstanding.{_AUDIT_ID}").touch()

    _, audit = tailer.summary()
    assert audit["read_unavailable"] is True
    assert audit["outstanding_markers"] == [_AUDIT_ID]
    assert audit["unresolved_ids"] == [_AUDIT_ID]


def test_audit_publishes_verified_prefix_when_writer_appends_during_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    tailer = audit_tail.ReadOnlyAuditTailer(tmp_path)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()
    ledger.write_bytes(_row("started"))
    read_delta = audit_tail._read_audit_delta

    def append_after_read(*args):
        delta = read_delta(*args)
        with ledger.open("ab") as writer:
            writer.write(_row("completed"))
        return delta

    with monkeypatch.context() as patch:
        patch.setattr(audit_tail, "_read_audit_delta", append_after_read)
        revision, prefix = tailer.summary()
    assert prefix["total_records"] == 1 and not prefix["read_unavailable"]
    assert prefix["latched"] and prefix["unresolved_ids"] == [_AUDIT_ID]
    updated = tailer.summary_since(revision)
    assert updated is not None
    _, completed = updated
    assert completed["total_records"] == 2 and not completed["latched"]


@pytest.mark.parametrize("target", ["workspace", "directory", "ledger", "rewrite"])
def test_audit_discards_staged_delta_when_its_namespace_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, target: str,
) -> None:
    workspace_root = tmp_path / "workspace"
    workspace_root.mkdir()
    tailer = audit_tail.ReadOnlyAuditTailer(workspace_root)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()
    ledger.write_bytes(_row("started"))
    marker = ledger.parent / f".write_audit.outstanding.{_AUDIT_ID}"
    marker.touch()
    before = json.loads(tailer.snapshot_json())
    assert before["total_records"] == 1 and before["outstanding_markers"] == [_AUDIT_ID]

    with ledger.open("ab") as writer:
        writer.write(_row("completed"))
    marker.unlink()
    replacement_id = "22222222-2222-4222-8222-222222222222"
    scan = audit_tail._scan_outstanding_markers

    def replace_after_markers(fd: int) -> tuple[set[str], bool]:
        markers = scan(fd)
        if target == "workspace":
            workspace_root.rename(tmp_path / "retired")
        elif target == "directory":
            ledger.parent.rename(tmp_path / "retired")
        elif target == "ledger":
            ledger.rename(tmp_path / "retired")
        ledger.parent.mkdir(parents=True, exist_ok=True)
        ledger.write_bytes(_row("latched", audit_id=replacement_id))
        return markers

    with monkeypatch.context() as patch:
        patch.setattr(audit_tail, "_scan_outstanding_markers", replace_after_markers)
        conflict = json.loads(tailer.snapshot_json())
    assert conflict["revision"] > before["revision"]
    assert conflict["read_unavailable"] and conflict["latched"]
    assert conflict["total_records"] == 1
    assert conflict["outstanding_markers"] == [_AUDIT_ID]
    assert [(row["audit_id"], row["status"]) for row in conflict["transactions"]] == [(_AUDIT_ID, "started")]

    current = json.loads(tailer.snapshot_json())
    assert current["revision"] > conflict["revision"] and not current["read_unavailable"]
    assert current["outstanding_markers"] == []
    assert [(row["audit_id"], row["status"]) for row in current["transactions"]] == [(replacement_id, "latched")]


def test_audit_report_does_not_publish_a_detached_workspace_sample(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "workspace"
    ledger = audit_tail.ReadOnlyAuditTailer(root).ledger_path
    ledger.parent.mkdir(parents=True)
    ledger.write_bytes(_row("started"))
    tailer = audit_tail.ReadOnlyAuditTailer(root)
    _, initial = tailer.summary()
    assert initial["latched"] and initial["total_records"] == 1
    with ledger.open("ab") as stream:
        stream.write(_row("completed"))
    scan = audit_tail._scan_outstanding_markers

    def detach_after_ledger_sample(fd: int) -> tuple[set[str], bool]:
        result = scan(fd)
        root.rename(tmp_path / "retired")
        root.mkdir()
        # An unavailable replacement must not hide which generation is retained in the shared cache.
        ledger.parent.symlink_to(tmp_path / "retired" / ".audit", target_is_directory=True)
        return result

    with workspace.pin_workspace_root(root) as pinned, monkeypatch.context() as patch:
        patch.setattr(tailer, "_marker_stamp", None)
        patch.setattr(audit_tail, "_scan_outstanding_markers", detach_after_ledger_sample)
        with pytest.raises(workspace.WorkspaceAccessError) as changed:
            tailer.report_snapshot([], root=pinned)
        assert changed.value.status_code == 409
    _, retained = tailer.summary()
    assert retained["read_unavailable"] and retained["latched"]
    assert retained["total_records"] == 1 and retained["unresolved_ids"] == [_AUDIT_ID]


def test_audit_preserves_last_verified_latch_if_a_missing_workspace_appears(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "workspace"
    tailer = audit_tail.ReadOnlyAuditTailer(root)
    ledger = tailer.ledger_path
    ledger.parent.mkdir(parents=True)
    ledger.write_bytes(_row("latched"))
    _, initial = tailer.summary()
    parked = tmp_path / "retired"
    root.rename(parked)
    open_root = audit_tail.open_workspace_root

    def restore_after_open(directory, pinned):
        try:
            return open_root(directory, pinned)
        finally:
            parked.rename(root)

    with monkeypatch.context() as patch:
        patch.setattr(audit_tail, "open_workspace_root", restore_after_open)
        _, raced = tailer.summary()
    assert raced["read_unavailable"] and raced["latched_ids"] == initial["latched_ids"] == [_AUDIT_ID]
    _, current = tailer.summary()
    assert not current["read_unavailable"] and current["latched_ids"] == [_AUDIT_ID]


def test_audit_does_not_clear_cached_latch_when_ledger_appears_after_absence_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    tailer = audit_tail.ReadOnlyAuditTailer(tmp_path)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()
    ledger.write_bytes(_row("latched"))
    _, prior = tailer.summary()
    assert prior["latched_ids"] == [_AUDIT_ID]

    ledger.unlink()
    scan = audit_tail._scan_outstanding_markers

    def create_after_absence(fd: int) -> tuple[set[str], bool]:
        markers = scan(fd)
        ledger.write_bytes(_row("latched"))
        return markers

    with monkeypatch.context() as patch:
        patch.setattr(audit_tail, "_scan_outstanding_markers", create_after_absence)
        _, uncertain = tailer.summary()
    assert uncertain["read_unavailable"] and uncertain["latched_ids"] == [_AUDIT_ID]
    _, recovered = tailer.summary()
    assert not recovered["read_unavailable"] and recovered["latched_ids"] == [_AUDIT_ID]


def test_audit_large_ledger_uses_bounded_boundary_sampling_on_growth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(audit_tail, "_FULL_PREFIX_VERIFY_MAX_BYTES", 512)
    monkeypatch.setattr(audit_tail, "_SAMPLE_WINDOW_BYTES", 64)
    tailer = audit_tail.ReadOnlyAuditTailer(tmp_path)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()
    initial_bytes = b"".join(
        _row("started", audit_id=f"11111111-1111-4111-8111-0000000000{i:02d}", note="x" * 60)
        + _row("completed", audit_id=f"11111111-1111-4111-8111-0000000000{i:02d}")
        for i in range(5)
    )
    assert len(initial_bytes) > 512
    ledger.write_bytes(initial_bytes)
    _, before = tailer.summary()
    assert before["total_records"] == 10 and not before["read_unavailable"] and not before["latched"]

    with ledger.open("ab") as fh:
        fh.write(_row("started", audit_id="11111111-1111-4111-8111-000000000099", note="appended"))
    prefix_calls = 0
    orig_prefix = audit_tail._hash_ledger_prefix

    def count_prefix(*args, **kwargs):
        nonlocal prefix_calls
        prefix_calls += 1
        return orig_prefix(*args, **kwargs)

    with monkeypatch.context() as patch:
        patch.setattr(audit_tail, "_hash_ledger_prefix", count_prefix)
        _, after = tailer.summary()
    assert prefix_calls == 0
    assert after["total_records"] == 11 and after["latched"] and not after["read_unavailable"]
