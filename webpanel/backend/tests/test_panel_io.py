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


def _row(phase: str, **extras: str) -> bytes:
    return json.dumps({"audit_id": _AUDIT_ID, "phase": phase, **extras}).encode() + b"\n"


def test_audit_samples_complete_short_positional_reads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    tailer = audit_tail.ReadOnlyAuditTailer(tmp_path)
    ledger = tailer.ledger_path
    ledger.parent.mkdir()
    ledger.write_bytes(_row("started", note="long " * 80))
    pread = os.pread

    def short_pread(fd: int, length: int, offset: int) -> bytes:
        return pread(fd, min(length, 13), offset)

    monkeypatch.setattr(audit_tail.os, "pread", short_pread)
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

    def poll_before_marker_removal(fd: int) -> tuple[bool, bool]:
        sampled = poll_ledger(fd)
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
