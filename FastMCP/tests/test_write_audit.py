from __future__ import annotations

import asyncio
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import sys
from collections.abc import Iterator
from contextlib import closing, contextmanager
from dataclasses import replace
from threading import Event, get_ident
from uuid import UUID

import anyio
import pytest
from mcp.server.fastmcp.exceptions import ToolError

from waveshare_bench_mcp import audit as audit_module
from waveshare_bench_mcp import runner
from waveshare_bench_mcp import server as server_module
from waveshare_bench_mcp.audit import AuditLog
from waveshare_bench_mcp.drivers import openocd_reader, serial_writer
from waveshare_bench_mcp.drivers.discovery import DetectedDevices
from waveshare_bench_mcp.errors import AdapterBusyError, IndeterminateAuditError, StartupError
from waveshare_bench_mcp.models import SerialCaptureResult, ToolsAvailable, ToolsDetail
from waveshare_bench_mcp.safety import JSON_MAX_DEPTH
from waveshare_bench_mcp.settings import WritePolicy, load_settings

from .conftest import ch347, jtag_census, make_qualified_openocd, make_settings


def records(path):
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def _fixture_audit_id(value: int) -> str:
    return str(UUID(int=value, version=4))


@pytest.mark.parametrize("mask, expected_modes", [(0o022, []), (0o777, [0o600])])
def test_started_is_flushed_before_terminal(tmp_path, monkeypatch, mask, expected_modes) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    fchmod = os.fchmod
    modes = []

    def record_fchmod(fd, mode):
        modes.append(mode)
        fchmod(fd, mode)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fchmod", record_fchmod)
        previous_mask = os.umask(mask)
        try:
            audit_id = audit.started(
                tool="write_serial",
                capability="serial_tx",
                target={"port": "/dev/ttyUSB0"},
                invocations=[{"bytes": 1}],
                input_sha256="a" * 64,
            )
        finally:
            os.umask(previous_mask)
    assert modes == expected_modes
    marker = settings.audit_dir / f".write_audit.outstanding.{audit_id}"
    assert (marker.stat().st_mode & 0o777) == 0o600
    audit.completed(
        audit_id, tool="write_serial", capability="serial_tx", outcome={"bytes_written": 1}
    )
    assert not marker.exists()
    data = records(settings.audit_dir / "write_audit.jsonl")
    assert [item["phase"] for item in data] == ["started", "completed"]
    assert data[0]["audit_id"] == audit_id
    assert data[0]["input_sha256"] == "a" * 64
    assert data[1]["outcome"] == {"bytes_written": 1}
    audit.close()
    reopened = AuditLog(settings)
    try:
        assert not reopened.blocked
    finally:
        reopened.close()


@pytest.mark.parametrize("fault", ["open", "fsync"])
def test_outstanding_marker_failure_blocks_admission(tmp_path, monkeypatch, fault) -> None:
    settings = replace(make_settings(tmp_path), resolve_indeterminate=True)
    audit = AuditLog(settings)

    directory = settings.audit_dir.stat()
    real_fsync = os.fsync
    real_open = os.open

    def fail_marker_open(path, flags, mode=0o777, *, dir_fd=None):
        if str(path).startswith(".write_audit.outstanding."):
            raise OSError(errno.ENOSPC, "marker creation failed")
        return real_open(path, flags, mode, dir_fd=dir_fd)

    def fail_dir_sync(fd):
        if not os.path.samestat(directory, os.fstat(fd)):
            return real_fsync(fd)
        raise OSError("marker directory fsync failed")

    try:
        with monkeypatch.context() as patch:
            if fault == "open":
                patch.setattr(os, "open", fail_marker_open)
            else:
                patch.setattr(os, "fsync", fail_dir_sync)
            with pytest.raises(StartupError, match="before hardware I/O"):
                audit.started(
                    tool="write_serial", capability="serial_tx", target={},
                    invocations=[], input_sha256=None,
                )
        assert [item["phase"] for item in records(audit.path)] == ["started"]
        audit.close()
        audit.open()
        assert audit.blocked  # Reopening must not apply the startup clearance flag.
        with pytest.raises(IndeterminateAuditError, match="Creating an outstanding audit marker"):
            audit.started(
                tool="write_serial", capability="serial_tx", target={},
                invocations=[], input_sha256=None,
            )
        assert [item["phase"] for item in records(audit.path)] == ["started"]
    finally:
        audit.close()


@pytest.mark.parametrize("partial", ["prefix", "missing_newline"])
async def test_short_started_write_then_enospc_refuses_io_and_clearance(
    write_context, monkeypatch, partial
) -> None:
    audit = write_context.audit
    server = server_module.build_server(context=write_context)
    ledger = audit.path.stat()
    real_write = os.write
    attempted = 0

    def short_then_fail(fd, data):
        nonlocal attempted
        if not os.path.samestat(ledger, os.fstat(fd)):
            return real_write(fd, data)
        attempted += 1
        if attempted == 1:
            length = len(data) // 2 if partial == "prefix" else len(data) - 1
            return real_write(fd, data[:length])
        raise OSError(errno.ENOSPC, "ledger full")

    def unexpected_write(**kwargs):
        pytest.fail("write_serial reached hardware after audit append failure")

    monkeypatch.setattr(server_module, "serial_write", unexpected_write)
    args = {"device_alias_or_port": "isolated_multibus", "baudrate": 115200, "payload": "ping"}
    try:
        with monkeypatch.context() as patch:
            patch.setattr(os, "write", short_then_fail)
            with pytest.raises(ToolError, match="before hardware I/O.*ledger full"):
                await server.call_tool("write_serial", args)
        assert attempted == 2
        assert audit.blocked
        data = audit.path.read_bytes()
        assert data and not data.endswith(b"\n")
        assert not list(audit.directory.glob(".write_audit.outstanding.*"))
        with pytest.raises(ToolError, match="indeterminate_audit"):
            await server.call_tool("write_serial", args)
        assert audit.path.read_bytes() == data
    finally:
        audit.close()

    for resolve in (False, True):
        with pytest.raises(StartupError, match="corrupted record at line 1"):
            AuditLog(replace(write_context.settings, resolve_indeterminate=resolve))
        assert audit.path.read_bytes() == data


@pytest.mark.parametrize("phase", ["completed", "failed"])
def test_visible_terminal_with_failed_fsync_is_still_unresolved(tmp_path, monkeypatch, phase) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    actions = {"tool": "write_serial", "capability": "serial_tx"}
    try:
        audit_id = audit.started(**actions, target={}, invocations=[], input_sha256=None)
        audit_inode = (audit.path.stat().st_dev, audit.path.stat().st_ino)
        real_fsync = os.fsync

        def fail_ledger_sync(fd):
            meta = os.fstat(fd)
            if (meta.st_dev, meta.st_ino) == audit_inode:
                raise OSError("terminal ledger fsync failed")
            real_fsync(fd)

        with monkeypatch.context() as patch:
            patch.setattr(os, "fsync", fail_ledger_sync)
            with pytest.raises(IndeterminateAuditError, match="terminal ledger fsync failed"):
                if phase == "completed":
                    audit.completed(audit_id, **actions)
                else:
                    audit.failed(audit_id, **actions, error="backend failed")
        assert audit.blocked
        assert [item["phase"] for item in records(audit.path)] == ["started", phase]
        with pytest.raises(IndeterminateAuditError, match="writes are blocked"):
            audit.started(**actions, target={}, invocations=[], input_sha256=None)
        assert (settings.audit_dir / f".write_audit.outstanding.{audit_id}").exists()
    finally:
        audit.close()

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", fail_ledger_sync)
        with pytest.raises(StartupError, match="terminal ledger fsync failed"):
            AuditLog(replace(settings, resolve_indeterminate=True))
    assert [item["phase"] for item in records(audit.path)] == ["started", phase, "operator_cleared"]

    reopened = AuditLog(settings)
    try:
        assert reopened.blocked
        with pytest.raises(IndeterminateAuditError, match=audit_id):
            reopened.started(**actions, target={}, invocations=[], input_sha256=None)
    finally:
        reopened.close()

    resolved = AuditLog(replace(settings, resolve_indeterminate=True))
    try:
        assert not resolved.blocked
        assert len([item for item in records(audit.path) if item["phase"] == "operator_cleared"]) == 2
        assert not (settings.audit_dir / f".write_audit.outstanding.{audit_id}").exists()
    finally:
        resolved.close()


@pytest.mark.parametrize("fault", ["unlink", "fsync"])
def test_failed_marker_cleanup_blocks_admission(tmp_path, monkeypatch, fault) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    actions = {"tool": "write_serial", "capability": "serial_tx"}
    directory = audit.directory.stat()
    real_fsync = os.fsync
    real_unlink = os.unlink

    def fail_marker_unlink(path, *, dir_fd=None):
        if str(path).startswith(".write_audit.outstanding."):
            raise OSError(errno.EIO, "marker unlink failed")
        return real_unlink(path, dir_fd=dir_fd)

    def fail_dir_sync(fd):
        if os.path.samestat(directory, os.fstat(fd)):
            raise OSError(errno.EIO, "marker directory fsync failed")
        real_fsync(fd)

    try:
        audit_id = audit.started(**actions, target={}, invocations=[], input_sha256=None)
        marker = audit.directory / f".write_audit.outstanding.{audit_id}"
        with monkeypatch.context() as patch:
            if fault == "unlink":
                patch.setattr(os, "unlink", fail_marker_unlink)
            else:
                patch.setattr(os, "fsync", fail_dir_sync)
            with pytest.raises(IndeterminateAuditError, match="cannot clear outstanding audit marker"):
                audit.completed(audit_id, **actions)
        assert audit.blocked
        assert marker.exists() is (fault == "unlink")
        with pytest.raises(IndeterminateAuditError, match="Clearing an outstanding audit marker"):
            audit.started(**actions, target={}, invocations=[], input_sha256=None)
        assert [item["phase"] for item in records(audit.path)] == ["started", "completed"]
    finally:
        audit.close()

    cleared = AuditLog(replace(settings, resolve_indeterminate=True))
    try:
        assert not cleared.blocked
        assert not marker.exists()
        expected_phase = "operator_cleared" if fault == "unlink" else "completed"
        assert records(audit.path)[-1]["phase"] == expected_phase
    finally:
        cleared.close()


def test_missing_marker_preserves_unresolved_start_and_other_running_terminal(tmp_path) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    action = {"tool": "write_serial", "capability": "serial_tx"}
    start = {**action, "target": {}, "invocations": [], "input_sha256": None}
    try:
        running = audit.started(**start)
        missing = audit.started(**start)
        for audit_id in (running, missing):
            with audit.dispatch(audit_id):
                assert not audit.blocked
        (audit.directory / f".write_audit.outstanding.{missing}").unlink()

        with pytest.raises(IndeterminateAuditError, match="outstanding audit marker changed"):
            audit.completed(missing, **action)
        with pytest.raises(IndeterminateAuditError, match="outstanding audit marker changed"):
            audit.completed(
                "unknown", **action, invocations=[{"argv": ["test"], "exit_code": 0, "timed_out": False}]
            )
        with pytest.raises(IndeterminateAuditError, match="outstanding audit marker changed"):
            audit.require_admission()
        audit.completed(running, **action, outcome={"bytes_written": 4})
        events = records(audit.path)
        assert [(event["phase"], event["audit_id"]) for event in events] == [
            ("started", running), ("started", missing), ("completed", running),
        ]
        assert events[-1]["outcome"] == {"bytes_written": 4}
        assert not list(audit.directory.glob(".write_audit.outstanding.*"))
    finally:
        audit.close()

    reopened = AuditLog(settings)
    try:
        with pytest.raises(IndeterminateAuditError, match=missing):
            reopened.require_admission()
    finally:
        reopened.close()


@pytest.mark.parametrize("boundary", ["start", "dispatch"])
@pytest.mark.parametrize("change", ["added", "removed", "edited"])
def test_audit_checks_other_markers_before_new_hardware_io(tmp_path, monkeypatch, boundary, change) -> None:
    # Exercise the settled directory cache as well as namespace rescans.
    monkeypatch.setattr(audit_module, "_marker_directory_settled", lambda stamp: True)
    args = {"tool": "fixture", "capability": "serial_tx", "target": {}, "invocations": [], "input_sha256": None}
    with closing(AuditLog(make_settings(tmp_path))) as audit:
        active = audit.started(**args)
        with audit.dispatch(active):
            pass
        queued = audit.started(**args)
        (audit.directory / "unrelated").touch()
        audit.require_admission()  # A stable non-marker addition is not itself a latch.
        marker = audit.directory / f".write_audit.outstanding.{active}"
        if change == "added":
            unexpected = audit.directory / f".write_audit.outstanding.{_fixture_audit_id(10)}"
            unexpected.touch(mode=0o600)
        elif change == "removed":
            marker.unlink()
        else:
            marker.chmod(0o644)
        history = audit.path.read_bytes()
        with pytest.raises(IndeterminateAuditError, match="outstanding audit marker changed"):
            if boundary == "start":
                audit.started(**args)
            else:
                with audit.dispatch(queued):
                    pytest.fail("hardware dispatch allowed against a changed marker set")
        assert audit.path.read_bytes() == history and audit.admission_state() == "latched"
        # Other operations can retain terminal evidence even though new dispatch is blocked.
        audit.failed(queued, tool="fixture", capability="serial_tx", error="not dispatched")
        terminal = records(audit.path)[-1]
        assert (terminal["audit_id"], terminal["phase"]) == (queued, "failed")


@pytest.mark.parametrize("fault", ["oversize", "fsync"])
def test_marker_error_stays_primary_when_observed_evidence_cannot_be_synced(tmp_path, monkeypatch, fault) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    action = {"tool": "write_serial", "capability": "serial_tx"}
    fsync = os.fsync
    try:
        audit_id = audit.started(**action, target={}, invocations=[], input_sha256=None)
        with audit.dispatch(audit_id):
            pass
        ledger = audit.path.stat()
        marker = audit.directory / f".write_audit.outstanding.{audit_id}"
        marker.unlink()

        def fail_ledger_sync(fd):
            if os.path.samestat(ledger, os.fstat(fd)):
                raise OSError("fallback ledger fsync failed")
            fsync(fd)

        argv = ["test", "x" * audit_module._MAX_RECORD_BYTES] if fault == "oversize" else ["test"]
        invocation = {"argv": argv, "exit_code": 7, "timed_out": False}
        with monkeypatch.context() as patch:
            if fault == "fsync":
                patch.setattr(os, "fsync", fail_ledger_sync)
            with pytest.raises(IndeterminateAuditError, match="outstanding audit marker changed"):
                audit.failed(audit_id, **action, invocations=[invocation], exit_code=7, error="backend failed")
        assert not marker.exists()
        events = records(audit.path)
        if fault == "oversize":
            assert [event["phase"] for event in events] == ["started"]
        else:
            assert [event["phase"] for event in events] == ["started", "latched"]
            assert events[-1]["observed_phase"] == "failed"
            assert events[-1]["exit_code"] == 7
            assert events[-1]["error"] == "backend failed"
            assert events[-1]["invocations"] == [invocation]
    finally:
        audit.close()

    reopened = AuditLog(settings)
    try:
        with pytest.raises(IndeterminateAuditError, match=audit_id):
            reopened.require_admission()
    finally:
        reopened.close()


@pytest.mark.parametrize(
    ("phase", "latch_fails"), [("completed", False), ("operator_cleared", False), ("operator_cleared", True)],
)
def test_synced_record_does_not_clear_substituted_marker(tmp_path, monkeypatch, phase, latch_fails) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    action = {"tool": "write_serial", "capability": "serial_tx"}
    append = AuditLog._append
    replacement = []
    try:
        if phase == "completed":
            audit_id = audit.started(**action, target={}, invocations=[], input_sha256=None)
        else:
            audit.close()
            audit_id = _fixture_audit_id(1)
        marker = audit.directory / f".write_audit.outstanding.{audit_id}"
        if phase == "operator_cleared":
            marker.touch(mode=0o600)
        original = marker.stat()
        saved = audit.directory / "saved-marker"

        def replace_after_sync(log, record):
            if latch_fails and record["phase"] == "latched":
                raise OSError(errno.ENOSPC, "marker-loss latch storage full")
            append(log, record)
            if record["phase"] == phase:
                marker.rename(saved)
                marker.touch(mode=0o600)
                replacement.append(marker.stat())

        with monkeypatch.context() as patch:
            patch.setattr(AuditLog, "_append", replace_after_sync)
            with pytest.raises(IndeterminateAuditError, match="outstanding audit marker changed") as error:
                if phase == "completed":
                    audit.completed(audit_id, **action)
                else:
                    AuditLog(replace(settings, resolve_indeterminate=True)).close()
        if phase == "completed":
            assert audit.admission_state() == "latched"
            assert [record["phase"] for record in records(audit.path)] == ["started", "completed", "latched"]
        else:
            expected = [("operator_cleared", audit_id)]
            if latch_fails:
                assert any("marker-loss latch storage full" in note for note in error.value.__notes__)
            else:
                expected.append(("latched", audit_id))
            assert [(record["phase"], record["audit_id"]) for record in records(audit.path)] == expected
        assert os.path.samestat(original, saved.stat())
        replaced, = replacement
        assert os.path.samestat(replaced, marker.stat())
        assert not os.path.samestat(original, replaced)
    finally:
        audit.close()

    # Even marker-only state and a visible clearance require acknowledgement
    # if the marker could not be cleared during that particular startup.
    reopened = AuditLog(settings)
    try:
        assert reopened.blocked
    finally:
        reopened.close()
    resolved = AuditLog(replace(settings, resolve_indeterminate=True))
    try:
        assert not resolved.blocked
        assert not marker.exists()
        assert os.path.samestat(original, saved.stat())
    finally:
        resolved.close()


@pytest.mark.parametrize("boundary", ["after_terminal_sync", "during_unlink"])
def test_vanished_marker_during_cleanup_blocks_admission_after_restart(tmp_path, monkeypatch, boundary) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    action = {"tool": "write_serial", "capability": "serial_tx"}
    audit_id = audit.started(**action, target={}, invocations=[], input_sha256=None)
    marker = audit.directory / f".write_audit.outstanding.{audit_id}"
    append = audit._append
    unlink = os.unlink

    def remove_after_sync(record):
        append(record)
        if record["phase"] == "completed":
            marker.unlink()

    def remove_during_unlink(path, *, dir_fd=None):
        if path == marker.name:
            unlink(path, dir_fd=dir_fd)
        return unlink(path, dir_fd=dir_fd)

    try:
        with monkeypatch.context() as patch:
            if boundary == "after_terminal_sync":
                patch.setattr(audit, "_append", remove_after_sync)
            else:
                patch.setattr(os, "unlink", remove_during_unlink)
            with pytest.raises(IndeterminateAuditError, match="outstanding audit marker changed"):
                audit.completed(audit_id, **action, outcome={"bytes_written": 4})
        started, terminal, latch = records(audit.path)
        assert [event["phase"] for event in (started, terminal, latch)] == ["started", "completed", "latched"]
        assert {event["audit_id"] for event in (started, terminal, latch)} == {audit_id}
        assert terminal["outcome"] == {"bytes_written": 4}
        assert not marker.exists()
    finally:
        audit.close()

    reopened = AuditLog(settings)
    try:
        with pytest.raises(IndeterminateAuditError, match=audit_id):
            reopened.require_admission()
    finally:
        reopened.close()


@pytest.mark.parametrize("boundary", ["after_clearance_sync", "during_unlink"])
def test_vanished_marker_during_operator_clearance_stays_blocked(tmp_path, monkeypatch, boundary) -> None:
    settings = make_settings(tmp_path)
    resolved_settings = replace(settings, resolve_indeterminate=True)
    audit = AuditLog(settings)
    try:
        audit_id = audit.started(
            tool="write_serial", capability="serial_tx", target={}, invocations=[], input_sha256=None,
        )
    finally:
        audit.close()
    marker = audit.directory / f".write_audit.outstanding.{audit_id}"
    assert marker.is_file()
    ledger = audit.path.stat()
    fsync = os.fsync
    unlink = os.unlink
    synced = []

    def track_ledger_sync(fd):
        fsync(fd)
        if os.path.samestat(ledger, os.fstat(fd)):
            record = records(audit.path)[-1]
            synced.append((record["phase"], record["audit_id"]))
            if boundary == "after_clearance_sync" and record["phase"] == "operator_cleared":
                marker.unlink()

    def remove_during_unlink(path, *, dir_fd=None):
        if path == marker.name:
            unlink(path, dir_fd=dir_fd)
        return unlink(path, dir_fd=dir_fd)

    with monkeypatch.context() as patch:
        patch.setattr(os, "fsync", track_ledger_sync)
        if boundary == "during_unlink":
            patch.setattr(os, "unlink", remove_during_unlink)
        with pytest.raises(IndeterminateAuditError, match="outstanding audit marker changed") as error:
            AuditLog(resolved_settings).close()
    assert isinstance(error.value.__cause__, FileNotFoundError)
    assert error.value.__cause__.filename == marker.name
    assert not marker.exists()
    assert synced == [("operator_cleared", audit_id), ("latched", audit_id)]
    expected = [("started", audit_id), *synced]
    data = records(audit.path)
    assert [(record["phase"], record["audit_id"]) for record in data] == expected
    assert data[-1]["error"] == str(error.value)

    reopened = AuditLog(settings)
    try:
        assert reopened.admission_state() == "latched"
        with pytest.raises(IndeterminateAuditError, match=audit_id):
            reopened.require_admission()
    finally:
        reopened.close()

    resolved = AuditLog(resolved_settings)
    try:
        assert resolved.admission_state() == "ready"
        resolved.require_admission()
        assert [(record["phase"], record["audit_id"]) for record in records(audit.path)] == [
            *expected, ("operator_cleared", audit_id),
        ]
    finally:
        resolved.close()


@pytest.mark.parametrize(
    "record",
    [
        '{"audit_id":"{id}","phase":"completed"}',
        '{"audit_id":"{id}","phase":"denied","phase":"completed"}\n',
        '{"audit_id":"{id}","phase":"started"}\n',
        f'{{"audit_id":"{_fixture_audit_id(2)}","phase":"completed"}}\n',
        '{"audit_id":"{id}","phase":"completed","outcome":{"value":NaN}}\n',
        '{"audit_id":"{id}","phase":"completed","outcome":{"value":1e1000}}\n',
        "\f\n",
        "\v\n",
        f'{{"audit_id":"{_fixture_audit_id(0xAB).upper()}","phase":"latched"}}\n',
        f'{{"audit_id":"{UUID(int=1, version=1)}","phase":"latched"}}\n',
        '{"audit_id":"00000000-0000-4000-c000-000000000001","phase":"latched"}\n',
        '{"audit_id":"' + "x" * (audit_module._MAX_RECORD_BYTES - len('{"audit_id":"","phase":"started"}\n'))
        + '","phase":"started"}\n',
    ],
    ids=[
        "unterminated", "duplicate-key", "duplicate-start", "orphan-terminal", "nan", "float-overflow",
        "form-feed", "vertical-tab",
        "uppercase-audit-id", "wrong-uuid-version", "wrong-uuid-variant", "near-cap-audit-id",
    ],
)
def test_corrupt_ledger_cannot_clear_valid_outstanding_marker(tmp_path, record) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    audit.close()
    audit_id = _fixture_audit_id(1)
    started = f'{{"audit_id":"{audit_id}","phase":"started"}}\n'
    audit.path.write_text(started + record.replace("{id}", audit_id), encoding="utf-8")
    data = audit.path.read_bytes()
    marker = audit.directory / f".write_audit.outstanding.{audit_id}"
    marker.touch()
    marker.chmod(0o600)

    with pytest.raises(StartupError, match="corrupted record at line 2"):
        AuditLog(replace(settings, resolve_indeterminate=True))
    assert marker.exists()
    assert audit.path.read_bytes() == data


@pytest.mark.parametrize("resolve", [False, True])
def test_replay_rejects_start_during_latch_even_with_later_clearance(tmp_path, resolve) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    action = {"tool": "write_serial", "capability": "serial_tx"}
    try:
        pending = audit.started(**action, target={}, invocations=[], input_sha256=None)
        audit.latched(pending, **action, reason="test latch")
    finally:
        audit.close()

    marker = audit.directory / f".write_audit.outstanding.{pending}"
    original = marker.stat()
    later = _fixture_audit_id(2)
    with audit.path.open("ab") as ledger:
        ledger.write(
            (
                f'{{"audit_id":"{later}","phase":"started"}}\n'
                f'{{"audit_id":"{later}","phase":"completed"}}\n'
                f'{{"audit_id":"{pending}","phase":"operator_cleared"}}\n'
            ).encode()
        )
    data = audit.path.read_bytes()

    with pytest.raises(StartupError, match=r"corrupted record at line 3\b"):
        AuditLog(replace(settings, resolve_indeterminate=resolve)).close()
    assert audit.path.read_bytes() == data
    assert os.path.samestat(marker.stat(), original)


def test_replay_accepts_terminal_for_start_before_latch(tmp_path) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    action = {"tool": "write_serial", "capability": "serial_tx"}
    try:
        running = audit.started(**action, target={}, invocations=[], input_sha256=None)
        audit.latched(running, **action, reason="test latch")
        audit.completed(running, **action)
        data = audit.path.read_bytes()
        assert [record["phase"] for record in records(audit.path)] == ["started", "latched", "completed"]
    finally:
        audit.close()

    reopened = AuditLog(settings)
    try:
        with pytest.raises(IndeterminateAuditError, match=rf"writes are latched.*{running}"):
            reopened.require_admission()
        assert reopened.path.read_bytes() == data
    finally:
        reopened.close()


def test_replay_accepts_json_whitespace(tmp_path) -> None:
    settings = make_settings(tmp_path)
    settings.audit_dir.mkdir(parents=True)
    path = settings.audit_dir / "write_audit.jsonl"
    data = f' \t\r\n \t{{"audit_id":"{_fixture_audit_id(1)}","phase":"denied"}}\r\n'.encode()
    path.write_bytes(data)

    audit = AuditLog(settings)
    try:
        assert not audit.blocked
        assert path.read_bytes() == data
    finally:
        audit.close()


@pytest.mark.parametrize("extra_bytes", [0, 1, 64])
def test_replay_record_byte_limit_includes_lf(tmp_path, extra_bytes) -> None:
    settings = replace(make_settings(tmp_path), resolve_indeterminate=True)
    audit = AuditLog(settings)
    try:
        audit_id = audit.started(
            tool="write_serial", capability="serial_tx", target={}, invocations=[], input_sha256=None
        )
    finally:
        audit.close()
    marker = audit.directory / f".write_audit.outstanding.{audit_id}"
    # A complete JSON object is already present well before the byte limit.
    # The multibyte character keeps the one-byte-over case within the character limit.
    prefix = json.dumps(
        {"audit_id": audit_id, "phase": "completed", "note": "é"}, ensure_ascii=False
    ).encode("utf-8")
    padding = b" " * (audit_module._MAX_RECORD_BYTES + extra_bytes - len(prefix) - 1)
    with audit.path.open("ab") as ledger:
        ledger.write(prefix + padding + b"\n")
    if extra_bytes:
        data = audit.path.read_bytes()
        with pytest.raises(StartupError, match="corrupted record at line 2.*unverifiable"):
            AuditLog(settings)
        assert marker.exists()
        assert audit.path.read_bytes() == data
    else:
        reopened = AuditLog(settings)
        try:
            assert not reopened.blocked
            assert not marker.exists()
            assert [item["phase"] for item in records(audit.path)] == ["started", "completed", "operator_cleared"]
        finally:
            reopened.close()


def test_oversized_start_record_appends_nothing(tmp_path) -> None:
    audit = AuditLog(make_settings(tmp_path))
    try:
        with pytest.raises(StartupError, match="before hardware I/O.*audit record exceeds"):
            audit.started(
                tool="write_serial", capability="serial_tx", target={},
                invocations=[{"argv": ["tool", "x" * audit_module._MAX_RECORD_BYTES]}],
                input_sha256=None,
            )
        assert audit.path.read_bytes() == b""
        assert not list(audit.directory.glob(".write_audit.outstanding.*"))
        with pytest.raises(IndeterminateAuditError, match="writes are blocked"):
            audit.require_admission()
    finally:
        audit.close()


@pytest.mark.parametrize(
    "invalid",
    [
        "oversized_trace",
        "ascii_escape_expansion",
        "non_bmp_escape_expansion",
        "nonfinite_outcome",
        "aliased_unicode_keys",
        "adjacent_surrogate_value",
        "non_string_key",
    ],
)
def test_unencodable_terminal_preserves_outstanding_marker(tmp_path, invalid) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    actions = {"tool": "write_serial", "capability": "serial_tx"}
    try:
        audit_id = audit.started(**actions, target={}, invocations=[], input_sha256=None)
        marker = audit.directory / f".write_audit.outstanding.{audit_id}"
        marker_inode = marker.stat().st_ino
        data = audit.path.read_bytes()
        reason = "audit record cannot be encoded as JSON"
        if invalid == "oversized_trace":
            trace = [{"argv": ["tool", "x" * 4096], "exit_code": 0, "timed_out": False}]
            kwargs = {"invocations": trace * (audit_module._MAX_RECORD_BYTES // 4096)}
            reason = "audit record exceeds"
        elif invalid in {"ascii_escape_expansion", "non_bmp_escape_expansion"}:
            char, escaped_width = ("\x00", 6) if invalid == "ascii_escape_expansion" else ("\U0001f600", 12)
            limit = audit_module._MAX_RECORD_BYTES
            argument = char * (limit // escaped_width + 1)
            assert len(argument) < limit
            kwargs = {"invocations": [{"argv": ["tool", argument], "exit_code": 0, "timed_out": False}]}
            reason = "audit record exceeds"
        elif invalid == "nonfinite_outcome":
            kwargs = {"outcome": {"value": float("nan")}}
        elif invalid == "aliased_unicode_keys":
            kwargs = {"outcome": {"nested": [{"\U0001f600": "scalar", "\ud83d\ude00": "surrogates"}]}}
        elif invalid == "adjacent_surrogate_value":
            kwargs = {"outcome": {"nested": ("prefix\ud83d\ude00suffix",)}}
        else:
            kwargs = {"outcome": {"nested": {7: "would become a string key"}}}
        with pytest.raises(IndeterminateAuditError, match=f"terminal audit append failed.*{reason}"):
            audit.completed(audit_id, **actions, **kwargs)
        assert audit.path.read_bytes() == data
        assert marker.stat().st_ino == marker_inode
        with pytest.raises(IndeterminateAuditError, match="writes are blocked"):
            audit.require_admission()
    finally:
        audit.close()

    reopened = AuditLog(settings)
    try:
        assert reopened.blocked
        with pytest.raises(IndeterminateAuditError, match=audit_id):
            reopened.require_admission()
        assert marker.stat().st_ino == marker_inode
        assert reopened.path.read_bytes() == data
    finally:
        reopened.close()


@contextmanager
def _int_max_str_digits(limit: int) -> Iterator[None]:
    previous = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(limit)
    try:
        yield
    finally:
        sys.set_int_max_str_digits(previous)


def test_oversized_integer_terminal_preserves_outstanding_marker(tmp_path) -> None:
    audit = AuditLog(make_settings(tmp_path))
    action = {"tool": "write_serial", "capability": "serial_tx"}
    try:
        audit_id = audit.started(**action, target={}, invocations=[], input_sha256=None)
        marker = audit.directory / f".write_audit.outstanding.{audit_id}"
        original = marker.stat()
        data = audit.path.read_bytes()
        with _int_max_str_digits(0), pytest.raises(IndeterminateAuditError, match="terminal audit append failed"):
            audit.completed(audit_id, **action, outcome={"value": 10**4500})
        assert audit.path.read_bytes() == data
        assert os.path.samestat(marker.stat(), original)
    finally:
        audit.close()


@pytest.mark.parametrize("sign", [1, -1])
def test_replay_rejects_641_digit_integer_even_with_python_cap_disabled(tmp_path, sign) -> None:
    settings = replace(make_settings(tmp_path), resolve_indeterminate=True)
    audit = AuditLog(settings)
    try:
        audit_id = audit.started(
            tool="write_serial", capability="serial_tx", target={}, invocations=[], input_sha256=None
        )
    finally:
        audit.close()
    marker = audit.directory / f".write_audit.outstanding.{audit_id}"
    original = marker.stat()
    with _int_max_str_digits(0):
        terminal = {"audit_id": audit_id, "phase": "completed", "outcome": {"value": sign * 10**640}}
        with audit.path.open("a", encoding="ascii") as ledger:
            ledger.write(json.dumps(terminal) + "\n")
        data = audit.path.read_bytes()
        with pytest.raises(StartupError, match=r"corrupted record at line 2\b"):
            AuditLog(settings).close()
    assert audit.path.read_bytes() == data
    assert os.path.samestat(marker.stat(), original)


def test_append_and_replay_accept_exact_640_digit_integers_at_lowest_python_cap(tmp_path) -> None:
    settings = make_settings(tmp_path)
    action = {"tool": "write_serial", "capability": "serial_tx"}
    value = 10**640 - 1
    outcome = {"positive": value, "negative": -value}
    with _int_max_str_digits(sys.int_info.str_digits_check_threshold):
        audit = AuditLog(settings)
        try:
            audit_id = audit.started(**action, target={}, invocations=[], input_sha256=None)
            audit.completed(audit_id, **action, outcome=outcome)
            data = audit.path.read_bytes()
            assert not list(audit.directory.glob(".write_audit.outstanding.*"))
        finally:
            audit.close()

        reopened = AuditLog(settings)
        try:
            reopened.require_admission()
            assert reopened.path.read_bytes() == data
            assert records(reopened.path)[-1]["outcome"] == outcome
        finally:
            reopened.close()


def _nested_audit_outcome(depth: int, shape: str, value: object) -> dict[str, object]:
    for level in range(depth - 2):  # The terminal record and outcome are both objects.
        if shape == "arrays" or level % 3 == 0:
            value = [value]
        elif level % 3 == 1:
            value = (value,)
        else:
            value = {"value": value}
    return {"value": value}


@pytest.mark.parametrize("shape", ["arrays", "mixed"])
def test_over_depth_terminal_preserves_outstanding_marker(tmp_path, shape) -> None:
    settings = make_settings(tmp_path)
    action = {"tool": "write_serial", "capability": "serial_tx"}
    outcome = _nested_audit_outcome(JSON_MAX_DEPTH + 1, shape, None)
    audit = AuditLog(settings)
    try:
        audit_id = audit.started(**action, target={}, invocations=[], input_sha256=None)
        marker = audit.directory / f".write_audit.outstanding.{audit_id}"
        original = marker.stat()
        data = audit.path.read_bytes()
        with pytest.raises(IndeterminateAuditError, match="terminal audit append failed"):
            audit.completed(audit_id, **action, outcome=outcome)
        assert audit.path.read_bytes() == data
        assert os.path.samestat(marker.stat(), original)
        with pytest.raises(IndeterminateAuditError, match="writes are blocked"):
            audit.require_admission()
    finally:
        audit.close()


@pytest.mark.parametrize(
    ("shape", "depth"),
    [("mixed", JSON_MAX_DEPTH + 1), ("arrays", 1102)],
    ids=["one-over", "beyond-default-recursion-limit"],
)
def test_replay_rejects_over_depth_terminal_without_repair(tmp_path, shape, depth) -> None:
    settings = replace(make_settings(tmp_path), resolve_indeterminate=True)
    audit = AuditLog(settings)
    try:
        audit_id = audit.started(
            tool="write_serial", capability="serial_tx", target={}, invocations=[], input_sha256=None
        )
    finally:
        audit.close()
    marker = audit.directory / f".write_audit.outstanding.{audit_id}"
    original = marker.stat()
    terminal = {
        "audit_id": audit_id,
        "phase": "completed",
        "note": r'\"' + "]}" * JSON_MAX_DEPTH + "\\",
        "outcome": _nested_audit_outcome(depth, shape, True),
    }
    # Raise the ambient limit so native recursion does not reject the persisted line first.
    previous = sys.getrecursionlimit()
    sys.setrecursionlimit(max(4000, previous))
    try:
        with audit.path.open("a", encoding="ascii") as ledger:
            ledger.write(json.dumps(terminal) + "\n")
        data = audit.path.read_bytes()
        with pytest.raises(StartupError, match=r"corrupted record at line 2\b"):
            AuditLog(settings).close()
    finally:
        sys.setrecursionlimit(previous)
    assert audit.path.read_bytes() == data
    assert os.path.samestat(marker.stat(), original)


def test_append_and_replay_accept_exact_json_depth_with_quoted_delimiters(tmp_path) -> None:
    assert JSON_MAX_DEPTH == 64
    settings = make_settings(tmp_path)
    action = {"tool": "write_serial", "capability": "serial_tx"}
    # On the wire the embedded quotes follow odd runs of 3 and 5 backslashes,
    # while the terminating quote follows an even run of 2.
    scalar = r'\"' + "{[" * JSON_MAX_DEPTH + r'\\"' + "]}\\"
    outcome = _nested_audit_outcome(JSON_MAX_DEPTH, "mixed", scalar)
    outcome['"][{\\'] = None
    audit = AuditLog(settings)
    try:
        audit_id = audit.started(**action, target={}, invocations=[], input_sha256=None)
        audit.completed(audit_id, **action, outcome=outcome)
        data = audit.path.read_bytes()
        line = data.splitlines()[-1]
        assert line.count(b"{") + line.count(b"[") > JSON_MAX_DEPTH
        assert not list(audit.directory.glob(".write_audit.outstanding.*"))
    finally:
        audit.close()

    reopened = AuditLog(settings)
    try:
        reopened.require_admission()
        assert reopened.path.read_bytes() == data
        terminal = records(reopened.path)[-1]
        assert (terminal["audit_id"], terminal["phase"]) == (audit_id, "completed")
        assert terminal["outcome"] == json.loads(json.dumps(outcome))
    finally:
        reopened.close()


def test_append_and_replay_exact_byte_limit_with_unicode_evidence(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path)
    monkeypatch.setattr(audit_module, "_now", lambda: "2025-01-01T00:00:00+00:00")
    actions = {"tool": "write_serial", "capability": "serial_tx"}
    raw_path = b"/dev/adapter-\x80\xff"
    path_arg = raw_path.decode("utf-8", errors="surrogateescape")
    trace = [{"argv": ["tool", path_arg], "exit_code": 0, "timed_out": False}]
    astral = "\U0001f600"

    audit = AuditLog(settings)
    try:
        # Measure the real terminal's fixed cost, including LF, rather than
        # duplicating its record layout or depending on a timestamp's length.
        baseline_id = audit.started(**actions, target={}, invocations=[], input_sha256=None)
        audit.completed(baseline_id, **actions, invocations=trace, outcome={astral: ""})
        baseline = len(audit.path.read_bytes().splitlines(keepends=True)[-1])
        budget = audit_module._MAX_RECORD_BYTES - baseline
        # An ASCII tail makes the conservative 12-byte-per-character bound
        # exceed the cap, so append must size the escaped text in chunks.
        ascii_tail = 4096
        count, padding = divmod(budget - ascii_tail, len(json.dumps(astral, ensure_ascii=True)) - 2)
        outcome = {astral: astral * count + "x" * (ascii_tail + padding)}

        audit_id = audit.started(**actions, target={}, invocations=[], input_sha256=None)
        audit.completed(audit_id, **actions, invocations=trace, outcome=outcome)
        data = audit.path.read_bytes()
        assert len(data.splitlines(keepends=True)[-1]) == audit_module._MAX_RECORD_BYTES
        assert not list(audit.directory.glob(".write_audit.outstanding.*"))
    finally:
        audit.close()

    reopened = AuditLog(settings)
    try:
        reopened.require_admission()
        assert reopened.path.read_bytes() == data
        terminal = records(reopened.path)[-1]
        assert (terminal["audit_id"], terminal["phase"]) == (audit_id, "completed")
        assert terminal["outcome"] == outcome
        assert terminal["invocations"] == trace
        assert os.fsencode(terminal["invocations"][0]["argv"][1]) == raw_path
    finally:
        reopened.close()


def test_durable_started_without_marker_still_replays(tmp_path) -> None:
    settings = make_settings(tmp_path)
    settings.audit_dir.mkdir(parents=True)
    path = settings.audit_dir / "write_audit.jsonl"
    finished, unfinished = _fixture_audit_id(1), _fixture_audit_id(2)
    path.write_text(
        f'{{"audit_id":"{finished}","phase":"started"}}\n'
        f'{{"audit_id":"{unfinished}","phase":"started"}}\n'
        f'{{"audit_id":"{finished}","phase":"failed"}}\n',
        encoding="utf-8",
    )
    audit = AuditLog(settings)
    try:
        assert audit.blocked
        with pytest.raises(IndeterminateAuditError, match=rf"\({unfinished}\)") as error:
            audit.started(tool="write_serial", capability="serial_tx", target={}, invocations=[], input_sha256=None)
        assert f"({finished})" not in str(error.value)
    finally:
        audit.close()

    cleared = AuditLog(replace(settings, resolve_indeterminate=True))
    try:
        assert not cleared.blocked
        assert records(path)[-1]["audit_id"] == unfinished
        assert records(path)[-1]["phase"] == "operator_cleared"
    finally:
        cleared.close()


def test_mixed_replay_bounds_refusal_without_narrowing_clearance(tmp_path) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    audit.close()

    started = [_fixture_audit_id(i) for i in range(1, 98)]
    latch_only = [_fixture_audit_id(i) for i in reversed(range(101, 197))]
    finished, cleared, marker_a, marker_z = map(_fixture_audit_id, range(201, 205))
    history = [
        ("started", finished),
        ("completed", finished),
        ("latched", cleared),
        ("operator_cleared", cleared),
        *(("started", audit_id) for audit_id in started),
        *(("latched", audit_id) for audit_id in latch_only),
        ("latched", started[1]),
        ("latched", latch_only[0]),
    ]
    history_text = "".join(
        json.dumps({"phase": phase, "audit_id": audit_id}) + "\n" for phase, audit_id in history
    )
    audit.path.write_text(history_text, encoding="utf-8")
    markers = [
        audit.directory / f".write_audit.outstanding.{audit_id}"
        for audit_id in (marker_z, started[1], latch_only[0], marker_a)
    ]
    for marker in markers:
        marker.touch(mode=0o600)
        marker.chmod(0o600)

    expected_ids = [*started, *latch_only, marker_a, marker_z]
    reopened = AuditLog(settings)
    try:
        with pytest.raises(IndeterminateAuditError) as error:
            reopened.require_admission()
        refusal = str(error.value)
        assert len(refusal.encode()) < 2048
        assert re.search(rf"\b{len(latch_only) + 1}\b", refusal)
        assert re.search(rf"\b{len(expected_ids)}\b", refusal)
        assert started[0] in refusal and started[1] in refusal and latch_only[0] in refusal
        assert refusal.index(started[0]) < refusal.index(started[1])
        assert started[-1] not in refusal and latch_only[-1] not in refusal
        assert re.search(r"\.\.\.|…|\b(?:more|omitted)\b", refusal.split(started[1], 1)[1])
        assert audit.path.read_text(encoding="utf-8") == history_text
        assert all(marker.is_file() for marker in markers)
    finally:
        reopened.close()

    resolved = AuditLog(replace(settings, resolve_indeterminate=True))
    try:
        resolved.require_admission()
        assert [(record["phase"], record["audit_id"]) for record in records(audit.path)[len(history):]] == [
            ("operator_cleared", audit_id) for audit_id in expected_ids
        ]
        assert not any(marker.exists() for marker in markers)
    finally:
        resolved.close()


def test_denied_attempt_is_logged(tmp_path) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    audit.deny(tool="write_serial", capability="serial_tx", reason="not enabled")
    data = records(settings.audit_dir / "write_audit.jsonl")
    assert data[0]["phase"] == "denied"
    assert data[0]["error"] == "not enabled"


@pytest.mark.parametrize(
    ("phase", "notes_kind"),
    [
        ("failed", "default"), ("failed", "empty"), ("failed", "blank"), ("failed", "single"), ("failed", "short"),
        ("failed", "exact"), ("failed", "oversized"), ("completed", None),
    ],
)
def test_oversized_diagnostics_preserve_invocation_evidence(tmp_path, phase, notes_kind) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    actions = {"tool": "write_serial", "capability": "serial_tx"}
    reason = "backend output: " + "\U00010000" * (audit_module._MAX_RECORD_BYTES // 4)
    trace = [{"argv": ["tool", "argument"], "exit_code": 1, "timed_out": False}]
    limit = audit_module._MAX_DIAGNOSTIC_CHARS
    marker = " [truncated]"
    prefix = "cleanup attempted\n"
    notes = ()
    expected_note = None
    if notes_kind == "blank":
        notes = ("",)
        expected_note = ""
    elif notes_kind == "single":
        notes = expected_note = "cleanup attempted"
    elif notes_kind == "short":
        notes = ("cleanup attempted", "termination unconfirmed")
        expected_note = prefix + "termination unconfirmed"
    elif notes_kind == "exact":
        notes = ("cleanup attempted", "x" * (limit - len(prefix) - 1), "")
        expected_note = "\n".join(notes)
    elif notes_kind == "oversized":
        notes = ("cleanup attempted", "\U00010001" * (audit_module._MAX_RECORD_BYTES // 4), "beyond the limit")
        expected_note = prefix + "\U00010001" * (limit - len(prefix) - len(marker)) + marker
    try:
        audit.deny(**actions, reason=reason)
        audit_id = audit.started(**actions, target={}, invocations=[], input_sha256=None)
        if phase == "failed":
            note_arg = {} if notes_kind == "default" else {"notes": notes}
            audit.failed(audit_id, **actions, invocations=trace, error=reason, **note_arg)
        else:
            audit.completed(audit_id, **actions, invocations=trace, note=reason)
        audit.require_admission()
        assert not list(audit.directory.glob(".write_audit.outstanding.*"))
        lines = audit.path.read_bytes().splitlines(keepends=True)
        assert all(len(line) <= audit_module._MAX_RECORD_BYTES for line in lines)
        data = records(audit.path)
        assert [item["phase"] for item in data] == ["denied", "started", phase]
        assert data[-1]["invocations"] == trace
        if phase == "failed":
            assert data[-1]["note"] == expected_note
        diagnostic = data[-1]["error" if phase == "failed" else "note"]
        assert diagnostic == data[0]["error"]
        assert len(diagnostic) == limit
        assert diagnostic.endswith(marker)
        assert reason.startswith(diagnostic.removesuffix(marker))
    finally:
        audit.close()

    reopened = AuditLog(settings)
    try:
        assert not reopened.blocked
    finally:
        reopened.close()


@pytest.mark.parametrize("phase", ["started", "denied"])
def test_admission_or_denial_fsync_failure_latches_even_with_complete_record(
    tmp_path, monkeypatch, phase
) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    actions = {"tool": "write_serial", "capability": "serial_tx"}
    ledger = audit.path.stat()
    real_fsync = os.fsync

    def fail_ledger_sync(fd):
        if os.path.samestat(ledger, os.fstat(fd)):
            raise OSError(errno.EIO, "ledger fsync failed")
        real_fsync(fd)

    try:
        with monkeypatch.context() as patch:
            patch.setattr(os, "fsync", fail_ledger_sync)
            if phase == "started":
                with pytest.raises(StartupError, match="before hardware I/O.*ledger fsync failed"):
                    audit.started(**actions, target={}, invocations=[], input_sha256=None)
            else:
                with pytest.raises(OSError, match="ledger fsync failed"):
                    audit.deny(**actions, reason="denial evidence")
        assert audit.blocked
        audit.close()
        audit.open()
        with pytest.raises(IndeterminateAuditError, match="writes are blocked"):
            audit.started(**actions, target={}, invocations=[], input_sha256=None)
        with pytest.raises(IndeterminateAuditError, match="writes are blocked"):
            audit.deny(**actions, reason="another denial")
        assert [item["phase"] for item in records(audit.path)] == [phase]
    finally:
        audit.close()


def test_unmatched_started_blocks_writes(tmp_path) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    audit_id = audit.started(
        tool="write_serial",
        capability="serial_tx",
        target={"port": "/dev/ttyUSB0"},
        invocations=[],
        input_sha256=None,
    )
    audit.close()
    reopened = AuditLog(settings)
    assert reopened.blocked
    with pytest.raises(IndeterminateAuditError):
        reopened.started(
            tool="write_serial",
            capability="serial_tx",
            target={},
            invocations=[],
            input_sha256=None,
        )
    assert audit_id in (settings.audit_dir / "write_audit.jsonl").read_text()


def test_operator_resolution_clears_indeterminate(tmp_path) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    audit.started(
        tool="write_serial",
        capability="serial_tx",
        target={},
        invocations=[],
        input_sha256=None,
    )
    audit.close()
    resolved = replace(settings, resolve_indeterminate=True)
    reopened = AuditLog(resolved)
    assert not reopened.blocked
    reopened.started(
        tool="write_serial",
        capability="serial_tx",
        target={},
        invocations=[],
        input_sha256=None,
    )


def test_latch_blocks_future_writes(tmp_path) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    reason = "CAN adapter may be in normal mode"
    audit.latch(reason)
    assert audit.blocked
    with pytest.raises(IndeterminateAuditError) as error:
        audit.started(
            tool="send_can_frames",
            capability="can_tx",
            target={},
            invocations=[],
            input_sha256=None,
        )
    assert reason not in str(error.value)
    assert records(audit.path)[0]["error"] == reason
    audit.close()


def test_explicit_latch_rejects_invalid_id_before_mutating_state(tmp_path) -> None:
    audit = AuditLog(make_settings(tmp_path))
    try:
        history = audit.path.read_bytes()
        with pytest.raises(ValueError, match="audit_id"):
            audit.latched(
                _fixture_audit_id(0xAB).upper(),
                tool="write_serial",
                capability="serial_tx",
                reason="test latch",
            )

        assert audit.admission_state() == "ready"
        assert not audit._latched
        assert audit.path.read_bytes() == history
    finally:
        audit.close()


def test_audit_directory_permissions(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path)
    settings.workspace.mkdir()
    settings.workspace.chmod(0o755)
    mkdir = os.mkdir

    def check_workspace_mode(name, mode=0o777, *, dir_fd=None):
        if name == ".audit":
            assert dir_fd is not None
            assert (os.fstat(dir_fd).st_mode & 0o777) == 0o700
        return mkdir(name, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "mkdir", check_workspace_mode)
    AuditLog(settings).close()
    assert (settings.audit_dir.stat().st_mode & 0o777) == 0o700
    path = settings.audit_dir / "write_audit.jsonl"
    assert (path.stat().st_mode & 0o777) == 0o600


def test_audit_repairs_existing_ledger_mode_without_changing_history(tmp_path) -> None:
    settings = make_settings(tmp_path)
    settings.audit_dir.mkdir(parents=True)
    ledger = settings.audit_dir / "write_audit.jsonl"
    history = f'{{"phase":"denied","audit_id":"{_fixture_audit_id(1)}"}}\n'.encode()
    ledger.write_bytes(history)
    ledger.chmod(0o644)

    AuditLog(settings).close()

    assert ledger.stat().st_mode & 0o777 == 0o600
    assert ledger.read_bytes() == history


def test_audit_open_failure_is_startup_error(tmp_path) -> None:
    settings = make_settings(tmp_path)
    settings.audit_dir.parent.mkdir(parents=True, exist_ok=True)
    settings.audit_dir.write_text("not a directory")
    with pytest.raises(StartupError):
        AuditLog(settings)


def test_audit_rejects_directory_symlink_without_chmodding_target(tmp_path) -> None:
    settings = make_settings(tmp_path)
    settings.workspace.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    outside.chmod(0o755)
    settings.audit_dir.symlink_to(outside, target_is_directory=True)

    with pytest.raises(StartupError):
        AuditLog(settings)

    assert (outside.stat().st_mode & 0o777) == 0o755
    assert not list(outside.iterdir())


@pytest.mark.parametrize("hard_link", [False, True])
def test_audit_rejects_linked_ledger_without_modifying_target(tmp_path, hard_link) -> None:
    settings = make_settings(tmp_path)
    settings.audit_dir.mkdir(parents=True)
    outside = tmp_path / "outside.jsonl"
    outside.write_text("outside\n", encoding="utf-8")
    outside.chmod(0o644)
    ledger = settings.audit_dir / "write_audit.jsonl"
    if hard_link:
        ledger.hardlink_to(outside)
    else:
        ledger.symlink_to(outside)

    with pytest.raises(StartupError):
        AuditLog(settings)

    assert outside.read_text() == "outside\n"
    assert (outside.stat().st_mode & 0o777) == 0o644


def test_audit_does_not_open_fifo_ledger_for_data(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path)
    settings.audit_dir.mkdir(parents=True)
    ledger = settings.audit_dir / "write_audit.jsonl"
    os.mkfifo(ledger)
    ledger.chmod(0o644)
    fifo = ledger.stat()
    open_fd = os.open

    def reject_data_open(name, flags, *args, **kwargs):
        if not flags & os.O_PATH:
            if name == ledger.name or os.fspath(name) == str(ledger):
                pytest.fail("opened the audit FIFO for data before checking its type")
            if isinstance(name, str) and name.startswith("/proc/self/fd/"):
                pinned = os.fstat(int(name.rsplit("/", 1)[-1]))
                assert not os.path.samestat(fifo, pinned), "reopened a pinned audit FIFO for data"
        return open_fd(name, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", reject_data_open)
    with pytest.raises(StartupError, match="must be a singly linked, server-owned regular file"):
        AuditLog(settings)

    after = ledger.stat()
    assert os.path.samestat(fifo, after)
    assert after.st_mode == fifo.st_mode


@pytest.mark.parametrize("resolve", [False, True])
def test_audit_rejects_malformed_outstanding_marker_without_clearance(tmp_path, resolve) -> None:
    settings = replace(make_settings(tmp_path), resolve_indeterminate=resolve)
    audit = AuditLog(settings)
    audit.close()
    marker = settings.audit_dir / ".write_audit.outstanding.not-an-audit-id"
    marker.touch()
    marker.chmod(0o600)
    original = marker.stat()
    history = audit.path.read_bytes()

    with pytest.raises(StartupError, match="invalid outstanding marker"):
        AuditLog(settings).close()

    assert os.path.samestat(original, marker.stat())
    assert marker.stat().st_mode & 0o777 == 0o600
    assert marker.read_bytes() == b""
    assert audit.path.read_bytes() == history


@pytest.mark.parametrize("resolve", [False, True])
def test_audit_rejects_symlink_outstanding_marker(tmp_path, resolve) -> None:
    settings = replace(make_settings(tmp_path), resolve_indeterminate=resolve)
    audit = AuditLog(settings)
    audit.close()
    outside = tmp_path / "outside"
    outside.write_bytes(b"untouched")
    marker = settings.audit_dir / f".write_audit.outstanding.{_fixture_audit_id(1)}"
    marker.symlink_to(outside)

    with pytest.raises(StartupError, match="invalid outstanding marker"):
        AuditLog(settings)

    assert marker.is_symlink()
    assert outside.read_bytes() == b"untouched"
    assert records(audit.path) == []
    marker.unlink()
    AuditLog(settings).close()


def test_audit_rejects_nonprivate_outstanding_marker_without_repair(tmp_path) -> None:
    settings = replace(make_settings(tmp_path), resolve_indeterminate=True)
    audit = AuditLog(settings)
    audit.close()
    marker = settings.audit_dir / f".write_audit.outstanding.{_fixture_audit_id(1)}"
    marker.touch()
    marker.chmod(0o644)

    with pytest.raises(StartupError, match="invalid outstanding marker"):
        AuditLog(settings)
    assert marker.stat().st_mode & 0o777 == 0o644
    assert records(audit.path) == []


@pytest.mark.parametrize("resolve", [False, True])
def test_audit_rejects_nonempty_outstanding_marker_without_clearance(tmp_path, resolve) -> None:
    settings = replace(make_settings(tmp_path), resolve_indeterminate=resolve)
    audit = AuditLog(settings)
    try:
        audit_id = audit.started(
            tool="write_serial", capability="serial_tx", target={}, invocations=[], input_sha256=None
        )
    finally:
        audit.close()
    marker = audit.directory / f".write_audit.outstanding.{audit_id}"
    content = b"unexpected marker contents\n"
    marker.write_bytes(content)
    ledger = audit.path.read_bytes()

    with pytest.raises(StartupError, match="invalid outstanding marker"):
        AuditLog(settings).close()

    assert marker.read_bytes() == content
    assert audit.path.read_bytes() == ledger


@pytest.mark.parametrize("resolve", [False, True])
@pytest.mark.parametrize("checkpoint", ["replay", "listing"])
def test_audit_startup_refuses_marker_set_changed_during_replay(tmp_path, monkeypatch, resolve, checkpoint) -> None:
    settings = make_settings(tmp_path)
    with closing(AuditLog(settings)) as before:
        ledger = before.path
    original = settings.audit_dir / f".write_audit.outstanding.{_fixture_audit_id(1)}"
    original.touch(mode=0o600)
    introduced = settings.audit_dir / f".write_audit.outstanding.{_fixture_audit_id(2)}"
    method = "_replay" if checkpoint == "replay" else "_read_outstanding"
    read = getattr(AuditLog, method)

    def introduce_after_read(audit, fd):
        result = read(audit, fd)
        introduced.touch(mode=0o600)
        return result

    with monkeypatch.context() as patch:
        patch.setattr(AuditLog, method, introduce_after_read)
        with pytest.raises(StartupError, match="audit marker directory .* changed during startup replay"):
            AuditLog(replace(settings, resolve_indeterminate=resolve)).close()
    assert original.is_file() and introduced.is_file()
    assert records(ledger) == []
    with closing(AuditLog(settings)) as replayed:
        assert replayed.admission_state() == "latched"


def test_audit_does_not_admit_with_marker_added_during_clearance(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path)
    with closing(AuditLog(settings)) as before:
        ledger = before.path
    original_id, introduced_id = _fixture_audit_id(1), _fixture_audit_id(2)
    original = settings.audit_dir / f".write_audit.outstanding.{original_id}"
    introduced = settings.audit_dir / f".write_audit.outstanding.{introduced_id}"
    original.touch(mode=0o600)
    append = AuditLog._append

    def append_before_addition(audit, record):
        append(audit, record)
        if record["phase"] == "operator_cleared":
            introduced.touch(mode=0o600)

    with monkeypatch.context() as patch:
        patch.setattr(AuditLog, "_append", append_before_addition)
        with pytest.raises(IndeterminateAuditError, match="outstanding audit marker changed"):
            AuditLog(replace(settings, resolve_indeterminate=True)).close()
    assert not original.exists() and introduced.is_file()
    assert [(row["audit_id"], row["phase"]) for row in records(ledger)] == [(original_id, "operator_cleared")]
    with closing(AuditLog(settings)) as replayed:
        with pytest.raises(IndeterminateAuditError, match=introduced_id):
            replayed.require_admission()


def test_audit_replays_locked_ledger_not_replacement_path(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path)
    settings.audit_dir.mkdir(parents=True)
    ledger = settings.audit_dir / "write_audit.jsonl"
    history = f'{{"phase":"started","audit_id":"{_fixture_audit_id(1)}"}}\n'.encode()
    ledger.write_bytes(history)
    ledger.chmod(0o644)
    outside = tmp_path / "outside.jsonl"
    outside.write_bytes(b"untouched")
    outside.chmod(0o644)
    original = settings.audit_dir / "original.jsonl"
    flock = fcntl.flock

    def replace_after_lock(fd, operation):
        flock(fd, operation)
        if stat.S_ISDIR(os.fstat(fd).st_mode):
            return
        ledger.rename(original)
        ledger.symlink_to(outside)

    def reject_replay(log, fd):
        pytest.fail("replayed the audit ledger after its directory entry was replaced")

    monkeypatch.setattr(fcntl, "flock", replace_after_lock)
    monkeypatch.setattr(AuditLog, "_replay", reject_replay)
    with pytest.raises(StartupError, match="changed before startup replay"):
        AuditLog(settings)

    assert original.stat().st_mode & 0o777 == 0o644
    assert original.read_bytes() == history
    assert ledger.is_symlink()
    assert outside.stat().st_mode & 0o777 == 0o644
    assert outside.read_bytes() == b"untouched"


def test_audit_preserves_pinned_evidence_and_fails_on_detached_directory(tmp_path) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    action = {"tool": "write_serial", "capability": "serial_tx"}
    audit_id = audit.started(**action, target={}, invocations=[], input_sha256=None)
    try:
        original = settings.audit_dir.rename(settings.workspace / "original")
        outside = tmp_path / "outside"
        outside.mkdir()
        settings.audit_dir.symlink_to(outside, target_is_directory=True)

        # An already-started operation still records its observed terminal
        # outcome, but the detached ledger cannot discharge its marker.
        marker_name = f".write_audit.outstanding.{audit_id}"
        assert (original / marker_name).is_file()
        assert not (outside / marker_name).exists()
        (outside / marker_name).write_bytes(b"untouched")

        with pytest.raises(IndeterminateAuditError, match="Audit history changed"):
            audit.completed(audit_id, **action)
        assert [item["phase"] for item in records(original / audit.path.name)] == ["started", "completed"]
        assert (original / marker_name).is_file()
        assert audit.admission_state() == "latched"
        assert (outside / marker_name).read_bytes() == b"untouched"
    finally:
        audit.close()


def test_audit_refuses_new_operation_if_public_ledger_was_replaced(tmp_path) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    saved = audit.path.with_name("original.jsonl")
    audit.path.rename(saved)
    audit.path.write_text("", encoding="utf-8")
    audit.path.chmod(0o600)
    try:
        with pytest.raises(IndeterminateAuditError, match="Audit history changed"):
            audit.started(tool="write_serial", capability="serial_tx", target={}, invocations=[], input_sha256=None)
        assert audit.admission_state() == "latched"
        assert saved.stat().st_size == audit.path.stat().st_size == 0
        assert not list(settings.audit_dir.glob(".write_audit.outstanding.*"))
    finally:
        audit.close()


@pytest.mark.parametrize("replace_directory", [False, True])
def test_audit_workspace_lease_survives_history_replacement(tmp_path, replace_directory) -> None:
    settings = make_settings(tmp_path)
    action = {"tool": "fixture", "capability": "serial_tx"}
    with closing(AuditLog(settings)) as owner, closing(
        AuditLog(replace(settings, resolve_indeterminate=True), open_now=False)
    ) as contender:
        active = owner.started(**action, target={}, invocations=[], input_sha256=None)
        with owner.dispatch(active):
            pass  # No hardware needed; keep ownership and the durable marker.
        active_marker = f".write_audit.outstanding.{active}"
        if replace_directory:
            original = owner.directory.rename(settings.workspace / "original")
            owner.directory.mkdir(mode=0o700)
            prior_marker = original / active_marker
        else:
            owner.path.rename(owner.path.with_name("original.jsonl"))
            prior_marker = owner.directory / active_marker
        owner.path.touch(mode=0o600)
        pending = _fixture_audit_id(5)
        new_marker = owner.directory / f".write_audit.outstanding.{pending}"
        new_marker.touch(mode=0o600)

        with pytest.raises(StartupError, match="workspace lease"):
            contender.open()
        assert owner.path.read_bytes() == b"" and prior_marker.exists() and new_marker.exists()

        owner.close()
        contender.open()
        assert contender.admission_state() == "ready"
        assert not new_marker.exists()
        cleared = records(contender.path)
        expected = {pending} if replace_directory else {pending, active}
        assert {row["audit_id"] for row in cleared if row["phase"] == "operator_cleared"} == expected
        assert prior_marker.exists() is replace_directory


def test_audit_keeps_ledger_flock_and_releases_workspace_if_it_fails(tmp_path) -> None:
    settings = make_settings(tmp_path)
    with closing(AuditLog(settings)) as initialized:
        path = initialized.path
    with path.open("r+b") as external:
        fcntl.flock(external, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(StartupError, match="ledger lease"):
            AuditLog(settings)
    with closing(AuditLog(settings)) as audit:
        assert audit.admission_state() == "ready"


@pytest.mark.parametrize("change", ["rewrite", "truncate", "chmod"])
@pytest.mark.parametrize("marker_present", [True, False])
def test_terminal_refuses_to_append_to_edited_locked_ledger(tmp_path, change, marker_present) -> None:
    audit = AuditLog(make_settings(tmp_path))
    action = {"tool": "write_serial", "capability": "serial_tx"}
    try:
        audit_id = audit.started(**action, target={}, invocations=[], input_sha256=None)
        marker = audit.directory / f".write_audit.outstanding.{audit_id}"
        before = audit.path.stat()
        if change == "rewrite":
            with audit.path.open("r+b") as handle:
                handle.write(b" " * (before.st_size - 1) + b"\n")
            os.utime(audit.path, ns=(before.st_atime_ns, before.st_mtime_ns))
            after = audit.path.stat()
            assert os.path.samestat(before, after)
            assert (after.st_size, after.st_mtime_ns) == (before.st_size, before.st_mtime_ns)
            assert after.st_ctime_ns != before.st_ctime_ns
        elif change == "truncate":
            audit.path.write_bytes(b"")
        else:
            audit.path.chmod(0o644)
        edited = audit.path.read_bytes()

        if not marker_present:
            marker.unlink()
        reason = "Audit history changed" if marker_present else "outstanding audit marker changed"
        with pytest.raises(IndeterminateAuditError, match=reason):
            audit.completed(
                audit_id, **action, invocations=[{"argv": ["test"], "exit_code": 0, "timed_out": False}]
            )
        assert audit.path.read_bytes() == edited
        assert marker.is_file() is marker_present
        assert audit.admission_state() == "latched"
    finally:
        audit.close()


@pytest.mark.parametrize("checkpoint", ["write", "fsync", "before_clearance"])
def test_terminal_truncation_retains_marker(tmp_path, monkeypatch, checkpoint) -> None:
    audit = AuditLog(make_settings(tmp_path))
    action = {"tool": "write_serial", "capability": "serial_tx"}
    try:
        audit_id = audit.started(**action, target={}, invocations=[], input_sha256=None)
        marker = audit.directory / f".write_audit.outstanding.{audit_id}"
        ledger = audit.path.stat()
        write = os.write
        fsync = os.fsync
        append = audit._append

        def truncate_after_write(fd, data):
            count = write(fd, data)
            if os.path.samestat(ledger, os.fstat(fd)):
                os.ftruncate(fd, 0)
            return count

        def truncate_during_fsync(fd):
            fsync(fd)
            if os.path.samestat(ledger, os.fstat(fd)):
                os.ftruncate(fd, 0)

        def truncate_after_append(record):
            append(record)
            assert [item["phase"] for item in records(audit.path)] == ["started", "completed"]
            audit.path.write_bytes(b"")

        with monkeypatch.context() as patch:
            if checkpoint == "write":
                patch.setattr(os, "write", truncate_after_write)
            elif checkpoint == "fsync":
                patch.setattr(os, "fsync", truncate_during_fsync)
            else:
                patch.setattr(audit, "_append", truncate_after_append)
            with pytest.raises(IndeterminateAuditError, match="Audit history changed"):
                audit.completed(audit_id, **action)
        assert audit.path.read_bytes() == b""
        assert marker.is_file()
        assert audit.admission_state() == "latched"
    finally:
        audit.close()


def test_startup_refuses_ledger_truncated_during_replay(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path)
    audit = AuditLog(settings)
    try:
        audit_id = audit.started(
            tool="write_serial", capability="serial_tx", target={}, invocations=[], input_sha256=None,
        )
    finally:
        audit.close()
    marker = audit.directory / f".write_audit.outstanding.{audit_id}"
    replay = AuditLog._replay

    def truncate_after_replay(log, fd):
        result = replay(log, fd)
        os.ftruncate(fd, 0)
        return result

    monkeypatch.setattr(AuditLog, "_replay", truncate_after_replay)
    with pytest.raises(StartupError, match="changed during startup replay"):
        AuditLog(replace(settings, resolve_indeterminate=True))
    assert audit.path.read_bytes() == b""
    assert marker.is_file()


@pytest.mark.parametrize("checkpoint", ["lock", "replay"])
@pytest.mark.parametrize("resolve", [False, True])
def test_startup_refuses_detached_audit_directory(tmp_path, monkeypatch, checkpoint, resolve) -> None:
    settings = replace(make_settings(tmp_path), resolve_indeterminate=resolve)
    settings.audit_dir.mkdir(parents=True)
    marker_name = f".write_audit.outstanding.{_fixture_audit_id(1)}"
    (settings.audit_dir / marker_name).touch(mode=0o600)
    original = settings.workspace / "original"
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_marker = outside / f".write_audit.outstanding.{_fixture_audit_id(2)}"
    outside_marker.touch()
    flock = fcntl.flock

    def replace_directory():
        settings.audit_dir.rename(original)
        settings.audit_dir.symlink_to(outside, target_is_directory=True)

    if checkpoint == "lock":
        def replace_directory_after_lock(fd, operation):
            flock(fd, operation)
            if stat.S_ISDIR(os.fstat(fd).st_mode):
                return
            replace_directory()

        monkeypatch.setattr(fcntl, "flock", replace_directory_after_lock)
        message = "changed before startup replay"
    else:
        replay = AuditLog._replay

        def replace_directory_during_replay(log, fd):
            result = replay(log, fd)
            replace_directory()
            return result

        monkeypatch.setattr(AuditLog, "_replay", replace_directory_during_replay)
        message = "changed during startup replay"

    with pytest.raises(StartupError, match=message):
        AuditLog(settings)
    assert (original / marker_name).is_file()
    assert outside_marker.is_file()
    assert records(original / "write_audit.jsonl") == []


@pytest.mark.parametrize(
    ("flags", "env"),
    [
        pytest.param([], {}, id="default"),
        pytest.param(
            ["--no-resolve-indeterminate"],
            {"HWBENCH_RESOLVE_INDETERMINATE": "true"},
            id="negative-over-env",
        ),
        pytest.param(
            ["--resolve-indeterminate", "--no-resolve-indeterminate"],
            {"HWBENCH_RESOLVE_INDETERMINATE": "true"},
            id="negative-last",
        ),
    ],
)
def test_latch_persists_across_restart_and_resolves(tmp_path, flags, env) -> None:
    workspace = ["--workspace", str(tmp_path / "workspace")]
    audit = AuditLog(load_settings(workspace, env={}))
    try:
        audit.latch("CAN adapter may be in normal mode")
        latch, = records(audit.path)
    finally:
        audit.close()
    reopened = AuditLog(load_settings([*workspace, *flags], env=env))
    try:
        assert reopened.blocked
        with pytest.raises(IndeterminateAuditError, match=latch["audit_id"]):
            reopened.started(
                tool="send_can_frames",
                capability="can_tx",
                target={},
                invocations=[],
                input_sha256=None,
            )
        assert latch["phase"] == "latched"
        assert records(reopened.path) == [latch]
    finally:
        reopened.close()

    resolved = load_settings(
        [*workspace, "--no-resolve-indeterminate", "--resolve-indeterminate"],
        env={"HWBENCH_RESOLVE_INDETERMINATE": "false"},
    )
    cleared = AuditLog(resolved)
    try:
        assert not cleared.blocked
        assert [(item["phase"], item["audit_id"]) for item in records(cleared.path)] == [
            ("latched", latch["audit_id"]),
            ("operator_cleared", latch["audit_id"]),
        ]
    finally:
        cleared.close()


def test_negative_clearance_flag_still_rejects_malformed_environment() -> None:
    with pytest.raises(StartupError, match="HWBENCH_RESOLVE_INDETERMINATE"):
        load_settings(
            ["--no-resolve-indeterminate"], env={"HWBENCH_RESOLVE_INDETERMINATE": "treu"}
        )


async def test_inventory_distinguishes_startup_policy_from_live_audit_latch(
    write_context, read_only_context, monkeypatch
) -> None:
    monkeypatch.setattr(server_module, "tool_inventory", lambda: (ToolsAvailable(), ToolsDetail()))
    writes = server_module.build_server(context=write_context)
    reads = server_module.build_server(context=read_only_context)

    _, read_only = await reads.call_tool("list_hardware", {})
    assert read_only["writes_enabled"] is False
    assert read_only["write_capabilities"] == []
    assert read_only["write_audit_latched"] is False
    assert read_only["effective_writes_enabled"] is False
    assert read_only["effective_write_capabilities"] == []

    _, healthy = await writes.call_tool("list_hardware", {})
    capabilities = sorted(write_context.settings.policy.capabilities)
    assert healthy["writes_enabled"] is True
    assert healthy["write_capabilities"] == capabilities
    assert healthy["write_audit_latched"] is False
    assert healthy["effective_writes_enabled"] is True
    assert healthy["effective_write_capabilities"] == [cap for cap in capabilities if cap != "can_tx"]

    write_context.audit.close()
    _, closed = await writes.call_tool("list_hardware", {})
    assert closed["writes_enabled"] is True
    assert closed["write_audit_latched"] is False
    assert closed["effective_writes_enabled"] is False
    assert closed["effective_write_capabilities"] == []
    write_context.audit.open()

    secret = "sensitive test-only backend detail"
    write_context.audit.latch(secret)
    content, latched = await writes.call_tool("list_hardware", {})
    assert latched["writes_enabled"] is True
    assert latched["write_capabilities"] == capabilities
    assert latched["write_audit_latched"] is True
    assert latched["effective_writes_enabled"] is False
    assert latched["effective_write_capabilities"] == []
    assert secret not in repr((content, latched))
    write_context.audit.close()
    read_only_context.audit.close()


async def test_inventory_reports_unknown_marker_before_any_write_attempt(write_context, monkeypatch):
    monkeypatch.setattr(server_module, "tool_inventory", lambda: (ToolsAvailable(), ToolsDetail()))
    app = server_module.build_server(context=write_context)
    _, before = await app.call_tool("list_hardware", {})
    assert before["effective_writes_enabled"] is True
    marker = write_context.audit.directory / f".write_audit.outstanding.{_fixture_audit_id(1)}"
    marker.touch(mode=0o600)
    _, after = await app.call_tool("list_hardware", {})
    assert after["write_audit_latched"] is True
    assert after["effective_write_capabilities"] == [] and marker.is_file()


async def test_inventory_reports_ledger_drift_before_any_write_attempt(write_context, monkeypatch, request):
    audit = write_context.audit
    request.addfinalizer(audit.close)
    monkeypatch.setattr(server_module, "tool_inventory", lambda: (ToolsAvailable(), ToolsDetail()))
    app = server_module.build_server(context=write_context)
    _, healthy = await app.call_tool("list_hardware", {})
    assert healthy["effective_writes_enabled"] is True

    audit.path.rename(audit.path.with_name("detached.jsonl"))
    audit.path.touch(mode=0o600)
    _, replaced = await app.call_tool("list_hardware", {})

    assert replaced["writes_enabled"] is True
    assert replaced["write_audit_latched"] is True
    assert replaced["effective_write_capabilities"] == []
    assert replaced["effective_writes_enabled"] is False


@pytest.mark.parametrize("opt_in", [False, True])
async def test_inventory_can_only_requires_separate_transmit_opt_in(write_context, monkeypatch, request, opt_in):
    request.addfinalizer(write_context.audit.close)
    write_context.settings = replace(
        write_context.settings,
        policy=WritePolicy(enabled=True, capabilities=frozenset({"can_tx"})),
        allow_unconfirmed_can_tx=opt_in,
    )
    monkeypatch.setattr(server_module, "tool_inventory", lambda: (ToolsAvailable(), ToolsDetail()))
    server = server_module.build_server(context=write_context)

    _, result = await server.call_tool("list_hardware", {})

    assert result["writes_enabled"] is True
    assert result["write_capabilities"] == ["can_tx"]
    assert result["effective_writes_enabled"] is opt_in
    assert result["effective_write_capabilities"] == (["can_tx"] if opt_in else [])


@pytest.mark.parametrize(
    ("tool", "args"),
    [
        ("dump_spi_flash_verified", {"output_filename": "dump.bin"}),
        ("erase_spi_flash_chip", {"chip_name": "SST25VF016B", "pre_erase_dump_sha256": "1" * 64}),
        ("write_serial", {"device_alias_or_port": "missing", "baudrate": 115200, "payload": "hi"}),
        ("send_can_frames", {"device_alias_or_port": "missing", "can_bitrate": 500000, "frames": [{"id": "1"}]}),
        ("control_jtag_target", {"action": "halt", "target_cfg": "target/nrf52.cfg"}),
        ("jtag_probe_and_dump", {"target_cfg": "target/nrf52.cfg"}),
        ("write_spi_flash_verified", {"image_path": "image.bin"}),
        ("jtag_write_image", {"image_path": "image.bin", "target_cfg": "target/nrf52.cfg", "start_address": "0x0"}),
    ],
)
@pytest.mark.parametrize(
    ("state", "error"),
    [
        ("latched", "indeterminate_audit:.*writes are latched"),
        ("closed", "startup_error:.*audit log is not open"),
        ("poisoned", "indeterminate_audit:.*Creating an outstanding audit marker failed"),
    ],
)
async def test_gated_call_refuses_before_offline_preparation_when_audit_unavailable(
    write_context, monkeypatch, tool, args, state, error,
) -> None:
    ctx = write_context
    app = server_module.build_server(context=ctx)
    if state == "latched":
        ctx.audit.latch("earlier indeterminate operation")
    elif state == "closed":
        ctx.audit.close()
    else:
        def fail_marker(audit_id):
            raise OSError("test marker failure")

        with monkeypatch.context() as patch:
            patch.setattr(ctx.audit, "_mark_outstanding", fail_marker)
            with pytest.raises(StartupError, match="before hardware I/O"):
                ctx.audit.started(
                    tool="write_serial", capability="serial_tx", target={}, invocations=[], input_sha256=None,
                )
    history = ctx.audit.path.read_bytes()

    def unexpected_preparation(*args, **kwargs):
        pytest.fail("an unavailable audit must refuse before staging, qualification or adapter discovery")

    monkeypatch.setattr(server_module, "stage_file", unexpected_preparation)
    monkeypatch.setattr(server_module.openocd_reader, "qualify_target", unexpected_preparation)
    monkeypatch.setattr(ctx, "detected", unexpected_preparation)
    try:
        with pytest.raises(ToolError, match=error):
            await app.call_tool(tool, args)
        assert ctx.audit.path.read_bytes() == history
    finally:
        ctx.audit.close()


async def test_latch_after_staging_still_blocks_durable_admission(write_context, monkeypatch) -> None:
    ctx = write_context
    app = server_module.build_server(context=ctx)
    image = ctx.settings.workspace / "image.bin"
    image.write_bytes(b"test image")
    stage, lock = server_module.stage_file, server_module.device_lock
    staged_fds = []

    def capture_staged_fd(*args, **kwargs):
        artifact, digest = stage(*args, **kwargs)
        staged_fds.append((artifact.fd, os.fstat(artifact.fd)))
        return artifact, digest

    @contextmanager
    def latch_at_device_lock(lock_id):
        with lock(lock_id):
            (fd, _), = staged_fds
            assert os.pread(fd, 10, 0) == b"test image"
            ctx.audit.latch("another operation became indeterminate before durable admission")
            yield

    def unexpected_hardware(*args, **kwargs):
        pytest.fail("the durable admission check must stop hardware I/O after the latch")

    monkeypatch.setattr(server_module, "stage_file", capture_staged_fd)
    monkeypatch.setattr(server_module, "device_lock", latch_at_device_lock)
    monkeypatch.setattr(server_module.flashrom_writer, "write_verified", unexpected_hardware)
    try:
        with pytest.raises(ToolError, match="indeterminate_audit:.*writes are latched"):
            await app.call_tool("write_spi_flash_verified", {"image_path": image.name})
        (fd, staged_stat), = staged_fds
        try:
            assert not os.path.samestat(staged_stat, os.fstat(fd))
        except OSError as exc:
            assert exc.errno == errno.EBADF
        assert [event["phase"] for event in records(ctx.audit.path)] == ["latched"]
    finally:
        ctx.audit.close()


@pytest.mark.parametrize(
    ("tool", "args", "code"),
    [
        ("capture_serial", {"device_alias_or_port": "waveshare_can_a"}, "device_class_error"),
        ("estimate_uart_baud", {"device_alias_or_port": "absent_uart"}, "adapter_not_found"),
        ("listen_can", {"device_alias_or_port": "isolated_multibus"}, "adapter_not_found"),
        ("probe_spi_flash", {}, "wrong_adapter_mode"),
        ("jtag_probe_and_dump", {}, "wrong_adapter_mode"),
    ],
)
async def test_passive_diagnostic_adapter_refusals_are_audited(
    read_only_context, tool, args, code
) -> None:
    ctx = read_only_context
    if tool == "probe_spi_flash":
        ctx.detected_override = jtag_census()
    try:
        with pytest.raises(ToolError, match=rf"{code}:"):
            await server_module.build_server(context=ctx).call_tool(tool, args)
        event, = records(ctx.audit.path)
        assert (event["tool"], event["phase"], event["capability"]) == (tool, "denied", None)
        assert event["error"].startswith(f"{code}:")
        assert event["invocations"] == []
        assert not ctx.audit.blocked
    finally:
        ctx.audit.close()


@pytest.mark.parametrize("tool", ["probe_spi_flash", "jtag_probe_and_dump"])
async def test_passive_usb_probe_audits_refusal_after_revalidation(read_only_context, monkeypatch, tool) -> None:
    ctx = read_only_context
    is_spi = tool == "probe_spi_flash"
    initial = DetectedDevices([ch347()], spi_pids=(0x55DB,)) if is_spi else jtag_census()
    fresh = DetectedDevices([], spi_pids=(), jtag_pids=())
    scans = iter((initial, fresh))

    def census(*, ch347_only):
        assert ch347_only
        return next(scans)

    monkeypatch.setattr(ctx, "detected", census)

    def unexpected_probe(*args, **kwargs):
        pytest.fail("backend launched after the physical adapter disappeared")

    if is_spi:
        monkeypatch.setattr(server_module.flashrom_reader, "probe", unexpected_probe)
    else:
        monkeypatch.setattr(server_module.openocd_reader, "run_openocd", unexpected_probe)
    reason = "no physical CH347 SPI backend found" if is_spi else "no longer attached while locked"
    try:
        with pytest.raises(ToolError, match=rf"adapter_not_found:.*{reason}"):
            await server_module.build_server(context=ctx).call_tool(tool, {})
        event, = records(ctx.audit.path)
        assert (event["tool"], event["phase"], event["capability"]) == (tool, "denied", None)
        assert event["error"].startswith("adapter_not_found:")
    finally:
        ctx.audit.close()


async def test_live_diagnostics_do_not_depend_on_healthy_audit_storage(
    write_context, monkeypatch
) -> None:
    ctx = write_context
    app = server_module.build_server(context=ctx)
    ctx.audit.latch("existing hardware latch")
    selector = {"device_alias_or_port": "not_present"}
    ledger = ctx.audit.path.stat()
    real_write = os.write
    attempted = 0

    def short_then_fail(fd, payload):
        nonlocal attempted
        if not os.path.samestat(ledger, os.fstat(fd)):
            return real_write(fd, payload)
        attempted += 1
        if attempted == 1:
            return real_write(fd, payload[:1])
        raise OSError(errno.ENOSPC, "private audit storage failure detail")

    try:
        with pytest.raises(ToolError, match=r"adapter_not_found:.*not_present") as error:
            await app.call_tool("capture_serial", selector)
        assert "audit log is unavailable" not in str(error.value)
        assert [event["phase"] for event in records(ctx.audit.path)] == ["latched", "denied"]

        with monkeypatch.context() as patch:
            patch.setattr(os, "write", short_then_fail)
            with pytest.raises(
                ToolError, match=r"adapter_not_found:.*not_present.*audit log is unavailable"
            ) as error:
                await app.call_tool("capture_serial", selector)
        assert "private audit storage failure detail" not in str(error.value)
        assert attempted == 2
        corrupt = ctx.audit.path.read_bytes()
        assert corrupt.endswith(b"\n{")
        with pytest.raises(ToolError, match=r"adapter_not_found:.*audit log is unavailable"):
            await app.call_tool("capture_serial", selector)
        assert ctx.audit.path.read_bytes() == corrupt

        # A successful read or a non-adapter refusal needs no denial append.
        _, estimate = await app.call_tool(
            "estimate_uart_baud", {"device_alias_or_port": "isolated_multibus", "candidate_bauds": [-1]}
        )
        assert estimate["rejected_bauds"] == [-1]
        with pytest.raises(ToolError, match="baudrate") as error:
            await app.call_tool("capture_serial", {"device_alias_or_port": "isolated_multibus", "baudrate": -1})
        assert "audit log is unavailable" not in str(error.value)
        assert ctx.audit.path.read_bytes() == corrupt
    finally:
        ctx.audit.close()

    with pytest.raises(ToolError, match=r"adapter_not_found:.*audit log is unavailable"):
        await app.call_tool("capture_serial", selector)
    assert ctx.audit.path.read_bytes() == corrupt


def test_write_tool_records_started_and_completed(write_context, monkeypatch) -> None:
    from waveshare_bench_mcp.server import build_server

    def fake_write(**kwargs):
        return 4, b"ok", None, "deadbeef", False, None

    monkeypatch.setattr(server_module, "serial_write", fake_write)
    server = build_server(context=write_context)
    result = asyncio.run(
        server.call_tool(
            "write_serial",
            {"device_alias_or_port": "isolated_multibus", "baudrate": 115200, "payload": "ping"},
        )
    )
    payload = result[1]
    audit_id = payload["audit_id"]
    records = [
        json.loads(line)
        for line in (write_context.settings.audit_dir / "write_audit.jsonl").read_text().splitlines()
    ]
    phases = [record["phase"] for record in records if record["audit_id"] == audit_id]
    assert phases == ["started", "completed"]


_UART_ARGS = {"device_alias_or_port": "isolated_multibus", "baudrate": 115200, "payload": "ping"}


@pytest.mark.parametrize("phase", ["completed", "failed"])
async def test_missing_marker_after_dispatch_retains_observed_serial_trace(write_context, monkeypatch, phase) -> None:
    audit = write_context.audit
    app = server_module.build_server(context=write_context)
    action = {"tool": "write_serial", "capability": "serial_tx"}

    class Port:
        def write(self, payload):
            return len(payload)

    def traced_backend(*, payload, **kwargs):
        written = audit_module.record_serial_write(Port(), payload, operation="uart_payload")
        _, started = records(audit.path)
        assert started["phase"] == "started"
        (audit.directory / f".write_audit.outstanding.{started['audit_id']}").unlink()
        if phase == "failed":
            raise OSError("test backend failed after write")
        return written, b"", None, "", False, None

    monkeypatch.setattr(server_module, "serial_write", traced_backend)
    try:
        running = audit.started(**action, target={}, invocations=[], input_sha256=None)
        with audit.dispatch(running):
            pass
        with pytest.raises(ToolError, match="indeterminate_audit:.*outstanding audit marker changed"):
            await app.call_tool("write_serial", _UART_ARGS)
        with pytest.raises(IndeterminateAuditError, match="outstanding audit marker changed"):
            audit.require_admission()
        audit.completed(running, **action)

        peer_start, started, latched, peer_terminal = records(audit.path)
        assert (peer_start["phase"], peer_terminal["phase"]) == ("started", "completed")
        assert peer_start["audit_id"] == peer_terminal["audit_id"] == running
        missing = started["audit_id"]
        assert latched["audit_id"] == missing
        assert (latched["phase"], latched["observed_phase"]) == ("latched", phase)
        assert latched["target"] == started["target"]
        digest = hashlib.sha256(b"ping").hexdigest()
        assert latched["input_sha256"] == started["input_sha256"] == digest
        assert latched["invocations"] == [{
            "kind": "serial_write", "operation": "uart_payload", "requested_bytes": 4,
            "sha256": digest, "accepted_bytes": 4, "error_type": None,
        }]
        if phase == "completed":
            assert latched["outcome"] == {"bytes_written": 4}
            assert latched["error"] is None
        else:
            assert "outcome" not in latched
            assert latched["error"] == "OSError: test backend failed after write"
        assert not list(audit.directory.glob(".write_audit.outstanding.*"))
    finally:
        audit.close()

    reopened = AuditLog(write_context.settings)
    try:
        with pytest.raises(IndeterminateAuditError, match=missing):
            reopened.require_admission()
    finally:
        reopened.close()


async def test_truncate_after_durable_start_refuses_first_dispatch(write_context, monkeypatch) -> None:
    audit = write_context.audit
    app = server_module.build_server(context=write_context)
    grant = server_module._WriteGate.grant
    markers = []
    launches = []

    def truncate_before_grant(gate):
        started, = records(audit.path)
        assert started["phase"] == "started"
        marker = audit.directory / f".write_audit.outstanding.{started['audit_id']}"
        assert marker.is_file()
        markers.append(marker)
        audit.path.write_bytes(b"")
        grant(gate)

    def unexpected_write(**kwargs):
        launches.append(kwargs)
        pytest.fail("a truncated durable start must not authorize hardware I/O")

    monkeypatch.setattr(server_module._WriteGate, "grant", truncate_before_grant)
    monkeypatch.setattr(server_module, "serial_write", unexpected_write)
    try:
        with pytest.raises(ToolError, match="indeterminate_audit: Audit history changed"):
            await app.call_tool("write_serial", _UART_ARGS)
        marker, = markers
        assert marker.is_file()
        assert launches == []
        assert audit.path.read_bytes() == b""
        assert audit.admission_state() == "latched"
    finally:
        audit.close()


@pytest.mark.parametrize("change", ["removed", "replaced", "retimed"])
async def test_changed_marker_after_durable_start_refuses_first_dispatch(write_context, monkeypatch, change) -> None:
    audit = write_context.audit
    app = server_module.build_server(context=write_context)
    grant = server_module._WriteGate.grant
    observed = []

    def change_before_grant(gate):
        started, = records(audit.path)
        assert started["phase"] == "started"
        marker = audit.directory / f".write_audit.outstanding.{started['audit_id']}"
        original = marker.stat()
        if change == "removed":
            marker.unlink()
        elif change == "replaced":
            marker.rename(audit.directory / "saved-marker")
            marker.touch(mode=0o600)
            assert not os.path.samestat(original, marker.stat())
        else:
            # Keep the same inode and mode; only its generation changes.
            os.utime(marker, ns=(original.st_atime_ns, original.st_mtime_ns - 1_000_000_000))
            assert os.path.samestat(original, marker.stat())
        observed.append((marker, None if change == "removed" else marker.stat()))
        grant(gate)

    def unexpected_write(**kwargs):
        pytest.fail("a changed outstanding marker must not authorize hardware I/O")

    monkeypatch.setattr(server_module, "serial_write", unexpected_write)
    try:
        with monkeypatch.context() as patch:
            patch.setattr(server_module._WriteGate, "grant", change_before_grant)
            with pytest.raises(ToolError, match="indeterminate_audit:.*outstanding audit marker changed"):
                await app.call_tool("write_serial", _UART_ARGS)
        with pytest.raises(ToolError, match="indeterminate_audit:.*outstanding audit marker changed"):
            await app.call_tool("write_serial", _UART_ARGS)
        (marker, expected), = observed
        if expected is None:
            assert not marker.exists()
        else:
            assert marker.stat() == expected
        assert [event["phase"] for event in records(audit.path)] == ["started"]
        assert audit.admission_state() == "latched"
    finally:
        audit.close()

    reopened = AuditLog(write_context.settings)
    try:
        assert reopened.blocked
    finally:
        reopened.close()


class _WorkerPause:
    def __init__(self):
        self.loop = asyncio.get_running_loop()
        self.reached = asyncio.Event()
        self.resume = Event()

    def block(self):
        self.loop.call_soon_threadsafe(self.reached.set)
        assert self.resume.wait(timeout=10), "test did not release the hardware worker"


@pytest.mark.parametrize("winner", ["latch", "dispatch"])
async def test_peer_latch_is_ordered_with_first_dispatch(write_context, monkeypatch, winner) -> None:
    ctx = write_context
    boundary = _WorkerPause()
    backend = _WorkerPause()
    launches = []
    commit_gate = None

    if winner == "latch":
        dispatch = ctx.audit.dispatch

        @contextmanager
        def pause_before_dispatch(audit_id):
            boundary.block()
            with dispatch(audit_id):
                yield

        monkeypatch.setattr(ctx.audit, "dispatch", pause_before_dispatch)
    else:
        commit_dispatch = server_module._WriteGate._commit_dispatch

        def pause_before_commit(gate):
            nonlocal commit_gate
            commit_gate = gate
            boundary.block()
            commit_dispatch(gate)

        monkeypatch.setattr(server_module._WriteGate, "_commit_dispatch", pause_before_commit)

    def write_backend(*, payload, **kwargs):
        launches.append(payload)
        backend.block()
        return len(payload), b"", None, "", False, None

    lock_available = boundary.loop.create_future()

    def peer_latch():
        # Probe the old check-to-commit gap from a different thread without
        # waiting for the worker to move past it.
        acquired = ctx.audit._lock.acquire(blocking=False)
        if acquired:
            ctx.audit._lock.release()
        boundary.loop.call_soon_threadsafe(lock_available.set_result, acquired)
        with ctx.audit._lock:
            if commit_gate is not None:
                assert commit_gate.hardware_dispatched
            ctx.audit.latch("peer left hardware state unknown")

    monkeypatch.setattr(server_module, "serial_write", write_backend)
    app = server_module.build_server(context=ctx)
    call = asyncio.create_task(app.call_tool("write_serial", _UART_ARGS))
    tasks = [call]
    try:
        with anyio.fail_after(5):
            await boundary.reached.wait()
            peer = asyncio.create_task(asyncio.to_thread(peer_latch))
            tasks.append(peer)
            assert await asyncio.shield(lock_available) is (winner == "latch")
            if winner == "latch":
                await asyncio.shield(peer)
                boundary.resume.set()
                with pytest.raises(ToolError, match="indeterminate_audit:.*writes are latched"):
                    await asyncio.shield(call)
                assert launches == []
            else:
                boundary.resume.set()
                await backend.reached.wait()
                # The peer must persist its latch before the backend is let
                # finish, and the committed worker must still record evidence.
                await asyncio.shield(peer)
                assert launches == [b"ping"]
                backend.resume.set()
                await asyncio.shield(call)
    finally:
        boundary.resume.set()
        backend.resume.set()
        with anyio.fail_after(5):
            await asyncio.gather(*tasks, return_exceptions=True)

    started, latched, terminal = records(ctx.audit.path)
    assert started["phase"] == "started" and latched["phase"] == "latched"
    assert started["audit_id"] == terminal["audit_id"] != latched["audit_id"]
    if winner == "latch":
        assert terminal["phase"] == "failed"
        assert terminal["invocations"] == []
    else:
        assert terminal["phase"] == "completed"
        assert terminal["outcome"] == {"bytes_written": 4}


async def _cancel_paused_call(call, pause, cancellation, check_paused=None, *, worker_notified=None):
    cancellations = []

    async def request(*, task_status):
        with anyio.CancelScope() as scope:
            task_status.started((asyncio.current_task(), scope))
            try:
                await call()
            except asyncio.CancelledError as exc:
                cancellations.append(exc)

    async with anyio.create_task_group() as group:
        task, scope = await group.start(request)
        try:
            with anyio.fail_after(5):
                await pause.reached.wait()
                if cancellation == "anyio":
                    scope.cancel()
                else:
                    task.cancel("original request cancellation")
                if worker_notified is not None:
                    # Let the worker enqueue readiness before the event loop
                    # can deliver the queued request cancellation.
                    pause.resume.set()
                    assert worker_notified.wait(timeout=5)
                else:
                    await anyio.wait_all_tasks_blocked()
                    for message in ("second cancellation", "third cancellation"):
                        assert not task.done()
                        task.cancel(message)
                        await anyio.wait_all_tasks_blocked()
                    assert not task.done()
                    assert cancellations == []
                    await check_paused()
        finally:
            pause.resume.set()

    cancelled, = cancellations
    if cancellation == "native":
        assert str(cancelled) == "original request cancellation"


@pytest.fixture
def cancellation_context(write_context, request):
    request.addfinalizer(write_context.audit.close)
    return write_context


class _InterruptedDriver(BaseException):
    pass


@pytest.mark.parametrize("cancellation", ["native", "anyio"])
@pytest.mark.parametrize("outcome", ["success", "short", "interrupt", "post_transmit"])
async def test_cancelled_uart_records_real_outcome_and_holds_lock(
    cancellation_context, monkeypatch, cancellation, outcome,
) -> None:
    ctx = cancellation_context
    pause = _WorkerPause()
    lock_id = next(item.lock_id for item in ctx.detected() if item.alias == _UART_ARGS["device_alias_or_port"])
    writes = []
    closed = []

    class Port:
        out_waiting = 0

        def write(self, data):
            writes.append(data)
            pause.block()
            if outcome == "interrupt":
                raise _InterruptedDriver("USB submission interrupted")
            return len(data) - (outcome == "short")

        def close(self):
            closed.append(True)
            if outcome == "post_transmit":
                raise OSError("port close failed after host submission")

    monkeypatch.setattr(serial_writer, "open_port", lambda *args, **kwargs: Port())
    app = server_module.build_server(context=ctx)

    async def check_paused():
        assert [event["phase"] for event in records(ctx.audit.path)] == ["started"]
        assert not closed
        with pytest.raises(AdapterBusyError), server_module.device_lock(lock_id):
            pytest.fail("cancelled request relinquished the lock before UART completion")

    await _cancel_paused_call(lambda: app.call_tool("write_serial", _UART_ARGS), pause, cancellation, check_paused)

    expected_failed = outcome in {"short", "interrupt"}
    events = records(ctx.audit.path)
    assert [event["phase"] for event in events] == (
        ["started", "latched", "failed"] if expected_failed else ["started", "completed"]
    )
    assert len({event["audit_id"] for event in events}) == 1
    assert ctx.audit.admission_state() == ("latched" if expected_failed else "ready")
    assert writes == [b"ping"]
    terminal = events[-1]
    expected_trace = [{
        "kind": "serial_write", "operation": "uart_payload", "requested_bytes": 4,
        "sha256": hashlib.sha256(b"ping").hexdigest(),
        "accepted_bytes": {"short": 3, "interrupt": None}.get(outcome, 4),
        "error_type": "_InterruptedDriver" if outcome == "interrupt" else None,
    }]
    if not expected_failed:
        expected_trace.append({
            "kind": "serial_drain", "operation": "uart_payload", "completed": True, "error_type": None,
        })
    assert terminal["invocations"] == expected_trace
    if outcome == "success":
        assert terminal["outcome"] == {"bytes_written": 4}
    elif outcome == "post_transmit":
        assert terminal["outcome"] == {
            "bytes_written": 4, "host_submission_complete": True, "remote_delivery_confirmed": False,
        }
        assert "post_transmit_error" in terminal["note"]
    else:
        error_text = "serial write accepted 3/4 bytes" if outcome == "short" else "USB submission interrupted"
        assert error_text in terminal["error"]
    with server_module.device_lock(lock_id):
        assert closed == [True]


@pytest.mark.parametrize("cancellation", ["native", "anyio"])
@pytest.mark.parametrize(
    "checkpoint", ["durable_start", "uart", "spi", "jtag", "request_delivery", "final_census", "dispatch_check"]
)
async def test_cancelled_before_io_finishes_audit_without_latch(
    cancellation_context, monkeypatch, tmp_path, cancellation, checkpoint,
) -> None:
    ctx = cancellation_context
    pause = _WorkerPause()
    launches = []
    staged = []
    checks = []
    checks_at_grant = []
    worker_notified = None

    def unexpected_io(*args, **kwargs):
        launches.append((args, kwargs))
        pytest.fail("cancellation before hardware admission must not launch a backend")

    if checkpoint == "spi":
        tool, args = "write_spi_flash_verified", {"image_path": "image.bin"}
        adapter = next(item for item in ctx.detected() if item.alias == "ch347_spi")
        image = ctx.settings.workspace / args["image_path"]
        image.write_bytes(b"test image")
        stage_file = server_module.stage_file

        def capture_stage(*args, **kwargs):
            artifact, digest = stage_file(*args, **kwargs)
            staged.append((artifact.fd, os.fstat(artifact.fd), get_ident()))
            return artifact, digest

        monkeypatch.setattr(server_module, "stage_file", capture_stage)
    elif checkpoint == "jtag":
        tool, args = "control_jtag_target", {"target_cfg": "target/stm32f4x.cfg", "action": "halt"}
        census = jtag_census()
        adapter = census[0]
        ctx.detected_override = census
        executable = tmp_path / "openocd"
        executable.touch()

        def qualify_test_target(**kwargs):
            return make_qualified_openocd(executable, openocd_reader.OpenOcdRequest(**kwargs), text="exact config")

        monkeypatch.setattr(openocd_reader, "qualify_target", qualify_test_target)
    else:
        tool, args = "write_serial", _UART_ARGS
        adapter = next(item for item in ctx.detected() if item.alias == args["device_alias_or_port"])

    grant = server_module._WriteGate.grant
    revalidate = ctx.revalidate_locked

    def record_grant(gate):
        checks_at_grant.append(len(checks))
        grant(gate)

    def pause_revalidation(*args, **kwargs):
        checks.append(get_ident())
        if checkpoint == "uart":
            pause.block()
        fresh = revalidate(*args, **kwargs)
        # SPI prepares from one locked census before the post-grant guard.
        if checkpoint in {"jtag", "final_census"} or (checkpoint == "spi" and len(checks) == 2):
            pause.block()
        return fresh

    monkeypatch.setattr(server_module._WriteGate, "grant", record_grant)
    monkeypatch.setattr(ctx, "revalidate_locked", pause_revalidation)

    if checkpoint == "durable_start":
        mark_outstanding = ctx.audit._mark_outstanding

        def pause_durable_start(audit_id):
            pause.block()
            mark_outstanding(audit_id)

        monkeypatch.setattr(ctx.audit, "_mark_outstanding", pause_durable_start)
    elif checkpoint == "dispatch_check":
        dispatch = ctx.audit.dispatch

        @contextmanager
        def pause_dispatch(audit_id):
            with dispatch(audit_id):
                pause.block()
                yield

        monkeypatch.setattr(ctx.audit, "dispatch", pause_dispatch)
    elif checkpoint == "request_delivery":
        notification = worker_notified = Event()
        init_gate = server_module._WriteGate.__init__

        def init_paused_gate(gate, request_admission):
            def notify_after_pause():
                pause.block()
                request_admission()
                notification.set()

            init_gate(gate, notify_after_pause)

        monkeypatch.setattr(server_module._WriteGate, "__init__", init_paused_gate)

    monkeypatch.setattr(serial_writer, "open_port", unexpected_io)
    monkeypatch.setattr(runner, "run", unexpected_io)
    monkeypatch.setattr(openocd_reader, "run_openocd", unexpected_io)
    app = server_module.build_server(context=ctx)

    async def check_paused():
        assert [event["phase"] for event in records(ctx.audit.path)] == ["started"]
        with pytest.raises(AdapterBusyError), server_module.device_lock(adapter.lock_id):
            pytest.fail("cancelled request relinquished the lock during its owned transaction")
        if checkpoint == "spi":
            (fd, _, staging_thread), = staged
            assert checks == [staging_thread, staging_thread]
            assert os.pread(fd, 10, 0) == b"test image"

    await _cancel_paused_call(
        lambda: app.call_tool(tool, args), pause, cancellation, check_paused, worker_notified=worker_notified,
    )

    started, failed = records(ctx.audit.path)
    assert started["phase"] == "started" and failed["phase"] == "failed"
    assert started["audit_id"] == failed["audit_id"]
    assert "cancelled before hardware I/O" in failed["error"]
    assert failed["invocations"] == []
    assert launches == []
    assert ctx.audit.admission_state() == "ready"
    assert not list(ctx.audit.directory.glob(".write_audit.outstanding.*"))
    if checkpoint in {"durable_start", "request_delivery"}:
        assert checks_at_grant == checks == []
    elif checkpoint == "spi":
        assert checks_at_grant == [1]
        assert len(checks) == 2
    else:
        assert checks_at_grant == [0]
        assert len(checks) == 1
    with server_module.device_lock(adapter.lock_id):
        if checkpoint == "spi":
            (fd, original_stat, _), = staged
            try:
                assert not os.path.samestat(original_stat, os.fstat(fd))
            except OSError as exc:
                assert exc.errno == errno.EBADF


async def test_request_failure_before_grant_finishes_audit_without_latch(
    cancellation_context, monkeypatch,
) -> None:
    class AdmissionFailure(BaseException):
        pass

    ctx = cancellation_context
    lock_id = next(item.lock_id for item in ctx.detected() if item.alias == _UART_ARGS["device_alias_or_port"])
    failure = AdmissionFailure("request-side admission failed")
    gate = None
    launches = []
    loop = asyncio.get_running_loop()
    lock_released = asyncio.Event()
    device_lock = server_module.device_lock

    @contextmanager
    def observe_lock(identity):
        try:
            with device_lock(identity):
                yield
        finally:
            loop.call_soon_threadsafe(lock_released.set)

    def fail_grant(waiting_gate):
        nonlocal gate
        gate = waiting_gate
        assert [event["phase"] for event in records(ctx.audit.path)] == ["started"]
        with pytest.raises(AdapterBusyError), device_lock(lock_id):
            pytest.fail("the worker must hold the device lock while awaiting admission")
        raise failure

    def unexpected_write(**kwargs):
        launches.append(kwargs)
        pytest.fail("request failure before admission must not launch the backend")

    monkeypatch.setattr(server_module, "device_lock", observe_lock)
    monkeypatch.setattr(server_module._WriteGate, "grant", fail_grant)
    monkeypatch.setattr(server_module, "serial_write", unexpected_write)
    app = server_module.build_server(context=ctx)
    call = asyncio.create_task(app.call_tool("write_serial", _UART_ARGS))
    try:
        with anyio.fail_after(5), pytest.raises(AdmissionFailure) as caught:
            await asyncio.shield(call)
        assert caught.value is failure
        started, failed = records(ctx.audit.path)
        assert (started["phase"], failed["phase"]) == ("started", "failed")
        assert started["audit_id"] == failed["audit_id"]
        assert "cancelled before hardware I/O" in failed["error"]
        assert failed["invocations"] == []
        assert launches == []
        assert ctx.audit.admission_state() == "ready"
        assert not list(ctx.audit.directory.glob(".write_audit.outstanding.*"))
        with device_lock(lock_id):
            assert lock_released.is_set()
    finally:
        if gate is not None:
            # A broken request cleanup must not strand the worker during teardown.
            gate.cancel()
            with anyio.fail_after(5):
                await lock_released.wait()
        with anyio.fail_after(5):
            await asyncio.gather(call, return_exceptions=True)


async def test_native_cancelled_passive_capture_blocks_conflicting_mcp_write(
    cancellation_context, monkeypatch,
) -> None:
    ctx = cancellation_context
    pause = _WorkerPause()
    capture_finished = []

    def capture(*, endpoint, baudrate, **kwargs):
        pause.block()
        capture_finished.append(True)
        return SerialCaptureResult(
            port=endpoint.port, baudrate=baudrate, bytes_captured=0,
            raw_path="test-capture.bin", preview_log_path="test-capture.log",
            sha256=hashlib.sha256(b"").hexdigest(), preview="", capture_truncated=False, preview_truncated=False,
        )

    def unexpected_serial(*args, **kwargs):
        pytest.fail("a write must not open the UART while a cancelled capture still owns it")

    monkeypatch.setattr(server_module, "capture", capture)
    monkeypatch.setattr(serial_writer, "open_port", unexpected_serial)
    app = server_module.build_server(context=ctx)

    async def check_paused():
        with pytest.raises(ToolError, match="adapter_busy:"):
            await app.call_tool("write_serial", _UART_ARGS)
        assert capture_finished == []

    args = {"device_alias_or_port": _UART_ARGS["device_alias_or_port"]}
    await _cancel_paused_call(lambda: app.call_tool("capture_serial", args), pause, "native", check_paused)
    assert capture_finished == [True]
    assert records(ctx.audit.path) == []
