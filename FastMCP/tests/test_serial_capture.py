from __future__ import annotations

import json
import os
import re
import stat
from pathlib import Path

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from waveshare_bench_mcp import safety
from waveshare_bench_mcp import server as server_module
from waveshare_bench_mcp.drivers import serial_capture, serial_writer
from waveshare_bench_mcp.drivers.discovery import DetectedDevice, DeviceSpec
from waveshare_bench_mcp.drivers.serial_capture import capture, estimate_baud, plan_baud_samples, validate_baudrate
from waveshare_bench_mcp.drivers.serial_endpoint import SerialEndpoint
from waveshare_bench_mcp.drivers.serial_writer import encode_payload, write
from waveshare_bench_mcp.errors import IndeterminateHardwareError, PostTransmitError, ToolInputError, WorkspaceViolation
from waveshare_bench_mcp.models import BaudEstimateResult, CanCaptureResult, SerialCaptureResult
from waveshare_bench_mcp.safety import bytes_sha256
from waveshare_bench_mcp.server import build_server

from .conftest import all_caps_policy, make_settings, uart

_UART_ENDPOINT = SerialEndpoint.from_device(uart())


class FakeSerial:
    def __init__(self, port, baud, **kwargs):
        self.port = port
        self.baud = baud
        self.kwargs = kwargs
        self.chunks = [b"hello"]
        self.writes: list[bytes] = []
        self.out_waiting = 0
        self.closed = False

    def read(self, size: int) -> bytes:
        return self.chunks.pop(0) if self.chunks else b""

    def write(self, data: bytes) -> int:
        self.writes.append(data)
        return len(data)

    def close(self) -> None:
        self.closed = True


class _Clock:
    def __init__(self) -> None:
        self.elapsed = 0.0

    def monotonic(self) -> float:
        return self.elapsed

    def sleep(self, seconds: float) -> None:
        self.elapsed += seconds


class _TimedReadSerial(FakeSerial):
    def __init__(self, clock: _Clock) -> None:
        super().__init__(_UART_ENDPOINT.port, 115200)
        self.clock = clock
        self._timeout = serial_capture.SERIAL_READ_TIMEOUT
        self.reads: list[tuple[float, float]] = []

    def read(self, size: int) -> bytes:
        self.reads.append((self.clock.monotonic(), self._timeout))
        data = super().read(size)
        if len(data) > size:
            self.chunks.insert(0, data[size:])
            data = data[:size]
        if not data:
            self.clock.sleep(self._timeout)
        return data


@pytest.mark.parametrize("encoding", ["utf8", "hex"])
@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"abcde",
        ("🙂" * 4 + "a🙂").encode(),
        "é€".encode() + b"\xe2\x82",
        b"abcde\xf0\x9f\x92!\xc0\xaf\xed\xa0\x80\xfftail",
        b"\xff" * 64,
    ],
)
def test_preview_matches_full_render_at_every_character_limit(data, encoding) -> None:
    rendered = data.hex(" ") if encoding == "hex" else data.decode("utf-8", errors="backslashreplace")
    for source in (data, bytearray(data)):
        for limit in range(len(rendered) + 2):
            assert safety.preview_text(source, encoding, limit) == (rendered[:limit], len(rendered) > limit)


async def test_mcp_capture_receipt_names_raw_and_preview_files(read_only_context, monkeypatch) -> None:
    clock = _Clock()
    port = _TimedReadSerial(clock)
    monkeypatch.setattr(serial_capture, "open_port", lambda *args, **kwargs: port)
    monkeypatch.setattr(serial_capture, "time", clock)
    _, result = await build_server(context=read_only_context).call_tool(
        "capture_serial", {"device_alias_or_port": "isolated_multibus", "duration_sec": 0.5},
    )

    assert not port.writes and port.closed
    assert result["bytes_captured"] == 5
    assert result["preview"] == "hello"
    assert Path(result["raw_path"]).read_bytes() == b"hello"
    assert result["sha256"] == bytes_sha256(b"hello")
    assert Path(result["preview_log_path"]).read_text(encoding="utf-8") == "hello\n"


@pytest.mark.parametrize(
    ("capture_limit", "preview_limit", "capture_truncated", "preview_truncated"),
    [(6, 5, False, False), (5, 5, True, False), (6, 3, False, True), (5, 3, True, True)],
)
def test_capture_reports_byte_and_preview_limits_independently(
    tmp_path, monkeypatch, capture_limit, preview_limit, capture_truncated, preview_truncated,
) -> None:
    clock = _Clock()
    ser = _TimedReadSerial(clock)
    monkeypatch.setattr(serial_capture, "open_port", lambda *args, **kwargs: ser)
    monkeypatch.setattr(serial_capture, "time", clock)
    monkeypatch.setattr(serial_capture, "MAX_CAPTURE_BYTES", capture_limit)
    monkeypatch.setattr(serial_capture, "PREVIEW_LIMIT", preview_limit)

    result = capture(endpoint=_UART_ENDPOINT, baudrate=115200, duration_sec=0.1, workspace=tmp_path)

    assert result.capture_truncated is capture_truncated
    assert result.preview_truncated is preview_truncated
    assert clock.elapsed == pytest.approx(0.0 if capture_truncated else 0.1)
    assert result.bytes_captured == 5
    assert result.sha256 == bytes_sha256(b"hello")
    assert result.preview == "hello"[:preview_limit]
    raw = Path(result.raw_path)
    assert raw.read_bytes() == b"hello"
    assert Path(result.preview_log_path).read_text(encoding="utf-8") == result.preview + "\n"


def test_capture_saves_exact_bytes_when_cap_ends_inside_utf8_sequence(tmp_path, monkeypatch) -> None:
    clock = _Clock()
    ser = _TimedReadSerial(clock)
    ser.chunks = [b"\xf0\x9f", b"\x98\x80!\xe2", b"\x82\xacdrop", b"unread"]
    monkeypatch.setattr(serial_capture, "open_port", lambda *args, **kwargs: ser)
    monkeypatch.setattr(serial_capture, "time", clock)
    monkeypatch.setattr(serial_capture, "MAX_CAPTURE_BYTES", 7)
    monkeypatch.setattr(serial_capture, "PREVIEW_LIMIT", 5)

    result = capture(endpoint=_UART_ENDPOINT, baudrate=115200, duration_sec=0.1, workspace=tmp_path)

    expected = b"\xf0\x9f\x98\x80!\xe2\x82"
    raw = Path(result.raw_path)
    assert ser.closed and not ser.writes and ser.chunks == [b"\xacdrop", b"unread"]
    assert raw.read_bytes() == expected
    assert result.sha256 == bytes_sha256(expected)
    assert result.bytes_captured == len(expected)
    assert result.capture_truncated and result.preview_truncated
    assert result.preview == "\U0001f600!\\xe"
    assert Path(result.preview_log_path).read_text(encoding="utf-8") == result.preview + "\n"


@pytest.mark.parametrize("encoding_preview", ["utf8", "hex"])
def test_capture_renders_a_bounded_prefix_across_chunks(tmp_path, monkeypatch, encoding_preview) -> None:
    clock = _Clock()
    ser = _TimedReadSerial(clock)
    preview_limit = 5
    data = ("🙂" * (preview_limit + 1)).encode() + b"tail" * 1024
    ser.chunks = [data[:3], data[3:8], data[8:19], data[19:3000], data[3000:]]
    monkeypatch.setattr(serial_capture, "open_port", lambda *args, **kwargs: ser)
    monkeypatch.setattr(serial_capture, "time", clock)
    monkeypatch.setattr(serial_capture, "PREVIEW_LIMIT", preview_limit)
    render = serial_capture.preview_text
    prefix_lengths = []

    def render_prefix(prefix, encoding, limit):
        assert ser.closed
        (raw,) = tmp_path.glob("serial_*.bin")
        assert raw.read_bytes() == data
        assert not list(tmp_path.glob("serial_*.log"))
        assert data.startswith(prefix)
        prefix_lengths.append(len(prefix))
        return render(prefix, encoding, limit)

    monkeypatch.setattr(serial_capture, "preview_text", render_prefix)
    result = capture(
        endpoint=_UART_ENDPOINT,
        baudrate=115200,
        duration_sec=0.1,
        workspace=tmp_path,
        encoding_preview=encoding_preview,
    )

    limit_bytes = (preview_limit + 1) // 3 + 1 if encoding_preview == "hex" else 4 * preview_limit + 1
    assert prefix_lengths == [limit_bytes]
    rendered = data.hex(" ") if encoding_preview == "hex" else data.decode("utf-8")
    assert result.preview == rendered[:preview_limit] and result.preview_truncated
    assert result.bytes_captured == len(data) and not result.capture_truncated
    assert result.sha256 == bytes_sha256(data)
    assert Path(result.raw_path).read_bytes() == data
    assert Path(result.preview_log_path).read_text(encoding="utf-8") == result.preview + "\n"


@pytest.mark.parametrize("duration_sec", [0.0, 0.1])
def test_capture_saves_empty_artifacts(tmp_path, monkeypatch, duration_sec) -> None:
    clock = _Clock()
    ser = _TimedReadSerial(clock)
    ser.chunks = [] if duration_sec else [b"unread"]
    monkeypatch.setattr(serial_capture, "open_port", lambda *args, **kwargs: ser)
    monkeypatch.setattr(serial_capture, "time", clock)

    result = capture(endpoint=_UART_ENDPOINT, baudrate=115200, duration_sec=duration_sec, workspace=tmp_path)

    assert bool(ser.reads) is bool(duration_sec)
    assert ser.closed and not ser.writes
    assert result.bytes_captured == 0 and not result.capture_truncated
    assert result.preview == "" and not result.preview_truncated
    assert result.sha256 == bytes_sha256(b"")
    assert Path(result.raw_path).read_bytes() == b""
    assert Path(result.preview_log_path).read_text(encoding="utf-8") == "\n"


def test_capture_does_not_create_artifacts_if_close_fails(tmp_path, monkeypatch) -> None:
    clock = _Clock()
    ser = _TimedReadSerial(clock)

    def fail_close() -> None:
        raise OSError("close failed")

    monkeypatch.setattr(ser, "close", fail_close)
    monkeypatch.setattr(serial_capture, "open_port", lambda *args, **kwargs: ser)
    monkeypatch.setattr(serial_capture, "time", clock)
    with pytest.raises(ToolInputError, match="serial capture failed.*close failed"):
        capture(endpoint=_UART_ENDPOINT, baudrate=115200, duration_sec=0.1, workspace=tmp_path)
    assert not list(tmp_path.iterdir())


def test_capture_clamps_final_read_to_deadline(tmp_path, monkeypatch) -> None:
    clock = _Clock()
    ser = _TimedReadSerial(clock)
    monkeypatch.setattr(serial_capture, "open_port", lambda *args, **kwargs: ser)
    monkeypatch.setattr(serial_capture, "time", clock)

    result = capture(endpoint=_UART_ENDPOINT, baudrate=115200, duration_sec=0.125, workspace=tmp_path)

    assert result.bytes_captured == 5
    assert clock.elapsed == pytest.approx(0.125)
    start, timeout = ser.reads[-1]
    assert 0 < timeout < serial_capture.SERIAL_READ_TIMEOUT
    assert start + timeout == pytest.approx(0.125)
    assert ser.closed
    assert ser.writes == []


@pytest.mark.parametrize("suffix", [".bin", ".log"])
@pytest.mark.parametrize("symlink", [False, True])
def test_capture_artifact_does_not_overwrite_or_follow_symlinks(tmp_path, monkeypatch, suffix, symlink) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir(mode=0o700)
    monkeypatch.setattr(serial_capture, "artifact_tag", lambda: "fixed")
    base = "serial_fixed"
    destination = workspace / f"{base}{suffix}"
    victim = tmp_path / "outside" if symlink else destination
    victim.write_bytes(b"keep")
    if symlink:
        destination.symlink_to(victim)
    clock = _Clock()
    monkeypatch.setattr(serial_capture, "time", clock)
    monkeypatch.setattr(serial_capture, "open_port", lambda *args, **kwargs: _TimedReadSerial(clock))

    with pytest.raises(WorkspaceViolation, match="cannot save serial capture"):
        capture(endpoint=_UART_ENDPOINT, baudrate=115200, duration_sec=0.01, workspace=workspace)
    assert destination.is_symlink() == symlink
    assert victim.read_bytes() == b"keep"
    assert not list(workspace.glob(".serial_*.tmp"))
    if suffix == ".log":
        assert destination.with_suffix(".bin").read_bytes() == b"hello"
    else:
        assert not destination.with_suffix(".log").exists()


@pytest.mark.parametrize("at", ["raw_link", "between_outputs", "preview_link"])
def test_capture_rolls_back_only_uncommitted_output_after_workspace_swap(tmp_path, monkeypatch, at) -> None:
    workspace = tmp_path / "workspace"
    workspace.mkdir(mode=0o700)
    original = tmp_path / "original"
    clock = _Clock()
    monkeypatch.setattr(serial_capture, "time", clock)
    monkeypatch.setattr(serial_capture, "open_port", lambda *args, **kwargs: _TimedReadSerial(clock))
    monkeypatch.setattr(serial_capture, "artifact_tag", lambda: "fixed")
    base = "serial_fixed"
    link = os.link
    render = serial_capture.preview_text

    def swap_workspace():
        workspace.rename(original)
        workspace.mkdir(mode=0o700)
        (workspace / "sentinel").write_bytes(b"keep")

    def link_then_maybe_swap(source, name, **kwargs):
        link(source, name, **kwargs)
        if (at == "raw_link" and name == f"{base}.bin") or (at == "preview_link" and name == f"{base}.log"):
            swap_workspace()

    def render_then_maybe_swap(*args):
        if at == "between_outputs":
            swap_workspace()
        return render(*args)

    monkeypatch.setattr(os, "link", link_then_maybe_swap)
    monkeypatch.setattr(serial_capture, "preview_text", render_then_maybe_swap)
    with pytest.raises(WorkspaceViolation, match="artifact directory .* changed"):
        capture(endpoint=_UART_ENDPOINT, baudrate=115200, duration_sec=0.1, workspace=workspace)

    raw = original / f"{base}.bin"
    if at == "raw_link":
        assert not list(original.iterdir())
    else:
        assert list(original.iterdir()) == [raw]
        assert raw.read_bytes() == b"hello"
    assert list(workspace.iterdir()) == [workspace / "sentinel"]
    assert (workspace / "sentinel").read_bytes() == b"keep"


@pytest.mark.parametrize("suffix", [".bin", ".log"])
@pytest.mark.parametrize("change", ["replace", "mode", "link", "truncate", "rewrite"])
def test_capture_refuses_receipt_after_artifact_changes(tmp_path, monkeypatch, suffix, change) -> None:
    clock = _Clock()
    monkeypatch.setattr(serial_capture, "time", clock)
    monkeypatch.setattr(serial_capture, "open_port", lambda *args, **kwargs: _TimedReadSerial(clock))
    monkeypatch.setattr(serial_capture, "artifact_tag", lambda: "fixed")
    base = "serial_fixed"
    raw = tmp_path / f"{base}.bin"
    preview = tmp_path / f"{base}.log"
    artifact = raw if suffix == ".bin" else preview
    original = tmp_path / "original"
    extra_link = tmp_path / "extra"
    sync = safety.PinnedDirectory.sync
    changed = False

    def change_after_preview_link(directory):
        nonlocal changed
        if preview.exists() and not changed:
            changed = True
            assert raw.read_bytes() == b"hello"
            assert preview.read_bytes() == b"hello\n"
            if change == "replace":
                artifact.rename(original)
                artifact.write_bytes(b"keep")
            elif change == "mode":
                artifact.chmod(0o644)
            elif change == "link":
                os.link(artifact, extra_link)
            elif change == "truncate":
                artifact.write_bytes(b"")
            else:
                artifact.write_bytes(b"X" + artifact.read_bytes()[1:])
        sync(directory)

    monkeypatch.setattr(safety.PinnedDirectory, "sync", change_after_preview_link)
    with pytest.raises(WorkspaceViolation, match=rf"artifact {re.escape(str(artifact))} changed$"):
        capture(endpoint=_UART_ENDPOINT, baudrate=115200, duration_sec=0.1, workspace=tmp_path)

    assert not list(tmp_path.glob(".serial_*.tmp"))
    expected = b"hello" if suffix == ".bin" else b"hello\n"
    if change == "replace":
        assert artifact.read_bytes() == b"keep"
        assert original.read_bytes() == expected
    elif suffix == ".bin":
        data = {"truncate": b"", "rewrite": b"Xello"}.get(change, expected)
        assert raw.read_bytes() == data
        if change == "mode":
            assert stat.S_IMODE(raw.stat().st_mode) == 0o644
    if suffix == ".log":
        assert raw.read_bytes() == b"hello"
    if suffix == ".bin" or change != "replace":
        assert not preview.exists()
    if change == "link":
        assert extra_link.read_bytes() == expected


@pytest.mark.parametrize("failure", ["raw", "preview", "render"])
def test_capture_rejects_mismatched_stage_or_failed_preview_but_retains_verified_raw(tmp_path, monkeypatch, failure):
    clock = _Clock()
    monkeypatch.setattr(serial_capture, "time", clock)
    monkeypatch.setattr(serial_capture, "open_port", lambda *args, **kwargs: _TimedReadSerial(clock))
    monkeypatch.setattr(serial_capture, "artifact_tag", lambda: "fixed")
    raw = tmp_path / "serial_fixed.bin"
    preview = tmp_path / "serial_fixed.log"
    hash_stage = safety.PinnedArtifact.sha256

    def hash_with_rewrite(stage, expected_size):
        if stage.path.name.startswith(f".serial_{failure}_"):
            assert not (raw if failure == "raw" else preview).exists()
            os.pwrite(stage.fd, b"X", 0)
        return hash_stage(stage, expected_size)

    def fail_render(*_args):
        assert raw.read_bytes() == b"hello"
        raise OSError("preview rendering failed")

    monkeypatch.setattr(safety.PinnedArtifact, "sha256", hash_with_rewrite)
    if failure == "render":
        monkeypatch.setattr(serial_capture, "preview_text", fail_render)
    reason = {
        "raw": "staged UART raw file does not match",
        "preview": "staged UART preview does not match",
        "render": "preview rendering failed",
    }[failure]
    with pytest.raises(WorkspaceViolation, match=reason):
        capture(endpoint=_UART_ENDPOINT, baudrate=115200, duration_sec=0.1, workspace=tmp_path)

    assert sorted(tmp_path.iterdir()) == ([] if failure == "raw" else [raw])
    if failure != "raw":
        assert raw.read_bytes() == b"hello"


@pytest.mark.parametrize("baudrate", [300, 600])
def test_validate_baudrate_applies_the_adapter_minimum(baudrate) -> None:
    assert validate_baudrate(baudrate, 921_600, min_baudrate=300) == baudrate
    with pytest.raises(ToolInputError, match="below the adapter minimum 1200"):
        validate_baudrate(baudrate, 9_000_000, min_baudrate=1200)
    assert validate_baudrate(1200, 9_000_000, min_baudrate=1200) == 1200


@pytest.mark.parametrize("as_bytearray", [False, True])
@pytest.mark.parametrize(
    ("data", "ratio", "confident"),
    [
        pytest.param(b"", 0.0, False, id="empty"),
        pytest.param(bytes(range(0x20, 0x7F)) + b"\t\r\n", 1.0, True, id="printable"),
        pytest.param(bytes(range(9)) + b"\x0b\x0c" + bytes(range(14, 32)) + b"\x7f", 0.0, False, id="noise"),
        pytest.param(b"0a1B2c3D" + b" " * 55, 1.0, False, id="63-bytes"),
        pytest.param(b"0a1B2c3D" + b" " * 56, 1.0, True, id="64-bytes-eight-alnum"),
        pytest.param(b"0a1B2c3" + b"!@#$%^&*" * 8, 1.0, False, id="seven-alnum-plus-punctuation"),
        pytest.param(b"0a1B2c3D" + b" " * 68 + b"\0" * 4, 0.95, False, id="exactly-95-percent"),
        pytest.param(b"0a1B2c3D" + b" " * 69 + b"\0" * 3, 77 / 80, True, id="above-95-percent"),
    ],
)
def test_ascii_baud_evidence(data, ratio, confident, as_bytearray) -> None:
    sample = bytearray(data) if as_bytearray else data
    assert serial_capture._baud_evidence(sample) == (ratio, confident)


def test_unicode_baud_evidence_counts_codepoints_and_unicode_alnum() -> None:
    text = "甲乙丙丁戊己庚辛" * 4
    assert serial_capture._baud_evidence(text[:-1].encode()) == (1.0, False)
    assert serial_capture._baud_evidence(text.encode()) == (1.0, True)
    assert serial_capture._baud_evidence("é界\ufffd".encode() + b"\xff\t") == (3 / 5, False)


@pytest.mark.parametrize(
    ("minimum", "opened", "rejected"),
    [(300, [300, 600, 1200], []), (1200, [1200], [300, 600])],
)
def test_estimate_baud_samples_only_rates_allowed_by_the_adapter(monkeypatch, minimum, opened, rejected) -> None:
    ports = []

    def factory(port, baud):
        ser = FakeSerial(port, baud)
        ports.append(ser)
        return ser

    monkeypatch.setattr(serial_capture, "open_port", factory)
    result = estimate_baud(
        endpoint=_UART_ENDPOINT,
        sample_sec_per_rate=0.01,
        plan=plan_baud_samples(iter([300, 600, 1200]), max_baudrate=921_600, min_baudrate=minimum),
    )
    assert [ser.baud for ser in ports] == opened
    assert all(ser.closed for ser in ports)
    assert result.rejected_bauds == rejected


def test_estimate_baud_ranks_clean_utf8_ahead_of_noisy_bytes_and_stops_early(monkeypatch) -> None:
    clean_text = ("Démarrage réussi — 你好世界\r\n" * 4).encode()
    ports = []

    def factory(port, baud, **kwargs):
        ser = FakeSerial(port, baud, **kwargs)
        ports.append(ser)
        ser.chunks = (
            [b"\x00\xff\xfe" + b"Noisy 12345\x00\x00" * 80] if baud == 9600 else [clean_text[:2], clean_text[2:]]
        )
        return ser
    monkeypatch.setattr(serial_capture, "open_port", factory)

    result = estimate_baud(
        endpoint=_UART_ENDPOINT,
        sample_sec_per_rate=0.02,
        plan=plan_baud_samples([9600, 19200, 38400, 9999999], max_baudrate=921600),
    )
    assert result.rejected_bauds == [9999999]
    assert result.best_baud == 19200
    best, noisy = result.candidates
    assert best.printable_ratio == 1.0 and best.bytes_seen == len(clean_text)
    assert noisy.printable_ratio < 0.9
    assert [ser.baud for ser in ports] == [9600, 19200]
    assert all(ser.closed and ser.writes == [] for ser in ports)


@pytest.mark.parametrize("data", [b"", b"hello", b"A" * 512, bytes(range(256)) * 3])
def test_estimate_baud_does_not_guess_from_weak_or_binary_data(data, monkeypatch) -> None:
    def factory(port, baud, **kwargs):
        ser = FakeSerial(port, baud, **kwargs)
        ser.chunks = [data]
        return ser
    monkeypatch.setattr(serial_capture, "open_port", factory)

    result = estimate_baud(
        endpoint=_UART_ENDPOINT,
        sample_sec_per_rate=0.01,
        plan=plan_baud_samples([9600, 19200], max_baudrate=921600),
    )
    assert result.best_baud is None
    assert [sample.bytes_seen for sample in result.candidates] == [len(data), len(data)]


def test_estimate_baud_clamps_reads_to_sample_and_overall_deadlines(monkeypatch) -> None:
    clock = _Clock()
    ports = []

    def factory(port, baud, **kwargs):
        clock.sleep(0.02)
        ser = _TimedReadSerial(clock)
        ser.chunks = []
        ports.append(ser)
        return ser

    monkeypatch.setattr(serial_capture, "time", clock)
    monkeypatch.setattr(serial_capture, "BAUD_TOTAL_DEADLINE", 0.25)
    monkeypatch.setattr(serial_capture, "open_port", factory)
    result = estimate_baud(
        endpoint=_UART_ENDPOINT,
        sample_sec_per_rate=0.115,
        plan=plan_baud_samples([9600, 19200, 38400], max_baudrate=921600),
    )

    assert [candidate.baud for candidate in result.candidates] == [9600, 19200]
    assert [len(ser.reads) for ser in ports] == [2, 1]
    assert ports[0].reads[-1] == pytest.approx((0.125, 0.01))
    assert ports[1].reads[-1] == pytest.approx((0.155, 0.095))
    assert clock.elapsed == pytest.approx(0.25)
    assert all(ser.closed and not ser.writes for ser in ports)


def test_utf8_payload_appends_crlf_when_requested() -> None:
    assert encode_payload("é", "utf8", False) == b"\xc3\xa9"
    assert encode_payload("é", "utf8", True) == b"\xc3\xa9\r\n"


@pytest.mark.parametrize("append_newline", [False, True])
def test_hex_payload_ignores_only_spaces_and_line_feeds_even_between_nibbles(append_newline) -> None:
    assert encode_payload(" \n0 \nA f\n F\n ", "hex", append_newline) == b"\x0a\xff"


@pytest.mark.parametrize(
    "payload", ["f\n ", "00\r\nff\r", "00\tff\t", "00\vff\v", "00\fff\f", "00\u00a0ff\u00a0", "ＦＦ", "zz"],
)
def test_hex_payload_rejects_non_hex_characters_and_odd_digit_counts(payload) -> None:
    with pytest.raises(ToolInputError, match="hex payload must contain an even number of hex digits"):
        encode_payload(payload, "hex", False)


def test_hex_payload_requires_bytes_after_removing_separators() -> None:
    with pytest.raises(ToolInputError, match="payload is empty"):
        encode_payload(" \n \n", "hex", True)


def test_hex_payload_enforces_decoded_byte_limit() -> None:
    assert encode_payload("00 fF\n" * 2048, "hex", False) == b"\x00\xff" * 2048
    with pytest.raises(ToolInputError, match="payload is 4097 bytes; maximum is 4096"):
        encode_payload("00" * 4097, "hex", False)


def test_write_transmits_and_drains(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    settings.workspace.mkdir(mode=0o700, parents=True)
    serial = FakeSerial("/dev/ttyUSB0", 115200)
    monkeypatch.setattr(serial_writer, "open_port", lambda *args, **kwargs: serial)
    written, readback, log_path, digest, truncated, stop_reason = write(
        endpoint=_UART_ENDPOINT,
        baudrate=115200,
        payload=b"ping",
        workspace=settings.workspace,
        policy=settings.policy,
        read_back_sec=0.01,
    )
    assert written == 4
    assert serial.writes == [b"ping"]
    assert serial.closed
    assert readback == b"hello"
    assert log_path is not None and log_path.is_file() and log_path.suffix == ".bin"
    assert log_path.read_bytes() == b"hello"
    assert digest is not None
    assert not truncated
    assert stop_reason == "timeout"


def test_open_port_keeps_default_write_timeout(monkeypatch) -> None:
    monkeypatch.setattr(serial_capture, "_BoundSerial", FakeSerial)
    ser = serial_capture.open_port(_UART_ENDPOINT, 2_000_000)
    assert ser.kwargs["write_timeout"] == 2.0


@pytest.mark.parametrize(
    ("baudrate", "bytesize", "parity", "stopbits", "frame_bits", "drains"),
    [
        (9600, 8, "N", 1, 10, True),
        (300, 8, "E", 2, 12, True),
        (600, 7, "O", 2, 11, True),
        (600, 7, "N", 1, 9, True),
        (300, 8, "E", 2, 12, False),
    ],
)
def test_write_budgets_wire_time_once_across_submission_and_drain(
    tmp_path, monkeypatch, baudrate, bytesize, parity, stopbits, frame_bits, drains,
) -> None:
    clock = _Clock()
    payload = b"x" * 4096
    wire_time = len(payload) * frame_bits / baudrate
    ports = []
    writes = []

    class SlowSerial:
        def __init__(self, endpoint, baud, **kwargs):
            assert kwargs["write_timeout"] == pytest.approx(wire_time + 2)
            self.closed = False
            ports.append(self)

        def write(self, data):
            writes.append(data)
            clock.sleep(wire_time * 0.75)
            return len(data)

        @property
        def out_waiting(self):
            return 0 if drains and clock.elapsed >= wire_time else 1

        def close(self):
            self.closed = True

    monkeypatch.setattr(serial_capture, "_BoundSerial", SlowSerial)
    monkeypatch.setattr(serial_writer, "time", clock)
    args = dict(
        endpoint=_UART_ENDPOINT,
        baudrate=baudrate,
        payload=payload,
        workspace=tmp_path,
        policy=all_caps_policy(),
        bytesize=bytesize,
        parity=parity,
        stopbits=stopbits,
    )
    if drains:
        assert write(**args) == (len(payload), b"", None, None, False, None)
        assert clock.elapsed == pytest.approx(wire_time, abs=0.005)
    else:
        with pytest.raises(IndeterminateHardwareError, match="did not drain"):
            write(**args)
        assert clock.elapsed == pytest.approx(wire_time + 12, abs=0.005)
    assert writes == [payload]
    assert len(ports) == 1 and ports[0].closed


def test_readback_keeps_buffered_rx_and_clamps_window_after_drain(tmp_path, monkeypatch) -> None:
    clock = _Clock()
    ser = _TimedReadSerial(clock)
    monkeypatch.setattr(serial_writer, "time", clock)
    monkeypatch.setattr(serial_writer, "open_port", lambda *args, **kwargs: ser)
    monkeypatch.setattr(serial_capture, "time", clock)

    def wait_for_queue(port, deadline):
        assert port is ser
        assert ser.writes == [b"ping"]
        clock.sleep(0.125)
        return True

    monkeypatch.setattr(serial_writer, "drain", wait_for_queue)
    window = 0.03125
    written, readback, _, _, truncated, stop_reason = write(
        endpoint=_UART_ENDPOINT, baudrate=115200, payload=b"ping", workspace=tmp_path,
        policy=all_caps_policy(), read_back_sec=window,
    )
    assert written == 4
    assert readback == b"hello"
    assert not truncated
    assert stop_reason == "timeout"
    assert ser.reads == [(0.125, window), (0.125, window)]
    assert clock.elapsed == 0.125 + window
    assert ser.closed


def test_write_drain_timeout_is_an_error(tmp_path, monkeypatch) -> None:
    settings = make_settings(tmp_path, all_caps_policy())
    settings.workspace.mkdir(parents=True)

    clock = _Clock()
    monkeypatch.setattr(serial_writer, "time", clock)

    class StuckSerial(FakeSerial):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.out_waiting = 1
    monkeypatch.setattr(serial_writer, "open_port", StuckSerial)

    with pytest.raises(IndeterminateHardwareError, match="did not drain"):
        write(
            endpoint=_UART_ENDPOINT,
            baudrate=115200,
            payload=b"x",
            workspace=settings.workspace,
            policy=settings.policy,
            drain_timeout=0.017,
        )
    assert clock.elapsed == pytest.approx(0.017)


@pytest.mark.parametrize("late", [False, True])
async def test_mcp_requires_queue_observation_before_deadline(write_context, monkeypatch, late) -> None:
    clock = _Clock()
    writes = []

    class Port:
        closed = False

        def write(self, data):
            writes.append(data)
            return len(data)

        @property
        def out_waiting(self):
            # Delay the observation rather than submission or the poll sleep.
            clock.sleep(13 if late else 11)
            return 0

        def close(self):
            self.closed = True

    port = Port()
    monkeypatch.setattr(serial_writer, "time", clock)
    monkeypatch.setattr(serial_writer, "open_port", lambda *args, **kwargs: port)
    app = build_server(context=write_context)
    args = {"device_alias_or_port": "isolated_multibus", "baudrate": 115200, "payload": "ping"}
    if late:
        with pytest.raises(ToolError, match=r"indeterminate_hardware:.*did not drain.*Do not retry"):
            await app.call_tool("write_serial", args)
    else:
        _, result = await app.call_tool("write_serial", args)
        assert result["bytes_written"] == 4

    assert writes == [b"ping"] and port.closed
    assert write_context.audit.blocked is late
    records = [json.loads(line) for line in write_context.audit.path.read_text().splitlines()]
    assert [record["phase"] for record in records] == (
        ["started", "latched", "failed"] if late else ["started", "completed"]
    )
    last = records[-1]["invocations"][-1]
    assert last == {"kind": "serial_drain", "operation": "uart_payload", "completed": not late, "error_type": None}


@pytest.mark.parametrize("payload", [b"", b"x" * (serial_writer.MAX_PAYLOAD + 1)])
def test_write_rejects_invalid_payload_before_open(tmp_path, payload, monkeypatch) -> None:
    def unexpected_open(*args, **kwargs):
        pytest.fail("invalid payload opened the serial port")
    monkeypatch.setattr(serial_writer, "open_port", unexpected_open)

    with pytest.raises(ToolInputError, match="payload must contain"):
        write(
            endpoint=_UART_ENDPOINT,
            baudrate=115200,
            payload=payload,
            workspace=tmp_path,
            policy=all_caps_policy(),
        )


@pytest.mark.parametrize("fault", ["short", "write_timeout", "queue_unavailable"])
async def test_unconfirmed_transmit_blocks_unsafe_retry(write_context, monkeypatch, fault) -> None:
    ser = FakeSerial("/dev/ttyUSB0", 115200)

    def faulty_write(data):
        assert not ser.writes
        ser.writes.append(data)
        if fault == "short":
            return len(data) - 1
        if fault == "write_timeout":
            raise TimeoutError("USB write status unknown")
        del ser.out_waiting
        return len(data)

    monkeypatch.setattr(ser, "write", faulty_write)
    monkeypatch.setattr(serial_writer, "open_port", lambda *args, **kwargs: ser)
    server = build_server(context=write_context)
    args = {"device_alias_or_port": "isolated_multibus", "baudrate": 115200, "payload": "ping"}

    with pytest.raises(ToolError, match=r"indeterminate_hardware:.*Do not retry"):
        await server.call_tool("write_serial", args)
    assert write_context.audit.blocked
    write_context.audit.close()
    write_context.audit.open()
    with pytest.raises(ToolError, match="indeterminate_audit"):
        await server.call_tool("write_serial", args)
    assert ser.writes == [b"ping"]
    assert ser.closed
    records = [json.loads(line) for line in write_context.audit.path.read_text(encoding="utf-8").splitlines()]
    assert [record["phase"] for record in records] == ["started", "latched", "failed"]
    assert records[0]["audit_id"] == records[1]["audit_id"] == records[2]["audit_id"]
    assert "outcome" not in records[2]
    assert "indeterminate_hardware" in records[2]["error"]


async def test_readback_failure_reports_completed_host_submission_without_latch(write_context, monkeypatch) -> None:
    ser = FakeSerial("/dev/ttyUSB0", 115200)

    def failing_read(size):
        raise OSError("readback unplugged")

    monkeypatch.setattr(ser, "read", failing_read)
    monkeypatch.setattr(serial_writer, "open_port", lambda *args, **kwargs: ser)
    server = build_server(context=write_context)
    args = {"device_alias_or_port": "isolated_multibus", "baudrate": 115200, "payload": "ping", "read_back_sec": 0.5}

    with pytest.raises(ToolError, match=r"post_transmit_error: 4 bytes accepted.*readback failed.*Do not repeat"):
        await server.call_tool("write_serial", args)
    assert not write_context.audit.blocked
    assert ser.writes == [b"ping"]
    assert ser.closed
    started, completed = [
        json.loads(line) for line in write_context.audit.path.read_text(encoding="utf-8").splitlines()
    ]
    assert started["phase"] == "started"
    assert completed["phase"] == "completed"
    assert completed["audit_id"] == started["audit_id"]
    assert completed["outcome"] == {
        "bytes_written": 4,
        "host_submission_complete": True,
        "remote_delivery_confirmed": False,
    }
    assert "post_transmit_error" in completed["note"]
    assert "readback unplugged" in completed["note"]
    assert completed["error"] is None
    write_context.audit.close()
    write_context.audit.open()
    assert not write_context.audit.blocked


async def test_readback_failure_survives_terminal_audit_sync_failure(write_context, monkeypatch) -> None:
    ser = FakeSerial("/dev/ttyUSB0", 115200)
    fsync = os.fsync

    def failing_read(_size):
        raise OSError("readback unplugged")

    def failing_terminal_sync(fd):
        if fd == write_context.audit._fd and ser.closed:
            raise OSError("terminal sync unavailable")
        fsync(fd)

    monkeypatch.setattr(ser, "read", failing_read)
    monkeypatch.setattr(serial_writer, "open_port", lambda *args, **kwargs: ser)
    monkeypatch.setattr(os, "fsync", failing_terminal_sync)
    app = build_server(context=write_context)
    args = {"device_alias_or_port": "isolated_multibus", "baudrate": 115200, "payload": "ping", "read_back_sec": 0.5}

    with pytest.raises(
        ToolError, match=r"indeterminate_audit:.*terminal sync unavailable.*readback unplugged.*Do not repeat",
    ) as error:
        await app.call_tool("write_serial", args)

    first = json.loads(write_context.audit.path.read_text(encoding="utf-8").splitlines()[0])
    assert str(error.value).endswith(f" (audit_id={first['audit_id']})")
    assert write_context.audit.blocked
    assert ser.writes == [b"ping"]


def test_readback_log_collision_is_post_transmit_failure(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(serial_writer, "artifact_tag", lambda: "fixed")
    ser = FakeSerial("/dev/ttyUSB0", 115200)
    victim = tmp_path / "existing"
    victim.write_text("keep", encoding="utf-8")
    log_path = tmp_path / "serial_tx_fixed.bin"
    log_path.symlink_to(victim)
    monkeypatch.setattr(serial_writer, "open_port", lambda *args, **kwargs: ser)

    with pytest.raises(PostTransmitError, match=r"4 bytes accepted.*writing readback log.*Do not repeat"):
        write(
            endpoint=_UART_ENDPOINT,
            baudrate=115200,
            payload=b"ping",
            workspace=tmp_path,
            policy=all_caps_policy(),
            read_back_sec=0.01,
        )
    assert ser.writes == [b"ping"]
    assert ser.closed
    assert log_path.is_symlink()
    assert victim.read_text(encoding="utf-8") == "keep"


def test_readback_caps_payload_and_marks_truncation(tmp_path, monkeypatch) -> None:
    ser = FakeSerial("/dev/ttyUSB0", 115200)
    cap = serial_writer.READBACK_LIMIT
    ser.chunks = [b"x" * cap, b"y"]
    monkeypatch.setattr(serial_writer, "open_port", lambda *args, **kwargs: ser)

    written, readback, log, digest, truncated, stop_reason = write(
        endpoint=_UART_ENDPOINT,
        baudrate=115200,
        payload=b"ping",
        workspace=tmp_path,
        policy=all_caps_policy(),
        read_back_sec=0.01,
    )
    assert written == 4
    assert readback == b"x" * cap
    assert digest == bytes_sha256(readback)
    assert log is not None and log.suffix == ".bin" and log.read_bytes() == readback
    assert truncated
    assert stop_reason == "byte_limit"


@pytest.mark.parametrize(
    ("transport", "configured_minimum"),
    [("ch347", None), ("ch347", 300), ("serial", None), ("serial", 300)],
)
async def test_mcp_rejects_sub_1200_ch347_rates_without_opening_the_port(
    write_context, monkeypatch, transport, configured_minimum
) -> None:
    spec = DeviceSpec(
        alias="ch347_uart",
        description="CH347 UART",
        device_class="uart",
        transport=transport,
        vid=0x1A86,
        min_baudrate=configured_minimum,
    )
    write_context.detected_override = [
        DetectedDevice(spec=spec, serial_port="/dev/ttyUSB0", usb_location="1-2:1.0", pid=0x55DB, mode="M1"),
    ]

    def unexpected_open(*args, **kwargs):
        pytest.fail("CH347 low baud requests must not open a serial port")

    monkeypatch.setattr(serial_capture, "open_port", unexpected_open)
    monkeypatch.setattr(serial_writer, "open_port", unexpected_open)
    server = build_server(context=write_context)
    device_args = {"device_alias_or_port": spec.alias}
    for baudrate in (300, 600):
        args = {**device_args, "baudrate": baudrate}
        with pytest.raises(ToolError, match="below the adapter minimum 1200"):
            await server.call_tool("capture_serial", args)
        with pytest.raises(ToolError, match="below the adapter minimum 1200"):
            await server.call_tool("write_serial", {**args, "payload": "ping"})
    _, result = await server.call_tool("estimate_uart_baud", {**device_args, "candidate_bauds": [300, 600]})
    assert result == {"best_baud": None, "candidates": [], "rejected_bauds": [300, 600]}


async def test_mcp_rejects_excess_baud_candidates_before_discovery(read_only_context, monkeypatch) -> None:
    def unexpected_discovery():
        pytest.fail("oversized baud requests must not reach device discovery")

    monkeypatch.setattr(read_only_context, "detected", unexpected_discovery)
    with pytest.raises(ToolError, match="too_long"):
        await build_server(context=read_only_context).call_tool(
            "estimate_uart_baud", {"device_alias_or_port": "isolated_multibus", "candidate_bauds": [0] * 9},
        )


async def test_mcp_rejects_all_unsupported_bauds_without_admitting_sampling(read_only_context, monkeypatch) -> None:
    def unexpected_admission(*args, **kwargs):
        pytest.fail("rejected baud candidates must not admit a hardware sampling worker")

    def unexpected_lock(*args, **kwargs):
        pytest.fail("rejected baud candidates must not acquire a physical lock")

    def unexpected_open(*args, **kwargs):
        pytest.fail("rejected baud candidates must not open a serial port")

    monkeypatch.setattr(server_module, "_run_owned_operation", unexpected_admission)
    monkeypatch.setattr(server_module, "device_lock", unexpected_lock)
    monkeypatch.setattr(serial_capture, "open_port", unexpected_open)
    rates = [-1, 0, 4_000_000, 1, 2, 3, 4, -1]
    _, result = await build_server(context=read_only_context).call_tool(
        "estimate_uart_baud", {"device_alias_or_port": "isolated_multibus", "candidate_bauds": rates},
    )
    assert result == {"best_baud": None, "candidates": [], "rejected_bauds": rates}


@pytest.mark.parametrize("rates", [[], [-1]])
@pytest.mark.parametrize(
    ("selector", "code"),
    [("waveshare_can_a", "device_class_error"), ("absent_uart", "adapter_not_found")],
)
async def test_mcp_baud_without_samples_audits_invalid_uart_selectors(
    read_only_context, monkeypatch, selector, code, rates,
) -> None:
    def unexpected_open(*args, **kwargs):
        pytest.fail("requests with no supported baud candidates must not open a serial port")

    monkeypatch.setattr(serial_capture, "open_port", unexpected_open)
    ctx = read_only_context
    try:
        with pytest.raises(ToolError, match=rf"{code}:.*{selector}"):
            await build_server(context=ctx).call_tool(
                "estimate_uart_baud", {"device_alias_or_port": selector, "candidate_bauds": rates},
            )
        event, = [json.loads(line) for line in ctx.audit.path.read_text(encoding="utf-8").splitlines()]
        assert (event["tool"], event["phase"], event["capability"]) == ("estimate_uart_baud", "denied", None)
        assert event["error"].startswith(f"{code}:")
        assert selector in event["error"]
        assert event["invocations"] == []
        assert not ctx.audit.blocked
    finally:
        ctx.audit.close()


@pytest.mark.parametrize(("rates", "expected"), [([], None), ([4_000_000], 4_000_000)])
async def test_mcp_baud_estimate_respects_explicit_candidates_without_a_configured_maximum(
    read_only_context, monkeypatch, rates, expected,
) -> None:
    read_only_context.detected_override = [uart(max_baud=None)]
    opened = []

    def open_port(endpoint, baud):
        opened.append(baud)
        serial = FakeSerial(endpoint.port, baud)
        serial.chunks = [b"0123456789ABCDEF " * 4]
        return serial

    if not rates:
        def unexpected_locked_read(*args, **kwargs):
            pytest.fail("empty baud candidates must not lock or revalidate the serial endpoint")

        monkeypatch.setattr(server_module, "_locked_serial_read", unexpected_locked_read)

    monkeypatch.setattr(serial_capture, "open_port", open_port)
    _, result = await build_server(context=read_only_context).call_tool(
        "estimate_uart_baud", {"device_alias_or_port": "isolated_multibus", "candidate_bauds": rates},
    )
    assert opened == rates
    assert result["best_baud"] == expected
    assert result["rejected_bauds"] == []
    assert [candidate["baud"] for candidate in result["candidates"]] == rates


async def test_mcp_baud_estimate_samples_unique_supported_rates_in_request_order(
    read_only_context, monkeypatch,
) -> None:
    opened = []

    def open_port(endpoint, baud):
        opened.append(baud)
        return FakeSerial(endpoint.port, baud)

    monkeypatch.setattr(serial_capture, "time", _Clock())
    monkeypatch.setattr(serial_capture, "open_port", open_port)
    _, result = await build_server(context=read_only_context).call_tool(
        "estimate_uart_baud",
        {
            "device_alias_or_port": "isolated_multibus",
            "candidate_bauds": [19_200, 19_200, 42, 9_600, 19_200, 9_600, 4_000_000, 42],
        },
    )
    assert opened == [19_200, 9_600]
    assert [candidate["baud"] for candidate in result["candidates"]] == opened
    assert result["rejected_bauds"] == [42, 4_000_000, 42]
    assert result["best_baud"] is None


@pytest.mark.parametrize(
    ("alias", "readback", "capture_truncated", "preview_truncated"),
    [
        ("isolated_multibus", b"x" * 4096, False, False),
        ("isolated_multibus", b"ready", False, False),
        ("uart_test", b"\xff" * 1025, False, True),
        ("uart_test", b"ready", True, False),
        ("isolated_multibus", b"", False, False),
    ],
    ids=["exact-preview-cap", "echo-notice", "escape-expansion-clips", "capture-clipped", "empty"],
)
async def test_mcp_serial_write_separates_captured_bytes_from_preview_evidence(
    write_context, monkeypatch, alias, readback, capture_truncated, preview_truncated,
) -> None:
    write_context.detected_override = [uart(alias=alias)]
    digest = bytes_sha256(readback) if readback else None

    def fake_write(*, payload, **kwargs):
        return len(payload), readback, kwargs["workspace"] / "readback.bin", digest, capture_truncated, "timeout"

    monkeypatch.setattr(server_module, "serial_write", fake_write)
    _, result = await build_server(context=write_context).call_tool(
        "write_serial",
        {"device_alias_or_port": alias, "baudrate": 115_200, "payload": "ping", "read_back_sec": 0.1},
    )
    notice = "read-back may include own transmit echo" if alias == "isolated_multibus" and readback else None
    expected_preview = readback.decode("utf-8", errors="backslashreplace")
    assert result["read_back_preview"] == expected_preview[:4096]
    assert result["read_back_sha256"] == digest
    assert result["read_back_bytes"] == len(readback)
    assert result["read_back_notice"] == notice
    assert result["read_back_capture_truncated"] is capture_truncated
    assert result["read_back_preview_truncated"] is preview_truncated
    terminal = json.loads(write_context.audit.path.read_text().splitlines()[-1])
    assert terminal["outcome"]["log_path"] == result["log_path"]


@pytest.mark.parametrize(("seconds", "reason"), [
    (float("nan"), "must be finite"),
    (float("inf"), "must be finite"),
    (-float("inf"), "must be finite"),
    (-1.0, "must be between"),
    (61.0, "must be between"),
    (10**400, "must be between"),
])
def test_serial_drivers_reject_invalid_seconds_before_open(tmp_path, monkeypatch, seconds, reason) -> None:
    def unexpected_open(*args, **kwargs):
        pytest.fail("invalid time must not open a serial port")

    monkeypatch.setattr(serial_capture, "open_port", unexpected_open)
    monkeypatch.setattr(serial_writer, "open_port", unexpected_open)
    with pytest.raises(ToolInputError, match=f"duration_sec {reason}"):
        capture(endpoint=_UART_ENDPOINT, baudrate=115200, duration_sec=seconds, workspace=tmp_path)
    with pytest.raises(ToolInputError, match=f"sample_sec_per_rate {reason}"):
        estimate_baud(
            endpoint=_UART_ENDPOINT,
            sample_sec_per_rate=seconds,
            plan=plan_baud_samples([9600], max_baudrate=115200),
        )
    for field in ("read_back_sec", "drain_timeout"):
        with pytest.raises(ToolInputError, match=f"{field} {reason}"):
            write(
                endpoint=_UART_ENDPOINT, baudrate=115200, payload=b"ping", workspace=tmp_path,
                policy=all_caps_policy(), **{field: seconds},
            )
    assert not list(tmp_path.iterdir())


_DURATION_CASES = [
    ("capture_serial", "duration_sec", 0.5, 60.0),
    ("estimate_uart_baud", "sample_sec_per_rate", 0.5, 3.0),
    ("listen_can", "duration_sec", 1.0, 60.0),
    ("write_serial", "read_back_sec", 0.0, 60.0),
]


def _duration_call_args(tool: str, field: str, seconds: float | str) -> dict:
    args = {field: seconds}
    if tool != "listen_can":
        args["device_alias_or_port"] = "isolated_multibus"
    if tool == "write_serial":
        args.update(baudrate=115200, payload="ping")
    return args


@pytest.mark.parametrize(("tool", "field", "_minimum", "_maximum"), _DURATION_CASES)
@pytest.mark.parametrize("seconds", [float("nan"), float("inf"), -float("inf"), "nan", "inf", "-inf"])
async def test_mcp_rejects_nonfinite_seconds_before_discovery(
    write_context, monkeypatch, tool, field, _minimum, _maximum, seconds,
) -> None:
    def unexpected_discovery():
        pytest.fail("non-finite time must not reach device discovery")

    monkeypatch.setattr(write_context, "detected", unexpected_discovery)
    with pytest.raises(ToolError, match=rf"{field}[\s\S]*finite number"):
        await build_server(context=write_context).call_tool(tool, _duration_call_args(tool, field, seconds))
    assert not write_context.audit.path.read_bytes()


@pytest.mark.parametrize(("tool", "field", "minimum", "maximum"), _DURATION_CASES)
async def test_mcp_still_clamps_finite_seconds(write_context, monkeypatch, tool, field, minimum, maximum) -> None:
    received = []
    if tool == "capture_serial":
        module, name = server_module, "capture"
        output = SerialCaptureResult(
            port=_UART_ENDPOINT.port, baudrate=115200, bytes_captured=0,
            raw_path="capture.bin", preview_log_path="capture.log",
            sha256=bytes_sha256(b""), preview="", capture_truncated=False, preview_truncated=False,
        )
    elif tool == "estimate_uart_baud":
        module, name = server_module, "estimate_baud"
        output = BaudEstimateResult(best_baud=None)
    elif tool == "listen_can":
        module, name = server_module.can_adapter, "capture"
        output = CanCaptureResult(
            bitrate=500000, host_serial_baud=2_000_000, device_mode="silent (unconfirmed)",
            total_frames=0, log_path="can.jsonl", log_sha256=bytes_sha256(b""),
            capture_truncated=False, trailing_candidate_bytes=0, preview_truncated=False,
        )
    else:
        module, name = server_module, "serial_write"
        output = (4, b"", None, None, False, None)

    def capture_duration(**kwargs):
        received.append(kwargs[field])
        return output

    monkeypatch.setattr(module, name, capture_duration)
    server = build_server(context=write_context)
    midpoint = (minimum + maximum) / 2
    for seconds in (minimum - 1, midpoint, maximum + 1):
        await server.call_tool(tool, _duration_call_args(tool, field, seconds))
    assert received == [minimum, midpoint, maximum]


def test_serial_capture_and_write_idle_timeout_and_stop_regex(tmp_path, monkeypatch) -> None:
    clock = _Clock()

    class ChunkedClockSerial:
        def __init__(self, script):
            self.script = list(script)
            self.writes = []
            self.closed = False
            self._timeout = 0.1
            self.out_waiting = 0

        def write(self, data):
            self.writes.append(data)
            return len(data)

        def read(self, size):
            if self.script:
                delay, data = self.script.pop(0)
                if delay:
                    clock.sleep(delay)
                return data[:size]
            clock.sleep(self._timeout)
            return b""

        def close(self):
            self.closed = True

    monkeypatch.setattr(serial_capture, "time", clock)
    monkeypatch.setattr(serial_writer, "time", clock)

    # 1. idle_timeout_sec arms only after the first byte arrives (waits 0.4s for slow start, then stops after 0.2s idle)
    ser_idle = ChunkedClockSerial([(0.4, b"Switch>"), (0.05, b" ok\r\n")])
    monkeypatch.setattr(serial_capture, "open_port", lambda *a, **kw: ser_idle)
    cap_res = serial_capture.capture(
        endpoint=_UART_ENDPOINT,
        baudrate=9600,
        duration_sec=10.0,
        workspace=tmp_path,
        idle_timeout_sec=0.2,
    )
    assert cap_res.stop_reason == "idle_timeout"
    assert cap_res.bytes_captured == len(b"Switch> ok\r\n")
    assert cap_res.workspace_rel_path.startswith("serial_") and cap_res.workspace_rel_path.endswith(".bin")
    assert clock.elapsed < 1.0

    # 2. stop_on_regex stops immediately on prompt without waiting for full read_back_sec
    clock_re = _Clock()
    monkeypatch.setattr(serial_writer, "time", clock_re)
    monkeypatch.setattr(serial_capture, "time", clock_re)

    class RegexSerial(ChunkedClockSerial):
        def read(self, size):
            if self.script:
                delay, data = self.script.pop(0)
                if delay:
                    clock_re.sleep(delay)
                return data[:size]
            clock_re.sleep(self._timeout)
            return b""

    ser_re = RegexSerial([(0.02, b"show version\r\nCisco IOS\r\n"), (0.02, b"Switch#"), (1.0, b"IGNORED")])
    monkeypatch.setattr(serial_writer, "open_port", lambda *a, **kw: ser_re)
    res = write(
        endpoint=_UART_ENDPOINT,
        baudrate=9600,
        payload=b"show version\r",
        workspace=tmp_path,
        policy=all_caps_policy(),
        read_back_sec=30.0,
        stop_on_regex=r"Switch[#>] *$",
    )
    assert res.stop_reason == "regex_match"
    assert res.readback == b"show version\r\nCisco IOS\r\nSwitch#"
    assert res.log_path is not None and res.log_path.suffix == ".bin"
    assert res.log_path.read_bytes() == res.readback
    assert clock_re.elapsed < 0.5

    # 3. Invalid regex and out-of-range idle_timeout_sec rejected upfront before opening port
    def unexpected_open(*args, **kwargs):
        pytest.fail("port must not open for invalid stop conditions")

    monkeypatch.setattr(serial_writer, "open_port", unexpected_open)
    with pytest.raises(ToolInputError, match="stop_on_regex"):
        write(
            endpoint=_UART_ENDPOINT,
            baudrate=9600,
            payload=b"x",
            workspace=tmp_path,
            policy=all_caps_policy(),
            stop_on_regex="[unclosed",
        )
    with pytest.raises(ToolInputError, match="idle_timeout_sec"):
        write(
            endpoint=_UART_ENDPOINT,
            baudrate=9600,
            payload=b"x",
            workspace=tmp_path,
            policy=all_caps_policy(),
            idle_timeout_sec=0.01,
        )

    # Reject unsupported regex and readback options before opening the port.
    for evil in (
        "(a+)+$",
        "(a?)+$",
        "(a|aa)+$",
        r"(\d+)\1",
        ".*.*!$",
        "(?:.*)(?:.*)(?:.*)Z",
        r"[\s\S]*[\s\S]*!",
        r"[^\x00]+[^\x00]+!",
        "a+a+a+a+b",
        r"\w+\w+!",
        "é+",
    ):
        with pytest.raises(ToolInputError, match="stop_on_regex"):
            serial_capture.compile_stop_regex(evil)
    for safe in (r"Switch[#>] *$", r"(?:Switch|Router)(?:\([a-z0-9-]+\))?[>#]\s*$", r"(?:OK|ERROR)\r\n"):
        assert serial_capture.compile_stop_regex(safe) is not None

    with pytest.raises(ToolInputError, match="read_back_sec must be > 0"):
        write(
            endpoint=_UART_ENDPOINT,
            baudrate=9600,
            payload=b"x",
            workspace=tmp_path,
            policy=all_caps_policy(),
            read_back_sec=0.0,
            stop_on_regex="Switch#",
        )


@pytest.fixture(params=["capture", "readback"])
def uart_receive(request, tmp_path, monkeypatch):
    clock = _Clock()
    port = _TimedReadSerial(clock)
    monkeypatch.setattr(serial_capture, "time", clock)
    monkeypatch.setattr(serial_writer, "time", clock)
    monkeypatch.setattr(serial_capture, "open_port", lambda *a, **kw: port)
    monkeypatch.setattr(serial_writer, "open_port", lambda *a, **kw: port)
    is_capture = request.param == "capture"

    def receive(duration, *, limit=None, **options):
        args = dict(endpoint=_UART_ENDPOINT, baudrate=115200, workspace=tmp_path, **options)
        if is_capture:
            if limit is not None:
                monkeypatch.setattr(serial_capture, "MAX_CAPTURE_BYTES", limit)
            result = capture(duration_sec=duration, **args)
            return Path(result.raw_path).read_bytes(), result.stop_reason, result.capture_truncated
        if limit is not None:
            monkeypatch.setattr(serial_writer, "READBACK_LIMIT", limit)
        result = write(payload=b"ping", policy=all_caps_policy(), read_back_sec=duration, **args)
        assert result.log_path is not None and result.log_path.read_bytes() == result.readback
        return result.readback, result.stop_reason, result.truncated

    return port, clock, is_capture, receive


@pytest.mark.parametrize(
    ("duration", "idle", "expected"),
    [(0.125, 0.125, "timeout"), (0.125, 0.25, "timeout"), (0.25, 0.125, "idle_timeout")],
    ids=["overall-wins-tie", "overall-expires-first", "idle-expires-first"],
)
def test_uart_read_reports_first_deadline_even_if_poll_wakes_late(
    uart_receive, monkeypatch, duration, idle, expected,
) -> None:
    port, clock, _, receive = uart_receive
    read = port.read

    def late_poll(size):
        data = read(size)
        if not data:
            clock.sleep(0.25)
        return data

    monkeypatch.setattr(port, "read", late_poll)
    assert receive(duration, idle_timeout_sec=idle) == (b"hello", expected, False)
    assert len(port.reads) == 2 and port.reads[-1][1] == serial_capture.SERIAL_READ_TIMEOUT


def test_uart_idle_budget_includes_time_spent_examining_received_bytes(uart_receive, monkeypatch) -> None:
    port, clock, _, receive = uart_receive
    search = serial_capture._stop_regex_matches

    def slow_search(*args):
        clock.sleep(0.0625)
        return search(*args)

    monkeypatch.setattr(serial_capture, "_stop_regex_matches", slow_search)
    assert receive(0.5, idle_timeout_sec=0.125, stop_on_regex="READY>") == (b"hello", "idle_timeout", False)
    assert port.reads[-1] == (0.0625, 0.0625)
    assert clock.elapsed == 0.125


@pytest.mark.parametrize("pattern", [r"\AREADY>", r"^READY>", r"(?m)^READY>", r"\bREADY>"])
def test_uart_read_does_not_match_a_synthetic_boundary(uart_receive, pattern) -> None:
    port, _, _, receive = uart_receive
    chunks = [b"x" * 4096, b"READY>" + b"x" * 4090, b"later", b"tail"]
    port.chunks = chunks.copy()
    assert receive(0.125, stop_on_regex=pattern) == (b"".join(chunks), "timeout", False)


@pytest.mark.parametrize("pattern", ["READY>", r"(?m)^READY>", r"\bREADY>"])
def test_uart_read_matches_real_prompt_across_read_boundaries(uart_receive, pattern) -> None:
    port, clock, _, receive = uart_receive
    chunks = [b"x" * 4096, b"x" * 4092 + b"\nREA", b"DY>"]
    port.chunks = [*chunks, b"unread"]
    assert receive(0.125, stop_on_regex=pattern) == (b"".join(chunks), "regex_match", False)
    assert clock.elapsed == 0 and port.chunks == [b"unread"]


@pytest.mark.parametrize(
    ("data", "pattern", "readback_reason"),
    [(b"done", None, "timeout"), (b"done", r"done$", "regex_match"), (b"done!", "done", "byte_limit")],
    ids=["exact-limit-no-match", "exact-limit-match", "excess-and-match"],
)
def test_uart_read_reports_byte_cap_precedence(uart_receive, data, pattern, readback_reason) -> None:
    port, _, is_capture, receive = uart_receive
    port.chunks = [data]
    reason = "byte_limit" if is_capture else readback_reason
    assert receive(0.125, limit=4, stop_on_regex=pattern) == (b"done", reason, reason == "byte_limit")


def test_bound_serial_close_cleans_abort_pipes_and_marks_iobase_closed(monkeypatch) -> None:
    import errno
    from contextlib import ExitStack

    ser = serial_capture._BoundSerial.__new__(serial_capture._BoundSerial)
    ser._resources = ExitStack()
    ser._read_poller = ser._write_poller = None
    ser.is_open = True
    f_r, f_w = os.pipe()
    a_rr, a_rw = os.pipe()
    a_wr, a_ww = os.pipe()
    ser.fd = f_r
    ser.pipe_abort_read_r = a_rr
    ser.pipe_abort_read_w = a_rw
    ser.pipe_abort_write_r = a_wr
    ser.pipe_abort_write_w = a_ww
    os.close(f_w)

    real_close = os.close
    closed_fds: list[int] = []

    def fake_close(fd: int) -> None:
        closed_fds.append(fd)
        real_close(fd)
        if fd == f_r:
            raise OSError(errno.EIO, "USB disconnect")

    monkeypatch.setattr(serial_capture.os, "close", fake_close)
    with pytest.raises(OSError, match="USB disconnect"):
        ser.close()
    assert ser.is_open is False
    assert ser.closed is True
    assert ser.fd is None
    assert set(closed_fds) == {f_r, a_rr, a_rw, a_wr, a_ww}
