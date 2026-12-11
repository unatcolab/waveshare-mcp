"""Tests for expected_sha256 TOCTOU binding, UDS 0x22 DID sweep, SPI erase profiles, and STM32F1x SWD."""

from __future__ import annotations

import hashlib
import json
from dataclasses import replace
from pathlib import Path

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from waveshare_bench_mcp import server
from waveshare_bench_mcp.drivers import can_adapter, flashrom_writer, openocd_reader, openocd_writer
from waveshare_bench_mcp.drivers.waveshare_can_a import CanFrame, encode_frame
from waveshare_bench_mcp.errors import (
    AdapterIdentityError,
    CanConfigurationUnconfirmedError,
    CanRestoreFailedError,
    ToolInputError,
    VerificationError,
)
from waveshare_bench_mcp.safety import PinnedDirectory, ensure_workspace

from .conftest import all_caps_policy, can, ch347, make_settings, spi_census


class _FakeUdsSerial:
    """Deterministic fake USB-CAN-A serial port replying to UDS 0x22 DID requests."""

    def __init__(self, responses: dict[int, list[CanFrame]], *, fail_restore: bool = False) -> None:
        self._responses = responses
        self._fail_restore = fail_restore
        self._rx_buf = bytearray()
        self.writes: list[bytes] = []
        self.closed = False
        self.out_waiting = 0

    def write(self, data: bytes, *, deadline: float | None = None) -> int:
        self.writes.append(bytes(data))
        # Config frames start with 0xAA 0x55
        if data.startswith(b"\xaa\x55"):
            if self._fail_restore and len(self.writes) > 1:
                raise OSError("usb disconnect during silent restore")
            return len(data)
        # Variable CAN frame: AA <info> <id_lo> <id_hi> <payload...> 55
        if len(data) >= 8 and data[0] == 0xAA and data[-1] == 0x55:
            dlc = data[1] & 0x0F
            payload = data[4 : 4 + dlc]
            if len(payload) >= 4 and payload[0] == 0x03 and payload[1] == 0x22:
                did = (payload[2] << 8) | payload[3]
                for frame in self._responses.get(did, []):
                    self._rx_buf.extend(encode_frame(frame, "variable"))
        return len(data)

    def read(self, n: int = 1) -> bytes:
        if not self._rx_buf:
            return b""
        out = bytes(self._rx_buf[:n])
        del self._rx_buf[:n]
        return out

    def reset_input_buffer(self) -> None:
        self._rx_buf.clear()

    def close(self) -> None:
        self.closed = True


def test_parse_uds_dids_list_range_and_bounds() -> None:
    assert can_adapter.parse_uds_dids(dids=["0xF190", "f187", "0xF190"]) == (0xF190, 0xF187)
    assert can_adapter.parse_uds_dids(start_did="0xF180", end_did="0xF183") == (0xF180, 0xF181, 0xF182, 0xF183)
    with pytest.raises(ToolInputError, match="maximum allowed"):
        can_adapter.parse_uds_dids(start_did="0xF180", end_did="0xF1B0")
    with pytest.raises(ToolInputError, match="not both"):
        can_adapter.parse_uds_dids(dids=["0xF190"], start_did="0xF180", end_did="0xF181")


def test_uds_sweep_dids_positive_nrc_timeout_and_lockout_abort(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = replace(make_settings(tmp_path, all_caps_policy()), allow_unconfirmed_can_tx=True)
    ensure_workspace(settings)

    # 0xF180: positive "ABC" (62 F1 80 41 42 43)
    # 0xF181: NRC 0x31 requestOutOfRange (7F 22 31)
    # 0xF182: timeout (no reply)
    # 0xF183: NRC 0x36 exceededNumberOfAttempts -> MUST abort before 0xF184!
    # 0xF184: should never be queried
    fake = _FakeUdsSerial(
        {
            0xF180: [CanFrame(0x7E8, False, False, bytes([6, 0x62, 0xF1, 0x80, 0x41, 0x42, 0x43, 0x55]))],
            0xF181: [CanFrame(0x7E8, False, False, bytes([3, 0x7F, 0x22, 0x31, 0x55, 0x55, 0x55, 0x55]))],
            0xF183: [CanFrame(0x7E8, False, False, bytes([3, 0x7F, 0x22, 0x36, 0x55, 0x55, 0x55, 0x55]))],
            0xF184: [CanFrame(0x7E8, False, False, bytes([4, 0x62, 0xF1, 0x84, 0x99, 0x55, 0x55, 0x55]))],
        }
    )
    monkeypatch.setattr(can_adapter, "open_port", lambda _ep, _baud: fake)
    monkeypatch.setattr(can_adapter, "drain", lambda _ser, _deadline: True)

    dev = can()
    from waveshare_bench_mcp.drivers.serial_endpoint import SerialEndpoint

    res = can_adapter.uds_sweep_dids(
        endpoint=SerialEndpoint.from_device(dev),
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode="variable",
        silent_mode_code=2,
        tx_id=0x7E0,
        rx_ids=(0x7E8,),
        dids=(0xF180, 0xF181, 0xF182, 0xF183, 0xF184),
        extended=False,
        timeout_sec=0.1,
        inter_request_gap_ms=10,
        padding_byte=0x55,
        max_response_pending=2,
        settings=settings,
        audit_id="11111111-1111-4111-8111-111111111111",
    )
    assert res.dids_requested == 5
    assert res.dids_attempted == 4
    assert res.positive_count == 1
    assert res.nrc_count == 2
    assert res.timeout_count == 1
    assert res.aborted_early is True
    assert "0x36" in (res.abort_reason or "")
    assert res.adapter_restored_silent is True
    assert fake.closed is True
    assert res.entries[0].did == "0xF180"
    assert res.entries[0].ascii_preview == "ABC"
    assert res.entries[1].nrc_code == "0x31"
    assert res.entries[2].status == "timeout"
    assert Path(res.log_path).is_file()


async def test_uds_sweep_preserves_completed_results_if_transcript_publication_fails(
    write_context, monkeypatch: pytest.MonkeyPatch,
) -> None:
    write_context.settings = replace(write_context.settings, allow_unconfirmed_can_tx=True)
    workspace = write_context.settings.workspace
    fake = _FakeUdsSerial({
        0xF180: [CanFrame(0x7E8, False, False, bytes.fromhex("04 62 F1 80 41"))],
        0xF182: [CanFrame(0x7E8, False, False, bytes.fromhex("03 7F 22 36"))],
    })
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: fake)
    sync = PinnedDirectory.sync

    def fail_publication(directory):
        transcript = next(workspace.glob("uds_sweep_*.jsonl"), None)
        if transcript is not None:
            assert fake.closed
            records = [json.loads(line) for line in transcript.read_text().splitlines()]
            assert [row["dir"] for row in records] == ["tx", "rx", "tx", "tx", "rx"]
            raise OSError("transcript directory sync failed")
        sync(directory)

    monkeypatch.setattr(PinnedDirectory, "sync", fail_publication)
    with pytest.raises(ToolError, match=r"post_transmit_error:.*transcript directory sync failed.*Do not repeat"):
        await server.build_server(context=write_context).call_tool("uds_sweep_dids", {
            "dids": ["F180", "F181", "F182", "F183"],
            "timeout_sec": 0.1,
            "inter_request_gap_ms": 10,
        })
    terminal = json.loads(write_context.audit.path.read_text().splitlines()[-1])
    assert terminal["phase"] == "completed"
    assert not write_context.audit.blocked
    outcome = terminal["outcome"]
    assert (outcome["dids_attempted"], outcome["positive_count"], outcome["nrc_count"], outcome["timeout_count"]) == (
        3, 1, 1, 1,
    )
    assert outcome["aborted_early"] and "0x36" in outcome["abort_reason"]
    assert outcome["adapter_restored_silent"]
    assert "log_path" not in outcome
    assert not list(workspace.glob("uds_sweep_*.jsonl"))
    assert not list(workspace.glob(".wire_log_*.tmp"))


@pytest.mark.parametrize(
    ("fault", "fail_restore", "attempted", "drained", "positive", "error", "phases"),
    [
        ("arm", False, 0, 0, 0, "can_protocol_error", ["started", "failed"]),
        ("identity", False, 1, 1, 1, "post_transmit_error", ["started", "completed"]),
        ("drain", False, 2, 1, 1, "indeterminate_hardware", ["started", "latched", "failed"]),
        ("read", False, 2, 2, 1, "post_transmit_error", ["started", "completed"]),
        ("read", True, 2, 2, 1, "can_restore_failed", ["started", "latched", "failed"]),
    ],
    ids=["arm-refused", "second-request-refused", "second-drain-failed", "second-read-failed", "restore-failed"],
)
async def test_uds_sweep_audit_distinguishes_attempted_dids_from_observed_results(
    write_context, monkeypatch, fault, fail_restore, attempted, drained, positive, error, phases,
) -> None:
    write_context.settings = replace(write_context.settings, allow_unconfirmed_can_tx=True)
    fake = _FakeUdsSerial(
        {0xF180: [CanFrame(0x7E8, False, False, bytes.fromhex("04 62 F1 80 41"))]},
        fail_restore=fail_restore,
    )
    write, read = fake.write, fake.read

    def write_checked(data, *, deadline=None):
        if fault == "identity" and len(fake.writes) == 2 and not data.startswith(b"\xaa\x55"):
            raise AdapterIdentityError("refused before accepting second DID request")
        return write(data, deadline=deadline)

    def read_checked(size):
        if fault == "read" and len(fake.writes) == 3:
            raise OSError("receive failed during second DID")
        return read(size)

    def drain_checked(port, deadline):
        return not ((fault == "drain" and len(fake.writes) == 3) or (fault == "arm" and len(fake.writes) == 1))

    monkeypatch.setattr(fake, "write", write_checked)
    monkeypatch.setattr(fake, "read", read_checked)
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: fake)
    monkeypatch.setattr(can_adapter, "drain", drain_checked)
    with pytest.raises(ToolError, match=error + ":"):
        await server.build_server(context=write_context).call_tool("uds_sweep_dids", {
            "dids": ["F180", "F181", "F182"],
            "timeout_sec": 0.1,
            "inter_request_gap_ms": 10,
        })
    events = [json.loads(line) for line in write_context.audit.path.read_text().splitlines()]
    assert [event["phase"] for event in events] == phases
    assert write_context.audit.blocked is ("latched" in phases)
    assert fake.closed
    outcome = events[-1]["outcome"]
    assert outcome["dids_attempted"] == attempted
    assert outcome["frames_tx"] == drained
    assert outcome["positive_count"] == positive
    assert outcome["timeout_count"] == outcome["nrc_count"] == 0
    assert outcome["aborted_early"] and "interrupted" in outcome["abort_reason"]
    assert outcome["adapter_restored_silent"] is not fail_restore
    assert outcome.get("frame_submission_indeterminate", False) is (fault == "drain")
    transcript = [json.loads(line) for line in Path(outcome["log_path"]).read_text().splitlines()]
    assert [row["dir"] for row in transcript].count("tx") == drained


async def test_uds_sweep_flow_control_is_not_counted_as_a_did_request(write_context, monkeypatch) -> None:
    write_context.settings = replace(write_context.settings, allow_unconfirmed_can_tx=True)
    fake = _FakeUdsSerial({
        0xF180: [
            CanFrame(0x7E8, False, False, bytes.fromhex("10 08 62 F1 80 41 42 43")),
            CanFrame(0x7E8, False, False, bytes.fromhex("21 44 45")),
        ],
    })
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: fake)
    _, result = await server.build_server(context=write_context).call_tool("uds_sweep_dids", {"dids": ["F180"]})
    terminal = json.loads(write_context.audit.path.read_text().splitlines()[-1])
    assert terminal["phase"] == "completed"
    assert result["entries"][0]["payload_hex"] == "41 42 43 44 45"
    assert terminal["outcome"]["frames_tx"] == result["frames_tx"] == 2
    assert terminal["outcome"]["dids_attempted"] == result["dids_attempted"] == 1
    assert terminal["outcome"]["positive_count"] == result["positive_count"] == 1


def test_uds_sweep_dids_requires_unconfirmed_tx_and_latches_on_restore_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings_no_tx = replace(make_settings(tmp_path / "no_tx", all_caps_policy()), allow_unconfirmed_can_tx=False)
    ensure_workspace(settings_no_tx)
    dev = can()
    from waveshare_bench_mcp.drivers.serial_endpoint import SerialEndpoint

    with pytest.raises(CanConfigurationUnconfirmedError):
        can_adapter.uds_sweep_dids(
            endpoint=SerialEndpoint.from_device(dev),
            host_baudrate=2_000_000,
            bitrate=500_000,
            frame_mode="variable",
            silent_mode_code=2,
            tx_id=0x7E0,
            rx_ids=(0x7E8,),
            dids=(0xF190,),
            extended=False,
            timeout_sec=0.1,
            inter_request_gap_ms=10,
            padding_byte=0x55,
            max_response_pending=1,
            settings=settings_no_tx,
            audit_id="22222222-2222-4222-8222-222222222222",
        )

    settings_ok = replace(make_settings(tmp_path / "ok_tx", all_caps_policy()), allow_unconfirmed_can_tx=True)
    ensure_workspace(settings_ok)
    fake = _FakeUdsSerial(
        {0xF190: [CanFrame(0x7E8, False, False, bytes([4, 0x62, 0xF1, 0x90, 0x41, 0x55, 0x55, 0x55]))]},
        fail_restore=True,
    )
    monkeypatch.setattr(can_adapter, "open_port", lambda _ep, _baud: fake)
    monkeypatch.setattr(can_adapter, "drain", lambda _ser, _deadline: True)
    with pytest.raises(CanRestoreFailedError):
        can_adapter.uds_sweep_dids(
            endpoint=SerialEndpoint.from_device(dev),
            host_baudrate=2_000_000,
            bitrate=500_000,
            frame_mode="variable",
            silent_mode_code=2,
            tx_id=0x7E0,
            rx_ids=(0x7E8,),
            dids=(0xF190,),
            extended=False,
            timeout_sec=0.1,
            inter_request_gap_ms=10,
            padding_byte=0x55,
            max_response_pending=1,
            settings=settings_ok,
            audit_id="33333333-3333-4333-8333-333333333333",
        )


@pytest.mark.asyncio
async def test_write_spi_flash_verified_rejects_expected_sha256_mismatch_before_hardware(
    write_context, monkeypatch: pytest.MonkeyPatch
) -> None:
    img = write_context.settings.workspace / "patch.bin"
    img.write_bytes(b"\x01\x02\x03\x04")
    wrong_sha = hashlib.sha256(b"different bytes").hexdigest()

    monkeypatch.setattr(write_context, "inventory", lambda: spi_census(ch347()))
    app = server.build_server(context=write_context)
    monkeypatch.setattr(
        flashrom_writer,
        "write_verified",
        lambda **_kw: pytest.fail("must not reach flashrom_writer on expected_sha256 mismatch"),
    )

    with pytest.raises(Exception, match="expected_sha256"):
        await app.call_tool(
            "write_spi_flash_verified",
            {"image_path": "patch.bin", "expected_sha256": wrong_sha},
        )
    # Invalid hex format rejected even earlier
    with pytest.raises(Exception, match="64 lowercase hex"):
        await app.call_tool(
            "write_spi_flash_verified",
            {"image_path": "patch.bin", "expected_sha256": "not-a-sha"},
        )


def test_expanded_spi_erase_allowlist_and_stm32f1x_flash_profile(tmp_path: Path) -> None:
    assert ("Winbond", "W25Q32JV", 4096) in flashrom_writer._ERASE_MAIN_ARRAYS
    assert ("Macronix", "MX25L6405D", 8192) in flashrom_writer._ERASE_MAIN_ARRAYS
    assert ("GigaDevice", "GD25Q128C", 16384) in flashrom_writer._ERASE_MAIN_ARRAYS
    # Ambiguous / unqualified Winbond W25Q128.V stays excluded
    assert ("Winbond", "W25Q128.V", 16384) not in flashrom_writer._ERASE_MAIN_ARRAYS

    assert openocd_reader.resolve_flash_profile("target/stm32f1x.cfg", "swd") == "stm32f1x"
    assert openocd_reader.resolve_flash_profile("target/nrf52.cfg", "swd") == "nrf52"
    with pytest.raises(ValueError, match="conflicting"):
        openocd_reader.OpenOcdRequest(
            pid=0x55DD,
            speed_khz=1000,
            transport="swd",
            target_cfg="target/stm32f1x.cfg",
            nrf_flash=True,
            flash_profile="stm32f1x",
        )
    with pytest.raises(VerificationError):
        openocd_reader.resolve_flash_profile("target/stm32f1x.cfg", "jtag")

    settings = make_settings(tmp_path, all_caps_policy())
    assert openocd_writer.require_write_range(
        settings, "0x08000000", "flash_program", size=1024, flash_profile="stm32f1x"
    ) == 0x08000000
    with pytest.raises(VerificationError, match="2-byte aligned"):
        openocd_writer.require_write_range(
            settings, "0x08000001", "flash_program", size=1024, flash_profile="stm32f1x"
        )
    with pytest.raises(VerificationError, match="outside"):
        openocd_writer.require_write_range(
            settings, "0x00000000", "flash_program", size=1024, flash_profile="stm32f1x"
        )

    cmds = "\n".join(openocd_writer._stm32f1x_flash_commands(0x08001000, 2048, "/proc/self/fd/5"))
    assert "0xe0042000" in cmds  # DBGMCU_IDCODE
    assert "0x1ffff7e0" in cmds  # F_SIZE
    assert "0x1ffff7e8" in cmds  # 96-bit UID
    assert "0x4002201c" in cmds  # FLASH_OBR RDP check
    assert "0x40022020" in cmds  # FLASH_WRPR write-protect check
    assert "Ambiguous OpenOCD STM32F1x main flash bank" in cmds
    assert "Incomplete STM32F1x DBGMCU_IDCODE read" in cmds
    assert "Incomplete STM32F1x FLASH_WRPR read" in cmds
    assert "flash write_bank 0 {/proc/self/fd/5} 0x00001000" in cmds


def test_uds_sweep_ignores_stale_first_frame_without_sending_fc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A stale ISO-TP First Frame for a different DID must not trigger a Flow Control TX."""
    settings = replace(make_settings(tmp_path, all_caps_policy()), allow_unconfirmed_can_tx=True)
    ensure_workspace(settings)

    # First reply is a stale First Frame for DID 0xF180 while we are requesting 0xF190,
    # followed by the real Single Frame reply for 0xF190.
    stale_ff = CanFrame(
        arbitration_id=0x7E8,
        extended=False,
        rtr=False,
        data=bytes([0x10, 0x0C, 0x62, 0xF1, 0x80, 0x41, 0x42, 0x43]),
    )
    real_sf = CanFrame(
        arbitration_id=0x7E8,
        extended=False,
        rtr=False,
        data=bytes([0x05, 0x62, 0xF1, 0x90, 0x56, 0x49, 0x55, 0x55]),
    )
    fake_ser = _FakeUdsSerial({0xF190: [stale_ff, real_sf]})
    monkeypatch.setattr(can_adapter, "open_port", lambda *_a, **_kw: fake_ser)
    monkeypatch.setattr(can_adapter, "drain", lambda *_a, **_kw: True)

    from waveshare_bench_mcp.drivers.serial_endpoint import SerialEndpoint

    res = can_adapter.uds_sweep_dids(
        endpoint=SerialEndpoint.from_device(can()),
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode="variable",
        silent_mode_code=2,
        tx_id=0x7E0,
        rx_ids=(0x7E8,),
        dids=(0xF190,),
        extended=False,
        timeout_sec=0.3,
        inter_request_gap_ms=10,
        padding_byte=0x55,
        max_response_pending=2,
        settings=settings,
        audit_id="audit-stale-ff",
    )
    assert res.frames_tx == 1  # Exactly 1 request TX, 0 spurious Flow Control TX
    assert res.positive_count == 1
    assert res.entries[0].payload_hex == "56 49"


@pytest.mark.parametrize("frame_mode", ["variable", "fixed20"])
def test_uds_sweep_discards_queued_and_partial_frames_before_next_did(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, frame_mode: str,
) -> None:
    """Neither a queued NRC nor a partial serial frame may cross a DID boundary."""
    settings = replace(make_settings(tmp_path, all_caps_policy()), allow_unconfirmed_can_tx=True)
    ensure_workspace(settings)

    did0_pos = CanFrame(0x7E8, False, False, bytes.fromhex("04 62 F1 80 41 55 55 55"))
    leftover_nrc = CanFrame(0x7E8, False, False, bytes.fromhex("03 7F 22 31 55 55 55 55"))
    did1_pos = CanFrame(0x7E8, False, False, bytes.fromhex("05 62 F1 81 55 42 55 55"))
    # The second reply contains a 0x55 delimiter at the position expected by
    # the old variable prefix. In fixed mode its 0xAA header would complete
    # the checksum of the old prefix. Either merge would consume reply bytes.
    partial = (
        encode_frame(CanFrame(0x123, False, False, b"\x82"), frame_mode)[:-1]
        if frame_mode == "fixed20"
        else encode_frame(CanFrame(0x123, False, False, b"\0" * 8), frame_mode)[:4]
    )
    replies = {
        encode_frame(CanFrame(0x7E0, False, False, bytes.fromhex("03 22 F1 80 55 55 55 55")), frame_mode):
            encode_frame(did0_pos, frame_mode) + encode_frame(leftover_nrc, frame_mode) + partial,
        encode_frame(CanFrame(0x7E0, False, False, bytes.fromhex("03 22 F1 81 55 55 55 55")), frame_mode):
            encode_frame(did1_pos, frame_mode),
    }

    class _RawReplySerial(_FakeUdsSerial):
        def write(self, data: bytes, *, deadline: float | None = None) -> int:
            self.writes.append(data)
            self._rx_buf.extend(replies.get(data, b""))
            return len(data)

    fake_ser = _RawReplySerial({})
    monkeypatch.setattr(can_adapter, "open_port", lambda *_a, **_kw: fake_ser)
    monkeypatch.setattr(can_adapter, "drain", lambda *_a, **_kw: True)
    from waveshare_bench_mcp.drivers.serial_endpoint import SerialEndpoint

    res = can_adapter.uds_sweep_dids(
        endpoint=SerialEndpoint.from_device(can()),
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode=frame_mode,
        silent_mode_code=2,
        tx_id=0x7E0,
        rx_ids=(0x7E8,),
        dids=(0xF180, 0xF181),
        extended=False,
        timeout_sec=0.3,
        inter_request_gap_ms=10,
        padding_byte=0x55,
        max_response_pending=2,
        settings=settings,
        audit_id="audit-flush-nrc",
    )
    assert res.positive_count == 2
    assert res.nrc_count == 0
    assert res.timeout_count == 0
    assert res.frames_rx == 2
    assert [e.payload_hex for e in res.entries] == ["41", "55 42"]


@pytest.mark.asyncio
async def test_jtag_flash_program_rejects_unqualified_profile_before_hardware(
    write_context, monkeypatch: pytest.MonkeyPatch
) -> None:
    (write_context.settings.workspace / "fw.bin").write_bytes(b"\x11\x22\x33\x44")
    app = server.build_server(context=write_context)

    monkeypatch.setattr(
        write_context, "detected", lambda: pytest.fail("must not touch hardware for unqualified profile")
    )
    monkeypatch.setattr(openocd_reader, "qualify_target", lambda **_kw: pytest.fail("must not qualify unknown profile"))

    with pytest.raises(Exception, match="flash_program supports only SWD"):
        await app.call_tool(
            "jtag_write_image",
            {
                "image_path": "fw.bin",
                "target_cfg": "target/stm32f4x.cfg",
                "start_address": "0x00000000",
                "target_mode": "flash_program",
                "transport": "swd",
            },
        )
