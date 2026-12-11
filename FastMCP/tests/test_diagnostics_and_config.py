from __future__ import annotations

import json
import os
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from mcp.server.fastmcp.exceptions import ToolError
from mcp.shared.memory import create_connected_server_and_client_session

from waveshare_bench_mcp import server
from waveshare_bench_mcp.drivers import can_adapter, modbus_rtu, serial_writer
from waveshare_bench_mcp.drivers.discovery import ToolsAvailable, ToolsDetail
from waveshare_bench_mcp.drivers.serial_endpoint import SerialEndpoint
from waveshare_bench_mcp.drivers.waveshare_can_a import CanFrame, build_config, encode_frame
from waveshare_bench_mcp.errors import (
    CanConfigurationUnconfirmedError,
    ToolInputError,
    WriteNotPermittedError,
)
from waveshare_bench_mcp.safety import PinnedArtifact
from waveshare_bench_mcp.settings import Settings, WritePolicy

from .conftest import DEVICES, can, uart


class _FakeSerial:
    out_waiting = 0

    def __init__(self, rx_chunks: list[bytes] | None = None, *, fail_write_at: int | None = None) -> None:
        self.writes: list[bytes] = []
        self._rx = list(rx_chunks or [])
        self.fail_write_at = fail_write_at
        self.closed = False

    def write(self, data: bytes, *, deadline: float | None = None) -> int:
        self.writes.append(data)
        if self.fail_write_at is not None and len(self.writes) == self.fail_write_at:
            raise OSError("simulated serial write failure")
        return len(data)

    def read(self, size: int) -> bytes:
        if self._rx:
            return self._rx.pop(0)
        return b""

    def close(self) -> None:
        self.closed = True


# ── CAN ID Summary Tests ─────────────────────────────────────────────────────


def test_can_capture_summary_and_log_use_elapsed_time_despite_wall_clock_steps(tmp_path, monkeypatch) -> None:
    f1_a = CanFrame(0x100, False, False, bytes.fromhex("AA 10 00 01"))
    f1_b = CanFrame(0x100, False, False, bytes.fromhex("AA 13 00 05"))
    f1_c = CanFrame(0x100, False, False, bytes.fromhex("AA 10 00 03"))
    f2 = CanFrame(0x200, False, False, bytes.fromhex("DE AD"))
    f_ext = CanFrame(0x100, True, False, bytes.fromhex("01 02 03"))
    # RTR frame with ID 0x300 and wire DLC=4 (variable protocol: AA D4 00 03 55)
    f_rtr_wire = bytes.fromhex("AA D4 00 03 55")

    chunks = iter([
        (0.0, encode_frame(f1_a) + encode_frame(f2) + encode_frame(f_ext) + f_rtr_wire),
        (0.1, encode_frame(f1_b)),
        (0.2, encode_frame(f1_c)),
    ])
    # The epoch is sampled once; later forward and backward steps are not durations.
    wall = iter([10.0, 1000.0, 5.0])
    elapsed = 0.0

    port = _FakeSerial()

    def read(_size: int) -> bytes:
        nonlocal elapsed
        elapsed, data = next(chunks, (2.0, b""))
        return data

    port.read = read  # type: ignore[method-assign]

    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)
    monkeypatch.setattr(can_adapter, "drain", lambda *_: True)
    monkeypatch.setattr(
        can_adapter,
        "time",
        SimpleNamespace(
            monotonic=lambda: elapsed,
            time=lambda: next(wall),
            sleep=lambda _s: None,
        ),
    )

    result = can_adapter.capture(
        endpoint=SerialEndpoint.from_device(can()),
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode="variable",
        silent_mode_code=1,
        duration_sec=1.0,
        workspace=tmp_path,
        max_preview_frames=50,
    )
    rows = [json.loads(line) for line in Path(result.log_path).read_text().splitlines()]
    assert [row["ts"] for row in rows] == [10.0, 10.0, 10.0, 10.0, 10.1, 10.2]
    assert [frame.timestamp for frame in result.decoded_preview] == [row["ts"] for row in rows]

    by_key = {(s.arbitration_id, s.extended): s for s in result.id_summaries}
    assert len(by_key) == 4

    s100 = by_key[("0x100", False)]
    assert s100.count == 3
    assert s100.first_ts == pytest.approx(10.0)
    assert s100.last_ts == pytest.approx(10.2)
    assert s100.avg_period_ms == pytest.approx(100.0)
    assert s100.frequency_hz == pytest.approx(10.0)
    assert s100.dlc_values == [4]
    assert s100.sample_data_hex == "AA 10 00 01"
    # Byte 0: AA static -> 00; Byte 1: 10^13=03; Byte 2: 00; Byte 3: (01^05)|(01^03)=04|02=06
    assert s100.changing_byte_mask == "00 03 00 06"

    s200 = by_key[("0x200", False)]
    assert s200.count == 1
    assert s200.avg_period_ms is None
    assert s200.frequency_hz is None
    assert s200.changing_byte_mask == "00 00"

    s_ext = by_key[("0x00000100", True)]
    assert s_ext.count == 1
    assert s_ext.extended is True
    assert s_ext.sample_data_hex == "01 02 03"

    s_rtr = by_key[("0x300", False)]
    assert s_rtr.dlc_values == [4]
    assert s_rtr.sample_data_hex == ""
    assert s_rtr.changing_byte_mask == ""


# ── UDS / ISO-TP Tests ───────────────────────────────────────────────────────


def _uds_settings(workspace: Path, *, allow_unconfirmed: bool = True, enabled: bool = True) -> Settings:
    return Settings(
        workspace=workspace,
        devices_path=DEVICES,
        policy=WritePolicy(enabled=enabled, capabilities=frozenset({"can_tx"}) if enabled else frozenset()),
        allow_unconfirmed_can_tx=allow_unconfirmed,
    )


def test_uds_single_frame_positive_response(tmp_path, monkeypatch) -> None:
    rx_frame = CanFrame(0x7E8, False, False, bytes.fromhex("05 62 F1 90 41 42 55 55"))
    port = _FakeSerial([encode_frame(rx_frame)])
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)

    res = can_adapter.uds_exchange(
        endpoint=SerialEndpoint.from_device(can()),
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode="variable",
        silent_mode_code=2,
        tx_id=0x7E0,
        rx_ids=(0x7E8,),
        service_id=0x22,
        payload=bytes.fromhex("F190"),
        extended=False,
        timeout_sec=1.0,
        padding_byte=0x55,
        max_response_pending=5,
        settings=_uds_settings(tmp_path),
        audit_id="audit-uds-1",
    )

    assert res.positive_response is True
    assert res.tx_id == "0x7E0"
    assert res.rx_id == "0x7E8"
    assert res.service_id == "0x22"
    assert res.nrc_code is None
    assert res.payload_hex == "F1 90 41 42"
    assert res.frames_tx == 1
    assert res.frames_rx == 1
    assert res.host_submission_complete is True
    assert res.adapter_restored_silent is True
    assert port.closed is True
    # Arm normal, TX SF, restore silent
    assert port.writes[0] == build_config(bitrate=500_000, frame_mode="variable", mode=0)
    assert port.writes[1] == encode_frame(
        CanFrame(0x7E0, False, False, bytes.fromhex("03 22 F1 90 55 55 55 55"))
    )
    assert port.writes[-1] == build_config(bitrate=500_000, frame_mode="variable", mode=2)
    assert Path(res.log_path).is_file()


@pytest.mark.parametrize("transcript_limit", [3, 5])
def test_uds_multiframe_rx_isotp_and_fc_tx(tmp_path, monkeypatch, transcript_limit) -> None:
    # 20-byte UDS response: 62 F1 90 + 17-char VIN "1HGCM82633A004352"
    vin = b"1HGCM82633A004352"
    pdu = bytes.fromhex("62 F1 90") + vin
    assert len(pdu) == 20
    ff = CanFrame(0x7E8, False, False, bytes([0x10, 20]) + pdu[0:6])
    cf1 = CanFrame(0x7E8, False, False, bytes([0x21]) + pdu[6:13])
    cf2 = CanFrame(0x7E8, False, False, bytes([0x22]) + pdu[13:20])

    port = _FakeSerial([encode_frame(ff), encode_frame(cf1) + encode_frame(cf2)])
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)
    monkeypatch.setattr(can_adapter, "_MAX_UDS_TRANSCRIPT_FRAMES", transcript_limit)

    res = can_adapter.uds_exchange(
        endpoint=SerialEndpoint.from_device(can()),
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode="variable",
        silent_mode_code=1,
        tx_id=0x7DF,
        rx_ids=tuple(range(0x7E8, 0x7F0)),
        service_id=0x22,
        payload=bytes.fromhex("F190"),
        extended=False,
        timeout_sec=1.0,
        padding_byte=0x55,
        max_response_pending=5,
        settings=_uds_settings(tmp_path),
        audit_id="audit-uds-2",
    )

    assert res.positive_response is True
    assert res.rx_id == "0x7E8"
    assert res.payload_hex == (bytes.fromhex("F1 90") + vin).hex(" ").upper()
    assert res.frames_tx == 2  # SF request + FC CTS
    assert res.frames_rx == 3  # FF + CF1 + CF2
    # Functional 0x7DF request -> FC CTS must be addressed physically to 0x7E0
    assert port.writes[2] == encode_frame(
        CanFrame(0x7E0, False, False, bytes.fromhex("30 00 00 55 55 55 55 55"))
    )
    transcript = [json.loads(line) for line in Path(res.log_path).read_text(encoding="utf-8").splitlines()]
    assert [row["dir"] for row in transcript] == ["tx", "rx", "tx", "rx", "rx"][:transcript_limit]
    assert res.transcript_truncated is (transcript_limit < 5)


def test_uds_multiframe_tx_isotp_29bit(tmp_path, monkeypatch) -> None:
    tx_id = 0x18DA10F1
    rx_id = 0x18DAF110
    pending_before_fc = CanFrame(rx_id, True, False, bytes.fromhex("03 7F 2E 78 55 55 55 55"))
    fc = CanFrame(rx_id, True, False, bytes.fromhex("30 00 00 55 55 55 55 55"))
    pos = CanFrame(rx_id, True, False, bytes.fromhex("03 6E F1 01 55 55 55 55"))

    port = _FakeSerial([encode_frame(pending_before_fc) + encode_frame(fc), encode_frame(pos)])
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)

    # 12-byte payload -> 13-byte UDS PDU (FF + 1 CF)
    payload = bytes.fromhex("F1 01 01 02 03 04 05 06 07 08 09 0A")
    res = can_adapter.uds_exchange(
        endpoint=SerialEndpoint.from_device(can()),
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode="variable",
        silent_mode_code=1,
        tx_id=tx_id,
        rx_ids=(rx_id,),
        service_id=0x2E,
        payload=payload,
        extended=True,
        timeout_sec=1.0,
        padding_byte=0x55,
        max_response_pending=5,
        settings=_uds_settings(tmp_path),
        audit_id="audit-uds-3",
    )

    assert res.positive_response is True
    assert res.tx_id == "0x18DA10F1"
    assert res.rx_id == "0x18DAF110"
    assert res.frames_tx == 2  # FF + CF1
    assert res.host_submission_complete is True
    assert res.frames_rx == 3  # Premature pending, FC, then a final SF response.
    assert res.payload_hex == "F1 01"


def test_uds_response_pending_0x78_then_positive_and_nrc_decoding(tmp_path, monkeypatch) -> None:
    pending1 = CanFrame(0x7E8, False, False, bytes.fromhex("03 7F 22 78 55 55 55 55"))
    pending2 = CanFrame(0x7E8, False, False, bytes.fromhex("03 7F 22 78 55 55 55 55"))
    final_ok = CanFrame(0x7E8, False, False, bytes.fromhex("04 62 F1 8C 99 55 55 55"))

    port = _FakeSerial([encode_frame(pending1), encode_frame(pending2), encode_frame(final_ok)])
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)

    res = can_adapter.uds_exchange(
        endpoint=SerialEndpoint.from_device(can()),
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode="variable",
        silent_mode_code=1,
        tx_id=0x7E0,
        rx_ids=(0x7E8,),
        service_id=0x22,
        payload=bytes.fromhex("F18C"),
        extended=False,
        timeout_sec=1.0,
        padding_byte=0x55,
        max_response_pending=3,
        settings=_uds_settings(tmp_path),
        audit_id="audit-uds-4",
    )
    assert res.positive_response is True
    assert res.payload_hex == "F1 8C 99"
    assert res.frames_rx == 3

    # NRC 0x31 requestOutOfRange
    nrc_frame = CanFrame(0x7E8, False, False, bytes.fromhex("03 7F 22 31 55 55 55 55"))
    port2 = _FakeSerial([encode_frame(nrc_frame)])
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port2)

    res2 = can_adapter.uds_exchange(
        endpoint=SerialEndpoint.from_device(can()),
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode="variable",
        silent_mode_code=1,
        tx_id=0x7E0,
        rx_ids=(0x7E8,),
        service_id=0x22,
        payload=bytes.fromhex("9999"),
        extended=False,
        timeout_sec=1.0,
        padding_byte=0x55,
        max_response_pending=3,
        settings=_uds_settings(tmp_path),
        audit_id="audit-uds-5",
    )
    assert res2.positive_response is False
    assert res2.nrc_code == "0x31"
    assert res2.nrc_name == "requestOutOfRange"


async def test_uds_request_gates_and_restore_failure_latches_audit(write_context, monkeypatch) -> None:
    # Without HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1, uds_request must fail closed
    app = server.build_server(context=write_context)
    with pytest.raises(ToolError, match="can_configuration_unconfirmed"):
        await app.call_tool("uds_request", {"service_id": "0x22", "data_hex": "F190"})

    # Enable unconfirmed CAN TX and simulate silent-mode restore failure -> must latch audit!
    write_context.settings = replace(write_context.settings, allow_unconfirmed_can_tx=True)
    app2 = server.build_server(context=write_context)

    rx_frame = CanFrame(0x7E8, False, False, bytes.fromhex("03 62 F1 90 55 55 55 55"))
    # Write 1 = arm, Write 2 = SF, Write 3 = silent restore (fails!)
    port = _FakeSerial([encode_frame(rx_frame)], fail_write_at=3)
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)

    with pytest.raises(ToolError, match=r"can_restore_failed:.*a final UDS response.*Do not retry") as error:
        await app2.call_tool("uds_request", {"service_id": "0x22", "data_hex": "F190"})

    assert write_context.audit.admission_state() == "latched"
    terminal = json.loads(write_context.audit.path.read_text(encoding="utf-8").splitlines()[-1])
    assert terminal["phase"] == "failed"
    assert str(error.value).endswith(f" (audit_id={terminal['audit_id']})")
    assert terminal["outcome"]["host_submission_complete"] is True
    assert terminal["outcome"]["remote_delivery_confirmed"] is True
    assert terminal["outcome"]["positive_response"] is True
    assert terminal["outcome"]["adapter_restored_silent"] is False
    assert Path(terminal["outcome"]["log_path"]).is_file()


@pytest.mark.parametrize(
    ("data_hex", "rx", "pending_limit", "failure", "frames_tx"),
    [
        ("01", None, 5, "timed out.*waiting for UDS response", 1),
        ("00 " * 7, "30 00 00", 5, "timed out.*waiting for UDS response", 2),
        ("01", "03 7F 11 78", 0, "ResponsePending limit", 1),
        ("01", "04 7F 11 13 00", 5, "malformed UDS negative response", 1),
    ],
    ids=["single-frame", "multi-frame", "pending-limit", "overlong-negative-response"],
)
async def test_uds_request_post_submit_failure_records_submitted_outcome(
    write_context, monkeypatch, data_hex, rx, pending_limit, failure, frames_tx
) -> None:
    write_context.settings = replace(write_context.settings, allow_unconfirmed_can_tx=True)
    app = server.build_server(context=write_context)

    port = _FakeSerial([encode_frame(CanFrame(0x7E8, False, False, bytes.fromhex(rx)))] if rx else [])
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)

    with pytest.raises(ToolError, match=rf"post_transmit_error:.*audit_id=.*{failure}.*do not repeat") as exc:
        await app.call_tool(
            "uds_request",
            {
                "service_id": "0x11",
                "data_hex": data_hex,
                "timeout_sec": 0.1,
                "max_response_pending": pending_limit,
            },
        )

    records = [
        json.loads(line)
        for line in write_context.audit.path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    terminal = records[-1]
    assert terminal["tool"] == "uds_request"
    assert terminal["phase"] == "completed"
    log_path = terminal["outcome"]["log_path"]
    assert Path(log_path).is_file()
    assert terminal["outcome"] == {
        "host_submission_complete": True,
        "remote_delivery_confirmed": False,
        "frames_tx": frames_tx,
        "frames_rx": int(rx is not None),
        "adapter_restored_silent": True,
        "log_path": log_path,
        "transcript_truncated": False,
    }
    assert str(exc.value).endswith(f" (audit_id={terminal['audit_id']})")
    assert "do not repeat" in terminal["note"]
    assert write_context.audit.admission_state() == "ready"


async def test_uds_request_incomplete_submission_has_failed_audit_outcome(write_context, monkeypatch) -> None:
    write_context.settings = replace(write_context.settings, allow_unconfirmed_can_tx=True)
    app = server.build_server(context=write_context)
    # The First Frame drains, but the target's transport rejects the rest.
    overflow = encode_frame(CanFrame(0x7E8, False, False, bytes.fromhex("32 00 00")))
    port = _FakeSerial([overflow])
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)

    with pytest.raises(ToolError, match=r"can_protocol_error:.*OVERFLOW.*part of the request.*Do not repeat"):
        await app.call_tool("uds_request", {"service_id": "0x11", "data_hex": "00 " * 7})

    terminal = json.loads(write_context.audit.path.read_text(encoding="utf-8").splitlines()[-1])
    assert terminal["phase"] == "failed"
    assert terminal["outcome"]["host_submission_complete"] is False
    assert terminal["outcome"]["remote_delivery_confirmed"] is False
    assert terminal["outcome"]["frames_tx"] == 1
    assert "positive_response" not in terminal["outcome"]
    assert [
        item["operation"] for item in terminal["invocations"] if item["kind"] == "serial_write"
    ] == ["can_arm", "uds_tx", "can_restore"]
    assert write_context.audit.admission_state() == "ready"


@pytest.mark.parametrize("fail_at", [2, 3], ids=["request-frame", "response-flow-control"])
async def test_uds_request_uncertain_can_write_latches_audit(write_context, monkeypatch, fail_at) -> None:
    write_context.settings = replace(write_context.settings, allow_unconfirmed_can_tx=True)
    app = server.build_server(context=write_context)
    first_response = encode_frame(CanFrame(0x7E8, False, False, bytes.fromhex("10 0C 62 F1 90 41 42 43")))
    port = _FakeSerial([first_response], fail_write_at=fail_at)
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)

    with pytest.raises(ToolError, match=r"indeterminate_hardware:.*audit_id=.*Do not retry") as exc:
        await app.call_tool("uds_request", {"service_id": "0x22", "data_hex": "F190"})

    if fail_at == 3:
        assert "full request had already drained" in str(exc.value)
    records = [json.loads(line) for line in write_context.audit.path.read_text(encoding="utf-8").splitlines()]
    assert [record["phase"] for record in records] == ["started", "latched", "failed"]
    outcome = records[-1]["outcome"]
    assert outcome["host_submission_complete"] is (fail_at == 3)
    assert outcome["remote_delivery_confirmed"] is False
    assert outcome["adapter_restored_silent"] is True
    assert outcome["frame_submission_indeterminate"] is True
    assert "positive_response" not in outcome
    assert write_context.audit.admission_state() == "latched"


@pytest.mark.parametrize(
    ("early_rejection", "flow_control"),
    [(False, False), (True, False), (True, True)],
    ids=["full-request", "first-frame-rejection", "partial-block-rejection"],
)
async def test_uds_request_log_failure_preserves_response_in_audit(
    write_context, monkeypatch, early_rejection, flow_control
) -> None:
    write_context.settings = replace(write_context.settings, allow_unconfirmed_can_tx=True)
    app = server.build_server(context=write_context)
    reply = "03 7F 11 13" if early_rejection else "02 51 01"
    incoming = [encode_frame(CanFrame(0x7E8, False, False, bytes.fromhex(reply)))]
    if flow_control:
        incoming.insert(0, encode_frame(CanFrame(0x7E8, False, False, bytes.fromhex("30 01 00"))))
    port = _FakeSerial(incoming)
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)

    hash_stage = PinnedArtifact.sha256

    def corrupt_before_publication(stage, size):
        assert port.closed
        assert not list(write_context.settings.workspace.glob("uds_*.jsonl"))
        os.pwrite(stage.fd, b"X", 0)
        return hash_stage(stage, size)

    monkeypatch.setattr(PinnedArtifact, "sha256", corrupt_before_publication)
    with pytest.raises(ToolError, match=r"post_transmit_error:.*audit_id=.*writing UDS log.*Do not repeat"):
        await app.call_tool("uds_request", {"service_id": "0x11", "data_hex": "00 " * 14 if early_rejection else "01"})

    terminal = json.loads(write_context.audit.path.read_text(encoding="utf-8").splitlines()[-1])
    assert terminal["phase"] == "completed"
    assert terminal["outcome"]["host_submission_complete"] is not early_rejection
    assert terminal["outcome"]["remote_delivery_confirmed"] is not early_rejection
    assert terminal["outcome"]["positive_response"] is not early_rejection
    assert terminal["outcome"]["nrc_code"] == ("0x13" if early_rejection else None)
    assert terminal["outcome"]["frames_tx"] == (2 if flow_control else 1)
    assert "log_path" not in terminal["outcome"]
    assert not list(write_context.settings.workspace.glob("uds_*.jsonl"))
    assert not list(write_context.settings.workspace.glob(".wire_log_*.tmp"))


async def test_uds_late_matching_response_cannot_confirm_delivery(write_context, monkeypatch) -> None:
    write_context.settings = replace(write_context.settings, allow_unconfirmed_can_tx=True)
    app = server.build_server(context=write_context)
    response = encode_frame(CanFrame(0x7E8, False, False, bytes.fromhex("02 51 01")))
    port = _FakeSerial()
    elapsed = 0.0

    def late_read(_size: int) -> bytes:
        nonlocal elapsed
        elapsed = 0.15
        return response

    monkeypatch.setattr(port, "read", late_read)
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)
    monkeypatch.setattr(can_adapter, "drain", lambda *_: True)
    monkeypatch.setattr(can_adapter, "time", SimpleNamespace(monotonic=lambda: elapsed, time=lambda: 0.0))

    with pytest.raises(ToolError, match=r"post_transmit_error:.*timed out.*do not repeat"):
        await app.call_tool("uds_request", {"service_id": "0x11", "data_hex": "01", "timeout_sec": 0.1})

    terminal = json.loads(write_context.audit.path.read_text(encoding="utf-8").splitlines()[-1])
    assert terminal["phase"] == "completed"
    assert terminal["outcome"]["host_submission_complete"] is True
    assert terminal["outcome"]["remote_delivery_confirmed"] is False
    assert terminal["outcome"]["frames_rx"] == 0


@pytest.mark.parametrize(
    ("request_data", "response", "error"),
    [
        ("", "10 08 7F 22 13 00 00 00", "post_transmit_error:.*malformed UDS negative response"),
        ("", "10 08 6E F1 90 00 00 00", "post_transmit_error:.*unexpected UDS response SID"),
        ("00 " * 7, "04 7F 22 13 00", "can_protocol_error:.*malformed UDS negative response"),
    ],
    ids=["segmented-nrc", "wrong-service-first-frame", "overlong-early-nrc"],
)
async def test_uds_malformed_response_cannot_confirm_delivery_or_trigger_flow_control(
    write_context, monkeypatch, request_data, response, error,
) -> None:
    write_context.settings = replace(write_context.settings, allow_unconfirmed_can_tx=True)
    app = server.build_server(context=write_context)
    port = _FakeSerial([encode_frame(CanFrame(0x7E8, False, False, bytes.fromhex(response)))])
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)

    with pytest.raises(ToolError, match=error):
        await app.call_tool("uds_request", {"service_id": "0x22", "data_hex": request_data})

    terminal = json.loads(write_context.audit.path.read_text(encoding="utf-8").splitlines()[-1])
    assert [
        item["operation"] for item in terminal["invocations"] if item["kind"] == "serial_write"
    ] == ["can_arm", "uds_tx", "can_restore"]
    assert terminal["outcome"]["remote_delivery_confirmed"] is False
    assert "positive_response" not in terminal["outcome"]


def test_uds_direct_driver_blocks_without_permission(tmp_path) -> None:
    with pytest.raises(WriteNotPermittedError):
        can_adapter.uds_exchange(
            endpoint=SerialEndpoint.from_device(can()),
            host_baudrate=2_000_000,
            bitrate=500_000,
            frame_mode="variable",
            silent_mode_code=1,
            tx_id=0x7E0,
            rx_ids=(0x7E8,),
            service_id=0x22,
            payload=b"\xF1\x90",
            extended=False,
            timeout_sec=1.0,
            padding_byte=0x55,
            max_response_pending=5,
            settings=_uds_settings(tmp_path, enabled=False),
            audit_id="x",
        )
    with pytest.raises(CanConfigurationUnconfirmedError):
        can_adapter.uds_exchange(
            endpoint=SerialEndpoint.from_device(can()),
            host_baudrate=2_000_000,
            bitrate=500_000,
            frame_mode="variable",
            silent_mode_code=1,
            tx_id=0x7E0,
            rx_ids=(0x7E8,),
            service_id=0x22,
            payload=b"\xF1\x90",
            extended=False,
            timeout_sec=1.0,
            padding_byte=0x55,
            max_response_pending=5,
            settings=_uds_settings(tmp_path, allow_unconfirmed=False),
            audit_id="x",
        )


# ── Modbus RTU Tests ─────────────────────────────────────────────────────────


def test_modbus_crc16_vectors_and_request_framing() -> None:
    # Standard Modbus test vector: slave 1, FC 03, addr 0x0000, qty 2 -> 01 03 00 00 00 02 C4 0B
    req = modbus_rtu.build_read_request(slave_id=1, function_code=3, start_address=0, quantity=2)
    assert req == bytes.fromhex("01 03 00 00 00 02 C4 0B")
    assert modbus_rtu.verify_crc(req) is True

    # Reject write function codes and broadcast slave 0
    with pytest.raises(ToolInputError):
        modbus_rtu.build_read_request(slave_id=1, function_code=6, start_address=0, quantity=1)
    with pytest.raises(ToolInputError):
        modbus_rtu.build_read_request(slave_id=0, function_code=3, start_address=0, quantity=1)


def _with_crc(body: bytes) -> bytes:
    return body + modbus_rtu.crc16_modbus(body).to_bytes(2, "little")


@pytest.mark.parametrize(
    ("fc", "qty", "payload_bytes", "expected_values"),
    [
        # FC 01 Coils: 0b00001011 = 0x0B -> [True, True, False, True, False]
        (1, 5, bytes([0x0B]), [True, True, False, True, False]),
        # FC 02 Discrete Inputs: 10 bits -> 0xA5, 0x02 -> [T,F,T,F,F,T,F,T, F,T]
        (2, 10, bytes([0xA5, 0x02]), [True, False, True, False, False, True, False, True, False, True]),
        # FC 03 Holding Registers: 0x1234, 0x000A
        (3, 2, bytes.fromhex("12 34 00 0A"), [0x1234, 0x000A]),
        # FC 04 Input Registers: 0xABCD
        (4, 1, bytes.fromhex("AB CD"), [0xABCD]),
    ],
)
def test_modbus_rtu_parse_fc_01_to_04_and_echo_stripping(fc, qty, payload_bytes, expected_values) -> None:
    tx = modbus_rtu.build_read_request(slave_id=7, function_code=fc, start_address=10, quantity=qty)
    resp = _with_crc(bytes([7, fc, len(payload_bytes)]) + payload_bytes)

    # With echoed TX prepended (isolated_multibus RS485 echo)
    values, echo_stripped, crc_valid, exc_code, exc_name, effective = modbus_rtu.parse_read_response(
        tx + resp,
        tx_frame=tx,
        slave_id=7,
        function_code=fc,
        quantity=qty,
        strip_local_echo=True,
    )
    assert values == expected_values
    assert echo_stripped is True
    assert crc_valid is True
    assert exc_code is None
    assert exc_name is None
    assert effective == resp


def test_modbus_rtu_exception_and_bad_crc() -> None:
    tx = modbus_rtu.build_read_request(slave_id=2, function_code=3, start_address=99, quantity=1)
    exc_resp = _with_crc(bytes([2, 0x83, 0x02]))
    values, echo_stripped, crc_valid, exc_code, exc_name, _ = modbus_rtu.parse_read_response(
        exc_resp,
        tx_frame=tx,
        slave_id=2,
        function_code=3,
        quantity=1,
        strip_local_echo=False,
    )
    assert values == []
    assert echo_stripped is False
    assert crc_valid is True
    assert exc_code == 2
    assert exc_name == "illegal_data_address"

    # Corrupt CRC byte
    bad = exc_resp[:-1] + bytes([exc_resp[-1] ^ 0xFF])
    values2, _, crc_valid2, exc_code2, _, _ = modbus_rtu.parse_read_response(
        bad, tx_frame=tx, slave_id=2, function_code=3, quantity=1
    )
    assert values2 == []
    assert crc_valid2 is False
    assert exc_code2 is None


async def test_modbus_rtu_poll_mcp_tool_echo_and_audit(write_context, monkeypatch) -> None:
    tx = modbus_rtu.build_read_request(slave_id=1, function_code=3, start_address=0, quantity=2)
    resp = _with_crc(bytes([1, 3, 4, 0x00, 0x64, 0x00, 0xC8]))
    # isolated_multibus echoes TX before returning slave response
    port = _FakeSerial([tx + resp])
    monkeypatch.setattr(serial_writer, "open_port", lambda *args, **kwargs: port)

    app = server.build_server(context=write_context)
    _, result = await app.call_tool(
        "modbus_rtu_poll",
        {
            "device_alias_or_port": "isolated_multibus",
            "baudrate": 9600,
            "slave_id": 1,
            "function_code": 3,
            "start_address": 0,
            "quantity": 2,
            "timeout_sec": 0.1,
        },
    )
    assert result["crc_valid"] is True
    assert result["echo_stripped"] is True
    assert result["values"] == [100, 200]
    assert result["audit_id"]
    assert port.closed is True

    # Verify audit record was written under serial_tx
    lines = write_context.audit.path.read_text(encoding="utf-8").splitlines()
    records = [json.loads(line) for line in lines]
    assert any(
        r["tool"] == "modbus_rtu_poll" and r["capability"] == "serial_tx" and r["phase"] == "completed"
        for r in records
    )


def test_modbus_direct_driver_blocks_without_serial_tx(tmp_path) -> None:
    with pytest.raises(WriteNotPermittedError):
        modbus_rtu.poll(
            endpoint=SerialEndpoint.from_device(uart()),
            baudrate=9600,
            slave_id=1,
            function_code=3,
            start_address=0,
            quantity=1,
            workspace=tmp_path,
            policy=WritePolicy.read_only(),
            audit_id="x",
        )


# ── bench://config Resource Tests ────────────────────────────────────────────


async def test_bench_config_resource_payload_and_redaction(read_only_context, monkeypatch) -> None:
    monkeypatch.setattr(
        server,
        "tool_inventory",
        lambda: (
            ToolsAvailable(flashrom=True),
            ToolsDetail(flashrom_installed=True, flashrom_ch347_spi=True, flashrom_version="1.4"),
        ),
    )
    app = server.build_server(context=read_only_context)

    async with create_connected_server_and_client_session(app) as session:
        resources = await session.list_resources()
        uris = [str(r.uri) for r in resources.resources]
        assert "bench://config" in uris

        read_resp = await session.read_resource("bench://config")
        assert read_resp.contents
        payload = json.loads(read_resp.contents[0].text)

        assert payload["workspace_dir"] == str(read_only_context.settings.workspace)
        assert payload["tools_available"]["flashrom"] is True
        assert payload["write_policy"]["writes_enabled"] is False
        assert payload["write_policy"]["write_audit_latched"] is False
        assert "spi_voltage" in payload["safety_notes"]
        assert "ch347_dip_modes" in payload["safety_notes"]
        assert any(a["alias"] == "ch347_spi" for a in payload["detected_adapters"])
        # Devices map exposes safe metadata and selector flags, never raw secrets/files
        assert all("serial_number" not in entry for entry in payload["devices_map"])
        assert all("has_physical_selector" in entry for entry in payload["devices_map"])


# ── Audit Pass 1 Regression Tests ────────────────────────────────────────────


def test_can_id_summary_variable_dlc_and_identical_fastpath(tmp_path, monkeypatch) -> None:
    f1 = CanFrame(0x200, False, False, bytes.fromhex("AA BB CC DD"))
    f2 = CanFrame(0x200, False, False, bytes.fromhex("AA BB CC DD"))  # identical fast path
    f3 = CanFrame(0x200, False, False, bytes.fromhex("AA BB C0 DD EE FF"))  # longer DLC + byte 2 bit diff (0x0C)
    f4 = CanFrame(0x200, False, False, bytes.fromhex("AA BB CC"))  # shorter DLC (bytes 3..5 absent -> 0xFF)

    port = _FakeSerial([encode_frame(f1), encode_frame(f2), encode_frame(f3), encode_frame(f4)])
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)

    res = can_adapter.capture(
        endpoint=SerialEndpoint.from_device(can()),
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode="variable",
        silent_mode_code=1,
        duration_sec=0.05,
        workspace=tmp_path,
        max_preview_frames=20,
    )
    assert len(res.id_summaries) == 1
    s = res.id_summaries[0]
    assert s.count == 4
    assert s.dlc_values == [3, 4, 6]
    # Bytes 0..1 never changed (00 00); byte 2 bit diff CC^C0 = 0C; bytes 3..5 appeared/disappeared (FF FF FF)
    assert s.changing_byte_mask == "00 00 0C FF FF FF"


def test_uds_validation_before_open_and_malformed_cf_and_short_nrc(tmp_path, monkeypatch) -> None:
    opened = False

    def _boom(*_args, **_kwargs):
        nonlocal opened
        opened = True
        raise AssertionError("serial port should not have been opened for invalid tx_id")

    monkeypatch.setattr(can_adapter, "open_port", _boom)
    with pytest.raises(ToolInputError, match="11-bit CAN ID"):
        can_adapter.uds_exchange(
            endpoint=SerialEndpoint.from_device(can()),
            host_baudrate=2_000_000,
            bitrate=500_000,
            frame_mode="variable",
            silent_mode_code=1,
            tx_id=0x800,
            rx_ids=(0x7E8,),
            service_id=0x22,
            payload=b"\xF1\x90",
            extended=False,
            timeout_sec=1.0,
            padding_byte=0x55,
            max_response_pending=2,
            settings=_uds_settings(tmp_path),
            audit_id="audit-invalid-tx",
        )
    assert opened is False

    # Truncated ISO-TP Consecutive Frame after request submission must raise PostTransmitError
    ff = CanFrame(0x7E8, False, False, bytes.fromhex("10 0C 62 F1 90 41 42 43"))
    trunc_cf = CanFrame(0x7E8, False, False, bytes.fromhex("21 44"))  # only 1 byte instead of 6 needed
    port = _FakeSerial([encode_frame(ff), encode_frame(trunc_cf)])
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port)
    with pytest.raises(can_adapter.PostTransmitError, match=r"malformed ISO-TP Consecutive Frame.*do not repeat"):
        can_adapter.uds_exchange(
            endpoint=SerialEndpoint.from_device(can()),
            host_baudrate=2_000_000,
            bitrate=500_000,
            frame_mode="variable",
            silent_mode_code=1,
            tx_id=0x7E0,
            rx_ids=(0x7E8,),
            service_id=0x22,
            payload=b"\xF1\x90",
            extended=False,
            timeout_sec=1.0,
            padding_byte=0x55,
            max_response_pending=2,
            settings=_uds_settings(tmp_path),
            audit_id="audit-trunc-cf",
        )

    # Malformed 2-byte negative response (0x7F 0x22 without NRC byte) after submission raises PostTransmitError
    short_nrc = CanFrame(0x7E8, False, False, bytes.fromhex("02 7F 22 55 55 55 55 55"))
    port2 = _FakeSerial([encode_frame(short_nrc)])
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port2)
    with pytest.raises(
        can_adapter.PostTransmitError,
        match=r"audit_id=audit-short-nrc.*malformed UDS negative response.*do not repeat",
    ):
        can_adapter.uds_exchange(
            endpoint=SerialEndpoint.from_device(can()),
            host_baudrate=2_000_000,
            bitrate=500_000,
            frame_mode="variable",
            silent_mode_code=1,
            tx_id=0x7E0,
            rx_ids=(0x7E8,),
            service_id=0x22,
            payload=b"\xF1\x90",
            extended=False,
            timeout_sec=1.0,
            padding_byte=0x55,
            max_response_pending=2,
            settings=_uds_settings(tmp_path),
            audit_id="audit-short-nrc",
        )


def test_modbus_rtu_rs485_leading_glitch_bytes_and_nan_timeout(tmp_path) -> None:
    tx = modbus_rtu.build_read_request(slave_id=3, function_code=3, start_address=0, quantity=2)
    resp = _with_crc(bytes([3, 3, 4, 0x00, 0x2A, 0x00, 0x63]))
    # Leading 0x00 turnaround glitch before echo AND 0xFF glitch between echo and response
    raw_rx = b"\x00" + tx + b"\xff" + resp
    values, echo_stripped, crc_valid, exc_code, exc_name, effective = modbus_rtu.parse_read_response(
        raw_rx,
        tx_frame=tx,
        slave_id=3,
        function_code=3,
        quantity=2,
        strip_local_echo=True,
    )
    assert values == [42, 99]
    assert echo_stripped is True
    assert crc_valid is True
    assert exc_code is None
    assert exc_name is None
    assert effective == resp

    # Direct driver call must reject NaN timeout
    with pytest.raises(ToolInputError):
        modbus_rtu.poll(
            endpoint=SerialEndpoint.from_device(uart()),
            baudrate=9600,
            slave_id=1,
            function_code=3,
            start_address=0,
            quantity=1,
            timeout_sec=float("nan"),
            workspace=tmp_path,
            policy=WritePolicy(enabled=True, capabilities=frozenset({"serial_tx"})),
            audit_id="audit-nan",
        )


def test_build_config_rejects_out_of_range_filter_and_mask() -> None:
    with pytest.raises(ToolInputError, match="filter_id"):
        build_config(bitrate=500_000, frame_mode="variable", mode=1, filter_id=-1)
    with pytest.raises(ToolInputError, match="mask_id"):
        build_config(bitrate=500_000, frame_mode="variable", mode=1, mask_id=0x1_0000_0000)


async def test_uds_and_modbus_reject_non_strict_bool_strings(write_context) -> None:
    app = server.build_server(context=write_context)
    with pytest.raises(ToolError):
        await app.call_tool("uds_request", {"service_id": "0x22", "extended": "false"})
    with pytest.raises(ToolError):
        await app.call_tool(
            "modbus_rtu_poll",
            {"device_alias_or_port": "isolated_multibus", "strip_local_echo": "false"},
        )


async def test_uds_request_refuses_multiframe_functional_tx_even_with_explicit_rx(write_context, monkeypatch) -> None:
    write_context.settings = replace(write_context.settings, allow_unconfirmed_can_tx=True)
    app = server.build_server(context=write_context)
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: pytest.fail("invalid request must not open the CAN port"))
    with pytest.raises(ToolError, match="functional addressing"):
        await app.call_tool(
            "uds_request",
            {"service_id": "0x11", "data_hex": "00 " * 7, "tx_id": "0x7DF", "rx_id": "0x7E8"},
        )


def test_modbus_bounded_invalid_rx_and_uds_functional_multiframe_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Invalid-CRC Modbus readback must bound raw_rx_hex instead of returning 768 KiB inline.
    giant_noise = b"\xAA\x55" * 20_000
    monkeypatch.setattr(
        modbus_rtu,
        "serial_write",
        lambda **_kw: (8, giant_noise, tmp_path / "serial_tx_big.bin", "0" * 64, False, "timeout"),
    )
    poll_res = modbus_rtu.poll(
        endpoint=SerialEndpoint.from_device(uart()),
        baudrate=9600,
        slave_id=1,
        function_code=3,
        start_address=0,
        quantity=1,
        timeout_sec=0.5,
        workspace=tmp_path,
        policy=WritePolicy(enabled=True, capabilities=frozenset({"serial_tx"})),
        audit_id="audit-big-rx",
    )
    assert poll_res.crc_valid is False
    assert len(poll_res.raw_rx_hex) <= 4096 * 3

    # 2. >16 glitch bytes before RS485 echo must still strip local echo on FC 0x01 collision shape.
    tx_echo = modbus_rtu.build_read_request(slave_id=1, function_code=1, start_address=0x0300, quantity=24)
    real_reply = _with_crc(bytes([1, 1, 3, 0x01, 0x02, 0x03]))
    values, echo_stripped, crc_valid, _, _, effective = modbus_rtu.parse_read_response(
        (b"\x00" * 24) + tx_echo + real_reply,
        tx_frame=tx_echo,
        slave_id=1,
        function_code=1,
        quantity=24,
        strip_local_echo=True,
    )
    assert echo_stripped is True
    assert crc_valid is True
    assert effective == real_reply
    assert values[0] is True and values[9] is True and values[16] is True and values[17] is True

    # 3. Functional 0x7DF must refuse multi-frame UDS PDUs even when targeting one RX ID.
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: pytest.fail("invalid request must not open the CAN port"))
    for rx_ids in [(0x7E8,), tuple(range(0x7E8, 0x7F0))]:
        with pytest.raises(ToolInputError, match="functional addressing"):
            can_adapter.uds_exchange(
                endpoint=SerialEndpoint.from_device(can()),
                host_baudrate=2_000_000,
                bitrate=500_000,
                frame_mode="variable",
                silent_mode_code=1,
                tx_id=0x7DF,
                rx_ids=rx_ids,
                service_id=0x2E,
                payload=b"\x01\x02\x03\x04\x05\x06\x07",
                extended=False,
                timeout_sec=1.0,
                padding_byte=0x55,
                max_response_pending=1,
                settings=_uds_settings(tmp_path),
                audit_id="audit-func-mf",
            )


def test_uds_nrc_3f_early_sf_nrc_modbus_fullduplex_and_bad_dbc(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. UDS service_id=0x3F with NRC 0x7F 3F 11 must be classified as Negative Response, NOT positive.
    nrc_3f = CanFrame(0x7E8, False, False, bytes.fromhex("03 7F 3F 11 55 55 55 55"))
    port_3f = _FakeSerial([encode_frame(nrc_3f)])
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port_3f)
    res_3f = can_adapter.uds_exchange(
        endpoint=SerialEndpoint.from_device(can()),
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode="variable",
        silent_mode_code=1,
        tx_id=0x7E0,
        rx_ids=(0x7E8,),
        service_id=0x3F,
        payload=b"",
        extended=False,
        timeout_sec=1.0,
        padding_byte=0x55,
        max_response_pending=1,
        settings=_uds_settings(tmp_path),
        audit_id="audit-uds-3f",
    )
    assert res_3f.positive_response is False
    assert res_3f.nrc_code == "0x11"

    # 2. Immediate Single-Frame NRC returned in response to a multi-frame First Frame surfaces immediately.
    early_nrc = CanFrame(0x7E8, False, False, bytes.fromhex("03 7F 2E 13 55 55 55 55"))
    port_early = _FakeSerial([encode_frame(early_nrc)])
    monkeypatch.setattr(can_adapter, "open_port", lambda *_: port_early)
    res_early = can_adapter.uds_exchange(
        endpoint=SerialEndpoint.from_device(can()),
        host_baudrate=2_000_000,
        bitrate=500_000,
        frame_mode="variable",
        silent_mode_code=1,
        tx_id=0x7E0,
        rx_ids=(0x7E8,),
        service_id=0x2E,
        payload=b"\x01\x02\x03\x04\x05\x06\x07\x08",
        extended=False,
        timeout_sec=1.0,
        padding_byte=0x55,
        max_response_pending=1,
        settings=_uds_settings(tmp_path),
        audit_id="audit-uds-early",
    )
    assert res_early.positive_response is False
    assert res_early.nrc_code == "0x13"
    assert res_early.host_submission_complete is False

    # 3. Full-duplex Modbus response whose data bytes coincidentally contain tx_frame must not be corrupted.
    tx_fd = modbus_rtu.build_read_request(slave_id=1, function_code=3, start_address=0, quantity=4)
    resp_fd = _with_crc(bytes([1, 3, 8]) + tx_fd)
    values, echo_stripped, crc_valid, _, _, effective = modbus_rtu.parse_read_response(
        resp_fd,
        tx_frame=tx_fd,
        slave_id=1,
        function_code=3,
        quantity=4,
        strip_local_echo=True,
    )
    assert crc_valid is True
    assert echo_stripped is False
    assert effective == resp_fd
    assert len(values) == 4

    # 4. Malformed .dbc raises ToolInputError instead of leaking raw cantools ParseError.
    bad_dbc = tmp_path / "broken.dbc"
    bad_dbc.write_text("BO_ not_an_id BadMsg: 8 Vector__XXX\n", encoding="cp1252")
    with pytest.raises(ToolInputError, match="invalid DBC"):
        can_adapter.load_dbc(tmp_path, "broken.dbc")
