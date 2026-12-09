"""Read-only Modbus RTU framing, table-driven reflected CRC-16, and bounded serial polling."""

from __future__ import annotations

import struct
from pathlib import Path
from typing import Literal

from ..errors import ToolInputError
from ..models import ModbusPollResult
from ..safety import preview_text, require_bounded_seconds
from ..settings import WritePolicy
from .serial_capture import PREVIEW_LIMIT
from .serial_endpoint import SerialEndpoint
from .serial_writer import write as serial_write

MAX_MODBUS_TIMEOUT_SECONDS = 5.0

READ_ONLY_FUNCTION_CODES: frozenset[int] = frozenset({0x01, 0x02, 0x03, 0x04})
MAX_COIL_QUANTITY = 2000
MAX_REGISTER_QUANTITY = 125
MIN_TIMEOUT_SECONDS = 0.05

MODBUS_EXCEPTION_NAMES: dict[int, str] = {
    0x01: "illegal_function",
    0x02: "illegal_data_address",
    0x03: "illegal_data_value",
    0x04: "server_device_failure",
    0x05: "acknowledge",
    0x06: "server_device_busy",
    0x08: "memory_parity_error",
    0x0A: "gateway_path_unavailable",
    0x0B: "gateway_target_device_failed_to_respond",
}


def _build_crc16_table() -> tuple[int, ...]:
    table: list[int] = []
    for i in range(256):
        crc = i
        for _ in range(8):
            crc = ((crc >> 1) ^ 0xA001) if (crc & 0x0001) else (crc >> 1)
        table.append(crc & 0xFFFF)
    return tuple(table)


_CRC16_TABLE: tuple[int, ...] = _build_crc16_table()


def crc16_modbus(data: bytes | bytearray | memoryview) -> int:
    """Compute reflected Modbus RTU CRC-16 (polynomial 0xA001, init 0xFFFF) via lookup table."""
    crc = 0xFFFF
    table = _CRC16_TABLE
    for byte in data:
        crc = (crc >> 8) ^ table[(crc ^ byte) & 0xFF]
    return crc & 0xFFFF


def verify_crc(frame: bytes | memoryview) -> bool:
    if len(frame) < 4:
        return False
    expected = crc16_modbus(frame[:-2])
    actual = int.from_bytes(frame[-2:], "little")
    return actual == expected


def validate_poll_params(
    *,
    slave_id: int,
    function_code: int,
    start_address: int,
    quantity: int,
) -> None:
    if type(slave_id) is not int or not 1 <= slave_id <= 247:
        raise ToolInputError("slave_id must be an integer in 1..247 (broadcast 0 is not allowed)")
    if type(function_code) is not int or function_code not in READ_ONLY_FUNCTION_CODES:
        raise ToolInputError("function_code must be a read-only Modbus FC: 1, 2, 3, or 4")
    if type(start_address) is not int or not 0 <= start_address <= 0xFFFF:
        raise ToolInputError("start_address must be an integer in 0..65535")
    max_qty = MAX_COIL_QUANTITY if function_code in (0x01, 0x02) else MAX_REGISTER_QUANTITY
    if type(quantity) is not int or not 1 <= quantity <= max_qty:
        raise ToolInputError(f"quantity for FC 0x{function_code:02X} must be an integer in 1..{max_qty}")
    if start_address + quantity > 0x10000:
        raise ToolInputError("start_address + quantity exceeds 16-bit Modbus address space (65536)")


def build_read_request(
    *,
    slave_id: int,
    function_code: int,
    start_address: int,
    quantity: int,
) -> bytes:
    validate_poll_params(
        slave_id=slave_id,
        function_code=function_code,
        start_address=start_address,
        quantity=quantity,
    )
    body = struct.pack(">BBHH", slave_id, function_code, start_address, quantity)
    crc = crc16_modbus(body)
    return body + struct.pack("<H", crc)


def _try_parse_at(
    rx: memoryview,
    offset: int,
    *,
    slave_id: int,
    function_code: int,
    quantity: int,
    expected_byte_count: int,
) -> tuple[list[int | bool], int | None, str | None, bytes] | None:
    avail = len(rx) - offset
    if avail < 5 or rx[offset] != slave_id:
        return None
    fc_byte = rx[offset + 1]
    if fc_byte == (function_code | 0x80):
        frame_view = rx[offset : offset + 5]
        if not verify_crc(frame_view):
            return None
        exc_code = int(frame_view[2])
        exc_name = MODBUS_EXCEPTION_NAMES.get(exc_code, f"exception_0x{exc_code:02X}")
        return [], exc_code, exc_name, bytes(frame_view)

    if fc_byte != function_code:
        return None
    byte_count = int(rx[offset + 2])
    if byte_count != expected_byte_count:
        return None
    frame_len = 3 + byte_count + 2
    if avail < frame_len:
        return None
    frame_view = rx[offset : offset + frame_len]
    if not verify_crc(frame_view):
        return None
    payload = frame_view[3 : 3 + byte_count]
    if function_code in (0x01, 0x02):
        values: list[int | bool] = [
            bool((payload[i >> 3] >> (i & 7)) & 0x01) for i in range(quantity)
        ]
    else:
        values = list(struct.unpack(f">{quantity}H", payload))
    return values, None, None, bytes(frame_view)


def parse_read_response(
    raw_rx: bytes,
    *,
    tx_frame: bytes,
    slave_id: int,
    function_code: int,
    quantity: int,
    strip_local_echo: bool = False,
) -> tuple[list[int | bool], bool, bool, int | None, str | None, bytes]:
    """Parse a Modbus RTU response frame, tolerating leading RS485 turnaround glitches.

    Returns ``(values, echo_stripped, crc_valid, exception_code, exception_name, effective_rx)``.
    """
    expected_byte_count = (quantity + 7) // 8 if function_code in (0x01, 0x02) else 2 * quantity

    def _scan_buffer(buf: bytes) -> tuple[list[int | bool], int | None, str | None, bytes] | None:
        if len(buf) < 5:
            return None
        view = memoryview(buf)
        max_scan = len(buf) - 5
        pos = 0
        while pos <= max_scan:
            if pos > 0:
                next_hit = buf.find(slave_id, pos, max_scan + 1)
                if next_hit < 0:
                    break
                pos = next_hit
            parsed = _try_parse_at(
                view,
                pos,
                slave_id=slave_id,
                function_code=function_code,
                quantity=quantity,
                expected_byte_count=expected_byte_count,
            )
            if parsed is not None:
                return parsed
            pos += 1
        return None

    echo_stripped = False
    rx = raw_rx
    echo_idx = -1
    if strip_local_echo and tx_frame:
        if rx.startswith(tx_frame):
            rx = rx[len(tx_frame) :]
            echo_stripped = True
            echo_idx = 0
        else:
            # Scan the full buffer so >16 RS485 turnaround glitch bytes cannot leave an unstripped
            # FC 0x01/0x02 tx_frame that passes CRC-16, while preserving a fallback to unstripped
            # full-duplex responses if tx_frame bytes appeared inside the payload.
            echo_idx = rx.find(tx_frame)
            if echo_idx > 0:
                rx = rx[echo_idx + len(tx_frame) :]
                echo_stripped = True

    parsed = _scan_buffer(rx)
    if parsed is not None:
        values, exc_code, exc_name, frame = parsed
        return values, echo_stripped, True, exc_code, exc_name, frame

    if echo_stripped and echo_idx > 0:
        fallback = _scan_buffer(raw_rx)
        if fallback is not None:
            values, exc_code, exc_name, frame = fallback
            return values, False, True, exc_code, exc_name, frame

    return [], echo_stripped, False, None, None, rx


def poll(
    *,
    endpoint: SerialEndpoint,
    baudrate: int,
    slave_id: int,
    function_code: Literal[1, 2, 3, 4],
    start_address: int,
    quantity: int,
    workspace: Path,
    policy: WritePolicy,
    audit_id: str,
    parity: Literal["N", "E", "O"] = "N",
    stopbits: Literal[1, 2] = 1,
    timeout_sec: float = 0.5,
    strip_local_echo: bool = False,
) -> ModbusPollResult:
    """Transmit one read-only Modbus RTU request and parse the response."""
    policy.require("serial_tx")
    require_bounded_seconds(timeout_sec, "timeout_sec", MAX_MODBUS_TIMEOUT_SECONDS)
    if timeout_sec < MIN_TIMEOUT_SECONDS:
        raise ToolInputError(f"timeout_sec must be at least {MIN_TIMEOUT_SECONDS}")
    tx_frame = build_read_request(
        slave_id=slave_id,
        function_code=function_code,
        start_address=start_address,
        quantity=quantity,
    )
    _written, raw_rx, log_path, _readback_sha, _truncated, _stop_reason = serial_write(
        endpoint=endpoint,
        baudrate=baudrate,
        payload=tx_frame,
        workspace=workspace,
        policy=policy,
        bytesize=8,
        parity=parity,
        stopbits=stopbits,
        read_back_sec=timeout_sec,
    )
    values, echo_stripped, crc_valid, exc_code, exc_name, effective_rx = parse_read_response(
        raw_rx,
        tx_frame=tx_frame,
        slave_id=slave_id,
        function_code=function_code,
        quantity=quantity,
        strip_local_echo=strip_local_echo,
    )
    raw_rx_hex = (
        effective_rx.hex(" ").upper()
        if crc_valid
        else preview_text(effective_rx, "hex", PREVIEW_LIMIT)[0].upper()
    )
    return ModbusPollResult(
        port=endpoint.port,
        baudrate=baudrate,
        slave_id=slave_id,
        function_code=function_code,
        start_address=start_address,
        quantity=quantity,
        values=values,
        raw_tx_hex=tx_frame.hex(" ").upper(),
        raw_rx_hex=raw_rx_hex,
        echo_stripped=echo_stripped,
        crc_valid=crc_valid,
        exception_code=exc_code,
        exception_name=exc_name,
        log_path=str(log_path) if log_path else None,
        audit_id=audit_id,
    )
