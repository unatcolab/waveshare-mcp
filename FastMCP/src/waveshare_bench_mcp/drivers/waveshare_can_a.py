"""Waveshare USB-CAN-A wire protocol (vendor PDF + vendor Python demo).

Two host-side protocols exist:

* variable length: ``AA <type> <id LE> <data> 55``
* fixed 20 byte:   ``AA 55 01 <frame type> <format> <id LE4> <DLC> <data8> 00 <sum>``
  (the prose says "high byte first", but both vendor worked examples are
  little-endian: 0x12345678 -> 78 56 34 12. Follow the examples.)

Configuration is a 20-byte command ``AA 55 12|02 <rate> <default frame type>
<filter4> <mask4> <mode> <auto resend> 00 00 00 00 <sum>`` where ``sum`` is the
low byte of ``bytes[2:19]``. Configuration always requests no automatic
retransmission. The firmware has no acknowledgement; neither configuration
nor delivery on the bus can be confirmed by this protocol.
"""

from __future__ import annotations

from dataclasses import dataclass
from struct import Struct

from ..errors import ToolInputError

VARIABLE_CONFIG_TYPE = 0x12
FIXED20_CONFIG_TYPE = 0x02

MODE_NORMAL = 0x00
MODE_SILENT = 0x01
MODE_LOOPBACK = 0x02
MODE_SILENT_LOOPBACK = 0x03

MODE_NAMES = {
    MODE_NORMAL: "normal",
    MODE_SILENT: "silent",
    MODE_LOOPBACK: "loopback",
    MODE_SILENT_LOOPBACK: "silent_loopback",
}

RATE_CODES: dict[int, int] = {
    1_000_000: 0x01,
    800_000: 0x02,
    500_000: 0x03,
    400_000: 0x04,
    250_000: 0x05,
    200_000: 0x06,
    125_000: 0x07,
    100_000: 0x08,
    50_000: 0x09,
    20_000: 0x0A,
    10_000: 0x0B,
    5_000: 0x0C,
}


def checksum(data: bytes | bytearray | memoryview) -> int:
    return sum(data[2:]) & 0xFF


@dataclass(frozen=True, slots=True)
class CanFrame:
    arbitration_id: int
    extended: bool
    rtr: bool
    data: bytes
    remote_dlc: int = 0

    @property
    def dlc(self) -> int:
        """Wire data length code; remote frames request data without carrying it."""
        return self.remote_dlc if self.rtr else len(self.data)

    @property
    def id_hex(self) -> str:
        if self.extended:
            return f"0x{self.arbitration_id:08X}"
        return f"0x{self.arbitration_id:03X}"


def _validate_id(arbitration_id: int, extended: bool) -> int:
    if extended:
        if not 0 <= arbitration_id <= 0x1FFFFFFF:
            raise ToolInputError(f"extended CAN ID 0x{arbitration_id:X} exceeds 29 bits")
    else:
        if not 0 <= arbitration_id <= 0x7FF:
            raise ToolInputError(f"standard CAN ID 0x{arbitration_id:X} exceeds 11 bits")
    return arbitration_id


def validate_frame(frame: CanFrame) -> None:
    _validate_id(frame.arbitration_id, frame.extended)
    if len(frame.data) > 8:
        raise ToolInputError("CAN data payload cannot exceed 8 bytes")
    if frame.rtr and frame.data:
        raise ToolInputError("remote frames cannot carry data")
    if frame.remote_dlc != 0:
        raise ToolInputError("nonzero remote DLC is capture-only and cannot be transmitted")


def encode_frame(frame: CanFrame, frame_mode: str = "variable") -> bytes:
    if frame_mode == "fixed20":
        return encode_fixed20(frame)
    if frame_mode == "variable":
        return encode_variable(frame)
    raise ToolInputError("frame_mode must be 'variable' or 'fixed20'")


_STD_ID_STRUCT = Struct("<H")
_EXT_ID_STRUCT = Struct("<I")
_VAR_STD_HDR = Struct("<BBH")
_VAR_EXT_HDR = Struct("<BBI")


def encode_variable(frame: CanFrame) -> bytes:
    validate_frame(frame)
    length = 0 if frame.rtr else len(frame.data)
    type_byte = 0xC0 | (0x20 if frame.extended else 0) | (0x10 if frame.rtr else 0) | length
    hdr = (
        _VAR_EXT_HDR.pack(0xAA, type_byte, frame.arbitration_id)
        if frame.extended
        else _VAR_STD_HDR.pack(0xAA, type_byte, frame.arbitration_id)
    )
    return hdr + (b"" if frame.rtr else frame.data) + b"\x55"


def encode_fixed20(frame: CanFrame) -> bytes:
    validate_frame(frame)
    body = bytearray(20)
    body[0] = 0xAA
    body[1] = 0x55
    body[2] = 0x01
    body[3] = 0x02 if frame.extended else 0x01
    body[4] = 0x02 if frame.rtr else 0x01
    body[5:9] = frame.arbitration_id.to_bytes(4, "little")
    body[9] = 0 if frame.rtr else len(frame.data)
    body[10 : 10 + len(frame.data)] = frame.data
    body[18] = 0x00
    body[19] = checksum(memoryview(body)[:19])
    return bytes(body)


def build_config(
    *,
    bitrate: int,
    frame_mode: str,
    mode: int,
    default_extended: bool = False,
    filter_id: int = 0,
    mask_id: int = 0,
) -> bytes:
    if bitrate not in RATE_CODES:
        raise ToolInputError(f"unsupported CAN bitrate {bitrate}; use one of {sorted(RATE_CODES)}")
    if frame_mode not in {"variable", "fixed20"}:
        raise ToolInputError("frame_mode must be 'variable' or 'fixed20'")
    if mode not in MODE_NAMES:
        raise ToolInputError(f"unknown CAN mode {mode}")
    if type(filter_id) is not int or not 0 <= filter_id <= 0xFFFFFFFF:
        raise ToolInputError("filter_id must be an unsigned 32-bit integer")
    if type(mask_id) is not int or not 0 <= mask_id <= 0xFFFFFFFF:
        raise ToolInputError("mask_id must be an unsigned 32-bit integer")
    body = bytearray(20)
    body[0] = 0xAA
    body[1] = 0x55
    body[2] = VARIABLE_CONFIG_TYPE if frame_mode == "variable" else FIXED20_CONFIG_TYPE
    body[3] = RATE_CODES[bitrate]
    body[4] = 0x02 if default_extended else 0x01
    body[5:9] = filter_id.to_bytes(4, "big")
    body[9:13] = mask_id.to_bytes(4, "big")
    body[13] = mode
    body[14] = 0x01  # Disable firmware automatic retransmission in both frame modes.
    # Bytes 15..18 are reserved and already zero.
    body[19] = checksum(memoryview(body)[:19])
    return bytes(body)


class VariableParser:
    """Incremental parser for the variable-length protocol."""

    def __init__(self) -> None:
        self._pending = b""

    @property
    def pending_bytes(self) -> int:
        """Number of bytes retained as an incomplete frame candidate."""
        return len(self._pending)

    def feed(self, data: bytes) -> list[CanFrame]:
        buf = self._pending + data
        size = len(buf)
        frames: list[CanFrame] = []
        start = 0
        while start < size:
            start = buf.find(b"\xaa", start)
            if start < 0:
                start = size
                break
            if size - start < 2:
                break
            type_byte = buf[start + 1]
            dlc = type_byte & 0x0F
            if type_byte & 0xC0 != 0xC0 or dlc > 8:
                start += 1
                continue
            extended = bool(type_byte & 0x20)
            rtr = bool(type_byte & 0x10)
            id_len = 4 if extended else 2
            data_start = start + 2 + id_len
            end = data_start + (0 if rtr else dlc)
            if end >= size:
                # A header inside a plausible candidate may be payload. When
                # present, the high ID byte is enough to rule it out.
                if data_start <= size and buf[data_start - 1] > (0x1F if extended else 0x07):
                    start += 1
                    continue
                break
            if buf[end] != 0x55:
                start += 1
                continue
            arbitration_id = (
                _EXT_ID_STRUCT.unpack_from(buf, start + 2)[0]
                if extended
                else _STD_ID_STRUCT.unpack_from(buf, start + 2)[0]
            )
            if arbitration_id > (0x1FFFFFFF if extended else 0x7FF):
                start += 1
                continue
            payload = buf[data_start:end]
            frames.append(
                CanFrame(arbitration_id, extended, rtr, payload, remote_dlc=dlc if rtr else 0)
            )
            start = end + 1
        # Retain only a plausible partial frame for the next read.
        self._pending = buf[start:]
        return frames


_FIXED20_FIELDS = Struct("<BBIB")


def _possible_fixed20_prefix(buf: bytes, start: int, available: int) -> bool:
    if (
        (available > 2 and buf[start + 2] != 0x01)
        or (available > 3 and buf[start + 3] not in (0x01, 0x02))
        or (available > 4 and buf[start + 4] not in (0x01, 0x02))
        or (available > 9 and buf[start + 9] > 8)
    ):
        return False
    if available <= 5:
        return True
    # Unseen high bytes can only increase this little-endian ID.
    arbitration_id = int.from_bytes(buf[start + 5 : start + 9], "little")
    return arbitration_id <= (0x1FFFFFFF if buf[start + 3] == 0x02 else 0x7FF)


class Fixed20Parser:
    """Incremental parser for the fixed 20-byte protocol."""

    def __init__(self) -> None:
        self._pending = b""

    @property
    def pending_bytes(self) -> int:
        """Number of bytes retained as an incomplete frame candidate."""
        return len(self._pending)

    def feed(self, data: bytes) -> list[CanFrame]:
        buf = (self._pending + data) if self._pending else data
        size = len(buf)
        mv = memoryview(buf)
        frames: list[CanFrame] = []
        start = 0
        while start < size:
            start = buf.find(b"\xaa\x55", start)
            if start < 0:
                # A trailing 0xAA may be the first byte of a split header.
                start = size - (buf[-1] == 0xAA)
                break
            end = start + 20
            if end > size:
                if _possible_fixed20_prefix(buf, start, size - start):
                    break
                start += 1
                continue
            if (
                buf[start + 2] != 0x01
                or buf[start + 9] > 8
                or buf[end - 1] != (sum(mv[start + 2 : end - 1]) & 0xFF)
            ):
                start += 1
                continue
            frame_type, frame_format, arbitration_id, dlc = _FIXED20_FIELDS.unpack_from(buf, start + 3)
            extended = frame_type == 0x02
            if (
                frame_type not in (0x01, 0x02)
                or frame_format not in (0x01, 0x02)
                or arbitration_id > (0x1FFFFFFF if extended else 0x7FF)
            ):
                start += 1
                continue
            rtr = frame_format == 0x02
            payload = b"" if rtr or not dlc else buf[start + 10 : start + 10 + dlc]
            frames.append(
                CanFrame(arbitration_id, extended, rtr, payload, remote_dlc=dlc if rtr else 0)
            )
            start = end
        self._pending = buf[start:]
        return frames


def decode_stream(data: bytes, frame_mode: str) -> list[CanFrame]:
    if frame_mode == "fixed20":
        parser: VariableParser | Fixed20Parser = Fixed20Parser()
    elif frame_mode == "variable":
        parser = VariableParser()
    else:
        raise ToolInputError("frame_mode must be 'variable' or 'fixed20'")
    return parser.feed(data)
