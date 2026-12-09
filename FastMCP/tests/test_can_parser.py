from __future__ import annotations

import pytest

from waveshare_bench_mcp.drivers.can_adapter import parse_frame_specs
from waveshare_bench_mcp.drivers.waveshare_can_a import (
    MODE_NORMAL,
    MODE_SILENT,
    CanFrame,
    Fixed20Parser,
    VariableParser,
    build_config,
    checksum,
    decode_stream,
    encode_fixed20,
    encode_variable,
)
from waveshare_bench_mcp.errors import ToolInputError
from waveshare_bench_mcp.models import CanFrameSpec


@pytest.mark.parametrize("identifier", ["+123", "-123", " 123", "123\n", "1_23", "١٢٣", "0x1_23", "0x", "0X"])
def test_frame_specs_reject_invalid_id_syntax_with_frame_index(identifier: str) -> None:
    with pytest.raises(ToolInputError, match=r"frame 1: id must be one or more ASCII hex digits"):
        parse_frame_specs([CanFrameSpec(id="123"), CanFrameSpec(id=identifier)])


@pytest.mark.parametrize(
    ("identifier", "extended", "expected"),
    [
        ("0", False, 0),
        ("12a", False, 0x12A),
        ("12A", False, 0x12A),
        ("0x7ff", False, 0x7FF),
        ("0X12a", False, 0x12A),
        ("0X1fFfFfFf", True, 0x1FFFFFFF),
    ],
)
def test_frame_specs_accept_unsigned_ascii_hex(identifier: str, extended: bool, expected: int) -> None:
    frames = parse_frame_specs([CanFrameSpec(id=identifier, extended=extended, data_hex="aB 0C")])
    assert frames == [CanFrame(expected, extended=extended, rtr=False, data=b"\xAB\x0C")]


@pytest.mark.parametrize(
    ("identifier", "extended", "bits"),
    [("800", False, 11), ("0X20000000", True, 29)],
)
def test_frame_specs_validate_id_range_with_frame_index(identifier: str, extended: bool, bits: int) -> None:
    with pytest.raises(ToolInputError, match=rf"frame 1: .* exceeds {bits} bits"):
        parse_frame_specs([CanFrameSpec(id="123"), CanFrameSpec(id=identifier, extended=extended)])


def test_vendor_variable_standard_example() -> None:
    raw = bytes.fromhex("AA C8 23 01 11 22 33 44 55 66 77 88 55")
    frames = VariableParser().feed(raw)
    assert len(frames) == 1
    frame = frames[0]
    assert frame.arbitration_id == 0x123
    assert not frame.extended
    assert not frame.rtr
    assert frame.data == bytes.fromhex("11 22 33 44 55 66 77 88")
    assert encode_variable(frame) == raw


def test_vendor_variable_extended_example() -> None:
    raw = bytes.fromhex("AA E8 67 45 23 01 11 22 33 44 55 66 77 88 55")
    frame = VariableParser().feed(raw)[0]
    assert frame.arbitration_id == 0x1234567
    assert frame.extended
    assert encode_variable(frame) == raw


def test_variable_parser_resyncs_and_buffers() -> None:
    parser = VariableParser()
    assert parser.feed(b"\x00\xAA\xC2") == []
    frames = parser.feed(bytes.fromhex("03 01 11 22 55"))
    assert [frame.arbitration_id for frame in frames] == [0x0103]
    assert frames[0].data == bytes.fromhex("11 22")


def test_vendor_fixed20_standard_example() -> None:
    raw = bytes.fromhex(
        "AA 55 01 01 01 23 01 00 00 08 11 22 33 44 55 66 77 88 00 93"
    )
    frame = Fixed20Parser().feed(raw)[0]
    assert frame.arbitration_id == 0x123
    assert frame.data == bytes.fromhex("11 22 33 44 55 66 77 88")
    assert encode_fixed20(frame) == raw


def test_vendor_fixed20_extended_example_is_little_endian() -> None:
    raw = bytes.fromhex(
        "AA 55 01 02 01 78 56 34 12 08 01 02 03 04 05 06 07 08 00 44"
    )
    frame = Fixed20Parser().feed(raw)[0]
    assert frame.arbitration_id == 0x12345678
    assert frame.extended
    assert encode_fixed20(frame) == raw


def test_fixed20_bad_checksum_is_dropped() -> None:
    raw = bytes.fromhex(
        "AA 55 01 01 01 23 01 00 00 08 11 22 33 44 55 66 77 88 00 00"
    )
    assert Fixed20Parser().feed(raw) == []


@pytest.mark.parametrize("mode", [MODE_NORMAL, MODE_SILENT])
@pytest.mark.parametrize(
    ("frame_mode", "bitrate", "command_type", "rate_code"),
    [("variable", 500_000, 0x12, 0x03), ("fixed20", 1_000_000, 0x02, 0x01)],
)
def test_config_disables_auto_retransmission(frame_mode, bitrate, command_type, rate_code, mode) -> None:
    command = build_config(bitrate=bitrate, frame_mode=frame_mode, mode=mode)
    assert len(command) == 20
    assert command[:4] == bytes([0xAA, 0x55, command_type, rate_code])
    assert command[13] == mode
    assert command[14] == 0x01
    assert command[19] == checksum(command[:19])


def test_invalid_frames_rejected() -> None:
    with pytest.raises(ToolInputError):
        encode_variable(CanFrame(arbitration_id=0x800, extended=False, rtr=False, data=b""))
    with pytest.raises(ToolInputError):
        encode_variable(CanFrame(arbitration_id=1, extended=True, rtr=False, data=b"123456789"))
    with pytest.raises(ToolInputError):
        encode_variable(CanFrame(arbitration_id=1, extended=False, rtr=True, data=b"\x00"))
    with pytest.raises(ToolInputError):
        build_config(bitrate=123, frame_mode="variable", mode=MODE_SILENT)


@pytest.mark.parametrize(
    ("encode", "zero_rtr_wire"),
    [
        (encode_variable, "AA D0 23 01 55"),
        (encode_fixed20, "AA 55 01 01 02 23 01 00 00 00 00 00 00 00 00 00 00 00 00 28"),
    ],
)
def test_encoders_keep_zero_rtr_wire_format_and_reject_nonzero_remote_dlc(encode, zero_rtr_wire) -> None:
    assert encode(CanFrame(0x123, False, True, b"")) == bytes.fromhex(zero_rtr_wire)
    with pytest.raises(ToolInputError, match="nonzero remote DLC is capture-only"):
        encode(CanFrame(0x123, False, True, b"", remote_dlc=1))


def test_decode_stream_selects_parser() -> None:
    raw = bytes.fromhex("AA C2 03 01 11 22 55")
    assert decode_stream(raw, "variable")[0].arbitration_id == 0x103
    packet = bytearray.fromhex("AA 55 01 01 01 23 01 00 00 09 00 00 00 00 00 00 00 00 00 00")
    packet[19] = checksum(bytes(packet[:19]))
    assert Fixed20Parser().feed(bytes(packet)) == []


def test_variable_parser_discards_garbage_before_valid_frame_in_one_feed() -> None:
    raw = b"\x00\xAA\x00\xAA" + bytes.fromhex("AA C2 03 01 11 22 55")
    frames = VariableParser().feed(raw)
    assert [frame.arbitration_id for frame in frames] == [0x103]


def test_variable_parser_handles_frame_split_after_header() -> None:
    parser = VariableParser()
    assert parser.feed(b"\xAA") == []
    frames = parser.feed(bytes.fromhex("C2 03 01 11 22 55"))
    assert frames[0].arbitration_id == 0x103
    assert frames[0].data == b"\x11\x22"


def test_variable_parser_preserves_empty_payload_and_nonzero_remote_dlc() -> None:
    parser = VariableParser()
    empty_data = bytes.fromhex("AA C0 FF 07 55")
    remote_one = bytes.fromhex("AA F1 FF FF FF 1F 55")
    remote_eight = bytes.fromhex("AA F8 FF FF FF 1F 55")

    first_frames = parser.feed(empty_data + remote_one + remote_eight[:-1])
    last_frames = parser.feed(remote_eight[-1:])
    assert first_frames == [CanFrame(0x7FF, False, False, b""), CanFrame(0x1FFFFFFF, True, True, b"", remote_dlc=1)]
    assert last_frames == [CanFrame(0x1FFFFFFF, True, True, b"", remote_dlc=8)]
    assert [frame.dlc for frame in first_frames + last_frames] == [0, 1, 8]


def test_variable_parser_keeps_outer_candidate_instead_of_decoding_inner_frame() -> None:
    parser = VariableParser()
    prefix = bytes.fromhex("AA C8 23 01 AA C2 03 01 11 22 55")

    assert parser.feed(prefix) == []
    assert parser.pending_bytes == 11
    assert parser.feed(bytes.fromhex("00 55")) == [
        CanFrame(0x123, False, False, bytes.fromhex("AA C2 03 01 11 22 55 00"))
    ]
    assert parser.pending_bytes == 0


@pytest.mark.parametrize("invalid_prefix", ["AA C8 00 08", "AA E8 00 00 00 20"])
def test_variable_parser_rejects_invalid_id_before_full_candidate_arrives(invalid_prefix) -> None:
    parser = VariableParser()
    following = CanFrame(0x103, False, False, b"\x11\x22")

    assert parser.feed(bytes.fromhex(invalid_prefix)) == []
    assert parser.pending_bytes == 0
    assert parser.feed(bytes.fromhex(invalid_prefix) + encode_variable(following)) == [following]
    assert parser.pending_bytes == 0


@pytest.mark.parametrize("split", [1, 2, 8])
def test_variable_parser_resyncs_through_large_noise_and_keeps_partial_frame(split) -> None:
    standard = CanFrame(0x103, extended=False, rtr=False, data=b"\xaa\x55")
    extended = CanFrame(0x1234567, extended=True, rtr=False, data=b"\x11\x22\x33")
    remote = CanFrame(0x7FF, extended=False, rtr=True, data=b"")
    # Bad type, DLC, id and trailer respectively.
    malformed = bytes.fromhex("AA 00 AA C9 AA C0 00 08 55 AA C0 01 00 00")
    noise = b"\x00" * 65_536 + malformed * 4096
    encoded = encode_variable(extended)
    parser = VariableParser()

    assert parser.feed(noise + encode_variable(standard) + noise + encoded[:split]) == [standard]
    assert parser.pending_bytes == split
    assert parser.feed(encoded[split:] + noise + encode_variable(remote) + noise) == [extended, remote]
    assert parser.pending_bytes == 0
    assert parser.feed(b"") == []


def test_fixed20_parser_preserves_split_header() -> None:
    packet = bytes.fromhex(
        "AA 55 01 01 01 23 01 00 00 08 11 22 33 44 55 66 77 88 00 93"
    )
    parser = Fixed20Parser()
    assert parser.feed(b"\x00" * 20 + b"\xAA") == []
    frames = parser.feed(packet[1:])
    assert len(frames) == 1
    assert frames[0].arbitration_id == 0x123


@pytest.mark.parametrize("split", [1, 2, 4, 7, 9, 10, 19])
def test_fixed20_parser_keeps_only_the_candidate_after_noise(split) -> None:
    parser = Fixed20Parser()
    noise = bytes.fromhex("00 AA 56")
    frame = CanFrame(0xA7, False, False, b"")
    packet = encode_fixed20(frame)
    assert packet[-1] == 0xAA  # A consumed checksum must not be retained as a header.

    assert parser.feed(noise) == []
    assert parser.pending_bytes == 0
    assert parser.feed(noise + packet[:split]) == []
    assert parser.pending_bytes == split
    assert parser.feed(packet[split:]) == [frame]
    assert parser.pending_bytes == 0


@pytest.mark.parametrize(
    "invalid_prefix",
    [
        "AA 55 02",  # command
        "AA 55 01 03",  # frame type
        "AA 55 01 01 00",  # frame format
        "AA 55 01 01 01 00 08",  # partial standard ID
        "AA 55 01 01 01 00 00 01",  # partial standard ID with a nonzero third byte
        "AA 55 01 02 01 00 00 00 20",  # extended ID
        "AA 55 01 01 01 00 00 00 00 09",  # DLC
    ],
)
def test_fixed20_parser_does_not_keep_impossible_incomplete_candidates(invalid_prefix) -> None:
    parser = Fixed20Parser()

    assert parser.feed(bytes.fromhex(invalid_prefix)) == []
    assert parser.pending_bytes == 0


def test_fixed20_parser_resyncs_after_bad_length_false_positive() -> None:
    packet = bytearray.fromhex("AA 55 01 01 01 23 01 00 00 09 00 00 00 00 00 00 00 00 00 00")
    packet[19] = checksum(bytes(packet[:19]))
    parser = Fixed20Parser()
    assert parser.feed(bytes(packet)) == []
    valid = CanFrame(0x123, extended=False, rtr=False, data=b"\x11\x22")
    assert parser.feed(bytes(packet[:10]) + encode_fixed20(valid)) == [valid]


@pytest.mark.parametrize("split", [1, 2, 19])
def test_fixed20_parser_resyncs_through_busy_batch_and_keeps_partial_frame(split) -> None:
    standard = CanFrame(0x123, extended=False, rtr=False, data=b"\xaa\x55")
    extended = CanFrame(0x1FFFFFFF, extended=True, rtr=False, data=b"\xff")
    remote = CanFrame(0x456, extended=False, rtr=True, data=b"", remote_dlc=8)
    encoded = encode_fixed20(standard)
    malformed = []
    for offset, value in [(3, 3), (4, 0), (6, 8)]:
        packet = bytearray(encoded)
        packet[offset] = value
        packet[19] = checksum(bytes(packet[:19]))
        malformed.append(bytes(packet))
    # A remote frame ignores the payload; the reserved byte is allowed.
    remote_packet = bytes.fromhex("AA 55 01 01 02 56 04 00 00 08 01 01 01 01 01 01 01 01 01 6F")
    last = encode_fixed20(extended)
    # The false header immediately before a valid frame requires resync one byte at a time.
    batch = b"\x00" * 4096 + b"".join(malformed) + b"\xaa\x55\x01" + encoded
    parser = Fixed20Parser()

    assert parser.feed(batch * 128 + last[:split]) == [standard] * 128
    assert parser.feed(last[split:] + remote_packet) == [extended, remote]
    assert parser.feed(b"") == []
