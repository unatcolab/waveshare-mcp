"""Zero-JVM, sub-second firmware triage tools (headers, entropy, strings, slices, binwalk unpack)."""

from __future__ import annotations

import bz2
import hashlib
import json
import lzma
import os
import re
import shutil
import stat
import struct
import tempfile
import zlib
from binascii import crc_hqx
from bisect import bisect_left
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache, partial
from heapq import merge
from itertools import chain, islice
from operator import itemgetter
from pathlib import Path
from threading import Event, Lock
from typing import Any, BinaryIO, Literal, NamedTuple
from uuid import UUID

from .byte_stats import byte_histogram, entropy_from_counts
from .errors import SandboxTimeoutError, SandboxUnavailableError, ToolInputError, WorkspaceViolation
from .lifecycle import _check_cancelled
from .sandbox import (
    _run_bounded_subprocess,
    probe_bwrap,
    run_binwalk_extract_sandboxed,
    run_readonly_probe_sandboxed,
)
from .workspace import (
    _assert_unchanged_file,
    _hash_open_file,
    _pending_output_dir,
    _PendingOutput,
    _pin_workspace_root,
    _pread_exact,
    _read_exact,
    _read_exact_into,
    _read_stable_file,
    _require_current_workspace_file,
    open_workspace_fd_ro,
    open_workspace_ro,
    snapshot_workspace_file,
)

MAX_INSPECT_SCAN_BYTES = 32 * 1024 * 1024  # 32 MiB built-in signature scan cap
MAX_SLICE_LENGTH = 4096
MAX_STRINGS_LIMIT = 500
MAX_STRINGS_FILTER_CHARS = 4096
MAX_ENTROPY_WINDOWS = 2048
_STRINGS_CHUNK_BYTES = 256 * 1024
_STRING_PREVIEW_CHARS = 256
_SUBPROC_OUTPUT_CAP = 32 * 1024
_ASCII_TRANS = bytes(b if 0x20 <= b <= 0x7E else ord(".") for b in range(256))
_DEFLATE_PROBE_INPUT_BYTES = 8192
_DEFLATE_STORED_BLOCK_LIMIT = 64
_DEFLATE_SMALL_STORED_BYTES = 512
_DEFLATE_STORED_LENGTHS = struct.Struct("<HH")
_LE_U16 = struct.Struct("<H")
_ZLIB_TRAILER = struct.Struct(">I")
_GZIP_TRAILER = struct.Struct("<II")
_STREAM_PROBE_OUTPUT_BYTES = 4096
_GZIP_MAGIC = b"\x1f\x8b\x08"
_GZIP_MAX_HEADER_BYTES = 128 * 1024
_GZIP_SHORT_HEADER_BYTES = 512
_BZIP2_PROBE_INPUT_BYTES = 32 * 1024
_BZIP2_PREFIX = b"BZh"
_BZIP2_END_MAGIC = b"\x17\x72\x45\x38\x50\x90"
_BZIP2_EMPTY_TAIL = _BZIP2_END_MAGIC + bytes(4)
_BZIP2_SIGNATURE = re.compile(_BZIP2_PREFIX + rb"[1-9](?:1AY&SY|" + re.escape(_BZIP2_END_MAGIC) + rb")")
_BZIP2_SIGNATURE_BYTES = len(_BZIP2_PREFIX) + 1 + len(_BZIP2_END_MAGIC)
_XZ_STREAM_PREFIX = b"\xfd7zXZ\x00\x00"
_XZ_STREAM_FLAGS = struct.Struct("<xBI")
_LE_U32 = struct.Struct("<I")
_LE_U64 = struct.Struct("<Q")
_XZ_EMPTY_INDEX = bytes(4) + _LE_U32.pack(zlib.crc32(bytes(4)))
_ZSTD_FCS_FIELDS = {1: struct.Struct("<B"), 2: struct.Struct("<H"), 4: _LE_U32, 8: _LE_U64}
_ZSTD_FCS_BYTES = (0, 2, 4, 8)
_ZSTD_DICTIONARY_BYTES = (0, 1, 2, 4)
_ZSTD_PROBE_BLOCKS = 64
_ZSTD_MAX_BLOCK_BYTES = 128 * 1024
_LZ4_MAGIC = b"\x04\x22\x4d\x18"
_LZ4_PROBE_BLOCKS = 64
_LZ4_BLOCK_PROBE_BYTES = 16 * 1024
_LZ4_SHORT_BLOCK_BYTES = 256
_LZ4_NON_FF = re.compile(rb"[^\xff]")
_LZMA_HEADER = struct.Struct("<BIQ")
_LZMA_DICT_BYTES = frozenset(
    {1 << exp for exp in range(12, 32)} | {3 << exp for exp in range(11, 31)} | {(1 << 32) - 1}
)
_LZMA_PROPERTIES = frozenset((pb * 5 + lp) * 9 + lc for pb in range(5) for lp in range(5) for lc in range(5 - lp))
_LZMA_UNKNOWN_SIZE = (1 << 64) - 1
_LZMA_UNKNOWN_SIZE_MARKER = b"\xff" * 8 + b"\x00"
_LZMA_KNOWN_SIZE_SUFFIX = bytes(4)  # Three high size bytes plus the initial range-coder byte.
_LZMA_KNOWN_SIZE_MARKER = re.compile(
    rb"\x00(?=\x00{3})(?<=[" + re.escape(bytes(sorted(_LZMA_PROPERTIES))) + rb"](?:\x00(?:"
    + b"|".join(re.escape(_LE_U32.pack(size)[1:]) for size in sorted(_LZMA_DICT_BYTES) if size < 0xFFFFFFFF)
    + rb")|\xff{4}).{4}[\x00-\x3f]\x00)",
    re.DOTALL,
)
_LZMA_SCAN_WINDOW_BYTES = 8192
_LZMA_ZERO_WINDOW = bytes(13)
_NONZERO_BYTE = re.compile(rb"[^\x00]")
_LZMA_PROBE_INPUT_BYTES = 8192
_LZMA_PROBE_DICT_BYTES = max(4096, 1 << _STREAM_PROBE_OUTPUT_BYTES.bit_length())
_LZMA_PROBE_MEMORY_BYTES = 1024 * 1024
_ZIP_LOCAL_MAGIC = b"PK\x03\x04"
_ZIP_END_MAGIC = b"PK\x05\x06"
_ZIP_LOCAL_HEADER = struct.Struct("<6xHH4xIIIHH")
_ZIP_END_RECORD = struct.Struct("<4xHHHHIIH")
_ZIP_EMPTY_DIRECTORY_FIELDS = bytes(12)
_ZIP64_END_MAGIC = b"PK\x06\x06"
_ZIP64_END_RECORD = struct.Struct("<4xQ2xHIIQQQQ")
_ZIP64_LOCATOR_MAGIC = b"PK\x06\x07"
_ZIP64_LOCATOR = struct.Struct("<4xIQI")
_ZIP_EXTRA_HEADER = struct.Struct("<HH")
_ZIP64_LOCAL_SIZES = struct.Struct("<QQ")
_ZIP64_SENTINEL = (1 << 32) - 1
_ZIP_DESCRIPTOR_MAGIC = b"PK\x07\x08"
_ZIP_DESCRIPTOR = struct.Struct("<III")
_ZIP64_DESCRIPTOR = struct.Struct("<IQQ")
_ZIP_AES_METHOD = 99
_ZIP_AES_EXTRA_ID = 0x9901
_ZIP_AES_EXTRA = struct.Struct("<H2sBH")
_ZIP_TRADITIONAL_HEADER_BYTES = 12
_ZIP_METHODS = frozenset({*range(7), 8, 9, 10, 12, 14, 16, 18, 19, *range(93, 99)})
_ZIP_SMALL_EXTRA_BYTES = 4096
_PEM_BEGIN = b"-----BEGIN "
_PEM_BEGIN_LINE = re.compile(rb"-----BEGIN ([!-,.-`{-~]++(?:[ -][!-,.-`{-~]++)*+)?-----[ \t]*(?:\r\n?|\n)")
_PEM_END_TAIL = re.compile(rb"-----[ \t]*(?:[\r\n\x00]|$)")
_PEM_WHITESPACE = b" \t\r\n\v\f"
_PEM_BASE64_DIGITS = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_PEM_INVALID_BODY = re.compile(rb"[^A-Za-z0-9+/= \t\r\n\v\f]")
_PEM_PADDING_TAIL = re.compile(rb"[= \t\r\n\v\f]*")
_PEM_LAST_DIGIT = re.compile(rb"([A-Za-z0-9+/])[ \t\r\n\v\f]*+\Z")
_PEM_PROBE_BYTES = 128 * 1024
_SIGNATURES_PER_KIND = 16
_CRC32_MASK = 0xFFFFFFFF
_ZERO_CRC_WORD = bytes(4)
_UIMAGE_MAGIC = b"\x27\x05\x19\x56"
_UIMAGE_HEADER_SIZE = 64
_UIMAGE_HEADER_FIELDS = struct.Struct(">4xI4x4I4B")
_UIMAGE_CRC_PREFIX = zlib.crc32(_UIMAGE_MAGIC + _ZERO_CRC_WORD)
_UIMAGE_COMPONENT_SIZE = struct.Struct(">I")
_UIMAGE_COMPONENT_WORDS = 64
_UIMAGE_COMPONENT_TYPES = (4, 6)  # Multi-file and script images use the same table.
_UIMAGE_FIRMWARE_IVT = 32
_UIMAGE_IVT_CSF_BYTES = 0x2060 - 32  # mkimage counts the reserved CSF space, minus the IVT header.
_UIMAGE_SMALL_PAYLOAD_BYTES = 64 * 1024
_JFFS2_ACCURATE = 0x2000
_JFFS2_PROBES = tuple(
    (
        struct.pack(f"{endian}H", 0x1985),
        struct.Struct(f"{endian}2xHII"),
        zlib.crc32(struct.pack(f"{endian}HHI", 0, _JFFS2_ACCURATE, 0)) ^ zlib.crc32(bytes(8)),
    )
    for endian in ("<", ">")
)
_JFFS2_MIN_NODE_SIZE = {0xE001: 40, 0xE002: 68, 0x2006: 40, 0xE008: 33, 0xE009: 28}
_UBI_VERSION = 1
_UBI_EC_PREFIX = b"UBI#" + bytes([_UBI_VERSION])
_UBI_EC_HEADER = struct.Struct(">8xQIII32xI")
_UBI_VID_HEADER_SIZE = 64
_UBI_MAX_ERASE_COUNTER = (1 << 31) - 1
_UBIFS_MAGIC = b"\x31\x18\x10\x06"
_UBIFS_NODE_HEADER = struct.Struct("<4xI8xIBB2x")
_UBIFS_INODE_HEADER = struct.Struct("<92xI16xI16xH26x")
_UBIFS_DATA_HEADER = struct.Struct("<40xIHH")
_UBIFS_ENTRY_HEADER = struct.Struct("<49xBH4x")
_UBIFS_INDEX_HEADER = struct.Struct("<24xH2x")
_UBIFS_SIGNATURE_HEADER = struct.Struct("<24xII32x")
_UBIFS_INDEX_BRANCH_MIN = 12 + 8  # LEB, offset, length, and a simple key.
_UBIFS_INDEX_BRANCH_MAX = _UBIFS_INDEX_BRANCH_MIN + 64  # Optional authentication hash.
_UBIFS_BLOCK_BYTES = 4096
_UBIFS_COMPRESSION_TYPES = 4
_UBIFS_CIPHER_BLOCK_BYTES = 16
_UBIFS_MAX_INLINE_NODE_SIZE = _UBIFS_INODE_HEADER.size + _UBIFS_BLOCK_BYTES
# On-flash node type IDs. The maximum for index, orphan, and signature nodes depends on the volume.
_UBIFS_NODE_TYPES: tuple[tuple[str, int, int | None], ...] = (
    ("inode", _UBIFS_INODE_HEADER.size, _UBIFS_MAX_INLINE_NODE_SIZE),
    ("data", _UBIFS_DATA_HEADER.size + 1, _UBIFS_DATA_HEADER.size + _UBIFS_BLOCK_BYTES),
    ("directory_entry", _UBIFS_ENTRY_HEADER.size + 1, 312),
    ("extended_attribute", _UBIFS_ENTRY_HEADER.size + 1, 312),
    ("truncation", 56, 56),
    ("padding", 28, 28),
    ("superblock", 4096, 4096),
    ("master", 512, 512),
    ("reference", 64, 64),
    ("index", _UBIFS_INDEX_HEADER.size + _UBIFS_INDEX_BRANCH_MIN, None),
    ("commit_start", 32, 32),
    ("orphan", 40, None),
    ("authentication", 24, 88),
    ("signature", _UBIFS_SIGNATURE_HEADER.size + 1, None),
)
_FDT_MAGIC = b"\xd0\x0d\xfe\xed"
_FDT_HEADER = struct.Struct(">4x6I4x2I")
_FDT_TOKEN = struct.Struct(">I")
_FDT_PROPERTY = struct.Struct(">II")
_FDT_PROBE_BYTES = 64 * 1024  # Per section; large blobs are still detected from their bounded prefix.
_FDT_SMALL_PROBE_BYTES = 8 * 1024
_FDT_RESERVATION_END = bytes(16)
_FDT_BEGIN_NODE = 1
_FDT_END_NODE = 2
_FDT_PROP = 3
_FDT_NOP = 4
_FDT_END = 9
_FDT_END_BYTES = _FDT_TOKEN.pack(_FDT_END)
_FDT_NOP_RUN = re.compile(rb"(?:\x00\x00\x00\x04)++")
_CPIO_MAGIC_PREFIX = b"07070"
_CPIO_SIGNATURE = re.compile(rb"07070[124]")
_CPIO_FORMATS = {ord("1"): "newc", ord("2"): "crc", ord("4"): "swupdate"}
_CPIO_HEX_FIELDS = re.compile(rb"[0-9A-Fa-f]{104}")
_CPIO_HEADER_SIZE = 110
_CPIO_MAX_NAME_BYTES = 4096
_CPIO_TRAILER = b"TRAILER!!!"
_CPIO_TYPES = frozenset({
    stat.S_IFREG, stat.S_IFLNK, stat.S_IFDIR, stat.S_IFBLK, stat.S_IFCHR, stat.S_IFIFO, stat.S_IFSOCK,
})
_CPIO_CHECKSUM_BYTES = 256 * 1024
_CPIO_SHORT_PAYLOAD_BYTES = 4096
_TAR_MAGIC = b"ustar"
_TAR_MAGIC_OFFSET = 257
_TAR_BLOCK_BYTES = 512
_TAR_OCTAL = re.compile(rb" *([0-7]*)[ \x00]*")
_TAR_NUMERIC_FIELDS = ((100, 8), (108, 8), (116, 8), (136, 12))
_TAR_SPARSE_PROBE_BLOCKS = 64
_ANDROID_BOOT_MAGIC = b"ANDROID!"
_ANDROID_VENDOR_BOOT_MAGIC = b"VNDRBOOT"
_ANDROID_BOOT_FIELDS = struct.Struct("<8xII4xI16xI")
_ANDROID_BOOT_RESERVED = bytes(16)
_ANDROID_BOOT_PAGE_BYTES = 4096
_ANDROID_BOOT_HEADER_BYTES = {3: 1580, 4: 1584}
_ANDROID_VENDOR_BOOT_FIELDS = struct.Struct("<8xII8xI2068xII8x")
_ANDROID_VENDOR_TABLE_FIELDS = struct.Struct("<4I")
_ANDROID_VENDOR_HEADER_BYTES = {3: 2112, 4: 2128}
_ANDROID_VENDOR_PAGE_SIZES = frozenset({2048, 4096, 8192, 16384})
_ANDROID_VENDOR_ENTRY_FIELDS = struct.Struct("<3I")
_ANDROID_VENDOR_NAME_BYTES = 32
_ANDROID_VENDOR_ENTRY_PREFIX_BYTES = _ANDROID_VENDOR_ENTRY_FIELDS.size + _ANDROID_VENDOR_NAME_BYTES
_ANDROID_VENDOR_ENTRY_BYTES = _ANDROID_VENDOR_ENTRY_PREFIX_BYTES + 64  # Vendor-defined board_id.
_ANDROID_VENDOR_PROBE_ENTRIES = 4096
_ANDROID_VENDOR_SHORT_TABLE = 16
_ANDROID_SPARSE_MAGIC = b"\x3a\xff\x26\xed"
_ANDROID_SPARSE_HEADER = struct.Struct("<4x4H3I4x")
_ANDROID_SPARSE_CHUNK = struct.Struct("<H2xII")
_ANDROID_SPARSE_RAW = 0xCAC1
_ANDROID_SPARSE_FILL = 0xCAC2
_ANDROID_SPARSE_SKIP = 0xCAC3
_ANDROID_SPARSE_CRC = 0xCAC4
_ANDROID_SPARSE_PROBE_CHUNKS = 4096
_ANDROID_SPARSE_SHORT_CHUNKS = 16
_AVB_MAGIC = b"AVB0"
_AVB_FOOTER_MAGIC = b"AVBf"
_AVB_DESCRIPTION = "Android Verified Boot metadata"
_AVB_HEADER = struct.Struct(">4xIIQQI10Q8xI132x")
_AVB_FOOTER = struct.Struct(">4xII3Q28x")
_AVB_HEADER_RESERVED = bytes(80)
_AVB_FOOTER_RESERVED = bytes(28)
_AVB_ALGORITHMS = (
    ("NONE", 0, 0),
    ("SHA256_RSA2048", 32, 256),
    ("SHA256_RSA4096", 32, 512),
    ("SHA256_RSA8192", 32, 1024),
    ("SHA512_RSA2048", 64, 256),
    ("SHA512_RSA4096", 64, 512),
    ("SHA512_RSA8192", 64, 1024),
)
_AVB_KEY_BITS = struct.Struct(">I")
_AVB_DESCRIPTOR = struct.Struct(">QQ")
_AVB_DESCRIPTOR_FIELDS = (
    struct.Struct(">QQ"),         # Property: key and value lengths.
    struct.Struct(">88xIII64x"),  # Hashtree: partition name, salt and root digest lengths.
    struct.Struct(">40xIII64x"),  # Hash: partition name, salt and digest lengths.
    struct.Struct(">4xI"),        # Kernel cmdline length.
    struct.Struct(">III64x"),     # Chain partition: rollback location, partition name and key lengths.
)
_AVB_PROBE_DESCRIPTORS = 4096
_AVB_SHORT_DESCRIPTORS = 16
_AVB_LINK_PROBE_BYTES = 64 * 1024
_GPT_MAGIC = b"EFI PART"
_GPT_V1_MARKER = re.compile(_GPT_MAGIC + rb"(?=\x00\x00\x01\x00.{8}\x00{4})", re.DOTALL)
_GPT_HEADER = struct.Struct("<12xII4x4Q16xQ3I")
_GPT_PMBR_ENTRY = struct.Struct("<4xB3xII")
_GPT_ENTRY_LBAS = struct.Struct("<QQ")
_GPT_ENTRY_GEOMETRY_BYTES = 32 + _GPT_ENTRY_LBAS.size
_GPT_SECTOR_SIZES = tuple(1 << shift for shift in range(9, 17))
_GPT_ZERO_GUID = bytes(16)
_GPT_MIN_TABLE_RESERVATION = 16 * 1024
_GPT_MAX_TABLE_PROBE_BYTES = 512 * 1024
_GPT_MAX_REPORTED_PARTITIONS = 32
# Search for the fixed boot signature first, then check the fixed-width BPB before it in C.
_FAT32_MARKER = re.compile(
    rb"\x55\xaa(?<=(?:\xeb.\x90|\xe9..).{8}\x00[\x02\x04\x08\x10][\x01\x02\x04\x08\x10\x20\x40\x80]"
    rb"..[\x01\x02]\x00{4}[\xf0\xf8-\xff]\x00{2}.{488})",
    re.DOTALL,
)
_FAT32_BPB = struct.Struct("<HBHB4xB6xIIIHHIHH")
_FAT32_HEADER = struct.Struct("<II")
_FAT32_SHORT_ENTRY = struct.Struct("<HI")
_FAT32_INFO = struct.Struct("<III")
_FAT32_BOOT_BYTES = 512
_FAT32_SIGNATURE_OFFSET = _FAT32_BOOT_BYTES - 2
_FAT32_MIN_CLUSTERS = 65525
_FAT32_MASK = 0x0FFFFFFF
_FAT32_EOC = 0x0FFFFFF8
_FAT32_CHAIN_LIMIT = 64
_FAT32_DIR_LIMIT = 512
_LITTLEFS_NAME_TAG = 0x0FF00008
_LITTLEFS_MARKER = (_LITTLEFS_NAME_TAG ^ 0xFFFFFFFF).to_bytes(4, "big") + b"littlefs"
_LITTLEFS_SUPER = struct.Struct("<6I")
_LITTLEFS_SUPER_PREFIX = _LITTLEFS_MARKER + (
    _LITTLEFS_NAME_TAG ^ (0x20100000 | _LITTLEFS_SUPER.size)
).to_bytes(4, "big")
_LITTLEFS_PAIR = struct.Struct("<II")
_LITTLEFS_TAG = struct.Struct(">I")
_LITTLEFS_VERSION = 0x00020001
_LITTLEFS_MIN_BLOCK = 128
_LITTLEFS_METADATA_LIMIT = 64 * 1024
_LITTLEFS_PAIR_LIMIT = 16
_EXFAT_MARKER = b"\xeb\x76\x90EXFAT   " + bytes(53)
_EXFAT_FIELDS = struct.Struct("<QQ6IHHBBBxB")
_EXFAT_SYSTEM_ENTRY = struct.Struct("<IQ")
_EXFAT_EXT_SIGNATURE = b"\0\0\x55\xaa"
_EXFAT_LAST_CLUSTER = 0xFFFFFFFF
_EXFAT_NONZERO_RUN = re.compile(rb"[^\x00]+")
_EXFAT_ROOT_PROBE_ENTRIES = 512
_EXFAT_CHAIN_PROBE = 256  # Also covers every cluster of a maximum-size up-case table.
_EXFAT_FAT_PREFIX = b"\xff" * 7
_NTFS_MAGIC = b"NTFS    "
_NTFS_MARKER = re.compile(_NTFS_MAGIC + rb"\x00[\x02\x04\x08\x10].\x00{7}", re.DOTALL)
_NTFS_BOOT_FIELDS = struct.Struct("<QQQb3xb3xQI")
_NTFS_BOOT_WORDS = struct.Struct("<20I")
_NTFS_RECORD_FIELDS = struct.Struct("<4xHH12xHHIIQ4xI")
_NTFS_ATTR = struct.Struct("<IIBBHHH")
_NTFS_NONRESIDENT = struct.Struct("<QQH6xQQQ")
_NTFS_MST_STRIDE = 512
_NTFS_BOOT_BYTES = 512
_NTFS_MAX_RECORD = 64 * 1024
_NTFS_FILE_MAGIC = int.from_bytes(b"FILE", "little")
_EXT4_MAGIC = b"\x53\xef"
_EXT4_PRIMARY_MARKER = re.compile(_EXT4_MAGIC + rb"(?=.{18}\x01\x00\x00\x00.{10}\x00\x00)", re.DOTALL)
_EXT4_SUPER_OFFSET = 1024
_EXT4_MAGIC_OFFSET = 56
_EXT4_SUPER_SIZE = 1024
_EXT4_GEOMETRY = struct.Struct("<11I")
_EXT4_FEATURES = struct.Struct("<IH2xIII")
_EXT4_BLOCK_FIELDS = struct.Struct("<III")
_EXT4_COMPAT_MARKERS = 0x1E00  # Sparse superblock v2, fast commit, stable inodes, orphan file.
_EXT4_INCOMPAT_MARKERS = 0x3E7C0  # Extents, 64-bit, MMP, flex_bg, EA inodes and newer layouts.
_EXT4_RO_MARKERS = 0x1F778
_EXT4_JOURNAL_DEVICE = 0x08
_EXT4_META_BG = 0x10
_EXT4_64BIT = 0x80
_EXT4_FLEX_BG = 0x200
_EXT4_CSUM_SEED = 0x2000
_EXT4_GDT_CSUM = 0x10
_EXT4_BIGALLOC = 0x200
_EXT4_METADATA_CSUM = 0x400
_EXT4_MIN_PROBE_BYTES = 0x15C
_EXT4_CSUM_OFFSET = 1020
_EXT4_GROUP_CSUM_OFFSET = 30
_EROFS_MAGIC = b"\xe2\xe1\xf5\xe0"
_EROFS_HEADER_MARKER = re.compile(_EROFS_MAGIC + rb"(?=.{8}[\x09-\x10])", re.DOTALL)
_EROFS_SUPER_OFFSET = 1024
_EROFS_SUPER = struct.Struct("<4xIIBBHQ8x4I32xI2xHHB21xQ8x")
_EROFS_SB_CSUM = 1
_EROFS_DEVICE_TABLE = 0x08
_EROFS_48BIT = 0x80
_EROFS_METABOX = 0x100
_EROFS_KNOWN_INCOMPAT = 0x1FF
_EROFS_METABOX_NID = 1 << 63
_EROFS_DEVICE_SLOT_SIZE = 128
_EROFS_INODE_HEAD = struct.Struct("<HHH")
_EROFS_CRC_SEED = 0x5045B54A  # CRC32C of the magic followed by a zero checksum word.
_F2FS_MAGIC = b"\x10\x20\xf5\xf2"
_F2FS_HEADER_MARKER = re.compile(
    _F2FS_MAGIC + rb"(?=.{4}[\x09-\x10]\x00{3}[\x00-\x07]\x00{3}[\x0c-\x10]\x00{3}\x09\x00{3})",
    re.DOTALL,
)
_F2FS_SUPER_OFFSET = 1024
_F2FS_SUPER = struct.Struct("<4xHH7IQ16I")
_F2FS_SUPER_CRC_OFFSET = 3068
_F2FS_SUPER_SIZE = _F2FS_SUPER_CRC_OFFSET + 4
_F2FS_SEGMENT_BLOCKS = 512
_F2FS_CRC_SEED = 0xF2F52010 ^ 0xFFFFFFFF
_F2FS_CHECKPOINT_HEADER = struct.Struct("<Q128xII20xI")
_F2FS_CP_MIN_CRC_OFFSET = 192
_F2FS_SB_CSUM = 0x0800
_F2FS_READONLY = 0x4000
_F2FS_DEVICE_ALIAS = 0x8000
_F2FS_DEVICE_OFFSET = 2201
_F2FS_DEVICE_SIZE = 68
_BTRFS_MAGIC = b"_BHRfS_M"
_BTRFS_MARKER = re.compile(
    _BTRFS_MAGIC + rb"(?=.{72}(?:\x00[\x10\x20\x40\x80]\x00\x00|\x00\x00\x01\x00))",
    re.DOTALL,
)
_BTRFS_DESCRIPTION = "Btrfs filesystem"
_BTRFS_SUPER_SIZE = 4096
_BTRFS_MAGIC_OFFSET = 64
_BTRFS_SUPER_OFFSETS = (64 << 10, 64 << 20, 256 << 30)
_BTRFS_GEOMETRY = struct.Struct("<4Q8x2Q8xQ5I24xQH3B3Q")
_BTRFS_SYSTEM_ARRAY = 0x32B
_BTRFS_CHUNK = struct.Struct("<QBQQ8xQQ8xIHH")
_BTRFS_STRIPE = struct.Struct("<QQ16x")
_BTRFS_MIRROR_COPIES = {0: 1, 1 << 4: 2, 1 << 5: 2, 1 << 9: 3, 1 << 10: 4}
_BTRFS_CSUMS = ("crc32c", "xxhash64", "sha256", "blake2b")
_BTRFS_METADATA_UUID = 1 << 10
_XXH64_STRIPE = struct.Struct("<4Q")
_XXH64_P1 = 0x9E3779B185EBCA87
_XXH64_P2 = 0xC2B2AE3D27D4EB4F
_XXH64_P3 = 0x165667B19E3779F9
_XXH64_P4 = 0x85EBCA77C2B2AE63
_XXH64_P5 = 0x27D4EB2F165667C5
_U64_MASK = (1 << 64) - 1
_XFS_MAGIC = b"XFSB"
_XFS_MARKER = re.compile(_XFS_MAGIC + rb"(?=\x00(?:\x00[\x04\x08\x10\x20\x40\x80]|\x01\x00)\x00)")
_XFS_DESCRIPTION = "XFS v5 filesystem"
_XFS_GEOMETRY = struct.Struct(">4xI3Q16xQ24x3I4xI4H12x5Bx2B")
_XFS_RTGROUPS = struct.Struct(">IIB7xQ")
_XFS_U32 = struct.Struct(">I")
_XFS_U64 = struct.Struct(">Q")
_XFS_AGF = struct.Struct(">12I")
_XFS_AGI = struct.Struct(">4I")
_XFS_AG_HEADERS = ((b"XAGF\0\0\0\1", 64, 216), (b"XAGI\0\0\0\1", 296, 312), (b"XAFL", 8, 32))
_XFS_AGFL_HEADER_SIZE = 36
_XFS_MIN_AG_BLOCKS = 64
_XFS_SB_CRC = 224
_XFS_META_UUID = 1 << 2
_XFS_ZONED = 1 << 9
_XFS_ZONE_GAPS = 1 << 10
_ISO_SECTOR = 2048
_ISO_SYSTEM_BYTES = 16 * _ISO_SECTOR
_ISO_STANDARD = b"CD001"
_ISO_PRIMARY = b"\x01" + _ISO_STANDARD + b"\x01\x00"
_ISO_DESCRIPTOR_TYPES = (0, 1, 2, 3, 255)
_ISO_DESCRIPTOR_LIMIT = 64
_ISO_BE_U16 = struct.Struct(">H")
_ISO_BE_U32 = struct.Struct(">I")
_ISO_PATH_ROOT = (struct.Struct("<BBIHBB"), struct.Struct(">BBIHBB"))
_ISO_EL_TORITO_ID = b"EL TORITO SPECIFICATION".ljust(32, b"\0")
_ISO_CATALOG_CHECKSUM = struct.Struct("<16H")
_ISO_JOLIET_ESCAPES = (b"%/@", b"%/C", b"%/E")
_UDF_BEA = b"\0BEA01\x01"
_UDF_NSR = (b"\0NSR02\x01", b"\0NSR03\x01")
_UDF_TEA = b"\0TEA01\x01"
_UDF_BOOT = b"\0BOOT2\x01"
_UDF_SECTORS = (512, 1024, 2048, 4096)
_UDF_VRS_MARKER = re.compile(
    _UDF_BEA + rb"(?:" + b"|".join(
        rb"(?=.{%d}\x00NSR0[23]\x01.{%d}" % (stride - 7, stride - 7) + _UDF_TEA + rb")"
        for stride in (2048, 4096)
    ) + rb")",
    re.DOTALL,
)
_UDF_TAG = struct.Struct("<HHBBHHHI")
_UDF_EXTENT = struct.Struct("<II")
_UDF_ADDRESS = struct.Struct("<IIH")
_UDF_U16_PAIR = struct.Struct("<HH")
_UDF_PARTITION = struct.Struct("<HH160xIII")
_UDF_INTEGRITY_USE = struct.Struct("<IIHHH")
_UDF_DOMAIN = b"*OSTA UDF Compliant".ljust(23, b"\0")
_UDF_CHARSET = b"\0OSTA Compressed Unicode".ljust(64, b"\0")
_UDF_REVISIONS = {0x0102, 0x0150, 0x0200, 0x0201, 0x0250, 0x0260}
_UDF_MAP_TYPES = {
    b"*UDF Virtual Partition".ljust(23, b"\0"): "virtual",
    b"*UDF Sparable Partition".ljust(23, b"\0"): "sparable",
    b"*UDF Metadata Partition".ljust(23, b"\0"): "metadata",
}
_UDF_DESCRIPTOR_LIMIT = 64
_UDF_DESCRIPTION = "UDF filesystem"
_QCOW2_V3_MAGIC = b"QFI\xfb\0\0\0\x03"
_QCOW2_HEADER = struct.Struct(">8xQIIQIIQQIIQQQQII")
_QCOW2_EXTENSION = struct.Struct(">II")
_QCOW2_U64 = struct.Struct(">Q")
_QCOW2_LUKS = struct.Struct(">QQ")
_QCOW2_BITMAPS = struct.Struct(">IIQQ")
_QCOW2_SNAPSHOT = struct.Struct(">QIHH20xI8xQ")
_QCOW2_ENCRYPTION = ("none", "aes-cbc", "luks")
_QCOW2_EXTERNAL, _QCOW2_COMPRESSION, _QCOW2_EXTENDED_L2 = 4, 8, 16
_QCOW2_BACKING_FORMAT = 0xE2792ACA
_QCOW2_FEATURE_NAMES = 0x6803F857
_QCOW2_BITMAP_EXTENSION = 0x23852875
_QCOW2_LUKS_EXTENSION = 0x0537BE77
_QCOW2_DATA_FILENAME = 0x44415441
_QCOW2_TABLE_PROBE = 64
_QCOW2_COPIED = 1 << 63
_QCOW2_EXTENSION_PROBE = 64
_VMDK_MAGIC = b"KDMV"
_VMDK_MARKER = re.compile(_VMDK_MAGIC + rb"[\x01-\x03]\x00\x00\x00")
_VMDK_SPARSE = struct.Struct("<4xIIQQQQIQQQB4sH")
_VMDK_META_MARKER = struct.Struct("<QII")
_VMDK_GRAIN_MARKER = struct.Struct("<QI")
_VMDK_SECTOR = 512
_VMDK_GD_AT_END = (1 << 64) - 1
_VMDK_REDUNDANT = 2
_VMDK_ZERO_GRAIN = 4
_VMDK_COMPRESSED = 1 << 16
_VMDK_MARKED = 1 << 17
_VMDK_PROBE_BYTES = 64 * 1024
_VMDK_GD_PROBE = 64
_VMDK_GRAIN_PROBE = 128
_VMDK_PENDING_LIMIT = 64
_VMDK_DESC_EXTENT = re.compile(rb'(?:RW|RDONLY|NOACCESS)[ \t]+([0-9]{1,10})[ \t]+SPARSE[ \t]+"[^"\r\n]+"', re.I)
_VMDK_DESC_CID = re.compile(rb"[0-9a-fA-F]{8}")
_VHDX_MAGIC = b"vhdxfile"
_VHDX_KIB64 = 1 << 16
_VHDX_MIB = 1 << 20
_VHDX_HEADER_BYTES = 4096
_VHDX_HEADER = struct.Struct("<8xQ32x16sHHIQ")
_VHDX_REGION_ENTRY = struct.Struct("<16sQII")
_VHDX_METADATA_ENTRY = struct.Struct("<16sIIII")
_VHDX_PARAMETER_FIELDS = struct.Struct("<II")
_VHDX_PARENT_HEADER = struct.Struct("<16sHH")
_VHDX_PARENT_ENTRY = struct.Struct("<IIHH")
_VHDX_BAT_GUID = UUID("2dc27766-f623-4200-9d64-115e9bfd4a08").bytes_le
_VHDX_METADATA_GUID = UUID("8b7ca206-4790-4b9a-b8fe-575f050f886e").bytes_le
_VHDX_PARAMETERS = UUID("caa16737-fa36-4d43-b3b6-33f0aa44e76b").bytes_le
_VHDX_VIRTUAL_SIZE = UUID("2fa54224-cd1b-4876-b211-5dbed83bf4b8").bytes_le
_VHDX_DISK_ID = UUID("beca12ab-b2e6-4523-93ef-c309e000c746").bytes_le
_VHDX_LOGICAL_SECTOR = UUID("8141bf1d-a96f-4709-ba47-f233a8faab5f").bytes_le
_VHDX_PHYSICAL_SECTOR = UUID("cda348c7-445d-4471-9cc9-e9885251c556").bytes_le
_VHDX_PARENT = UUID("a8d35f2d-b30b-454d-abf7-d3d84834ab0c").bytes_le
_VHDX_PARENT_TYPE = UUID("b04aefb7-d19e-4a81-b789-25b8e9445913").bytes_le
_VHDX_ITEM_LAYOUTS = {
    _VHDX_PARAMETERS: (8, 4), _VHDX_VIRTUAL_SIZE: (8, 6), _VHDX_DISK_ID: (16, 6),
    _VHDX_LOGICAL_SECTOR: (4, 6), _VHDX_PHYSICAL_SECTOR: (4, 6),
}
_VHDX_NULL_GUID = bytes(16)
_VHDX_BAT_PROBE = 64
_LUKS2_PRIMARY = b"LUKS\xba\xbe\x00\x02"
_LUKS2_SECONDARY = b"SKUL\xba\xbe\x00\x02"
_LUKS2_SIZE = struct.Struct(">Q")
_LUKS2_BINARY = struct.Struct(">8xQQ48s32s64x40s48sQ")
_LUKS2_BINARY_BYTES = 4096
_LUKS2_CHECKSUM_OFFSET = 448
_LUKS2_ZERO_CHECKSUM = bytes(64)
_LUKS2_UUID = re.compile(rb"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_LUKS2_CHECKSUMS = {
    b"sha224": hashlib.sha224, b"sha256": hashlib.sha256, b"sha384": hashlib.sha384, b"sha512": hashlib.sha512,
    b"sha3-224": hashlib.sha3_224, b"sha3-256": hashlib.sha3_256, b"sha3-384": hashlib.sha3_384,
    b"sha3-512": hashlib.sha3_512,
}
_LUKS2_U64_MAX = (1 << 64) - 1
_LUKS2_JSON_DEPTH = 32  # json-c's default limit, used by cryptsetup.
_LUKS2_JSON_STRUCTURE = re.compile(rb'"(?:[^"\\]++|\\.)*+"|[\[\]{}]', re.DOTALL)
_LUKS2_JSON_CLOSE = re.compile(rb"[ \t\r\n]*+[}\]]")
_SQUASHFS_MAGIC = b"hsqs"
_SQUASHFS_HEADER = struct.Struct("<4xI4xII6H8Q")
_SQUASHFS_COMPRESSORS = ("gzip", "lzma", "lzo", "xz", "lz4", "zstd")
_SQUASHFS_NO_TABLE = (1 << 64) - 1
_SQUASHFS_METADATA_BYTES = 8192
_SQUASHFS_METADATA_HEADER = struct.Struct("<H")
_SQUASHFS_INDEX_OFFSET = struct.Struct("<Q")
_CRAMFS_LE_MAGIC = b"\x45\x3d\xcd\x28"
_CRAMFS_BE_MAGIC = b"\x28\xcd\x3d\x45"
_CRAMFS_LE_HEADER = struct.Struct("<4xII20xI8xI16xIII")
_CRAMFS_BE_HEADER = struct.Struct(">4xII20xI8xI16xIII")
_CRAMFS_SIGNATURE = b"Compressed ROMFS"
_CRAMFS_SIGNATURE_OFFSET = 16
_CRAMFS_PAIR_PROBE_BYTES = 16 * 1024
_CRAMFS_PAIRED_SIGNATURE = re.compile(
    _CRAMFS_SIGNATURE + rb"(?<=(?:" + re.escape(_CRAMFS_LE_MAGIC) + rb"|" + re.escape(_CRAMFS_BE_MAGIC)
    + rb").{28})",  # The 12-byte gap and the 16 signature bytes already matched.
    re.DOTALL,
)
_CRAMFS_INODE_BYTES = 12
_CRAMFS_CRC_OFFSET = 32
_CRAMFS_BOOT_PADDING = 512
_CRAMFS_FSID_V2 = 0x001
_CRAMFS_SHIFTED_ROOT = 0x400
_CRAMFS_SUPPORTED_FLAGS = 0xFFF

_ZLIB_HEADERS = tuple(
    (cmf, bytes(flg for flg in range(256) if not flg & 0x20 and (cmf * 256 + flg) % 31 == 0))
    for cmf in range(0x08, 0x79, 16)
)


@lru_cache(maxsize=64)
def _compile_zlib_pattern(headers: tuple[tuple[int, bytes], ...]) -> re.Pattern[bytes]:
    # Consume only the first byte so a false candidate cannot hide an overlapping stream.
    return re.compile(
        b"|".join(re.escape(bytes((cmf,))) + b"(?=[" + re.escape(flags) + b"])" for cmf, flags in headers)
    )


def _zlib_pattern(present: Mapping[int, int] | None) -> re.Pattern[bytes] | None:
    if present is None:
        return _compile_zlib_pattern(_ZLIB_HEADERS)
    headers = tuple(
        (cmf, available)
        for cmf, flags in _ZLIB_HEADERS
        if cmf in present and (available := bytes(flg for flg in flags if flg in present))
    )
    return _compile_zlib_pattern(headers) if headers else None


_ELF_MAGIC = b"\x7fELF"
_ELF_EXTENDED = 0xFFFF
_ELF_RESERVED_SECTION = 0xFF00
_ELF_TYPES = {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
_ELF_LAYOUTS = {
    (elf_class, encoding): (
        bits, byte_order, ph_size, struct.Struct(f"{order}16xHHI{word * 3}4x6H"), struct.Struct(order + sh_zero)
    )
    for elf_class, bits, word, ph_size, sh_zero in (
        (1, 32, "I", 32, "4xI12xIII8x"),
        (2, 64, "Q", 56, "4xI24xQII16x"),
    )
    for encoding, order, byte_order in ((1, "<", "little"), (2, ">", "big"))
}

_ELF_MACHINES: dict[int, str] = {
    0x03: "x86",
    0x08: "MIPS",
    0x14: "PowerPC",
    0x15: "PowerPC64",
    0x28: "ARM",
    0x2A: "SuperH",
    0x2C: "TriCore",
    0x2D: "ARC",
    0x3E: "x86-64",
    0x53: "AVR",
    0x57: "V850",
    0x5C: "OpenRISC",
    0x5D: "ARCompact",
    0x5E: "Xtensa",
    0x69: "MSP430",
    0x71: "Nios II",
    0xA5: "8051",
    0xAD: "Renesas RX",
    0xB7: "AArch64",
    0xBD: "MicroBlaze",
    0xC3: "ARCv2",
    0xC5: "RL78",
    0xCC: "PIC",
    0xF3: "RISC-V",
    0xF7: "BPF",
    0xFC: "C-SKY",
    0x102: "LoongArch",
}

_PE_DOS_MAGIC = b"MZ"
_PE_MAGIC = b"PE\0\0"
_PE_COFF_HEADER = struct.Struct("<HHIIIHH")
_COFF_SECTION = struct.Struct("<8xIIII12xI")
_COFF_DIRECTORY = struct.Struct("<II")
_PE_OPTIONAL_FIELDS = struct.Struct("<II16xIIIHH")
_PE_CERTIFICATE = struct.Struct("<IHH")
_TE_HEADER = struct.Struct("<2xHBBHIIQIIII")
_COFF_MACHINES = {
    0x14C: ("x86", 32), 0x1C0: ("ARM", 32), 0x1C2: ("Thumb", 32), 0x1C4: ("ARM Thumb-2", 32),
    0x200: ("IA-64", 64), 0x8664: ("x86-64", 64), 0xAA64: ("AArch64", 64),
    0xA641: ("ARM64EC", 64), 0xA64E: ("ARM64X", 64), 0xEBC: ("EFI byte code", 0),
    0x5032: ("RISC-V 32", 32), 0x5064: ("RISC-V 64", 64), 0x5128: ("RISC-V 128", 64),
    0x6232: ("LoongArch 32", 32), 0x6264: ("LoongArch 64", 64),
}
_COFF_SUBSYSTEMS = {
    1: "native", 2: "windows_gui", 3: "windows_console", 7: "posix", 9: "windows_ce",
    10: "efi_application", 11: "efi_boot_service_driver", 12: "efi_runtime_driver", 13: "efi_rom",
    14: "xbox", 16: "windows_boot_application",
}
_TE_MAGIC = b"VZ"
_TE_MARKER = re.compile(
    _TE_MAGIC + rb"(?=(?:" + b"|".join(re.escape(machine.to_bytes(2, "little")) for machine in _COFF_MACHINES)
    + rb")[\x01-\xff][\x0a-\x0d])"
)
_UEFI_FV_MAGIC = b"_FVH"
_UEFI_FV_FORMATS = {
    UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3").bytes_le: "ffs2",
    UUID("5473c07a-3dcb-4dca-bd6f-1e9689e7349a").bytes_le: "ffs3",
    UUID("fff12b8d-7696-4c8b-a985-2747075b4f50").bytes_le: "nv_data",
}
_UEFI_FV_MARKER = re.compile(
    _UEFI_FV_MAGIC + rb"(?<=(?:" + b"|".join(map(re.escape, _UEFI_FV_FORMATS)) + rb").{12})(?=.{10}\x00\x02)",
    re.DOTALL,
)
_UEFI_FV_FIELDS = struct.Struct("<Q4xIH2xH")
_UEFI_FV_MAP = struct.Struct("<II")
_UEFI_FV_EXT_ENTRY = struct.Struct("<HH")
_UEFI_FV_EXT_HEADER_SIZE = 20
_UEFI_FFS_FIELDS = struct.Struct("<17xBBBI")
_UEFI_FFS_SHORT_HEADER_SIZE = 24
_UEFI_FFS_LARGE_HEADER_SIZE = 32
_UEFI_FFS_DATA_CHECK_LIMIT = 1 << 20
_UEFI_FFS_RECORD_LIMIT = 1024
_UEFI_FFS_SECTION_LIMIT = 128
_UEFI_FFS_REPORT_LIMIT = 12
_UEFI_FFS_TOP_FILE = UUID("1ba0062e-c779-4582-8566-336ae8f78f09").bytes_le
_UEFI_NOT_ERASED = {0: _NONZERO_BYTE, 0xFF: re.compile(rb"[^\xff]")}
_UEFI_FFS_TYPES = {
    1: "raw", 2: "freeform", 3: "security_core", 4: "pei_core", 5: "dxe_core", 6: "peim", 7: "driver",
    8: "combined_peim_driver", 9: "application", 10: "mm", 11: "firmware_volume_image", 12: "combined_mm_dxe",
    13: "mm_core", 14: "mm_standalone", 15: "mm_core_standalone",
}
_UEFI_NV_FORMATS = {
    UUID("ddcf3616-3275-4164-98b6-fe85707ffe7d").bytes_le: "standard",
    UUID("aaf32c78-947b-439a-a180-2e144ec37792").bytes_le: "authenticated",
}
_UEFI_NV_FIELDS = struct.Struct("<IBBHI")

_MAGIC_SIGNATURES: tuple[tuple[bytes, str, str], ...] = (
    (_ELF_MAGIC, "elf", "ELF executable/object"),
    (_GZIP_MAGIC, "gzip", "gzip compressed stream"),
    (_XZ_STREAM_PREFIX, "xz", "XZ compressed stream"),
    (b"\x28\xb5\x2f\xfd", "zstd", "Zstandard compressed stream"),
)


def _classify_entropy(ent: float) -> str:
    if ent < 0.5:
        return "empty_or_padding"
    if ent < 5.8:
        return "plaintext_or_code"
    if ent < 7.2:
        return "compressed_or_dense"
    return "high_entropy_encrypted_or_compressed"


def _parse_elf_header(data: bytes, off: int, file_size: int) -> dict[str, Any] | None:
    if off + 52 > len(data) or data[off + 6] != 1:
        return None
    layout = _ELF_LAYOUTS.get((data[off + 4], data[off + 5]))
    if layout is None:
        return None
    bits, byte_order, min_ph_size, header, section_zero = layout
    if off + header.size > len(data):
        return None
    (
        elf_type, machine, version, entry, ph_offset, sh_offset,
        eh_size, ph_size, ph_count, sh_size, sh_count, name_index,
    ) = header.unpack_from(data, off)
    extent = file_size - off
    if version != 1 or not header.size <= eh_size <= extent:
        return None
    if ph_count:
        if ph_offset < eh_size or ph_size < min_ph_size:
            return None
    elif ph_offset:
        return None

    if sh_offset:
        if sh_offset < eh_size or sh_size < section_zero.size or sh_count >= _ELF_RESERVED_SECTION:
            return None
        extended_count = sh_count == 0
        extended_index = name_index == _ELF_EXTENDED
        if extended_index:
            name_index = _ELF_RESERVED_SECTION
        elif name_index >= _ELF_RESERVED_SECTION:
            return None
        if extended_count:
            # A clipped scan can still establish the minimum extent implied by the escape values.
            sh_count = _ELF_RESERVED_SECTION + extended_index
        if off + sh_offset + section_zero.size <= len(data):
            zero_type, count, index, programs = section_zero.unpack_from(data, off + sh_offset)
            if zero_type != 0:
                return None
            if extended_count:
                if count < _ELF_RESERVED_SECTION:
                    return None
                sh_count = count
            if extended_index:
                if index < _ELF_RESERVED_SECTION:
                    return None
                name_index = index
            if ph_count == _ELF_EXTENDED:
                if programs < _ELF_EXTENDED:
                    return None
                ph_count = programs
        if name_index >= sh_count:
            return None
    elif sh_count or name_index or ph_count == _ELF_EXTENDED:
        return None

    ph_end = ph_offset + ph_size * ph_count
    sh_end = sh_offset + sh_size * sh_count
    if ph_end > extent or sh_end > extent:
        return None
    if ph_offset and sh_offset and ph_offset < sh_end and sh_offset < ph_end:
        return None

    return {
        "bits": bits,
        "endianness": byte_order,
        "type": _ELF_TYPES.get(elf_type) or f"0x{elf_type:x}",
        "machine": _ELF_MACHINES.get(machine) or f"0x{machine:x}",
        "entry_point": f"0x{entry:x}",
    }


class _CoffLayout(NamedTuple):
    file_end: int
    entry_offset: int | None
    checked: int
    mapped: list[tuple[int, int]]


def _coff_sections(
    data: bytes, off: int, table: int, count: int, file_size: int, *,
    header_size: int, image_size: int, file_align: int, section_align: int, stripped: int,
    entry: int, work: list[int],
) -> _CoffLayout | None:
    visible = min(count, max(0, len(data) - table) // _COFF_SECTION.size)
    bucket = count > 8
    if work[bucket] < visible:
        return None
    work[bucket] -= visible
    # Section headers keep PE-relative addresses even in a TE file.
    rva_end = header_size + stripped
    file_end = header_size
    physical = []
    mapped = []
    entry_offset = None
    for pos in range(table, table + visible * _COFF_SECTION.size, _COFF_SECTION.size):
        vsize, rva, raw_size, raw_at, flags = _COFF_SECTION.unpack_from(data, pos)
        span = max(vsize, raw_size)
        if not span:
            continue
        vend = rva + span
        if rva < rva_end or rva % section_align or vend > image_size:
            return None
        rva_end = vend
        if raw_size:
            start = raw_at - stripped
            end = start + raw_size
            if (
                start < header_size or end > file_size - off
                or raw_at % file_align or raw_size % file_align
                or (1 < section_align < 4096 and raw_at != rva)
            ):
                return None
            file_end = max(file_end, end)
            physical.append((start, end))
            mapped.append((rva, rva + raw_size))
            if entry and rva <= entry < vend:
                if entry >= rva + raw_size or not flags & 0x20000000:
                    return None
                entry_offset = off + start + entry - rva
    if visible == count and (not physical or (entry and entry_offset is None)):
        return None
    if not _sort_disjoint_extents(physical):
        return None
    return _CoffLayout(file_end, entry_offset, visible, mapped)


def _coff_rva_backed(layout: _CoffLayout, rva: int, size: int, headers: int = 0) -> bool:
    if rva + size <= headers:
        return True
    index = bisect_left(layout.mapped, (rva + 1,)) - 1
    return index >= 0 and rva + size <= layout.mapped[index][1]


def _pe_certificates(data: bytes, start: int, end: int, work: list[int]) -> tuple[int, bool] | None:
    # Framing only. Do not parse ASN.1 or imply authentication.
    checked = 0
    visible = len(data)
    while start < end and checked < 64 and work[2]:
        if start + _PE_CERTIFICATE.size > visible:
            break
        length, revision, kind = _PE_CERTIFICATE.unpack_from(data, start)
        padded = (length + 7) & ~7
        if length < _PE_CERTIFICATE.size or start + padded > end or not revision or not kind:
            return None
        start += padded
        if start > visible:
            return checked, False
        checked += 1
        work[2] -= 1
    return checked, start == end


def _pe_image(data: bytes, off: int, file_size: int, work: list[int]) -> dict[str, Any] | None:
    if off + 64 > len(data):
        return None
    pe_at = _LE_U32.unpack_from(data, off + 60)[0]
    header = off + pe_at + len(_PE_MAGIC)
    optional = header + _PE_COFF_HEADER.size
    if not 64 <= pe_at < 1 << 31 or optional > len(data) or not data.startswith(_PE_MAGIC, header - 4):
        return None
    machine, count, _, symbols_at, symbols, optional_size, flags = _PE_COFF_HEADER.unpack_from(data, header)
    table = optional + optional_size
    if not machine or not 1 <= count <= 96 or not flags & 2 or optional_size < 96 or table > len(data):
        return None
    magic = _LE_U16.unpack_from(data, optional)[0]
    if magic == 0x20B and optional_size >= 112:
        bits, base, directories = 64, _LE_U64.unpack_from(data, optional + 24)[0], optional + 112
    elif magic == 0x10B:
        bits, base, directories = 32, _LE_U32.unpack_from(data, optional + 28)[0], optional + 96
    else:
        return None
    machine_info = _COFF_MACHINES.get(machine)
    architecture, machine_bits = machine_info if machine_info is not None else (f"0x{machine:04x}", 0)
    entry = _LE_U32.unpack_from(data, optional + 16)[0]
    section_align, file_align, image_size, header_size, checksum, subsystem, dll_flags = (
        _PE_OPTIONAL_FIELDS.unpack_from(data, optional + 32)
    )
    directory_count = _LE_U32.unpack_from(data, directories - 4)[0]
    if (
        machine_bits not in (0, bits) or base & 0xFFFF
        or not 0 < file_align <= min(section_align, 65536) or file_align & (file_align - 1)
        or section_align & (section_align - 1)
        or (section_align < 4096 and section_align != file_align) or (section_align >= 4096 and file_align < 512)
        or not 0 < image_size < 1 << 31 or image_size % section_align
        or not table - off + count * _COFF_SECTION.size <= header_size <= min(image_size, file_size - off)
        or header_size % file_align or entry >= image_size or directory_count > (table - directories) // 8
    ):
        return None
    layout = _coff_sections(
        data, off, table, count, file_size, header_size=header_size, image_size=image_size,
        file_align=file_align, section_align=section_align, stripped=0, entry=entry, work=work,
    )
    if layout is None:
        return None
    complete = layout.checked == count
    minimum = layout.file_end
    certificate = None
    for index in range(min(directory_count, 16)):
        address, size = _COFF_DIRECTORY.unpack_from(data, directories + index * _COFF_DIRECTORY.size)
        if not (address or size):
            continue
        if index == 4:
            if (
                (address | size) & 7 or address < layout.file_end
                or size < _PE_CERTIFICATE.size or address + size > file_size - off
            ):
                return None
            certificate = address, size
            minimum = max(minimum, address + size)
        elif index == 8:  # The Global Pointer directory contains a register value and a zero size.
            if size or address >= image_size:
                return None
        elif not address or not size or address + size > image_size or (
            complete and not _coff_rva_backed(layout, address, size, header_size)
        ):
            return None
    if symbols_at or symbols:
        # A linker may retain a COFF symbol table and its length-prefixed string table.
        strings = symbols_at + 18 * symbols
        if not symbols_at or symbols_at < layout.file_end or strings + 4 > file_size - off:
            return None
        end = strings + 4
        if off + end <= len(data):
            length = _LE_U32.unpack_from(data, off + strings)[0]
            if length < 4 or strings + length > file_size - off:
                return None
            end = strings + length
        if certificate is not None and symbols_at < sum(certificate) and certificate[0] < end:
            return None
        minimum = max(minimum, end)
    result = {
        "format": "PE32+" if bits == 64 else "PE32", "machine": architecture,
        "subsystem": _COFF_SUBSYSTEMS.get(subsystem, subsystem), "is_dll": bool(flags & 0x2000),
        "characteristics": flags, "dll_characteristics": dll_flags, "header_checksum": checksum,
        "image_base": base, "image_size_bytes": image_size, "minimum_file_size_bytes": minimum,
        "entry_point_rva": entry, "entry_point_offset": layout.entry_offset,
        "section_count": count, "sections_checked": layout.checked,
    }
    if certificate is not None:
        address, size = certificate
        status = _pe_certificates(data, off + address, off + address + size, work)
        if status is None:
            return None
        checked, table_checked = status
        result.update(
            certificate_table_offset=off + address, certificate_table_size=size,
            certificates_checked=checked, certificate_table_checked=table_checked,
        )
    return result


def _pe_images(data: bytes, file_size: int) -> Iterator[tuple[int, dict[str, Any]]]:
    # Most MZ occurrences are unrelated, especially in embedded compressed data.
    if _PE_MAGIC not in data:
        return
    work = [len(data) // 16, len(data) // 40, len(data) // 8]
    for off in _magic_offsets(data, _PE_DOS_MAGIC):
        if (info := _pe_image(data, off, file_size, work)) is not None:
            yield off, info


def _te_images(data: bytes, file_size: int) -> Iterator[tuple[int, dict[str, Any]]]:
    work = [len(data) // 16, len(data) // 40]
    for marker in _TE_MARKER.finditer(data):
        off = marker.start()
        table = off + _TE_HEADER.size
        if table + _COFF_SECTION.size > len(data):
            break
        machine, count, subsystem, stripped_size, entry, code, base, reloc, reloc_size, debug, debug_size = (
            _TE_HEADER.unpack_from(data, off)
        )
        headers = _TE_HEADER.size + count * _COFF_SECTION.size
        stripped = stripped_size - _TE_HEADER.size
        if stripped < 0 or not entry or headers > file_size - off:
            continue
        layout = _coff_sections(
            data, off, table, count, file_size, header_size=headers, image_size=1 << 32,
            file_align=1, section_align=1, stripped=stripped, entry=entry, work=work,
        )
        if layout is None:
            continue
        if any(
            (rva or size) and (
                not rva or not size or rva + size > 1 << 32
                or (layout.checked == count and not _coff_rva_backed(layout, rva, size))
            )
            for rva, size in ((reloc, reloc_size), (debug, debug_size))
        ):
            continue
        yield off, {
            "format": "TE", "machine": _COFF_MACHINES[machine][0], "subsystem": _COFF_SUBSYSTEMS[subsystem],
            "stripped_size": stripped_size, "code_rva": code, "image_base": base, "entry_point_rva": entry,
            "entry_point_offset": layout.entry_offset, "minimum_file_size_bytes": layout.file_end,
            "section_count": count, "sections_checked": layout.checked,
        }


def _uefi_fv_extension(
    view: memoryview, pos: int, volume_end: int, info: dict[str, Any], work: list[int],
) -> int | None:
    size_at = pos + 16
    entries = pos + _UEFI_FV_EXT_HEADER_SIZE
    if entries > volume_end:
        info["extension_status"] = "invalid"
        return None
    if entries > len(view):
        info["extension_status"] = "not_visible"
        return None
    size = _LE_U32.unpack_from(view, size_at)[0]
    end = pos + size
    if end < entries or end > volume_end:
        info["extension_status"] = "invalid"
        return None
    info["volume_name_guid"] = str(UUID(bytes_le=bytes(view[pos:size_at])))
    info["extension_offset"] = pos
    entry = entries
    seen_used = False
    for _ in range(256):
        if entry == end:
            info["extension_status"] = "verified"
            return end
        if end - entry < 4:
            break
        if entry + 4 > len(view):
            info["extension_status"] = "not_visible"
            return None
        if not work[1]:
            info["extension_status"] = "bounded"
            return None
        work[1] -= 1
        length, kind = _UEFI_FV_EXT_ENTRY.unpack_from(view, entry)
        if not 4 <= length <= end - entry or (kind == 1 and length < 8) or (kind == 2 and length < 20):
            break
        if kind == 3 and (seen_used or length != 8):
            break
        stop = entry + length
        if stop > len(view):
            info["extension_status"] = "not_visible"
            return None
        if kind == 1 and length != 8 + 16 * _LE_U32.unpack_from(view, entry + 4)[0].bit_count():
            break
        if kind == 3:
            seen_used = True
            info["used_size_bytes"] = _LE_U32.unpack_from(view, entry + 4)[0]
        entry = stop
    else:
        info["extension_status"] = "verified" if entry == end else "bounded"
        return end if entry == end else None
    info["extension_status"] = "invalid"
    return None


def _uefi_ffs_sections(view: memoryview, start: int, end: int, ffs3: bool, work: list[int]) -> tuple[str, int, int]:
    pos = start
    checked = 0
    for _ in range(_UEFI_FFS_SECTION_LIMIT):
        if pos >= end:
            return "verified", checked, pos
        if end - pos < 4:
            return "invalid", checked, pos
        if pos + 4 > len(view):
            return "not_visible", checked, pos
        if not work[1]:
            break
        work[1] -= 1
        packed = _LE_U32.unpack_from(view, pos)[0]
        kind, size = packed >> 24, packed & 0xFFFFFF
        header = 4
        if size == 0xFFFFFF:
            if not ffs3 or pos + 8 > end:
                return "invalid", checked, pos
            if pos + 8 > len(view):
                return "not_visible", checked, pos
            size = _LE_U32.unpack_from(view, pos + 4)[0]
            if size < 0xFFFFFF:
                return "invalid", checked, pos
            header = 8
        stop = pos + size
        if not kind or size < header or stop > end:
            return "invalid", checked, pos
        body = pos + header
        if kind in (1, 2):
            extra = 5 if kind == 1 else 20
            if body + extra > stop:
                return "invalid", checked, pos
            if body + extra > len(view):
                return "not_visible", checked, pos
            if kind == 1:
                compression = view[body + 4]
                if compression > 1 or (not compression and _LE_U32.unpack_from(view, body)[0] != size - header - extra):
                    return "invalid", checked, pos
            elif not header + extra <= _LE_U16.unpack_from(view, body + 16)[0] <= size:
                return "invalid", checked, pos
        elif kind == 0x18 and body + 16 > stop:
            return "invalid", checked, pos
        checked += 1
        # Section alignment is relative to its file, not to the enclosing artifact.
        pos = start + ((stop - start + 3) & ~3)
    return ("verified" if pos >= end else "bounded"), checked, pos


def _uefi_erased_tail(
    view: memoryview, start: int, end: int, not_erased: re.Pattern[bytes], work: list[int],
) -> tuple[str, int]:
    visible = min(end, len(view))
    if start >= visible:
        return ("verified" if start >= end else "not_visible"), start
    stop = min(visible, start + work[3])
    found = not_erased.search(view, start, stop)
    work[3] -= stop - start
    if found is not None:
        return "invalid", found.start()
    if stop < visible:
        return "bounded", stop
    return ("not_visible" if stop < end else "verified"), stop


def _uefi_ffs_files(
    view: memoryview, start: int, limit: int, *, base: int, end: int, erased: int,
    ffs3: bool, work: list[int],
) -> dict[str, Any]:
    files: list[dict[str, Any]] = []
    result: dict[str, Any] = {"files": files}
    checked = live = padding = interrupted = checksums = sections = 0
    not_erased = _UEFI_NOT_ERASED[erased]
    pos = start
    free_at = limit
    status = "verified"
    for _ in range(_UEFI_FFS_RECORD_LIMIT):
        if pos >= limit:
            break
        if pos >= len(view):
            status = "not_visible"
            break
        if not work[1]:
            status = "bounded"
            break
        work[1] -= 1
        header_end = pos + _UEFI_FFS_SHORT_HEADER_SIZE
        if not not_erased.search(view, pos, min(header_end, limit)):
            free_at = pos
            break
        if header_end > limit:
            status = "invalid"
            break
        if header_end > len(view):
            status = "not_visible"
            break
        checksum, kind, flags, packed = _UEFI_FFS_FIELDS.unpack_from(view, pos)
        raw_state = packed >> 24
        state = (raw_state ^ erased).bit_length()
        size = packed & 0xFFFFFF
        torn = state in (1, 6)
        if flags & 1 and (ffs3 or not torn):
            header_end = pos + _UEFI_FFS_LARGE_HEADER_SIZE
            if not ffs3 or header_end > limit:
                status = "invalid"
                break
            if header_end > len(view):
                status = "not_visible"
                break
        if torn:  # Header construction or invalidation: the size field is not trustworthy.
            interrupted += 1
            pos = header_end
            continue
        if flags & 1:
            if size or (size := _LE_U64.unpack_from(view, pos + _UEFI_FFS_SHORT_HEADER_SIZE)[0]) <= 0xFFFFFF:
                status = "invalid"
                break
        stop = pos + size
        if (
            not 2 <= state <= 5 or flags & 0x80 or not (1 <= kind <= 15 or 0xC0 <= kind <= 0xF0)
            or stop < header_end or stop > limit
            or (sum(view[pos:header_end]) - checksum - raw_state) & 0xFF
        ):
            status = "invalid"
            break
        checked += 1
        if state == 2:
            interrupted += 1
        elif state in (3, 4):
            if stop != end and view[pos:pos + 16] == _UEFI_FFS_TOP_FILE:
                status = "invalid"
                break
            check = "fixed"
            if flags & 0x40:
                length = stop - header_end
                if stop > len(view):
                    check = "not_visible"
                elif length > min(work[2], _UEFI_FFS_DATA_CHECK_LIMIT):
                    check = "bounded"
                else:
                    work[2] -= length
                    if (sum(view[header_end:stop]) + checksum) & 0xFF:
                        status = "invalid"
                        break
                    check = "verified"
                    checksums += 1
            elif checksum != 0xAA:
                status = "invalid"
                break
            if kind == 0xF0:
                padding += 1
            else:
                live += 1
                section_status = "not_applicable"
                section_count = 0
                if 2 <= kind <= 15:
                    section_status, section_count, error = _uefi_ffs_sections(view, header_end, stop, ffs3, work)
                    sections += section_count
                    if section_status == "invalid":
                        status, pos = "invalid", error
                        break
                if len(files) < _UEFI_FFS_REPORT_LIMIT:
                    files.append({
                        "offset": pos, "size_bytes": size, "file_guid": str(UUID(bytes_le=bytes(view[pos:pos + 16]))),
                        "type": _UEFI_FFS_TYPES.get(kind, kind), "state": "live" if state == 3 else "update_pending",
                        "data_checksum": check, "sections_status": section_status, "sections_checked": section_count,
                    })
        pos = base + ((stop - base + 7) & ~7)
    else:
        if pos < limit:
            status = "bounded"
    if status == "verified" and free_at < end:
        status, pos = _uefi_erased_tail(view, free_at, end, not_erased, work)
    if status == "invalid":
        result["failure_offset"] = pos
    result.update(
        files_status=status, file_headers_checked=checked, live_files_checked=live, pad_files_checked=padding,
        interrupted_files=interrupted, file_data_checksums_verified=checksums, sections_checked=sections,
    )
    return result


def _uefi_fv_images(data: bytes, file_size: int) -> Iterator[tuple[int, dict[str, Any]]]:
    view = memoryview(data)
    work = [2 * len(data), len(data) // 8, 2 * len(data), 2 * len(data)]
    for marker in _UEFI_FV_MARKER.finditer(data, 40):
        base = marker.start() - 40
        size, attributes, header, ext = _UEFI_FV_FIELDS.unpack_from(data, base + 32)
        header_end = base + header
        end = base + size
        if not 72 <= header <= size or header & 1 or header_end > len(data) or end > file_size or header > work[0]:
            continue
        work[0] -= header
        if (sum(view[base:header_end:2]) + (sum(view[base + 1:header_end:2]) << 8)) & 0xFFFF:
            continue
        remaining = size
        count = 0
        runs = 0
        pos = base + 56
        while pos + _UEFI_FV_MAP.size <= header_end:
            blocks, length = _UEFI_FV_MAP.unpack_from(data, pos)
            pos += _UEFI_FV_MAP.size
            if not blocks and not length:
                break
            if not blocks or not length or blocks * length > remaining:
                break
            remaining -= blocks * length
            count += blocks
            runs += 1
        if remaining or not count or blocks or length or (ext and base + ext < pos):
            continue
        filesystem = _UEFI_FV_FORMATS[data[base + 16:base + 32]]
        erased = 0xFF if attributes & 0x800 else 0
        info: dict[str, Any] = {
            "filesystem": filesystem, "size_bytes": size, "header_size": header, "attributes": attributes,
            "alignment_bytes": 1 << ((attributes >> 16) & 31), "erase_byte": erased,
            "block_count": count, "block_map_runs": runs,
        }
        content = header_end
        if ext:
            extension_end = _uefi_fv_extension(view, base + ext, end, info, work)
            if extension_end is None:
                yield base, info
                continue
            content = max(content, extension_end)
        if filesystem == "nv_data":
            if content + 16 + _UEFI_NV_FIELDS.size > end:
                info["variable_store_status"] = "invalid"
            elif content + 16 + _UEFI_NV_FIELDS.size > len(data):
                info["variable_store_status"] = "not_visible"
            else:
                guid = _UEFI_NV_FORMATS.get(data[content:content + 16])
                length, fmt, state, reserved, reserved2 = _UEFI_NV_FIELDS.unpack_from(data, content + 16)
                if (
                    guid is not None and fmt == 0x5A and state == 0xFE and not (reserved or reserved2)
                    and 16 + _UEFI_NV_FIELDS.size <= length <= end - content
                ):
                    info.update(
                        variable_store_status="verified", variable_store_format=guid,
                        variable_store_offset=content, variable_store_size_bytes=length,
                    )
                else:
                    info["variable_store_status"] = "invalid"
        else:
            content = base + ((content - base + 7) & ~7)
            used = info.get("used_size_bytes", size)
            if not content - base <= used <= size:
                info.update(files_status="invalid", failure_offset=content)
            else:
                info.update(_uefi_ffs_files(
                    view, content, base + used, base=base, end=end, erased=erased, ffs3=filesystem == "ffs3", work=work,
                ))
        yield base, info


def _uimage_component_count(data: bytes, start: int, end: int) -> int | None:
    """Return zero for an impossible layout, None for a clipped or bounded table."""
    if end - start < 9:  # First size, terminator, and at least one payload byte.
        return 0
    used = aligned = 0
    visible = len(data)
    for count in range(_UIMAGE_COMPONENT_WORDS):
        word_end = start + _UIMAGE_COMPONENT_SIZE.size
        if word_end > visible:
            return None
        (size,) = _UIMAGE_COMPONENT_SIZE.unpack_from(data, start)
        start = word_end
        if not size:
            return count if start + used == end else 0
        used = aligned + size
        aligned = (used + 3) & ~3
        if start + _UIMAGE_COMPONENT_SIZE.size + used > end:
            return 0  # The published components do not fit even if the next word is the terminator.
    return None


def _uimage_headers(data: bytes, file_size: int) -> Iterator[tuple[int, dict[str, Any]]]:
    visible = len(data)
    view = memoryview(data)
    # Large overlapping CRC claims cannot spend the budget for smaller images.
    budgets = [visible, 2 * visible]
    for offset in _magic_offsets(data, _UIMAGE_MAGIC):
        payload = offset + _UIMAGE_HEADER_SIZE
        if payload > visible:
            break
        hcrc, size, load_addr, ep_addr, dcrc, os_id, arch_id, img_type, comp = _UIMAGE_HEADER_FIELDS.unpack_from(
            data, offset
        )
        if img_type == _UIMAGE_FIRMWARE_IVT:
            size -= _UIMAGE_IVT_CSF_BYTES
        end = payload + size
        if not img_type or size < 0 or end > file_size:
            continue
        if zlib.crc32(view[offset + 8 : payload], _UIMAGE_CRC_PREFIX) != hcrc:
            continue
        component_count = None
        has_components = img_type in _UIMAGE_COMPONENT_TYPES
        if has_components:
            component_count = _uimage_component_count(data, payload, end)
            if component_count == 0:
                continue
        verified = end <= visible
        if verified:
            bucket = size > _UIMAGE_SMALL_PAYLOAD_BYTES
            if size > budgets[bucket]:
                continue
            budgets[bucket] -= size
            if zlib.crc32(view[payload:end]) != dcrc:
                continue
        name_start = offset + 32
        name_end = data.find(b"\x00", name_start, payload)
        details: dict[str, Any] = {
            "name": data[name_start : payload if name_end < 0 else name_end].decode("ascii", errors="replace"),
            "data_size": size,
            "load_address": f"0x{load_addr:08x}",
            "entry_point": f"0x{ep_addr:08x}",
            "os": os_id,
            "arch": arch_id,
            "image_type": img_type,
            "compression": comp,
            "payload_checksum_verified": verified,
        }
        if has_components:
            details["component_count"] = component_count
        yield offset, details


def _has_fdt_reservation_end(data: bytes, start: int, end: int) -> bool:
    # Space between the reservation map and the tree need not fill a complete entry.
    end -= (end - start) % len(_FDT_RESERVATION_END)
    limit = min(end, len(data), start + _FDT_PROBE_BYTES)
    if limit <= start:
        return True  # The prefix stops at or before the first reservation entry.
    cursor = start
    while (match := data.find(_FDT_RESERVATION_END, cursor, limit)) >= 0:
        misalignment = (match - start) % len(_FDT_RESERVATION_END)
        if not misalignment:
            return True
        cursor = match + len(_FDT_RESERVATION_END) - misalignment
    # If only the last entry is left, any visible nonzero byte rules out a terminator.
    partial = limit - (limit - start) % len(_FDT_RESERVATION_END)
    return limit < end and (partial + len(_FDT_RESERVATION_END) < end or not _NONZERO_BYTE.search(data, partial, limit))


def _fdt_word_lower_bound(data: bytes, pos: int, limit: int) -> int:
    if pos >= limit:
        return 0
    visible = min(4, limit - pos)
    return int.from_bytes(data[pos : pos + visible]) << (8 * (4 - visible))


def _has_fdt_structure_prefix(data: bytes, start: int, end: int, strings: int, strings_end: int) -> bool:
    limit = min(end, len(data), start + _FDT_PROBE_BYTES)
    pos = start
    depth = 0
    seen_root = can_have_properties = False
    while pos + _FDT_TOKEN.size <= limit:
        (token,) = _FDT_TOKEN.unpack_from(data, pos)
        pos += _FDT_TOKEN.size
        if token == _FDT_NOP:
            nops = _FDT_NOP_RUN.match(data, pos - _FDT_TOKEN.size, limit)
            assert nops is not None  # The token just read is the first NOP.
            pos = nops.end()
            continue
        if token == _FDT_BEGIN_NODE:
            if depth == 0:
                if seen_root:
                    return False
                if pos + 4 > limit:
                    return end - pos >= 12 and data.count(0, pos, limit) == limit - pos
                if not data.startswith(b"\x00\x00\x00\x00", pos):
                    return False
                seen_root = True
                pos += 4  # Empty root name and padding.
            else:
                nul = data.find(b"\x00", pos, limit)
                if nul < 0:
                    # Space for the name terminator, alignment, and outstanding end tokens.
                    next_token = pos + ((limit - pos + 4) & ~3)
                    return end - next_token >= 4 * (depth + 2)
                if nul == pos:
                    return False
                pos += (nul - pos + 4) & ~3
                if _NONZERO_BYTE.search(data, nul + 1, min(pos, limit)):
                    return False
            depth += 1
            can_have_properties = True
        elif token == _FDT_END_NODE:
            if depth == 0:
                return False
            depth -= 1
            # The parent has now had a child; its properties must have come first.
            can_have_properties = False
        elif token == _FDT_PROP:
            prop_end = pos + _FDT_PROPERTY.size
            if not can_have_properties or prop_end > end or strings == strings_end:
                return False
            if prop_end > limit:
                min_size = _fdt_word_lower_bound(data, pos, limit)
                min_name = _fdt_word_lower_bound(data, pos + 4, limit)
                return (
                    min_name < strings_end - strings
                    and prop_end + ((min_size + 3) & ~3) + 4 * (depth + 1) <= end
                )
            size, name_offset = _FDT_PROPERTY.unpack_from(data, pos)
            name = strings + name_offset
            if name >= strings_end or (name < len(data) and data[name] == 0):
                return False
            value_end = prop_end + size
            pos = value_end + (-size & 3)
            if pos > end or (pos != value_end and _NONZERO_BYTE.search(data, value_end, min(pos, limit))):
                return False
        elif token == _FDT_END:
            return seen_root and depth == 0 and pos == end
        else:
            return False
    # A partial token can only contain the leading zero bytes of a known token.
    return (
        limit < end
        and end - pos >= (4 * (depth + 1) if seen_root else 16)
        and (pos >= limit or not _NONZERO_BYTE.search(data, pos, limit))
    )


def _fdt_headers(data: bytes, file_size: int) -> Iterator[tuple[int, dict[str, int]]]:
    visible = len(data)
    # Charge visible probe spans, not declared sizes. Keep room for small trees after large overlapping candidates.
    budgets = [visible, 2 * visible]
    for off in _magic_offsets(data, _FDT_MAGIC):
        if off + _FDT_HEADER.size > visible:
            break
        total, tree, strings, reservations, version, compatible, strings_size, tree_size = _FDT_HEADER.unpack_from(
            data, off
        )
        if (
            version < 17
            or not 16 <= compatible <= 17
            or reservations % 8
            or tree % 4
            or tree_size < 16
            or tree_size % 4
            or not _FDT_HEADER.size <= reservations <= tree - 16
            or not tree + tree_size <= strings <= strings + strings_size <= total <= file_size - off
        ):
            continue
        reservation_start = off + reservations
        tree_start = off + tree
        tree_end = tree_start + tree_size
        strings_start = off + strings
        strings_end = strings_start + strings_size
        terminal = tree_end - len(_FDT_END_BYTES)
        terminal_visible = min(visible, tree_end) - terminal
        if terminal_visible > 0 and not data.startswith(_FDT_END_BYTES[:terminal_visible], terminal):
            continue
        if strings_size and strings_end <= visible and data[strings_end - 1] != 0:
            continue
        cost = (
            max(0, min(tree_start, visible, reservation_start + _FDT_PROBE_BYTES) - reservation_start)
            + max(0, min(tree_end, visible, tree_start + _FDT_PROBE_BYTES) - tree_start)
        )
        bucket = cost > _FDT_SMALL_PROBE_BYTES
        if cost > budgets[bucket]:
            continue
        budgets[bucket] -= cost
        if not _has_fdt_reservation_end(data, reservation_start, tree_start):
            continue
        if not _has_fdt_structure_prefix(data, tree_start, tree_end, strings_start, strings_end):
            continue
        yield off, {"total_size": total, "version": version, "last_compatible_version": compatible}


def _detect_cortex_m_vector_tables(data: bytes) -> list[dict[str, Any]]:
    """Heuristic detection for raw ARM Cortex-M vector tables at common flash alignments."""
    hits: list[dict[str, Any]] = []
    candidate_offsets = (0x0, 0x100, 0x200, 0x400, 0x1000, 0x2000, 0x4000, 0x8000, 0x10000)
    for off in candidate_offsets:
        if off + 32 > len(data):
            break
        words = struct.unpack_from("<8I", data, off)
        sp = words[0]
        reset = words[1]
        # Initial SP must be 4-byte aligned in typical Cortex-M SRAM (0x10000000..0x20200000 or 0x30000000..0x38080000)
        in_sram = (0x1000_0000 <= sp <= 0x2020_0000) or (0x3000_0000 <= sp <= 0x3808_0000)
        if not in_sram or (sp & 0x3) != 0:
            continue
        # Reset handler must be Thumb (odd address) and in plausible flash/code region
        if (reset & 0x1) == 0 or reset < 0x20 or reset >= 0x2000_0000:
            continue
        # Check NMI, HardFault, MemManage, BusFault, UsageFault (words[2..6]) are either 0 or odd Thumb vectors
        valid_handlers = 0
        for vec in words[1:7]:
            if vec == 0:
                continue
            if (vec & 0x1) == 1 and 0x20 <= vec < 0x2000_0000:
                valid_handlers += 1
            else:
                valid_handlers = -1
                break
        if valid_handlers >= 3:
            hits.append(
                {
                    "offset": off,
                    "offset_hex": f"0x{off:x}",
                    "kind": "cortex_m_vector_table",
                    "description": (
                        f"Likely ARM Cortex-M vector table (SP=0x{sp:08x}, Reset=0x{reset:08x}, "
                        f"base_hint=0x{reset & 0xFFFF0000:08x})"
                    ),
                    "initial_sp": f"0x{sp:08x}",
                    "reset_handler": f"0x{reset:08x}",
                    "suggested_language_id": "ARM:LE:32:Cortex",
                }
            )
    return hits


_sandbox_probe_available: bool | None = None
_sandbox_probe_lock = Lock()


def _can_sandbox_probes(cancel: Event | None) -> bool:
    global _sandbox_probe_available
    while (available := _sandbox_probe_available) is None:
        _check_cancelled(cancel)
        if not _sandbox_probe_lock.acquire(timeout=0.05):
            continue
        try:
            if _sandbox_probe_available is None:
                _sandbox_probe_available = probe_bwrap(cancel=cancel).available
        finally:
            _sandbox_probe_lock.release()
    return available


def _strict_sandbox_probes() -> bool:
    return (os.environ.get("BENCH_ANALYSIS_SANDBOX_PROBES") or "").strip().lower() in ("1", "true", "yes")


def _probe_streams(
    args: list[str],
    *,
    timeout_sec: float,
    fd: int | None = None,
    ro_bind_dirs: tuple[Path, ...] = (),
    sandbox_ready: bool = False,
    cancel: Event | None = None,
) -> tuple[bytes, bytes] | None:
    _check_cancelled(cancel)
    strict = _strict_sandbox_probes()
    if (fd is not None or ro_bind_dirs) and (strict or sandbox_ready or _can_sandbox_probes(cancel)):
        try:
            _, stdout, stderr = run_readonly_probe_sandboxed(
                args,
                fd=fd,
                ro_bind_dirs=ro_bind_dirs,
                timeout_sec=timeout_sec,
                max_stream_bytes=_SUBPROC_OUTPUT_CAP,
                cancel=cancel,
            )
            return stdout, stderr
        except SandboxUnavailableError:
            if strict:
                raise
        except (OSError, SandboxTimeoutError):
            return None
    try:
        _, stdout, stderr, _, _, _ = _run_bounded_subprocess(
            args,
            stdin_bytes=None,
            timeout_sec=timeout_sec,
            max_stream_bytes=_SUBPROC_OUTPUT_CAP,
            env={"PATH": os.environ.get("PATH", os.defpath), "LC_ALL": "C"},
            pass_fds=(fd,) if fd is not None else (),
            cancel=cancel,
        )
    except (OSError, SandboxTimeoutError):
        return None
    return stdout, stderr


def _run_readonly_tool(
    args: list[str], *, timeout_sec: float, fd: int | None = None, cancel: Event | None = None,
) -> str | None:
    streams = _probe_streams(args, timeout_sec=timeout_sec, fd=fd, cancel=cancel)
    if streams is None:
        return None
    stdout, stderr = streams
    out = stdout.decode("utf-8", errors="replace").strip()
    return out or stderr.decode("utf-8", errors="replace").strip() or None


def _magic_offsets(data: bytes, magic: bytes | re.Pattern[bytes]) -> Iterator[int]:
    if isinstance(magic, bytes):
        pos = 0
        while (off := data.find(magic, pos)) != -1:
            yield off
            pos = off + len(magic)
    else:
        for match in magic.finditer(data):
            yield match.start()


def _decoded_stream_prefix(eof: bool, size: int, clipped: bool) -> bool:
    # Leave one byte of headroom so exact-budget streams still have to reach their trailer.
    return eof or size > _STREAM_PROBE_OUTPUT_BYTES or (clipped and size == _STREAM_PROBE_OUTPUT_BYTES)


def _has_deflate_prefix(
    data: bytes, off: int, end: int, file_size: int, *, wbits: int, deflate_work: list[int],
) -> bool:
    end = min(end, len(data))
    cost = max(end - off, 512)
    if deflate_work[0] < cost:
        return False
    deflate_work[0] -= cost
    try:
        inflater = zlib.decompressobj(wbits)
        decoded = inflater.decompress(memoryview(data)[off:end], _STREAM_PROBE_OUTPUT_BYTES + 1)
    except zlib.error:
        return False
    return _decoded_stream_prefix(inflater.eof, len(decoded), end < file_size)


def _has_stored_deflate_trailer(
    data: bytes, first: int, end: int, decoded_size: int, *, gzip: bool, stored_work: list[int],
) -> bool:
    trailer = _GZIP_TRAILER if gzip else _ZLIB_TRAILER
    visible = min(trailer.size, len(data) - end)
    if gzip and visible > 4 and not data.startswith(_LE_U32.pack(decoded_size)[:visible - 4], end + 4):
        return False
    bucket = decoded_size > _DEFLATE_SMALL_STORED_BYTES
    if decoded_size > stored_work[bucket]:
        return False
    stored_work[bucket] -= decoded_size
    view = memoryview(data)
    digest = zlib.crc32 if gzip else zlib.adler32
    checksum = 0 if gzip else 1
    if end - first == decoded_size + 5:
        checksum = digest(view[first + 5 : end], checksum)
    else:
        # Only revisit block headers once the full stored run and some trailer bytes are visible.
        while first < end:
            (length,) = _LE_U16.unpack_from(data, first + 1)
            payload = first + 5
            first = payload + length
            checksum = digest(view[payload:first], checksum)
    return data.startswith(_LE_U32.pack(checksum)[:visible] if gzip else trailer.pack(checksum)[:visible], end)


def _probe_stored_deflate(
    data: bytes, first: int, file_size: int, *, gzip: bool, stored_work: list[int],
) -> bool | None:
    """Walk stored blocks. None means the stream continues with a Huffman-coded block."""
    trailer_size = _GZIP_TRAILER.size if gzip else _ZLIB_TRAILER.size
    visible = len(data)
    decoded_size = 0
    block = first
    for _ in range(_DEFLATE_STORED_BLOCK_LIMIT):
        if block >= visible:
            return True
        header = data[block]
        block_type = header & 6
        if block_type:
            return False if block_type == 6 else None
        overhead = trailer_size + (0 if header & 1 else 2)
        payload = block + 5
        if payload > visible:
            if block == first:
                return False
            # The already established run may be clipped mid-header. Use any visible LEN bytes.
            length_bytes = visible - block - 1
            length = data[block + 1] if length_bytes else 0
            if length_bytes >= 2:
                length |= data[block + 2] << 8
            if length_bytes == 3 and (length ^ data[block + 3]) & 0xFF != 0xFF:
                return False
            return payload + length + overhead <= file_size
        length, complement = _DEFLATE_STORED_LENGTHS.unpack_from(data, block + 1)
        block = payload + length
        if length ^ complement != 0xFFFF or block + overhead > file_size:
            return False
        if header & 1:
            if block >= visible:
                return True
            return _has_stored_deflate_trailer(
                data, first, block, decoded_size + length, gzip=gzip, stored_work=stored_work,
            )
        decoded_size += length
    return True


def _has_wrapped_deflate(
    data: bytes, off: int, block: int, file_size: int, *,
    gzip: bool, stored_work: list[int], deflate_work: list[int],
) -> bool:
    trailer_size = _GZIP_TRAILER.size if gzip else _ZLIB_TRAILER.size
    if block >= len(data) or block + 2 + trailer_size > file_size:
        return False
    block_type = data[block] & 6
    if block_type == 6:
        return False
    if block_type == 0:
        if gzip and data[off + 3] & 0x02:
            # The stored-block path bypasses the wrapper's FHCRC check.
            header_end = block - 2
            if zlib.crc32(memoryview(data)[off:header_end]) & 0xFFFF != _LE_U16.unpack_from(data, header_end)[0]:
                return False
        result = _probe_stored_deflate(data, block, file_size, gzip=gzip, stored_work=stored_work)
        if result is not None:
            return result
    return _has_deflate_prefix(
        data, off, block + _DEFLATE_PROBE_INPUT_BYTES, file_size,
        wbits=zlib.MAX_WBITS + (16 if gzip else 0), deflate_work=deflate_work,
    )


def _has_gzip_extra(data: bytes, pos: int, end: int) -> bool:
    while pos + 4 <= end:
        # Two-byte ID, little-endian payload length, then the subfield.
        pos += 4 + _LE_U16.unpack_from(data, pos + 2)[0]
    return pos == end


def _has_gzip_member(
    data: bytes, off: int, file_size: int, *,
    header_work: list[int], stored_work: list[int], deflate_work: list[int],
) -> bool:
    if off + 10 > len(data):
        return False
    flags = data[off + 3]
    if flags & 0xE0:
        return False
    pos = off + 10
    if flags & 0x1E:
        header_limit = min(len(data), off + _GZIP_MAX_HEADER_BYTES)
        # Why two buckets: long overlapping headers spend bucket 1 without starving short headers
        # in bucket 0, while short headers remain bounded on adversarial inputs.
        short_end = off + _GZIP_SHORT_HEADER_BYTES
        if flags & 0x04:  # FEXTRA
            if pos + 2 > header_limit:
                return False
            size = _LE_U16.unpack_from(data, pos)[0]
            extra = pos + 2
            pos = extra + size
            if pos > header_limit:
                return False
            short_work = max(0, min(pos, short_end) - extra)
            long_work = max(0, pos - max(extra, short_end))
            if short_work > header_work[0] or long_work > header_work[1]:
                return False
            header_work[0] -= short_work
            header_work[1] -= long_work
            if not _has_gzip_extra(data, extra, pos):
                return False
        for flag in (0x08, 0x10):  # FNAME, FCOMMENT
            if flags & flag:
                if pos < short_end:
                    short_limit = min(header_limit, short_end, pos + header_work[0])
                    end = data.find(b"\0", pos, short_limit)
                    if end >= 0:
                        header_work[0] -= end + 1 - pos
                        pos = end + 1
                        continue
                    header_work[0] -= max(0, short_limit - pos)
                    if short_limit < min(header_limit, short_end):
                        return False
                    long_start = short_limit
                else:
                    long_start = pos
                limit = min(header_limit, long_start + header_work[1])
                end = data.find(b"\0", long_start, limit)
                header_work[1] -= max(0, (limit if end < 0 else end + 1) - long_start)
                if end < 0:
                    return False
                pos = end + 1
        if flags & 0x02:  # FHCRC
            pos += 2
        if pos > header_limit:
            return False
        # A stored prefix can check FHCRC itself before a Huffman block sends us through zlib.
        mult = 2 if flags & 0x02 else 1
        short_replay = max(0, min(pos, short_end) - (off + 10)) * mult
        long_replay = max(0, pos - short_end) * mult
        if short_replay > header_work[0] or long_replay > header_work[1]:
            return False
        header_work[0] -= short_replay
        header_work[1] -= long_replay
    return _has_wrapped_deflate(
        data, off, pos, file_size, gzip=True, stored_work=stored_work, deflate_work=deflate_work,
    )


def _has_zlib_stream(
    data: bytes, off: int, file_size: int, *, stored_work: list[int], deflate_work: list[int],
) -> bool:
    # The scanner excludes FDICT: embedded streams cannot be verified without their dictionary.
    return _has_wrapped_deflate(
        data, off, off + 2, file_size, gzip=False, stored_work=stored_work, deflate_work=deflate_work,
    )


def _has_bzip2_stream(data: bytes, off: int, file_size: int, work: list[int]) -> bool:
    if data[off + 4] == _BZIP2_END_MAGIC[0]:
        tail = off + 4
        return tail + len(_BZIP2_EMPTY_TAIL) <= file_size and data.startswith(
            _BZIP2_EMPTY_TAIL[:len(data) - tail], tail
        )
    visible = len(data)
    if off + 18 > visible or off + 34 > file_size:
        return False
    pointer = (struct.unpack_from(">I", data, off + 14)[0] >> 7) & 0xFFFFFF
    if pointer >= (data[off + 3] - ord("0")) * 100_000:
        return False
    if off + 20 <= visible:
        words = (data[off + 17] << 16) | (data[off + 18] << 8) | data[off + 19]
        groups = (words >> 7) & 0xFFFF
        if not groups:
            return False
        bitmap = off + 19
        selectors = bitmap + 2 * groups.bit_count()
        # The selector header and end-of-stream trailer alone require another 13 bytes.
        if selectors + 13 > file_size:
            return False
        if selectors < visible and not (
            data[bitmap] & 0x7F or data[selectors] & 0x80 or _NONZERO_BYTE.search(data, bitmap + 1, selectors)
        ):
            return False
        if selectors + 3 <= visible:
            bits = (data[selectors] << 16) | (data[selectors + 1] << 8) | data[selectors + 2]
            if not 2 <= (bits >> 20) & 7 <= 6 or not (bits >> 5) & 0x7FFF:
                return False
    end = min(len(data), off + _BZIP2_PROBE_INPUT_BYTES)
    cost = max(end - off, 1024)
    if work[0] < cost:
        return False
    work[0] -= cost
    decoder = bz2.BZ2Decompressor()
    try:
        prefix = decoder.decompress(memoryview(data)[off:end], max_length=_STREAM_PROBE_OUTPUT_BYTES + 1)
    except OSError:
        return False
    # A bzip2 decoder can need a full block of input before returning even one byte.
    return decoder.eof or len(prefix) > _STREAM_PROBE_OUTPUT_BYTES or (decoder.needs_input and end < file_size)


def _bzip2_streams(data: bytes, file_size: int, *, cancel: Event | None) -> Iterator[tuple[int, None]]:
    start = 0
    visible = len(data)
    work = [max(256 * 1024, 2 * visible)]
    while (off := data.find(_BZIP2_PREFIX, start)) >= 0:
        _check_cancelled(cancel)
        # Use the native literal search on sparse data and skip dense bare prefixes in C.
        stop = min(visible, off + _BZIP2_PROBE_INPUT_BYTES)
        match = _BZIP2_SIGNATURE.search(data, off, stop)
        if match is None:
            if stop == visible:
                return
            start = stop - _BZIP2_SIGNATURE_BYTES + 1
            continue
        off = match.start()
        if _has_bzip2_stream(data, off, file_size, work):
            yield off, None
        start = match.end()


def _xz_check_info(check: int, check_size: int) -> tuple[int, int, bytes]:
    footer = struct.pack("<IBB", 1, 0, check)
    empty_tail = _XZ_EMPTY_INDEX + _LE_U32.pack(zlib.crc32(footer)) + footer + b"YZ"
    return check_size, zlib.crc32(footer[4:]), empty_tail


_XZ_CHECKS = {check: _xz_check_info(check, size) for check, size in ((0, 0), (1, 4), (4, 8), (10, 32))}


def _read_xz_vli(data: bytes, pos: int, end: int) -> tuple[int, int] | None:
    if pos >= end:
        return None
    byte = data[pos]
    if byte < 0x80:
        return byte, pos + 1
    value = byte & 0x7F
    for index in range(pos + 1, min(pos + 9, end)):
        byte = data[index]
        value |= (byte & 0x7F) << (7 * (index - pos))
        if byte < 0x80:
            return (value, index + 1) if byte else None  # No redundant leading zero group.
    return None


def _has_xz_stream(data: bytes, off: int, file_size: int) -> bool:
    block = off + 12
    visible = len(data)
    if block > visible or off + 32 > file_size:
        return False
    check, crc = _XZ_STREAM_FLAGS.unpack_from(data, off + 6)
    check_info = _XZ_CHECKS.get(check)
    if check_info is None or crc != check_info[1]:
        return False
    if block == visible:
        return True
    encoded_size = data[block]
    if not encoded_size:
        tail = check_info[2]
        return data.startswith(tail[:visible - block], block)
    check_size = check_info[0]
    header_end = block + (encoded_size + 1) * 4
    # At least a padded nonempty payload, one Index record, and the Stream Footer.
    if header_end + 4 + check_size + 8 + 12 > file_size:
        return False
    if block + 2 <= visible and data[block + 1] & 0x3C:
        return False
    if header_end > visible:
        return True
    crc_offset = header_end - _LE_U32.size
    if zlib.crc32(memoryview(data)[block:crc_offset]) != _LE_U32.unpack_from(data, crc_offset)[0]:
        return False
    flags = data[block + 1]
    pos = block + 2
    if flags & 0x40:
        compressed = _read_xz_vli(data, pos, crc_offset)
        if compressed is None or compressed[0] == 0:
            return False
        compressed_size, pos = compressed
        payload_end = header_end + compressed_size
        padded_end = payload_end + (-compressed_size & 3)
        if padded_end + check_size + 8 + 12 > file_size:
            return False
        if padded_end != payload_end and _NONZERO_BYTE.search(data, payload_end, padded_end):
            return False
    if flags & 0x80:
        uncompressed = _read_xz_vli(data, pos, crc_offset)
        if uncompressed is None:
            return False
        _, pos = uncompressed
    num_filters = (flags & 3) + 1
    for index in range(num_filters):
        ident = _read_xz_vli(data, pos, crc_offset)
        if ident is None or ident[0] >= 1 << 62:
            return False
        filter_id, pos = ident
        props = _read_xz_vli(data, pos, crc_offset)
        if props is None:
            return False
        prop_size, pos = props
        end = pos + prop_size
        if end > crc_offset:
            return False
        if filter_id == 0x21 and (index != num_filters - 1 or prop_size != 1 or data[pos] > 40):
            return False
        pos = end
    return _NONZERO_BYTE.search(data, pos, crc_offset) is None


def _has_zstd_frame(data: bytes, off: int, file_size: int) -> bool:
    pos = off + 4
    visible = len(data)
    if pos + 1 >= visible:
        return False
    descriptor = data[pos]
    if descriptor & 0x08:
        return False
    pos += 1
    single_segment = bool(descriptor & 0x20)
    window = data[pos] if not single_segment else 0
    pos += not single_segment
    pos += _ZSTD_DICTIONARY_BYTES[descriptor & 3]
    size_width = _ZSTD_FCS_BYTES[descriptor >> 6] or int(single_segment)
    first_block = pos + size_width
    frame_end = file_size - (4 if descriptor & 0x04 else 0)
    if first_block + 3 > min(visible, frame_end):
        return False
    expected_size = _ZSTD_FCS_FIELDS[size_width].unpack_from(data, pos)[0] if size_width else 0
    if size_width == 2:
        expected_size += 256
    if single_segment:
        block_limit = min(_ZSTD_MAX_BLOCK_BYTES, expected_size)
    elif window < 7 << 3:
        block_limit = (8 + (window & 7)) << (7 + (window >> 3))
    else:
        block_limit = _ZSTD_MAX_BLOCK_BYTES
    pos = first_block
    known_size = 0
    compressed_blocks = 0
    for _ in range(_ZSTD_PROBE_BLOCKS):
        visible_bytes = visible - pos
        if visible_bytes < 3:
            if visible_bytes <= 0:
                return True
            # Visible low bits still constrain the type and the minimum encoded length.
            partial = data[pos]
            if visible_bytes == 2:
                partial |= data[pos + 1] << 8
            block_type = (partial >> 1) & 3
            minimum = partial >> 3
            payload = 1 if block_type == 1 else max(2, minimum) if block_type == 2 else minimum
            return (
                block_type != 3 and max(minimum, payload) <= block_limit
                and pos + 3 + payload + (0 if partial & 1 else 3) <= frame_end
                and (not size_width or block_type == 2 or known_size + minimum <= expected_size)
            )
        encoded = data[pos] | (data[pos + 1] << 8) | (data[pos + 2] << 16)
        block_type = (encoded >> 1) & 3
        size = encoded >> 3
        if block_type == 3 or size > block_limit:
            return False
        if block_type == 2:
            if size < 2:  # A compressed block needs at least a literals and a sequences header.
                return False
            compressed_blocks += 1
        elif size_width:
            known_size += size
            if known_size > expected_size:
                return False
        if block_type == 1 and not block_limit:
            return False
        pos += 3 + (1 if block_type == 1 else size)
        if encoded & 1:
            return pos <= frame_end and (
                not size_width or expected_size <= known_size + compressed_blocks * block_limit
            )
        if pos + 3 > frame_end:
            return False
    return True


def _rotl32(value: int, shift: int) -> int:
    value &= 0xFFFFFFFF
    return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF


def _rotl64(value: int, shift: int) -> int:
    value &= _U64_MASK
    return ((value << shift) | (value >> (64 - shift))) & _U64_MASK


def _xxh64_round(state: int, word: int) -> int:
    return _rotl64(state + word * _XXH64_P2, 31) * _XXH64_P1 & _U64_MASK


def _xxh64(data: memoryview) -> int:
    size = len(data)
    pos = size - size % _XXH64_STRIPE.size
    if pos:
        a, b, c, d = _XXH64_P1 + _XXH64_P2, _XXH64_P2, 0, -_XXH64_P1
        for w, x, y, z in _XXH64_STRIPE.iter_unpack(data[:pos]):
            a = _xxh64_round(a, w)
            b = _xxh64_round(b, x)
            c = _xxh64_round(c, y)
            d = _xxh64_round(d, z)
        state = _rotl64(a, 1) + _rotl64(b, 7) + _rotl64(c, 12) + _rotl64(d, 18)
        for value in (a, b, c, d):
            state = ((state ^ _xxh64_round(0, value)) * _XXH64_P1 + _XXH64_P4) & _U64_MASK
    else:
        state = _XXH64_P5
    state += size
    while pos + 8 <= size:
        state ^= _xxh64_round(0, _LE_U64.unpack_from(data, pos)[0])
        state = _rotl64(state, 27) * _XXH64_P1 + _XXH64_P4
        pos += 8
    if pos + 4 <= size:
        state ^= _LE_U32.unpack_from(data, pos)[0] * _XXH64_P1
        state = _rotl64(state, 23) * _XXH64_P2 + _XXH64_P3
        pos += 4
    while pos < size:
        state ^= data[pos] * _XXH64_P5
        state = _rotl64(state, 11) * _XXH64_P1
        pos += 1
    state &= _U64_MASK
    state = ((state ^ (state >> 33)) * _XXH64_P2) & _U64_MASK
    state = ((state ^ (state >> 29)) * _XXH64_P3) & _U64_MASK
    return state ^ (state >> 32)


def _lz4_descriptor_checksum(data: bytes, pos: int, end: int) -> int:
    # An LZ4 descriptor has at most 14 bytes, so xxHash32 never enters the stripe loop.
    value = 0x165667B1 + end - pos
    while pos + 4 <= end:
        value = _rotl32(value + _LE_U32.unpack_from(data, pos)[0] * 0xC2B2AE3D, 17) * 0x27D4EB2F
        pos += 4
    while pos < end:
        value = _rotl32(value + data[pos] * 0x165667B1, 11) * 0x9E3779B1
        pos += 1
    value &= 0xFFFFFFFF
    value = ((value ^ (value >> 15)) * 0x85EBCA77) & 0xFFFFFFFF
    value = ((value ^ (value >> 13)) * 0xC2B2AE3D) & 0xFFFFFFFF
    return ((value ^ (value >> 16)) >> 8) & 0xFF


def _lz4_extra_length(data: bytes, pos: int, end: int) -> tuple[int, int] | None:
    if pos >= end:
        return None
    if data[pos] != 255:
        return data[pos], pos + 1
    match = _LZ4_NON_FF.search(data, pos + 1, end)
    if match is None:
        return None
    stop = match.start()
    return (stop - pos) * 255 + data[stop], stop + 1


def _lz4_block_output_size(data: bytes, pos: int, end: int, block_limit: int) -> int | None:
    """Validate sequences and count their output without copying literals or matches."""
    expanded = 0
    last_match = -1
    while pos < end:
        token = data[pos]
        pos += 1
        literals = token >> 4
        if literals == 15:
            extension = _lz4_extra_length(data, pos, end)
            if extension is None:
                return None
            length, pos = extension
            literals += length
        pos += literals
        expanded += literals
        if expanded > block_limit or pos > end:
            return None
        if pos == end:
            if last_match >= 0 and (literals < 5 or expanded - last_match < 12):
                return None
            return expanded
        # A nonzero offset may refer to a dictionary supplied out of band, even without a frame dictionary ID.
        if pos + 2 > end or not _LE_U16.unpack_from(data, pos)[0]:
            return None
        pos += 2
        length = (token & 15) + 4
        if length == 19:
            extension = _lz4_extra_length(data, pos, end)
            if extension is None:
                return None
            extra, pos = extension
            length += extra
        last_match = expanded
        expanded += length
        if expanded > block_limit:
            return None
    return None


def _lz4_frame_end(
    data: bytes, pos: int, file_size: int, block_max: int, flags: int, expected: int | None, work: list[int],
    *, cancel: Event | None,
) -> tuple[int | None, int | None] | None:
    visible = len(data)
    block_checksum = 4 if flags & 0x10 else 0
    content_checksum = 4 if flags & 0x04 else 0
    bound = file_size - content_checksum
    decoded = unknown_blocks = 0
    for index in range(_LZ4_PROBE_BLOCKS):
        _check_cancelled(cancel)
        if pos + 4 > bound:
            return None
        if pos + 4 > visible:
            if pos < visible:
                minimum_size = int.from_bytes(data[pos:visible], "little")
                if minimum_size > block_max or (minimum_size and pos + 8 + minimum_size + block_checksum > bound):
                    return None
            return None, None
        header_bucket = index >= 8
        if work[header_bucket] < 4:
            return None
        work[header_bucket] -= 4
        (word,) = _LE_U32.unpack_from(data, pos)
        pos += 4
        if not word:
            if expected is not None and expected > decoded + unknown_blocks * block_max:
                return None
            return pos + content_checksum, None if unknown_blocks else decoded
        size = word & 0x7FFFFFFF
        payload_end = pos + size
        next_block = payload_end + block_checksum
        if size > block_max or next_block + 4 > bound:
            return None
        if word & 0x80000000:
            decoded += size
        elif size <= _LZ4_BLOCK_PROBE_BYTES and payload_end <= visible:
            block_bucket = size > _LZ4_SHORT_BLOCK_BYTES
            if size > work[block_bucket]:
                return None
            work[block_bucket] -= size
            expanded = _lz4_block_output_size(data, pos, payload_end, block_max)
            if expanded is None:
                return None
            decoded += expanded
        else:
            unknown_blocks += 1
        if expected is not None and decoded > expected:
            return None
        pos = next_block
    return None, None


def _lz4_frames(data: bytes, file_size: int, *, cancel: Event | None) -> Iterator[tuple[int, dict[str, Any]]]:
    visible = len(data)
    # Two-bucket budget: short probes stay isolated from long chains without going unbudgeted.
    work = [max(65536, visible), max(65536, 2 * visible)]
    for off in _magic_offsets(data, _LZ4_MAGIC):
        _check_cancelled(cancel)
        start = off + len(_LZ4_MAGIC)
        if start + 3 > visible:
            break
        flags, bd = data[start], data[start + 1]
        block_code = bd >> 4
        if flags & 0xC2 != 0x40 or bd & 0x8F or not 4 <= block_code <= 7:
            continue
        fields = start + 2
        checksum = fields + (8 if flags & 8 else 0) + (4 if flags & 1 else 0)
        if checksum >= visible or _lz4_descriptor_checksum(data, start, checksum) != data[checksum]:
            continue
        expected = _LE_U64.unpack_from(data, fields)[0] if flags & 8 else None
        block_max = 1 << (8 + 2 * block_code)
        extent = _lz4_frame_end(data, checksum + 1, file_size, block_max, flags, expected, work, cancel=cancel)
        if extent is None:
            continue
        end, decoded = extent
        details: dict[str, Any] = {
            "block_max_size_bytes": block_max,
            "independent_blocks": bool(flags & 0x20),
            "content_size_bytes": expected if expected is not None else decoded,
            "frame_size_bytes": end - off if end is not None else None,
        }
        if flags & 1:
            details["dictionary_id"] = _LE_U32.unpack_from(data, checksum - 4)[0]
        yield off, details


def _known_lzma_size_offsets(data: bytes, *, cancel: Event | None) -> Iterator[int]:
    pos = 10
    visible = len(data)
    while (marker := data.find(_LZMA_KNOWN_SIZE_SUFFIX, pos)) >= 0:
        _check_cancelled(cancel)
        off = marker - 10
        if data.startswith(_LZMA_ZERO_WINDOW, off + 1):
            # None of the intervening headers can have a nonzero dictionary size.
            next_byte = _NONZERO_BYTE.search(data, marker + len(_LZMA_KNOWN_SIZE_SUFFIX))
            if next_byte is None:
                break
            pos = next_byte.start() + 6  # The earliest dictionary containing it ends six bytes before the marker.
        else:
            # Keep the native literal search across sparse regions. At dense suffixes, test
            # canonical properties, dictionary, and size in C without losing overlaps.
            stop = min(visible, marker + _LZMA_SCAN_WINDOW_BYTES)
            for match in _LZMA_KNOWN_SIZE_MARKER.finditer(data, marker, stop):
                yield match.start() - 10
            pos = stop - (len(_LZMA_KNOWN_SIZE_SUFFIX) - 1)


def _has_lzma_prefix(
    data: memoryview, properties: int, dictionary: int, unpacked: int, *, clipped: bool
) -> bool:
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=_LZMA_PROBE_MEMORY_BYTES)
    try:
        if dictionary > _LZMA_PROBE_DICT_BYTES:
            # A fresh stream cannot reference more history than this probe will decode.
            # Feed a bounded dictionary in a separate header without copying any compressed bytes.
            decoder.decompress(_LZMA_HEADER.pack(properties, _LZMA_PROBE_DICT_BYTES, unpacked))
            data = data[_LZMA_HEADER.size:]
        decoded = decoder.decompress(data, _STREAM_PROBE_OUTPUT_BYTES + 1)
    except lzma.LZMAError:
        return False
    return _decoded_stream_prefix(decoder.eof, len(decoded), clipped)


def _lzma_alone_streams(data: bytes, file_size: int, *, cancel: Event | None) -> Iterator[tuple[int, dict[str, Any]]]:
    unknown = (marker - 5 for marker in _magic_offsets(data, _LZMA_UNKNOWN_SIZE_MARKER) if marker >= 5)
    visible = len(data)
    view = None
    work = max(256 * 1024, 2 * visible)
    for off in merge(_known_lzma_size_offsets(data, cancel=cancel), unknown):
        _check_cancelled(cancel)
        if off + _LZMA_HEADER.size + 5 > visible or work < 1024:
            break
        properties, dictionary, unpacked = _LZMA_HEADER.unpack_from(data, off)
        if unpacked == _LZMA_UNKNOWN_SIZE and (
            properties not in _LZMA_PROPERTIES or dictionary not in _LZMA_DICT_BYTES
        ):
            continue
        if view is None:
            view = memoryview(data)
        end = min(visible, off + _LZMA_PROBE_INPUT_BYTES)
        cost = max(end - off, 1024)
        if work < cost:
            continue
        work -= cost
        if _has_lzma_prefix(view[off:end], properties, dictionary, unpacked, clipped=end < file_size):
            yield off, {
                "dictionary_size": dictionary,
                "uncompressed_size": None if unpacked == _LZMA_UNKNOWN_SIZE else unpacked,
            }


def _has_zip_descriptor(
    data: bytes, off: int, file_size: int, descriptor: struct.Struct,
    crc: int | None, packed: int, unpacked: int | None,
) -> bool:
    # A clipped signature can still introduce a signed descriptor. An unsigned CRC can equal it too.
    visible = len(data)
    marker_bytes = min(len(_ZIP_DESCRIPTOR_MAGIC), visible - off)
    starts = (off,)
    if marker_bytes > 0 and data.startswith(_ZIP_DESCRIPTOR_MAGIC[:marker_bytes], off):
        starts = (off, off + len(_ZIP_DESCRIPTOR_MAGIC))
    for start in starts:
        end = start + descriptor.size
        if end > file_size:
            break
        if end > visible:
            known = visible - start
            if known <= 0:
                return True
            expected = descriptor.pack(crc or 0, packed, unpacked or 0)
            packed_end = (descriptor.size + 4) // 2
            if crc is not None and not data.startswith(expected[:min(known, 4)], start):
                continue
            if known > 4 and not data.startswith(expected[4:min(known, packed_end)], start + 4):
                continue
            if unpacked is not None and known > packed_end and not data.startswith(
                expected[packed_end:known], start + packed_end
            ):
                continue
            return True
        actual_crc, actual_packed, actual_unpacked = descriptor.unpack_from(data, start)
        if (
            actual_packed == packed
            and (unpacked is None or actual_unpacked == unpacked)
            and (crc is None or actual_crc == crc)
        ):
            return True
    return False


def _zip_local_header(data: bytes, off: int, file_size: int, extra_budgets: list[int]) -> dict[str, Any] | None:
    name = off + _ZIP_LOCAL_HEADER.size
    if name > len(data) or not 10 <= data[off + 4] <= 63:
        return None
    flags, method, crc, packed, unpacked, name_size, extra_size = _ZIP_LOCAL_HEADER.unpack_from(data, off)
    extra = name + name_size
    payload = extra + extra_size
    available = file_size - payload
    aes = method == _ZIP_AES_METHOD
    encrypted = bool(flags & 1)
    needs_zip64 = packed == _ZIP64_SENTINEL or unpacked == _ZIP64_SENTINEL
    if (
        (not encrypted if aes else method not in _ZIP_METHODS)
        or not name_size
        or payload > len(data)
        or (packed != _ZIP64_SENTINEL and packed > available)
        or (needs_zip64 and extra_size < _ZIP_EXTRA_HEADER.size + _ZIP64_LOCAL_SIZES.size)
        or data.find(b"\x00", name, extra) >= 0
    ):
        return None
    if extra_size:
        bucket = extra_size > _ZIP_SMALL_EXTRA_BYTES
        if extra_size > extra_budgets[bucket]:
            return None
        extra_budgets[bucket] -= extra_size
    zip64 = False
    masked = flags & 0x2000
    traditional = encrypted and not (aes or masked or flags & 0x40)
    encryption_overhead = _ZIP_TRADITIONAL_HEADER_BYTES if traditional else 0
    aes_version = 0
    while extra < payload:
        start = extra + _ZIP_EXTRA_HEADER.size
        if start > payload:
            return None
        field, size = _ZIP_EXTRA_HEADER.unpack_from(data, extra)
        extra = start + size
        if extra > payload:
            return None
        if field == 1:
            if zip64:
                return None
            # Recognize streamed headers that defer both sizes to the ZIP64 descriptor.
            if size == 0:
                if needs_zip64 or not (flags & 8):
                    return None
                zip64 = True
            else:
                if size < _ZIP64_LOCAL_SIZES.size:
                    return None
                zip64 = True
                size64, packed64 = _ZIP64_LOCAL_SIZES.unpack_from(data, start)
                if unpacked == _ZIP64_SENTINEL:
                    unpacked = size64
                if packed == _ZIP64_SENTINEL:
                    packed = packed64
        elif aes and field == _ZIP_AES_EXTRA_ID:
            if aes_version or size < _ZIP_AES_EXTRA.size:
                return None
            aes_version, vendor, strength, method = _ZIP_AES_EXTRA.unpack_from(data, start)
            if (
                aes_version not in (1, 2) or vendor != b"AE" or not 1 <= strength <= 3
                or method not in _ZIP_METHODS or (aes_version == 2 and crc)
            ):
                return None
            encryption_overhead = 16 + 4 * strength  # Salt, password verifier, authentication code.
    if (needs_zip64 and not zip64) or (aes and not aes_version):
        return None
    streamed = flags & 8 and not masked
    check_stored = method == 0 and not masked and (not encrypted or aes or traditional)
    if check_stored:
        if streamed and not packed and unpacked:
            # Stored data has a known physical extent once its original size is known.
            packed = unpacked + encryption_overhead
            if not zip64 and packed > _ZIP64_SENTINEL:
                return None
        if (not streamed or (packed and unpacked)) and packed != unpacked + encryption_overhead:
            return None
    descriptor = _ZIP64_DESCRIPTOR if zip64 else _ZIP_DESCRIPTOR
    if max(packed, encryption_overhead) + (descriptor.size if streamed else 0) > available:
        return None
    if packed < encryption_overhead and (packed or not (streamed or masked)):
        return None
    if streamed and packed and not _has_zip_descriptor(
        data, payload + packed, file_size, descriptor, 0 if aes_version == 2 else crc or None,
        packed, packed - encryption_overhead if check_stored else unpacked or None,
    ):
        return None
    details: dict[str, Any] = {"record": "local_file", "compression_method": method, "zip64": zip64}
    if aes:
        details["encryption"] = "aes"
    return details


def _has_zip_empty_end(data: bytes, off: int, file_size: int, zip64_directory: int | None = None) -> bool:
    end = off + _ZIP_END_RECORD.size
    if end > len(data):
        return False
    if zip64_directory is None and not data.startswith(_ZIP_EMPTY_DIRECTORY_FIELDS, off + 4):
        return False
    disk, start_disk, disk_entries, entries, size, directory, comment = _ZIP_END_RECORD.unpack_from(data, off)
    if end + comment > file_size:
        return False
    if zip64_directory is None:
        return directory <= off
    return (
        all(value in (0, 0xFFFF) for value in (disk, start_disk, disk_entries, entries))
        and size in (0, _ZIP64_SENTINEL)
        and directory in (zip64_directory, _ZIP64_SENTINEL)
    )


def _has_zip64_empty_footer(data: bytes, off: int, file_size: int) -> bool:
    if off + _ZIP64_END_RECORD.size > len(data):
        return False
    size, version, disk, start_disk, disk_entries, entries, directory_size, directory = _ZIP64_END_RECORD.unpack_from(
        data, off
    )
    if (
        not 45 <= (version & 0xFF) <= 63
        or disk or start_disk or disk_entries or entries or directory_size
        or size < _ZIP64_END_RECORD.size - 12
        or directory > off
    ):
        return False
    locator = off + 12 + size  # The 64-bit size excludes the signature and itself.
    footer = locator + _ZIP64_LOCATOR.size
    if footer > len(data) or not data.startswith(_ZIP64_LOCATOR_MAGIC, locator):
        return False
    locator_disk, record_offset, disks = _ZIP64_LOCATOR.unpack_from(data, locator)
    # With a zero-length directory, its relative start and the ZIP64 record's offset coincide.
    if locator_disk or record_offset != directory or disks != 1:
        return False
    return data.startswith(_ZIP_END_MAGIC, footer) and _has_zip_empty_end(data, footer, file_size, directory)


def _zip_records(data: bytes, file_size: int, *, cancel: Event | None) -> Iterator[tuple[int, dict[str, Any]]]:
    end = len(data)

    def next_record(magic: bytes, start: int) -> int:
        off = data.find(magic, start)
        return end if off < 0 else off

    # Exact searches skip near-matches like repeated "PK" without a Python-level visit.
    local = next_record(_ZIP_LOCAL_MAGIC, 0)
    classic = next_record(_ZIP_END_MAGIC, 0)
    extended = next_record(_ZIP64_END_MAGIC, 0) if classic < end else end
    # Overlapping local headers may point into the same long sequence of extra fields.
    extra_budgets = [end, 2 * end]
    while (off := min(local, classic, extended)) < end:
        _check_cancelled(cancel)
        if off == local:
            details = _zip_local_header(data, off, file_size, extra_budgets)
            if details is not None:
                yield off, details
            local = next_record(_ZIP_LOCAL_MAGIC, off + len(_ZIP_LOCAL_MAGIC))
        elif off == extended:
            if _has_zip64_empty_footer(data, off, file_size):
                yield off, {"record": "empty_archive", "zip64": True}
            extended = next_record(_ZIP64_END_MAGIC, off + len(_ZIP64_END_MAGIC))
        else:
            locator = off - _ZIP64_LOCATOR.size
            # A ZIP64 chain owns this footer even when its metadata is malformed.
            if (locator < 0 or not data.startswith(_ZIP64_LOCATOR_MAGIC, locator)) and _has_zip_empty_end(
                data, off, file_size
            ):
                yield off, {"record": "empty_archive"}
            classic = next_record(_ZIP_END_MAGIC, off + len(_ZIP_END_MAGIC))
            if classic == end:
                extended = end  # No remaining classic footer can complete a ZIP64 chain.


def _pem_blocks(data: bytes, file_size: int) -> Iterator[tuple[int, dict[str, Any]]]:
    for off in _magic_offsets(data, _PEM_BEGIN):
        if off and data[off - 1] == ord("-"):
            continue
        header = _PEM_BEGIN_LINE.match(data, off, min(len(data), off + 128))
        if header is None:
            continue
        start = header.end()
        limit = min(len(data), off + _PEM_PROBE_BYTES)
        # The first non-base64 byte must start the matching closing boundary.
        boundary = _PEM_INVALID_BODY.search(data, start, limit)
        if boundary is None:
            continue
        end = boundary.start()
        if end == start or data[end - 1] not in (10, 13) or not data.startswith(b"-----END ", end, limit):
            continue
        label = header[1] or b""
        label_start = end + 9
        if not data.startswith(label, label_start, limit):
            continue
        tail = _PEM_END_TAIL.match(data, label_start + len(label), limit)
        if tail is None or (tail.end() == limit and limit < file_size and data[limit - 1] not in (0, 10, 13)):
            continue
        length = end - start
        for byte in _PEM_WHITESPACE:
            first = data.find(byte, start, end)
            if first >= 0:
                length -= data.count(byte, first, end)
        if length < 4 or length % 4:
            continue
        pad = data.find(b"=", start, end)
        if pad >= 0:
            pads = data.count(b"=", pad, end)
            if pads > 2 or not _PEM_PADDING_TAIL.fullmatch(data, pad, end):
                continue
            last = data[pad - 1]
            if last in _PEM_WHITESPACE:
                digit = _PEM_LAST_DIGIT.search(data, start, pad)
                assert digit is not None  # A complete quartet has at least two data characters.
                last = data[digit.start()]
            if _PEM_BASE64_DIGITS.index(last) & (15 if pads == 2 else 3):
                continue
        yield off, {"label": label.decode("ascii")}


_STREAM_CHECKS = {
    "xz": _has_xz_stream,
    "zstd": _has_zstd_frame,
}


def _raw_crc32(view: memoryview, initial_state: int) -> int:
    # zlib takes and returns the complemented CRC state; Linux's crc32 does not.
    return zlib.crc32(view, initial_state ^ _CRC32_MASK) ^ _CRC32_MASK


def _ubi_erase_headers(data: bytes, file_size: int, *, cancel: Event | None) -> Iterator[tuple[int, dict[str, Any]]]:
    view = memoryview(data)
    for off in _magic_offsets(data, _UBI_EC_PREFIX):
        _check_cancelled(cancel)
        end = off + _UBI_EC_HEADER.size
        if end > len(data):
            break
        counter, vid_offset, data_offset, image_seq, crc = _UBI_EC_HEADER.unpack_from(data, off)
        if counter > _UBI_MAX_ERASE_COUNTER or vid_offset < _UBI_EC_HEADER.size:
            continue
        vid_end = vid_offset + _UBI_VID_HEADER_SIZE
        if not vid_end <= data_offset <= file_size - off:
            continue
        # UBI rounds the VID end up to a power-of-two I/O unit. Even the largest
        # such unit that divides data_offset must put vid_end in the preceding unit.
        if vid_end <= data_offset - (data_offset & -data_offset):
            continue
        if _raw_crc32(view[off : end - 4], _CRC32_MASK) != crc:
            continue
        yield off, {
            "version": _UBI_VERSION,
            "erase_counter": counter,
            "vid_header_offset": vid_offset,
            "data_offset": data_offset,
            "image_sequence": image_seq,
        }


def _ubifs_nodes(data: bytes, *, cancel: Event | None) -> Iterator[tuple[int, dict[str, Any]]]:
    view = memoryview(data)
    # Two-bucket CRC budget: keeps large overlapping candidates from starving ordinary small nodes
    # while bounding dense short-node collisions.
    crc_work = [max(65536, 2 * len(data)), max(65536, 2 * len(data))]
    for off in _magic_offsets(data, _UBIFS_MAGIC):
        _check_cancelled(cancel)
        if off + _UBIFS_NODE_HEADER.size > len(data):
            break
        crc, size, node_type, group = _UBIFS_NODE_HEADER.unpack_from(data, off)
        if node_type >= len(_UBIFS_NODE_TYPES) or group > 2:
            continue
        kind, minimum, maximum = _UBIFS_NODE_TYPES[node_type]
        end = off + size
        if size < minimum or end > len(data):
            continue
        if maximum is not None and size > maximum:
            continue
        if node_type == 0:
            links, inline_size, compression = _UBIFS_INODE_HEADER.unpack_from(data, off)
            actual = size - _UBIFS_INODE_HEADER.size
            if compression >= _UBIFS_COMPRESSION_TYPES or inline_size > _UBIFS_BLOCK_BYTES:
                continue
            # The journal leaves data_len intact on deletion, but may omit the bytes.
            if actual != inline_size and (links or actual):
                continue
        elif node_type == 1:
            unpacked, compression, compressed = _UBIFS_DATA_HEADER.unpack_from(data, off)
            if not 0 < unpacked <= _UBIFS_BLOCK_BYTES or compression >= _UBIFS_COMPRESSION_TYPES:
                continue
            actual = size - _UBIFS_DATA_HEADER.size
            if not compression and actual != unpacked:
                # File encryption can pad uncompressed data; compr_size then carries its length before encryption.
                padded = (unpacked + _UBIFS_CIPHER_BLOCK_BYTES - 1) & -_UBIFS_CIPHER_BLOCK_BYTES
                if compressed != unpacked or actual != padded:
                    continue
        elif node_type in (2, 3):
            inode_type, name_size = _UBIFS_ENTRY_HEADER.unpack_from(data, off)
            if size != _UBIFS_ENTRY_HEADER.size + name_size + 1 or inode_type >= 7 or data[end - 1] != 0:
                continue
            if node_type == 3 and data.find(b"\x00", off + _UBIFS_ENTRY_HEADER.size, end - 1) >= 0:
                continue
        elif node_type == 9:
            (children,) = _UBIFS_INDEX_HEADER.unpack_from(data, off)
            if not children:
                continue
            branch_size, remainder = divmod(size - _UBIFS_INDEX_HEADER.size, children)
            if remainder or not _UBIFS_INDEX_BRANCH_MIN <= branch_size <= _UBIFS_INDEX_BRANCH_MAX:
                continue
        elif node_type == 11 and size % 8:
            continue
        elif node_type == 13:
            signature_type, signature_size = _UBIFS_SIGNATURE_HEADER.unpack_from(data, off)
            if signature_type != 1 or not 0 < signature_size <= size - _UBIFS_SIGNATURE_HEADER.size:
                continue
        bucket = size > _UBIFS_MAX_INLINE_NODE_SIZE
        if size > crc_work[bucket]:
            continue
        crc_work[bucket] -= size
        if _raw_crc32(view[off + 8 : end], _CRC32_MASK) == crc:
            yield off, {"node_type": kind, "size_bytes": size}


def _first_jffs2_header(data: bytes, file_size: int, *, cancel: Event | None) -> int | None:
    last_start = len(data) - 12
    if last_start < 0:
        return None
    view = memoryview(data)
    first = None
    for magic, fields, accurate_delta in _JFFS2_PROBES:
        start = 0
        while (off := data.find(magic, start, last_start + len(magic))) >= 0:
            _check_cancelled(cancel)
            node_type, length, crc = fields.unpack_from(data, off)
            accurate_type = node_type | _JFFS2_ACCURATE
            if _JFFS2_MIN_NODE_SIZE.get(accurate_type, fields.size) <= length <= file_size - off:
                calculated = _raw_crc32(view[off : off + 8], 0)
                # Flash can clear ACCURATE in place without rewriting the checksum.
                if node_type != accurate_type:
                    calculated ^= accurate_delta
                if calculated == crc:
                    if off == 0:
                        return 0
                    first = off
                    last_start = off - 1
                    break
            start = off + len(magic)
    return first


def _android_sparse_chunk_extent(
    data: bytes, pos: int, minimum_end: int, file_size: int, *,
    block_size: int, blocks_left: int, chunk_size: int, chunks: int, probe_chunks: int,
    work: list[int],
) -> int | None:
    """Return the stored end, zero for a partial probe, or None for malformed metadata."""
    visible = len(data)
    bucket = probe_chunks > _ANDROID_SPARSE_SHORT_CHUNKS
    limit = min(probe_chunks, work[bucket])
    checked = 0
    try:
        for checked in range(1, limit + 1):
            if pos + _ANDROID_SPARSE_CHUNK.size > visible:
                checked -= 1  # This header was not read.
                return 0
            kind, blocks, size = _ANDROID_SPARSE_CHUNK.unpack_from(data, pos)
            if kind == _ANDROID_SPARSE_CRC:
                if blocks:
                    return None
                payload_size = 4
            else:
                if not 0 < blocks <= blocks_left:
                    return None
                blocks_left -= blocks
                if kind == _ANDROID_SPARSE_RAW:
                    payload_size = blocks * block_size
                elif kind == _ANDROID_SPARSE_FILL:
                    payload_size = 4
                elif kind == _ANDROID_SPARSE_SKIP:
                    payload_size = 0
                else:
                    return None
            minimum_end += payload_size
            if size != chunk_size + payload_size or minimum_end > file_size:
                return None
            pos += size
    finally:
        work[bucket] -= checked
    if limit < probe_chunks and pos + _ANDROID_SPARSE_CHUNK.size <= visible:
        return None  # A visible header could not be checked within the shared budget.
    if limit < chunks:
        return 0
    return None if blocks_left else pos


def _android_sparse_images(
    data: bytes, file_size: int, *, cancel: Event | None,
) -> Iterator[tuple[int, dict[str, Any]]]:
    visible = len(data)
    # Two-bucket chunk budget: short probes stay isolated from long chains without going unbudgeted.
    chunk_budget = max(4096, 2 * (visible // _ANDROID_SPARSE_CHUNK.size))
    work = [chunk_budget, chunk_budget]
    for off in _magic_offsets(data, _ANDROID_SPARSE_MAGIC):
        _check_cancelled(cancel)
        if off + _ANDROID_SPARSE_HEADER.size > visible:
            break
        major, minor, header_size, chunk_size, block_size, blocks, chunks = _ANDROID_SPARSE_HEADER.unpack_from(
            data, off
        )
        pos = off + header_size
        minimum_end = pos + chunks * chunk_size
        expanded_size = blocks * block_size
        if (
            major != 1 or header_size < _ANDROID_SPARSE_HEADER.size or chunk_size < _ANDROID_SPARSE_CHUNK.size
            or not block_size or block_size & 3 or expanded_size >= 1 << 63
            or (blocks and not chunks) or minimum_end > file_size
        ):
            continue
        visible_headers = max(0, (visible - pos - _ANDROID_SPARSE_CHUNK.size) // chunk_size + 1)
        probe_chunks = min(chunks, _ANDROID_SPARSE_PROBE_CHUNKS, visible_headers)
        end = _android_sparse_chunk_extent(
            data, pos, minimum_end, file_size,
            block_size=block_size, blocks_left=blocks, chunk_size=chunk_size, chunks=chunks, probe_chunks=probe_chunks,
            work=work,
        )
        if end is not None:
            yield off, {
                "minor_version": minor,
                "block_size": block_size,
                "chunk_count": chunks,
                "expanded_size_bytes": expanded_size,
                "stored_size_bytes": end - off if end else None,
                "structure_verified": bool(end),
            }


def _round_up_boot_page(size: int, page_size: int) -> int:
    return (size + page_size - 1) & -page_size


def _android_boot_images(data: bytes, file_size: int, *, cancel: Event | None) -> Iterator[tuple[int, dict[str, Any]]]:
    visible = len(data)
    page = _ANDROID_BOOT_PAGE_BYTES
    for off in _magic_offsets(data, _ANDROID_BOOT_MAGIC):
        _check_cancelled(cancel)
        if off + _ANDROID_BOOT_FIELDS.size > visible:
            break
        kernel, ramdisk, header_size, version = _ANDROID_BOOT_FIELDS.unpack_from(data, off)
        if (
            version not in _ANDROID_BOOT_HEADER_BYTES or header_size != _ANDROID_BOOT_HEADER_BYTES[version]
            or off + header_size > visible or not (kernel or ramdisk)
            or not data.startswith(_ANDROID_BOOT_RESERVED, off + 24)
        ):
            continue
        signature = _LE_U32.unpack_from(data, off + header_size - 4)[0] if version == 4 else 0
        end = page + kernel
        if ramdisk:
            end = _round_up_boot_page(end, page) + ramdisk
        if signature:
            end = _round_up_boot_page(end, page) + signature
        if off + end <= file_size:
            yield off, {
                "header_version": version, "page_size": page,
                "kernel_size_bytes": kernel, "ramdisk_size_bytes": ramdisk, "signature_size_bytes": signature,
                "component_extent_bytes": end,
            }


def _has_vendor_ramdisk_layout(
    data: bytes, table: int, stride: int, count: int, checked: int, ramdisk_size: int,
) -> bool:
    names: set[bytes] = set()
    contiguous_end = 0
    unordered: list[tuple[int, int]] | None = None
    for _ in range(checked):
        size, offset, kind = _ANDROID_VENDOR_ENTRY_FIELDS.unpack_from(data, table)
        end = offset + size
        if end > ramdisk_size or kind > 3:
            return False
        name_start = table + _ANDROID_VENDOR_ENTRY_FIELDS.size
        nul = data.find(b"\0", name_start, table + _ANDROID_VENDOR_ENTRY_PREFIX_BYTES)
        if nul < 0:
            return False
        name = data[name_start:nul]
        if name in names:
            return False
        names.add(name)
        if size:
            if unordered is None and offset == contiguous_end:
                contiguous_end = end
            elif unordered is None:
                unordered = [(offset, end)]
            else:
                unordered.append((offset, end))
        table += stride
    if unordered is not None:
        unordered.sort()
        for offset, end in unordered:
            if offset < contiguous_end or (checked == count and offset != contiguous_end):
                return False
            contiguous_end = end
    return checked < count or contiguous_end == ramdisk_size


def _android_vendor_boot_images(
    data: bytes, file_size: int, *, cancel: Event | None,
) -> Iterator[tuple[int, dict[str, Any]]]:
    visible = len(data)
    entry_budget = max(4096, 2 * (visible // _ANDROID_VENDOR_ENTRY_BYTES))
    table_work = [entry_budget, entry_budget]
    for off in _magic_offsets(data, _ANDROID_VENDOR_BOOT_MAGIC):
        _check_cancelled(cancel)
        if off + _ANDROID_VENDOR_BOOT_FIELDS.size > visible:
            break
        version, page, ramdisk, header_size, dtb = _ANDROID_VENDOR_BOOT_FIELDS.unpack_from(data, off)
        if (
            version not in _ANDROID_VENDOR_HEADER_BYTES or header_size != _ANDROID_VENDOR_HEADER_BYTES[version]
            or off + header_size > visible or page not in _ANDROID_VENDOR_PAGE_SIZES
        ):
            continue
        table_size = count = stride = bootconfig = 0
        if version == 4:
            table_size, count, stride, bootconfig = _ANDROID_VENDOR_TABLE_FIELDS.unpack_from(
                data, off + _ANDROID_VENDOR_BOOT_FIELDS.size
            )
            if (
                table_size != count * stride or (count and stride < _ANDROID_VENDOR_ENTRY_BYTES)
                or (ramdisk and not count)
            ):
                continue
        if not (ramdisk or dtb or bootconfig):
            continue
        end = _round_up_boot_page(header_size, page) + ramdisk
        if dtb:
            end = _round_up_boot_page(end, page) + dtb
        table_start = 0
        if table_size:
            table_start = _round_up_boot_page(end, page)
            end = table_start + table_size
        if bootconfig:
            end = _round_up_boot_page(end, page) + bootconfig
        if off + end > file_size:
            continue
        checked = 0
        if count:
            table = off + table_start
            # Board IDs and extension bytes are opaque to the layout check.
            visible_entries = max(0, (visible - table - _ANDROID_VENDOR_ENTRY_PREFIX_BYTES) // stride + 1)
            checked = min(count, _ANDROID_VENDOR_PROBE_ENTRIES, visible_entries)
            if checked:
                bucket = checked > _ANDROID_VENDOR_SHORT_TABLE
                if checked > table_work[bucket]:
                    continue
                table_work[bucket] -= checked
                if not _has_vendor_ramdisk_layout(data, table, stride, count, checked, ramdisk):
                    continue
        details: dict[str, Any] = {
            "header_version": version, "page_size": page,
            "ramdisk_size_bytes": ramdisk, "dtb_size_bytes": dtb, "component_extent_bytes": end,
        }
        if version == 4:
            details["bootconfig_size_bytes"] = bootconfig
            details["ramdisk_table_entries"] = count
            details["ramdisk_table_verified"] = checked == count and off + table_start + table_size <= visible
        yield off, details


def _avb_descriptor_count(data: bytes, pos: int, end: int, steps: int, work: list[int]) -> int | None:
    """Return a complete count, None for a clipped/capped walk, or -1 if the candidate must be rejected."""
    visible = len(data)
    limit = min(steps, _AVB_SHORT_DESCRIPTORS + work[0])
    checked = 0
    try:
        for _ in range(limit):
            if pos == end:
                return checked
            payload = pos + _AVB_DESCRIPTOR.size
            if payload > visible:
                return None
            tag, size = _AVB_DESCRIPTOR.unpack_from(data, pos)
            checked += 1
            pos = payload + size
            if size & 7 or pos > end or 0 < end - pos < _AVB_DESCRIPTOR.size:
                return -1
            if tag < len(_AVB_DESCRIPTOR_FIELDS):
                layout = _AVB_DESCRIPTOR_FIELDS[tag]
                fixed_end = payload + layout.size
                if fixed_end > pos:
                    return -1
                if fixed_end > visible:
                    return None
                fields = layout.unpack_from(data, payload)
                if tag == 0:
                    key_end = fixed_end + fields[0]
                    value_end = key_end + 1 + fields[1]
                    if value_end >= pos or (key_end < visible and data[key_end] != 0) or (
                        value_end < visible and data[value_end] != 0
                    ):
                        return -1
                elif tag == 4:
                    if not fields[0] or fixed_end + fields[1] + fields[2] > pos:
                        return -1
                elif fixed_end + sum(fields) > pos:
                    return -1
            if pos > visible:
                return None
    finally:
        work[0] -= max(0, checked - _AVB_SHORT_DESCRIPTORS)
    if pos == end:
        return checked
    if limit < steps and pos + _AVB_DESCRIPTOR.size <= visible:
        return -1
    return None


def _avb_overlap(first: int, size: int, second: int, other_size: int) -> bool:
    return bool(size and other_size and first < second + other_size and second < first + size)


def _parse_avb_vbmeta(data: bytes, off: int, extent: int, work: list[int]) -> dict[str, Any] | None:
    visible = len(data)
    header_end = off + _AVB_HEADER.size
    if header_end > visible or not data.startswith(_AVB_MAGIC, off):
        return None
    (
        major, minor, auth, aux, algorithm, hash_offset, hash_size, sig_offset, sig_size, key_offset, key_size,
        metadata_offset, metadata_size, descriptors_offset, descriptors_size, flags,
    ) = _AVB_HEADER.unpack_from(data, off)
    size = _AVB_HEADER.size + auth + aux
    if (
        major != 1 or (auth | aux) & 63 or size > extent or algorithm >= len(_AVB_ALGORITHMS)
        or data[off + 175] or not data.startswith(_AVB_HEADER_RESERVED, off + 176)
    ):
        return None
    algorithm_name, expected_hash, expected_sig = _AVB_ALGORITHMS[algorithm]
    if (
        hash_size != expected_hash or sig_size != expected_sig or key_size != (8 + 2 * sig_size if sig_size else 0)
        or hash_offset + hash_size > auth or sig_offset + sig_size > auth
        or key_offset + key_size > aux or metadata_offset + metadata_size > aux
        or descriptors_offset + descriptors_size > aux
        or (descriptors_size and ((descriptors_offset | descriptors_size) & 7 or descriptors_size < 16))
        or _avb_overlap(hash_offset, hash_size, sig_offset, sig_size)
        or _avb_overlap(key_offset, key_size, metadata_offset, metadata_size)
        or _avb_overlap(key_offset, key_size, descriptors_offset, descriptors_size)
        or _avb_overlap(metadata_offset, metadata_size, descriptors_offset, descriptors_size)
    ):
        return None
    aux_start = header_end + auth
    key = aux_start + key_offset
    if key_size and key + _AVB_KEY_BITS.size <= visible and _AVB_KEY_BITS.unpack_from(data, key)[0] != sig_size * 8:
        return None
    count = 0
    if descriptors_size:
        start = aux_start + descriptors_offset
        end = start + descriptors_size
        steps = min(_AVB_PROBE_DESCRIPTORS, max(0, (min(end, visible) - start) // _AVB_DESCRIPTOR.size))
        count = _avb_descriptor_count(data, start, end, steps, work)
        if count == -1:
            return None
    return {
        "required_libavb_version": f"{major}.{minor}", "algorithm": algorithm_name, "flags": flags,
        "vbmeta_size_bytes": size, "descriptor_count": count,
    }


def _avb_images(
    data: bytes, file_size: int, skip: int, *, cancel: Event | None,
) -> Iterator[tuple[int, dict[str, Any]]]:
    work = [2 * (len(data) // _AVB_DESCRIPTOR.size)]
    for off in _magic_offsets(data, _AVB_MAGIC):
        _check_cancelled(cancel)
        if off + _AVB_HEADER.size > len(data):
            break
        if off != skip and (details := _parse_avb_vbmeta(data, off, file_size - off, work)) is not None:
            yield off, details


def _avb_partition_tail(
    fd: int, prefix: bytes, file_size: int, clean_rel: str, *, cancel: Event | None,
) -> tuple[int, dict[str, Any], dict[str, Any]] | None:
    footer = file_size - _AVB_FOOTER.size
    if footer < _AVB_HEADER.size:
        return None
    data = prefix
    pos = footer
    if file_size > len(prefix):
        data = _pread_exact(fd, _AVB_FOOTER.size, footer, clean_rel)
        pos = 0
    _check_cancelled(cancel)
    if not data.startswith(_AVB_FOOTER_MAGIC, pos) or not data.startswith(_AVB_FOOTER_RESERVED, pos + 36):
        return None
    major, minor, original_size, offset, size = _AVB_FOOTER.unpack_from(data, pos)
    if major != 1 or size < _AVB_HEADER.size or not original_size <= offset <= footer - size:
        return None
    probe_size = min(size, _AVB_LINK_PROBE_BYTES)
    if offset + probe_size <= len(prefix):
        data, pos = prefix, offset
    else:
        data, pos = _pread_exact(fd, probe_size, offset, clean_rel), 0
        _check_cancelled(cancel)
    metadata = _parse_avb_vbmeta(data, pos, size, [2 * (probe_size // _AVB_DESCRIPTOR.size)])
    if metadata is None or metadata["vbmeta_size_bytes"] != size:
        return None
    return offset, metadata, {
        "footer_version": f"{major}.{minor}", "original_image_size_bytes": original_size,
        "vbmeta_offset": offset, "vbmeta_size_bytes": size,
    }


def _has_gpt_protective_mbr(data: bytes, base: int, last_lba: int) -> bool:
    if not data.startswith(b"\x55\xaa", base + 510):
        return False
    for pos in range(base + 446, base + 510, _GPT_PMBR_ENTRY.size):
        kind, start, count = _GPT_PMBR_ENTRY.unpack_from(data, pos)
        if kind == 0xEE and start == 1 and count == min(last_lba, 0xFFFFFFFF):
            return True
    return False


class _GptHeader(NamedTuple):
    size: int
    crc: int
    current: int
    alternate: int
    first: int
    last: int
    table_lba: int
    count: int
    stride: int
    table_crc: int

    @property
    def disk_last(self) -> int:
        return max(self.current, self.alternate)

    @property
    def table_bytes(self) -> int:
        return self.count * self.stride


def _gpt_header(data: bytes, off: int) -> _GptHeader | None:
    header = _GptHeader(*_GPT_HEADER.unpack_from(data, off))
    if (
        not _GPT_HEADER.size <= header.size <= _GPT_SECTOR_SIZES[-1]
        or off + header.size > len(data) or min(header.current, header.alternate) != 1
        or not header.first <= header.last < header.disk_last or not header.count
        or header.stride < 128 or header.stride & (header.stride - 1)
        or data.startswith(_GPT_ZERO_GUID, off + 56)
    ):
        return None
    return header


def _gpt_table_fits(header: _GptHeader, sector: int) -> bool:
    if header.size > sector:
        return False
    table_bytes = header.table_bytes
    reserved = (max(table_bytes, _GPT_MIN_TABLE_RESERVATION) + sector - 1) // sector
    table_blocks = (table_bytes + sector - 1) // sector
    disk_last = header.disk_last
    if header.first < 2 + reserved or header.last + reserved >= disk_last:
        return False
    if header.current == 1:
        return 2 <= header.table_lba <= header.first - table_blocks
    return header.last < header.table_lba <= disk_last - table_blocks


def _gpt_header_crc_matches(data: bytes, view: memoryview, off: int, header: _GptHeader, sector_end: int) -> bool:
    computed = zlib.crc32(_ZERO_CRC_WORD, zlib.crc32(view[off : off + 16]))
    end = off + header.size
    return zlib.crc32(view[off + 20 : end], computed) == header.crc and not _NONZERO_BYTE.search(data, end, sector_end)


def _gpt_disk_location(
    data: bytes, off: int, file_size: int, header: _GptHeader,
) -> tuple[int, int] | None:
    location = None
    disk_last = header.disk_last
    for sector in _GPT_SECTOR_SIZES:
        base = off - header.current * sector
        if base < 0:
            break
        if (
            base + (disk_last + 1) * sector > file_size
            or not _has_gpt_protective_mbr(data, base, disk_last)
            or not _gpt_table_fits(header, sector)
        ):
            continue
        if location is not None:
            return None  # More than one sector size and protective MBR explain the same header.
        location = base, sector
    return location


def _gpt_partitions(
    data: bytes, table: int, probe_end: int, stride: int, first: int, last: int,
) -> list[tuple[int, int, int]] | None:
    ranges = []
    guids: set[bytes] = set()
    for entry in range(table, probe_end - _GPT_ENTRY_GEOMETRY_BYTES + 1, stride):
        if data.startswith(_GPT_ZERO_GUID, entry):
            continue
        guid = data[entry + 16 : entry + 32]
        start, end = _GPT_ENTRY_LBAS.unpack_from(data, entry + 32)
        if not first <= start <= end <= last or guid == _GPT_ZERO_GUID or guid in guids:
            return None
        guids.add(guid)
        ranges.append((start, end, entry))
    ranges.sort()
    previous = first - 1
    for start, end, _ in ranges:
        if start <= previous:
            return None
        previous = end
    return ranges


def _gpt_details(
    header: _GptHeader, disk_guid: bytes, data: bytes, table: int, probe_end: int, *,
    view: memoryview, base: int, sector: int,
) -> dict[str, Any] | None:
    complete = probe_end == table + header.table_bytes
    partitions = partition_count = None
    if probe_end - table >= _GPT_ENTRY_GEOMETRY_BYTES:
        if complete and zlib.crc32(view[table:probe_end]) != header.table_crc:
            return None
        ranges = _gpt_partitions(data, table, probe_end, header.stride, header.first, header.last)
        if ranges is None:
            return None
        if complete:
            partition_count = len(ranges)
            partitions = [
                {
                    "number": (entry - table) // header.stride + 1,
                    "offset": base + start * sector,
                    "size_bytes": (end - start + 1) * sector,
                    "type_guid": str(UUID(bytes_le=data[entry : entry + 16])),
                    "unique_guid": str(UUID(bytes_le=data[entry + 16 : entry + 32])),
                    "name": data[entry + 56 : entry + 128].decode("utf-16-le", errors="replace").partition("\0")[0],
                }
                for start, end, entry in islice(ranges, _GPT_MAX_REPORTED_PARTITIONS)
            ]
    return {
        "header_copy": "primary" if header.current == 1 else "backup",
        "sector_size_bytes": sector, "size_bytes": (header.disk_last + 1) * sector,
        "disk_guid": str(UUID(bytes_le=disk_guid)),
        "partition_entry_count": header.count, "partition_count": partition_count,
        "partition_table_verified": complete, "partitions": partitions,
    }


def _gpt_root_backup(
    prefix: bytes, file_size: int, probe: Callable[[int, int], bytes], *, cancel: Event | None,
) -> dict[str, Any] | None:
    # Only a protective MBR at the artifact start can explain a standalone tail.
    sectors = [
        sector for sector in _GPT_SECTOR_SIZES
        if not file_size % sector and _has_gpt_protective_mbr(prefix, 0, file_size // sector - 1)
    ]
    if not sectors:
        return None
    tail_start = file_size - sectors[-1]
    _check_cancelled(cancel)
    tail = probe(tail_start, sectors[-1])
    _check_cancelled(cancel)
    view = memoryview(tail)
    candidate = None
    for sector in sectors:
        off = len(tail) - sector
        if not _GPT_V1_MARKER.match(tail, off) or (header := _gpt_header(tail, off)) is None:
            continue
        if (
            header.current != file_size // sector - 1 or header.alternate != 1
            or not _gpt_table_fits(header, sector) or not _gpt_header_crc_matches(tail, view, off, header, off + sector)
        ):
            continue
        if candidate is not None:
            return None
        candidate = header, sector, off
    if candidate is None:
        return None
    header, sector, off = candidate
    table_bytes = header.table_bytes
    if table_bytes > _GPT_MAX_TABLE_PROBE_BYTES:
        return None
    table = header.table_lba * sector
    if table + table_bytes <= len(prefix):
        data, view = prefix, memoryview(prefix)
    elif table >= tail_start:
        data, table = tail, table - tail_start
    else:
        data, table = probe(table, table_bytes), 0
        view = memoryview(data)
    _check_cancelled(cancel)
    return _gpt_details(
        header, tail[off + 56 : off + 72], data, table, table + table_bytes, view=view, base=0, sector=sector,
    )


def _gpt_disks(
    data: bytes, file_size: int, *, cancel: Event | None, probe: Callable[[int, int], bytes] | None = None,
) -> Iterator[tuple[int, dict[str, Any]]]:
    visible = len(data)
    # Bound overlapping header CRCs/padding checks and partition array checks independently.
    header_work = visible
    table_work = 2 * visible
    verified: set[int] = set()
    provisional: dict[int, dict[str, Any]] = {}
    view = None
    for marker in _GPT_V1_MARKER.finditer(data, _GPT_SECTOR_SIZES[0]):
        _check_cancelled(cancel)
        off = marker.start()
        if off + _GPT_HEADER.size > visible:
            break
        header = _gpt_header(data, off)
        if header is None:
            continue
        location = _gpt_disk_location(data, off, file_size, header)
        if location is None:
            continue
        base, sector = location
        if base in verified:
            continue
        table = base + header.table_lba * sector
        table_end = table + header.table_bytes
        probe_end = min(visible, table_end, table + _GPT_MAX_TABLE_PROBE_BYTES)
        complete = probe_end == table_end
        if not complete and (base in provisional or len(provisional) >= _SIGNATURES_PER_KIND):
            continue
        sector_end = min(visible, off + sector)
        if sector_end - off > header_work:
            continue
        header_work -= sector_end - off
        if view is None:
            view = memoryview(data)
        if not _gpt_header_crc_matches(data, view, off, header, sector_end):
            continue
        probe_size = probe_end - table
        if probe_size >= _GPT_ENTRY_GEOMETRY_BYTES:
            if probe_size > table_work:
                continue
            table_work -= probe_size
        details = _gpt_details(
            header, data[off + 56 : off + 72], data, table, probe_end, view=view, base=base, sector=sector,
        )
        if details is None:
            continue
        if complete:
            provisional.pop(base, None)
            verified.add(base)
            yield base, details
        else:
            provisional[base] = details
    if probe is not None and visible < file_size and 0 not in verified:
        backup = _gpt_root_backup(data, file_size, probe, cancel=cancel)
        if backup is not None:
            provisional.pop(0, None)
            yield 0, backup
    yield from provisional.items()


@lru_cache(maxsize=1)
def _crc32c_table() -> tuple[int, ...]:
    entries = []
    for byte in range(256):
        state = byte
        for _ in range(8):
            state = (state >> 1) ^ (0x82F63B78 if state & 1 else 0)
        entries.append(state)
    return tuple(entries)


@lru_cache(maxsize=1)
def _crc32c_word_tables() -> tuple[tuple[int, ...], ...]:
    byte_table = _crc32c_table()
    tables = [byte_table]
    for _ in range(3):
        tables.append(tuple(byte_table[state & 0xFF] ^ (state >> 8) for state in tables[-1]))
    return tuple(tables)


def _crc32c(data: bytes | memoryview, seed: int = 0xFFFFFFFF) -> int:
    if len(data) >= 16:
        table, second, third, fourth = _crc32c_word_tables()
        view = memoryview(data) if isinstance(data, bytes) else data
        end = len(view) & ~3
        for (word,) in _LE_U32.iter_unpack(view if end == len(view) else view[:end]):
            word ^= seed
            seed = fourth[word & 0xFF] ^ third[(word >> 8) & 0xFF] ^ second[(word >> 16) & 0xFF] ^ table[word >> 24]
        if end == len(view):
            return seed
        data = view[end:]
    else:
        table = _crc32c_table()
    for byte in data:
        seed = table[(seed ^ byte) & 0xFF] ^ (seed >> 8)
    return seed


@lru_cache(maxsize=1)
def _ext4_crc16_table() -> tuple[int, ...]:
    entries = []
    for byte in range(256):
        for _ in range(8):
            byte = (byte >> 1) ^ (0xA001 if byte & 1 else 0)
        entries.append(byte)
    return tuple(entries)


def _ext4_crc16(data: bytes | memoryview, seed: int) -> int:
    table = _ext4_crc16_table()
    for byte in data:
        seed = table[(seed ^ byte) & 0xFF] ^ (seed >> 8)
    return seed


def _has_ext4_group0(data: bytes, slot: int, desc_size: int, first: int, blocks: int, inode_blocks: int) -> bool:
    block_map, inode_map, inode_table = _EXT4_BLOCK_FIELDS.unpack_from(data, slot)
    if desc_size >= 64:
        block_high, inode_high, table_high = _EXT4_BLOCK_FIELDS.unpack_from(data, slot + 32)
        block_map |= block_high << 32
        inode_map |= inode_high << 32
        inode_table |= table_high << 32
    end = inode_table + inode_blocks
    return (
        first <= min(block_map, inode_map, inode_table) and max(block_map, inode_map) < blocks
        and end <= blocks and block_map != inode_map
        and not inode_table <= block_map < end and not inode_table <= inode_map < end
    )


def _ext4_filesystems(data: bytes, file_size: int, *, cancel: Event | None) -> Iterator[tuple[int, dict[str, Any]]]:
    visible = len(data)
    checksum_work = 2 * visible
    view = None
    # Filter dynamic-revision primary headers in C before unpacking geometry on each two-byte magic hit.
    for marker in _EXT4_PRIMARY_MARKER.finditer(data, _EXT4_SUPER_OFFSET + _EXT4_MAGIC_OFFSET):
        _check_cancelled(cancel)
        sb = marker.start() - _EXT4_MAGIC_OFFSET
        if sb + _EXT4_MIN_PROBE_BYTES > visible:
            break
        base = sb - _EXT4_SUPER_OFFSET
        (
            inodes, blocks, reserved, free_blocks, free_inodes, first_data, block_log, cluster_log,
            blocks_per_group, clusters_per_group, inodes_per_group,
        ) = _EXT4_GEOMETRY.unpack_from(data, sb)
        first_ino, inode_size, compat, incompat, ro_compat = _EXT4_FEATURES.unpack_from(data, sb + 0x54)
        if (
            incompat & _EXT4_JOURNAL_DEVICE
            or not (compat & _EXT4_COMPAT_MARKERS or incompat & _EXT4_INCOMPAT_MARKERS or ro_compat & _EXT4_RO_MARKERS)
            or block_log > 6 or not block_log <= cluster_log <= 19
            or (cluster_log != block_log and not ro_compat & _EXT4_BIGALLOC)
            or first_data > int(block_log == 0) or (cluster_log == 0 and first_data != 1)
            or not 11 <= first_ino <= inodes or free_inodes > inodes
        ):
            continue
        block_size = 1024 << block_log
        if (
            not 128 <= inode_size <= block_size or inode_size & (inode_size - 1)
            or not 0 < inodes_per_group <= block_size * 8 or inodes_per_group & 7
            or inodes_per_group % (block_size // inode_size)
            or not 0 < clusters_per_group <= block_size * 8 or clusters_per_group & 7
            or blocks_per_group != clusters_per_group << (cluster_log - block_log)
        ):
            continue
        desc_size = 32
        if incompat & _EXT4_64BIT:
            (desc_size,) = _LE_U16.unpack_from(data, sb + 0xFE)
            if not 64 <= desc_size <= block_size or desc_size & (desc_size - 1):
                continue
            blocks_high, reserved_high, free_high = _EXT4_BLOCK_FIELDS.unpack_from(data, sb + 0x150)
            blocks |= blocks_high << 32
            reserved |= reserved_high << 32
            free_blocks |= free_high << 32
        size = blocks * block_size
        if (
            size > file_size - base or blocks <= first_data or max(reserved, free_blocks) > blocks
            or _LE_U16.unpack_from(data, sb + 0xCE)[0] > block_size // 4
        ):
            continue
        groups = (blocks - first_data + blocks_per_group - 1) // blocks_per_group
        inode_blocks = inodes_per_group * inode_size // block_size
        if groups * inodes_per_group != inodes or inode_blocks > blocks_per_group:
            continue
        gdt_blocks = (groups * desc_size + block_size - 1) // block_size
        if incompat & _EXT4_META_BG:
            (first_meta_bg,) = _LE_U32.unpack_from(data, sb + 0x104)
            if first_meta_bg > gdt_blocks:
                continue
            gdt_blocks = max(1, first_meta_bg)
        gdt_block = 1 + _EXT4_SUPER_OFFSET // block_size
        gdt_end = gdt_block + gdt_blocks
        group_limit = blocks if incompat & _EXT4_FLEX_BG else min(blocks, first_data + blocks_per_group)
        if gdt_end + 2 + inode_blocks > group_limit:
            continue
        slot = base + gdt_block * block_size
        group0_checked = slot + desc_size <= visible
        geometry_end = slot + (32 if desc_size >= 64 else 0) + _EXT4_BLOCK_FIELDS.size
        if geometry_end <= visible and not _has_ext4_group0(data, slot, desc_size, gdt_end, group_limit, inode_blocks):
            continue
        checksum_verified = None
        if ro_compat & _EXT4_METADATA_CSUM:
            if sb + 0x175 < visible and data[sb + 0x175] != 1:
                continue
            checksum_verified = sb + _EXT4_SUPER_SIZE <= visible
            if checksum_verified:
                if _EXT4_CSUM_OFFSET > checksum_work:
                    continue
                checksum_work -= _EXT4_CSUM_OFFSET
                if view is None:
                    view = memoryview(data)
                checksum = sb + _EXT4_CSUM_OFFSET
                if _crc32c(view[sb:checksum]) != _LE_U32.unpack_from(data, checksum)[0]:
                    continue
        if group0_checked and ro_compat & (_EXT4_METADATA_CSUM | _EXT4_GDT_CSUM):
            if desc_size + 20 > checksum_work:
                continue
            checksum_work -= desc_size + 20
            if view is None:
                view = memoryview(data)
            checksum = slot + _EXT4_GROUP_CSUM_OFFSET
            uuid_offset = sb + 0x68
            if ro_compat & _EXT4_METADATA_CSUM:
                seed = (
                    _LE_U32.unpack_from(data, sb + 0x270)[0]
                    if incompat & _EXT4_CSUM_SEED else _crc32c(view[uuid_offset : uuid_offset + 16])
                )
                crc = _crc32c(view[slot:checksum], _crc32c(_ZERO_CRC_WORD, seed))
                crc = _crc32c(view[checksum + 2 : slot + desc_size], _crc32c(b"\0\0", crc))
            else:
                # GDT_CSUM uses reflected CRC16 and skips, rather than zeroes, the checksum field.
                seed = _ext4_crc16(view[uuid_offset : uuid_offset + 16], 0xFFFF)
                crc = _ext4_crc16(view[slot:checksum], _ext4_crc16(_ZERO_CRC_WORD, seed))
                if desc_size >= 64:
                    crc = _ext4_crc16(view[checksum + 2 : slot + desc_size], crc)
            if (crc & 0xFFFF) != _LE_U16.unpack_from(data, checksum)[0]:
                continue
        yield base, {
            "size_bytes": size, "block_size": block_size, "cluster_size": 1024 << cluster_log,
            "inode_count": inodes, "block_group_count": groups,
            "superblock_checksum_verified": checksum_verified, "group0_descriptor_checked": group0_checked,
        }


def _erofs_inode(
    data: bytes, pos: int, lower: int, upper: int, base: int, block_size: int, mode_type: int,
) -> tuple[bool, int | None] | None:
    if not lower <= pos <= upper - 32:
        return None
    if pos + _EROFS_INODE_HEAD.size > len(data):
        return False, None
    flags, xattr_count, mode = _EROFS_INODE_HEAD.unpack_from(data, pos)
    layout = (flags >> 1) & 7
    if flags & ~0x1F or layout > 4 or stat.S_IFMT(mode) != mode_type:
        return None
    # Extended inodes occupy two slots. Xattrs use a 12-byte header and four bytes per additional slot.
    extended = flags & 1
    end = pos + (64 if extended else 32) + (8 + xattr_count * 4 if xattr_count else 0)
    if end > upper:
        return None
    size_field = _LE_U64 if extended else _LE_U32
    if pos + 8 + size_field.size > len(data):
        return False, None
    (size,) = size_field.unpack_from(data, pos + 8)
    if size >= 1 << 63:
        return None
    if layout == 2 and size:
        tail = (size - 1) % block_size + 1
        if (end - base) % block_size + tail > block_size or end + tail > upper:
            return None
        end += tail
    return end <= len(data), size


def _erofs_filesystems(data: bytes, file_size: int, *, cancel: Event | None) -> Iterator[tuple[int, dict[str, Any]]]:
    visible = len(data)
    # A checksummed block can be 64 KiB; overlapping candidates share one byte budget.
    checksum_work = visible
    view = None
    for marker in _EROFS_HEADER_MARKER.finditer(data, _EROFS_SUPER_OFFSET):
        _check_cancelled(cancel)
        sb = marker.start()
        sb_end = sb + _EROFS_SUPER.size
        if sb_end > visible:
            break
        (
            crc, compat, block_bits, slots, short_root, inodes, nsec, blocks, meta, xattr,
            incompat, devices, device_slot, dir_bits, wide_root,
        ) = _EROFS_SUPER.unpack_from(data, sb)
        if dir_bits or incompat & ~_EROFS_KNOWN_INCOMPAT or nsec >= 1_000_000_000:
            continue
        block_size = 1 << block_bits
        base = sb - _EROFS_SUPER_OFFSET
        sb_end += 16 * slots
        if incompat & _EROFS_48BIT and wide_root:
            root = wide_root
            blocks |= short_root << 32
        else:
            root = short_root
        size = blocks << block_bits
        extent = base + size if size else file_size
        meta_pos = base + (meta << block_bits)
        if not sb_end <= extent <= file_size or meta_pos >= extent or base + (xattr << block_bits) >= extent:
            continue
        devices = devices if incompat & _EROFS_DEVICE_TABLE else 0
        if devices:
            table = base + device_slot * _EROFS_DEVICE_SLOT_SIZE
            table_end = table + devices * _EROFS_DEVICE_SLOT_SIZE
            if not sb_end <= table < table_end <= extent:
                continue
        else:
            table = table_end = sb_end
        root_in_box = bool(root & _EROFS_METABOX_NID)
        if incompat & _EROFS_METABOX:
            if not slots:
                continue
            if sb + 136 <= visible:
                (box_nid,) = _LE_U64.unpack_from(data, sb + 128)
                if box_nid & _EROFS_METABOX_NID:
                    continue
                pos = meta_pos + box_nid * 32
                lower, upper = (sb_end, table) if pos < table else (table_end, extent)
                box = _erofs_inode(data, pos, lower, upper, base, block_size, stat.S_IFREG)
                if box is None:
                    continue
                _, box_size = box
                if root_in_box and box_size is not None:
                    root_end = ((root ^ _EROFS_METABOX_NID) + 1) * 32
                    if root_end > box_size:
                        continue
        elif root_in_box:
            continue
        root_checked = False
        if not root_in_box:
            pos = meta_pos + root * 32
            lower, upper = (sb_end, table) if pos < table else (table_end, extent)
            inode = _erofs_inode(data, pos, lower, upper, base, block_size, stat.S_IFDIR)
            if inode is None:
                continue
            root_checked, _ = inode
        checksum_verified = None
        if compat & _EROFS_SB_CSUM:
            end = base + block_size if block_size > _EROFS_SUPER_OFFSET else sb + block_size
            if end > extent:
                continue
            checksum_verified = end <= visible
            if checksum_verified:
                span = end - (sb + 8)
                if span > checksum_work:
                    continue
                checksum_work -= span
                if view is None:
                    view = memoryview(data)
                if _crc32c(view[sb + 8 : end], _EROFS_CRC_SEED) != crc:
                    continue
        yield base, {
            "size_bytes": size or None, "block_size": block_size, "inode_count": inodes or None,
            "uuid": str(UUID(bytes=data[sb + 48 : sb + 64])),
            "label": data[sb + 64 : sb + 80].split(b"\x00", 1)[0].decode("utf-8", errors="replace"),
            "external_device_count": devices, "superblock_checksum_verified": checksum_verified,
            "root_inode_checked": root_checked,
        }


def _f2fs_devices(data: bytes, sb: int, segments: int) -> tuple[int, int] | None:
    count = total = primary = 0
    for slot in range(sb + _F2FS_DEVICE_OFFSET, sb + _F2FS_DEVICE_OFFSET + 8 * _F2FS_DEVICE_SIZE, _F2FS_DEVICE_SIZE):
        if not data[slot]:
            break
        (used,) = _LE_U32.unpack_from(data, slot + 64)
        if not count:
            primary = used
        total += used
        count += 1
    if count and total != segments:
        return None
    return count, primary


def _f2fs_checkpoint_crc_matches(view: memoryview, start: int, block_size: int, crc_offset: int) -> bool:
    checksum = start + crc_offset
    crc = zlib.crc32(view[start:checksum], _F2FS_CRC_SEED)
    if crc_offset < block_size - 4:
        crc = zlib.crc32(view[checksum + 4 : start + block_size], crc)
    return crc ^ 0xFFFFFFFF == _LE_U32.unpack_from(view, checksum)[0]


def _f2fs_has_checkpoint(
    view: memoryview, pos: int, end: int, block_size: int, payload: int, checksum_work: list[int],
) -> bool | None:
    for start in (pos, pos + _F2FS_SEGMENT_BLOCKS * block_size):
        if start + block_size > end:
            break
        version, pack, summary, crc_offset = _F2FS_CHECKPOINT_HEADER.unpack_from(view, start)
        if not (
            3 <= pack <= _F2FS_SEGMENT_BLOCKS and payload < summary < pack - 1
            and _F2FS_CP_MIN_CRC_OFFSET <= crc_offset <= block_size - 4
        ):
            continue
        footer = start + (pack - 1) * block_size
        if footer + block_size > end:
            continue
        footer_version, _, _, footer_crc = _F2FS_CHECKPOINT_HEADER.unpack_from(view, footer)
        if version != footer_version or not _F2FS_CP_MIN_CRC_OFFSET <= footer_crc <= block_size - 4:
            continue
        # A checkpoint pack is committed only when both blocks have matching versions and valid CRCs.
        span = block_size - 4
        if span > checksum_work[0]:
            return None
        checksum_work[0] -= span
        if not _f2fs_checkpoint_crc_matches(view, start, block_size, crc_offset):
            continue
        if span > checksum_work[0]:
            return None
        checksum_work[0] -= span
        if _f2fs_checkpoint_crc_matches(view, footer, block_size, footer_crc):
            return True
    return False


def _f2fs_filesystems(
    data: bytes, file_size: int, *, cancel: Event | None = None,
) -> Iterator[tuple[int, dict[str, Any]]]:
    visible = len(data)
    # Share work across overlapping candidates, including checkpoint probes for ambiguous copies.
    checksum_work = [2 * visible]
    mirrors: set[int] = set()
    view = None
    for marker in _F2FS_HEADER_MARKER.finditer(data, _F2FS_SUPER_OFFSET):
        _check_cancelled(cancel)
        sb = marker.start()
        if sb + _F2FS_SUPER_SIZE > visible:
            break
        if sb in mirrors:
            continue
        (
            major, minor, sector_bits, sectors_per_block, block_bits, _, segs_per_section, sections_per_zone,
            crc_offset, blocks, sections, segments, ckpt, sit, nat, ssa, main, segment0, cp_at, sit_at, nat_at,
            ssa_at, main_at, root, node, meta,
        ) = _F2FS_SUPER.unpack_from(data, sb)
        if (
            sector_bits + sectors_per_block != block_bits or not 9 <= segments <= 1 << 23
            or not 1 <= sections_per_zone <= sections or not segs_per_section or main != sections * segs_per_section
            or segment0 < 2 or segment0 != cp_at or ckpt != 2 or sit < 2 or sit & 1 or nat < 2 or nat & 1
            or cp_at + ckpt * _F2FS_SEGMENT_BLOCKS != sit_at or sit_at + sit * _F2FS_SEGMENT_BLOCKS != nat_at
            or nat_at + nat * _F2FS_SEGMENT_BLOCKS != ssa_at or ssa_at + ssa * _F2FS_SEGMENT_BLOCKS != main_at
            or ckpt + sit + nat + ssa + main != segments
            or segment0 + segments * _F2FS_SEGMENT_BLOCKS > min(blocks, 1 << 32)
            or (root, node, meta) != (3, 1, 2)
        ):
            continue
        (features,) = _LE_U32.unpack_from(data, sb + 2180)
        if not ssa and not features & _F2FS_READONLY:
            continue
        (extensions,) = _LE_U32.unpack_from(data, sb + 1148)
        (payload,) = _LE_U32.unpack_from(data, sb + 1664)
        if extensions + data[sb + 2757] > 64 or payload >= _F2FS_SEGMENT_BLOCKS - 8:
            continue
        devices = _f2fs_devices(data, sb, segments)
        if devices is None:
            continue
        count, primary_segments = devices
        if features & _F2FS_DEVICE_ALIAS and count < 2:
            continue
        block_size = 1 << block_bits
        volume_size = blocks << block_bits
        size = ((segment0 + primary_segments * _F2FS_SEGMENT_BLOCKS) << block_bits) if count > 1 else volume_size
        primary = sb - _F2FS_SUPER_OFFSET
        backup = primary - block_size
        primary_fits = primary + size <= file_size
        backup_fits = backup >= 0 and backup + size <= file_size
        if not (primary_fits or backup_fits):
            continue
        checksum_verified = None
        if features & _F2FS_SB_CSUM:
            if crc_offset != _F2FS_SUPER_CRC_OFFSET or crc_offset > checksum_work[0]:
                continue
            checksum_work[0] -= crc_offset
            if view is None:
                view = memoryview(data)
            stored = _LE_U32.unpack_from(data, sb + crc_offset)[0]
            if zlib.crc32(view[sb : sb + crc_offset], _F2FS_CRC_SEED) ^ 0xFFFFFFFF != stored:
                continue
            checksum_verified = True
        if backup_fits:
            # Capacity alone cannot distinguish a lone backup from a truncated embedded primary.
            head = data[sb + 4 : sb + 124]
            next_mirror = (
                primary_fits and data.startswith(_F2FS_MAGIC, sb + block_size)
                and data.startswith(head, sb + block_size + 4)
            )
            if not next_mirror and data.startswith(head, sb - block_size + 4):
                primary_fits = False  # The earlier copy's geometry and UUID survive.
            elif not next_mirror:
                cp = cp_at << block_bits
                if cp + 3 * block_size > min(size, visible - backup):
                    continue
                if view is None:
                    view = memoryview(data)
                primary_ok = primary_fits and _f2fs_has_checkpoint(
                    view, primary + cp, min(visible, primary + size), block_size, payload, checksum_work,
                )
                if primary_ok is None:
                    continue
                backup_ok = _f2fs_has_checkpoint(
                    view, backup + cp, min(visible, backup + size), block_size, payload, checksum_work,
                )
                if backup_ok is None or primary_ok == backup_ok:
                    continue
                primary_fits = primary_ok
        base = primary if primary_fits else backup
        if primary_fits:
            mirrors.add(sb + block_size)
        yield base, {
            "size_bytes": size if count <= 1 else None, "volume_size_bytes": volume_size,
            "minimum_primary_size_bytes": size if count > 1 else None, "block_size": block_size,
            "sector_size": 1 << sector_bits, "version": f"{major}.{minor}", "segment_count": segments,
            "uuid": str(UUID(bytes=data[sb + 108 : sb + 124])),
            "label": data[sb + 124 : sb + 1148].decode("utf-16-le", errors="replace").partition("\x00")[0],
            "device_count": max(1, count), "superblock_copy": "primary" if primary_fits else "backup",
            "superblock_checksum_verified": checksum_verified,
        }


def _btrfs_stripe_lanes(profile: int, count: int, sub_stripes: int) -> int:
    if (copies := _BTRFS_MIRROR_COPIES.get(profile)) is not None:
        return int(count == copies)
    if profile == 1 << 3:  # RAID0 can have a single device.
        return count
    if profile == 1 << 6:  # RAID10
        return count // 2 if sub_stripes == 2 and not count % 2 else 0
    if profile == 1 << 7:  # RAID5
        return max(0, count - 1)
    if profile == 1 << 8:  # RAID6
        return max(0, count - 2)
    return 0


def _btrfs_system_chunks(
    data: bytes, pos: int, end: int, sector: int, node: int, chunk_root: int,
    devid: int, device_size: int, device_uuid: bytes,
) -> int:
    logical_ranges = []
    local_ranges = []
    root_mapped = False
    while pos < end:
        stripes_start = pos + _BTRFS_CHUNK.size
        if stripes_start + _BTRFS_STRIPE.size > end:
            return 0
        objectid, key_type, logical, length, stripe_len, flags, chunk_sector, count, sub_stripes = (
            _BTRFS_CHUNK.unpack_from(data, pos)
        )
        logical_end = logical + length
        pos = stripes_start + count * _BTRFS_STRIPE.size
        if (
            objectid != 256 or key_type != 228 or flags & 7 != 2 or not count or pos > end
            or stripe_len != 65536 or chunk_sector != sector
            or not length or (logical | length) & (sector - 1) or logical_end > _U64_MASK
        ):
            return 0
        profile = flags & ~7
        lanes = _btrfs_stripe_lanes(profile, count, sub_stripes)
        if not lanes or length % (lanes * sector):
            return 0
        stripe_size = length // lanes
        dup = profile == 1 << 5
        stripe_devices: set[int] | None = set() if count > 1 and not dup else None
        for stripe in range(stripes_start, pos, _BTRFS_STRIPE.size):
            device, offset = _BTRFS_STRIPE.unpack_from(data, stripe)
            physical_end = offset + stripe_size
            if not device or offset & (sector - 1) or physical_end > _U64_MASK:
                return 0
            if device == devid:
                if physical_end > device_size or not data.startswith(device_uuid, stripe + 16):
                    return 0
                local_ranges.append((offset, physical_end))
            if dup and stripe != stripes_start:
                first_device, first_offset = _BTRFS_STRIPE.unpack_from(data, stripes_start)
                if device != first_device or abs(offset - first_offset) < stripe_size:
                    return 0
                if device != devid and not data.startswith(data[stripes_start + 16 : stripes_start + 32], stripe + 16):
                    return 0
            if stripe_devices is not None:
                if device in stripe_devices:
                    return 0
                stripe_devices.add(device)
        logical_ranges.append((logical, logical_end))
        root_mapped |= logical <= chunk_root and chunk_root + node <= logical_end
    if not root_mapped:
        return 0
    for ranges in (logical_ranges, local_ranges):
        ranges.sort()
        previous = 0
        for start, stop in ranges:
            if start < previous:
                return 0
            previous = stop
    return len(logical_ranges)


def _btrfs_superblock(
    data: bytes, sb: int, physical: int, available: int, checksum_work: list[int] | None = None,
) -> dict[str, Any] | None:
    if not data.startswith(_BTRFS_MAGIC, sb + _BTRFS_MAGIC_OFFSET):
        return None
    if _LE_U64.unpack_from(data, sb + 48)[0] != physical:
        return None
    (
        generation, root, chunk_root, log_root, total, used, devices, sector, node, leaf, stripe, array_size,
        incompat, csum_type, root_level, chunk_level, log_level, devid, device_size, device_used,
    ) = _BTRFS_GEOMETRY.unpack_from(data, sb + 72)
    if (
        not 4096 <= sector <= node <= 65536 or sector & (sector - 1) or node & (node - 1) or leaf != node
        or not stripe or stripe & (stripe - 1) or (root | chunk_root | log_root) & (sector - 1)
        or not root or not chunk_root or root == chunk_root or max(root_level, chunk_level, log_level) >= 8
        or not 6 * node <= used <= total or not devices or not devid
        or not physical + _BTRFS_SUPER_SIZE <= device_size <= min(available, total) or device_used > device_size
        or not _BTRFS_CHUNK.size + _BTRFS_STRIPE.size <= array_size <= 2048
        or csum_type >= len(_BTRFS_CSUMS) or (checksum_work is not None and not checksum_work[0])
    ):
        return None
    fsid = data[sb + 32 : sb + 48]
    metadata_uuid = data[sb + 0x23B : sb + 0x24B] if incompat & _BTRFS_METADATA_UUID else fsid
    if not data.startswith(metadata_uuid, sb + 0x11B):
        return None
    if checksum_work is not None:
        checksum_work[0] -= 1
    view = memoryview(data)
    body = view[sb + 32 : sb + _BTRFS_SUPER_SIZE]
    if csum_type == 0:
        digest = _LE_U32.pack(_crc32c(body) ^ 0xFFFFFFFF)
    elif csum_type == 1:
        digest = _LE_U64.pack(_xxh64(body))
    elif csum_type == 2:
        digest = hashlib.sha256(body).digest()
    else:
        digest = hashlib.blake2b(body, digest_size=32).digest()
    if view[sb : sb + len(digest)] != digest:
        return None
    device_uuid = data[sb + 0x10B : sb + 0x11B]
    array = sb + _BTRFS_SYSTEM_ARRAY
    chunks = _btrfs_system_chunks(
        data, array, array + array_size, sector, node, chunk_root, devid, device_size, device_uuid,
    )
    if not chunks:
        return None
    return {
        "size_bytes": device_size, "volume_size_bytes": total, "volume_used_bytes": used,
        "sector_size": sector, "node_size": node, "device_id": devid, "device_count": devices,
        "uuid": str(UUID(bytes=fsid)), "device_uuid": str(UUID(bytes=device_uuid)), "generation": generation,
        "label": data[sb + 0x12B : sb + 0x22B].split(b"\0", 1)[0].decode("utf-8", errors="replace"),
        "checksum": _BTRFS_CSUMS[csum_type], "superblock_offset": physical, "system_chunk_count": chunks,
    }


def _btrfs_root_superblock(
    fd: int, scan_data: bytes, st: os.stat_result, path: str, *, cancel: Event | None,
) -> dict[str, Any] | None:
    for physical in _BTRFS_SUPER_OFFSETS:
        _check_cancelled(cancel)
        end = physical + _BTRFS_SUPER_SIZE
        if end > st.st_size:
            break
        if end <= len(scan_data):
            data, sb = scan_data, physical
        else:
            data, sb = _pread_exact(fd, _BTRFS_SUPER_SIZE, physical, path), 0
            _assert_unchanged_file(fd, st, path)
            _check_cancelled(cancel)
        if (info := _btrfs_superblock(data, sb, physical, st.st_size)) is not None:
            return info
    return None


def _btrfs_embedded(
    data: bytes, file_size: int, *, cancel: Event | None = None,
) -> Iterator[tuple[int, dict[str, Any]]]:
    visible = len(data)
    if visible <= _BTRFS_SUPER_OFFSETS[0] + _BTRFS_SUPER_SIZE:
        return
    # An eligible match may hash a full superblock; bound overlapping candidates by the scan size.
    checks = [visible // _BTRFS_SUPER_SIZE]
    seen: set[int] = set()
    for marker in _BTRFS_MARKER.finditer(data, _BTRFS_SUPER_OFFSETS[0] + _BTRFS_MAGIC_OFFSET + 1):
        _check_cancelled(cancel)
        sb = marker.start() - _BTRFS_MAGIC_OFFSET
        if sb + _BTRFS_SUPER_SIZE > visible:
            break
        (physical,) = _LE_U64.unpack_from(data, sb + 48)
        base = sb - physical
        if base <= 0 or physical not in _BTRFS_SUPER_OFFSETS or base in seen:
            continue
        if (info := _btrfs_superblock(data, sb, physical, file_size - base, checks)) is not None:
            seen.add(base)
            yield base, info


class _XfsGeometry(NamedTuple):
    size: int
    block: int
    sector: int
    inode: int
    data_blocks: int
    ag_blocks: int
    ag_count: int
    ag_log: int
    log_start: int
    log_blocks: int
    realtime_blocks: int
    realtime_start: int
    uuid: bytes
    metadata_uuid: bytes


def _xfs_geometry(data: bytes, sb: int, file_size: int) -> _XfsGeometry | None:
    if sb + _XFS_GEOMETRY.size > len(data) or not data.startswith(_XFS_MAGIC, sb):
        return None
    (
        block, blocks, rt_blocks, rt_extents, log_start, rt_extent, ag_blocks, ag_count, log_blocks,
        version, sector, inode, inodes_per_block, block_log, sector_log, inode_log, inopb_log, ag_log, progress, imax,
    ) = _XFS_GEOMETRY.unpack_from(data, sb)
    ag_size = ag_blocks * block
    if (
        version & 15 != 5 or not 10 <= block_log <= 16 or block != 1 << block_log
        or not 9 <= sector_log <= min(block_log, 15) or sector != 1 << sector_log or sb + sector > len(data)
        or not 8 <= inode_log <= min(block_log, 11) or inode != 1 << inode_log
        or inopb_log != block_log - inode_log or inodes_per_block != block // inode
        or not 16 << 20 <= ag_size <= 1 << 40 or ag_log != (ag_blocks - 1).bit_length()
        or not ag_count or not (ag_count - 1) * ag_blocks + _XFS_MIN_AG_BLOCKS <= blocks <= ag_count * ag_blocks
        or progress > 1 or imax > 100 or data[sb + 179] or data[sb + 192] + block_log > 16
        or not 0 < log_blocks * block <= 2 << 30
    ):
        return None
    header_blocks = (4 * sector + block - 1) // block
    if log_start:
        agno, agbno = divmod(log_start, 1 << ag_log)
        if not (
            agno < ag_count and header_blocks <= agbno
            and agbno + log_blocks <= min(ag_blocks, blocks - agno * ag_blocks)
        ):
            return None
    (incompat,) = _XFS_U32.unpack_from(data, sb + 216)
    if incompat & _XFS_ZONED:
        if rt_extent != 1:
            return None
    elif not 4096 <= rt_extent * block <= 1 << 30 or incompat & _XFS_ZONE_GAPS:
        return None
    if rt_extents != rt_blocks // rt_extent or (rt_blocks and not rt_extents):
        return None
    rt_start, rt_span = 0, rt_blocks
    if incompat & _XFS_ZONED:
        groups, group_blocks, group_log, rt_start = _XFS_RTGROUPS.unpack_from(data, sb + 272)
        if rt_start and (rt_start < blocks or not rt_blocks):
            return None
        if incompat & _XFS_ZONE_GAPS:
            if not 1 <= group_log <= 32 or not 0 < group_blocks <= 1 << group_log:
                return None
            if not groups or rt_blocks != groups * group_blocks:
                return None
            rt_span = ((groups - 1) << group_log) + group_blocks
    size = ((rt_start + rt_span) if rt_start else blocks) * block
    if size > file_size:
        return None
    uuid = data[sb + 32 : sb + 48]
    metadata_uuid = data[sb + 248 : sb + 264] if incompat & _XFS_META_UUID else uuid
    return _XfsGeometry(
        size, block, sector, inode, blocks, ag_blocks, ag_count, ag_log, log_start, log_blocks,
        rt_blocks, rt_start, uuid, metadata_uuid,
    )


def _xfs_sector_crc(view: memoryview, pos: int, sector: int, crc_offset: int) -> bool:
    word = pos + crc_offset
    crc = _crc32c(_ZERO_CRC_WORD, _crc32c(view[pos:word]))
    crc = _crc32c(view[word + 4 : pos + sector], crc)
    return crc ^ 0xFFFFFFFF == _LE_U32.unpack_from(view, word)[0]


def _xfs_verify_copy(
    data: bytes, sb: int, geometry: _XfsGeometry, group: int, checksum_work: list[int] | None = None,
) -> dict[str, Any] | None:
    visible = len(data)
    sector, block = geometry.sector, geometry.block
    sectors = min(4, (visible - sb) // sector)
    if group and sectors < 2:
        return None  # The AGF's checksummed sequence number locates a secondary superblock.
    if checksum_work is not None:
        if sectors * sector > checksum_work[0]:
            return None
        checksum_work[0] -= sectors * sector
    view = memoryview(data)
    if not _xfs_sector_crc(view, sb, sector, _XFS_SB_CRC):
        return None
    (root,) = _XFS_U64.unpack_from(data, sb + 56)
    first_root = (4 * sector + block - 1) // block
    if not group and (data[sb + 126] or root in (0, _U64_MASK)):
        return None
    if root not in (0, _U64_MASK):
        logical = root // (block // geometry.inode)
        root_ag, root_block = divmod(logical, 1 << geometry.ag_log)
        if not (
            root_ag < geometry.ag_count and first_root <= root_block
            < min(geometry.ag_blocks, geometry.data_blocks - root_ag * geometry.ag_blocks)
        ):
            return None
    ag_blocks = min(geometry.ag_blocks, geometry.data_blocks - group * geometry.ag_blocks)
    group_bytes = _XFS_U32.pack(group)
    length_bytes = _XFS_U32.pack(ag_blocks)
    for index, (magic, uuid_offset, crc_offset) in enumerate(_XFS_AG_HEADERS, 1):
        pos = sb + index * sector
        if pos >= visible:
            break
        expected = magic + group_bytes
        if index != 3:
            expected += length_bytes
        if not data.startswith(expected[:visible - pos], pos):
            return None
        uuid_pos = pos + uuid_offset
        if uuid_pos < visible and not data.startswith(geometry.metadata_uuid[:visible - uuid_pos], uuid_pos):
            return None
        if index >= sectors:
            break
        if not _xfs_sector_crc(view, pos, sector, crc_offset):
            return None
        if index == 1:
            bno, cnt, _, bno_level, cnt_level, _, first, last, free_list, free, longest, trees = _XFS_AGF.unpack_from(
                data, pos + 16
            )
            slots = (sector - _XFS_AGFL_HEADER_SIZE) // _XFS_U32.size
            agfl_slots = slots
            if free_list and (last - first) % slots + 1 != free_list:
                # Pre-Linux-4.5 64-bit kernels padded struct xfs_agfl to 40 bytes (118 slots on 512 B sectors).
                if (
                    sector == 512 and first > last and max(first, last) < slots - 1
                    and (last - first) % (slots - 1) + 1 == free_list
                ):
                    agfl_slots = slots - 1
                else:
                    return None
            if (
                not (first_root <= bno < ag_blocks and first_root <= cnt < ag_blocks) or bno == cnt
                or not 1 <= min(bno_level, cnt_level) <= max(bno_level, cnt_level) <= 32
                or max(first, last) >= agfl_slots or free_list > agfl_slots or not longest <= free <= ag_blocks
                or trees > ag_blocks
            ):
                return None
        elif index == 2:
            total, inode_tree, level, free = _XFS_AGI.unpack_from(data, pos + 16)
            if (
                not first_root <= inode_tree < ag_blocks or not 1 <= level <= 32
                or inode_tree in (bno, cnt)
                or not free <= total <= ag_blocks * (block // geometry.inode)
            ):
                return None
        elif free_list:
            # Only the active ring entries are current; inactive slots can retain old block numbers.
            occupied = {bno, cnt, inode_tree}
            entries = pos + _XFS_AGFL_HEADER_SIZE
            for step in range(free_list):
                slot = (first + step) % agfl_slots
                (agbno,) = _XFS_U32.unpack_from(data, entries + slot * _XFS_U32.size)
                if not first_root <= agbno < ag_blocks or agbno in occupied:
                    return None
                occupied.add(agbno)
    return {
        "size_bytes": geometry.size, "data_size_bytes": geometry.data_blocks * block,
        "block_size": block, "sector_size": sector, "inode_size": geometry.inode,
        "uuid": str(UUID(bytes=geometry.uuid)), "allocation_group_count": geometry.ag_count, "superblock_group": group,
        "allocation_group_headers_verified": sectors - 1, "external_log": not geometry.log_start,
        "log_size_bytes": geometry.log_blocks * block, "realtime_size_bytes": geometry.realtime_blocks * block,
        "external_realtime": bool(geometry.realtime_blocks and not geometry.realtime_start),
        "root_inode": root if root not in (0, _U64_MASK) else None,
        "label": data[sb + 108 : sb + 120].split(b"\0", 1)[0].decode("utf-8", errors="replace"),
    }


def _xfs_root_superblock(
    fd: int, scan_data: bytes, st: os.stat_result, path: str, *, cancel: Event | None,
) -> dict[str, Any] | None:
    file_size = st.st_size
    geometry = _xfs_geometry(scan_data, 0, file_size)
    if geometry is None or scan_data[126]:
        return None
    if (info := _xfs_verify_copy(scan_data, 0, geometry, 0)) is not None:
        return info
    # XFS has no fixed backup offset. Only probe where recognizable primary geometry puts a copy.
    last = geometry.ag_count - 1
    for group in sorted({1, last // 2, last} - {0}):
        _check_cancelled(cancel)
        if group > last:
            continue
        off = group * geometry.ag_blocks * geometry.block
        span = 4 * geometry.sector
        if off + span <= len(scan_data):
            copy, sb = scan_data, off
        else:
            copy, sb = _pread_exact(fd, span, off, path), 0
            _assert_unchanged_file(fd, st, path)
            _check_cancelled(cancel)
        if _xfs_geometry(copy, sb, file_size) == geometry:
            if (info := _xfs_verify_copy(copy, sb, geometry, group)) is not None:
                return info
    return None


def _xfs_filesystems(
    data: bytes, file_size: int, *, skip_root: bool, cancel: Event | None = None,
) -> Iterator[tuple[int, dict[str, Any]]]:
    visible = len(data)
    checks = [2 * visible]
    seen: set[int] = set()
    for marker in _XFS_MARKER.finditer(data, 1):
        _check_cancelled(cancel)
        sb = marker.start()
        geometry = _xfs_geometry(data, sb, file_size)
        if geometry is None:
            continue
        ag_stride = geometry.ag_blocks * geometry.block
        agf = sb + geometry.sector
        if agf + 12 <= visible:
            (group,) = _XFS_U32.unpack_from(data, agf + 8)
        elif sb < ag_stride:
            group = 0
        else:
            continue
        base = sb - group * ag_stride
        if (
            group >= geometry.ag_count or base < 0 or (base == 0 and skip_root)
            or base + geometry.size > file_size or base in seen
        ):
            continue
        if (info := _xfs_verify_copy(data, sb, geometry, group, checks)) is not None:
            seen.add(base)
            yield base, info


class _IsoVolume(NamedTuple):
    size: int
    block: int
    volumes: int
    sequence: int
    extent: int
    attributes: int
    root_size: int
    paths: tuple[int, int, int, int]
    metadata_start: int


def _iso_both_u16(data: bytes, pos: int) -> int:
    (value,) = _LE_U16.unpack_from(data, pos)
    return value if value == _ISO_BE_U16.unpack_from(data, pos + 2)[0] else -1


def _iso_both_u32(data: bytes, pos: int) -> int:
    (value,) = _LE_U32.unpack_from(data, pos)
    return value if value == _ISO_BE_U32.unpack_from(data, pos + 4)[0] else -1


def _iso_directory_record(data: bytes, pos: int, name: int, sequence: int) -> tuple[int, int, int] | None:
    attributes = data[pos + 1]
    flags = data[pos + 25]
    if (
        data[pos + 32] != 1 or data[pos + 33] != name or flags & 0xEE != 2
        or (flags & 0x10 and not attributes) or data[pos + 26] or data[pos + 27]
        or _iso_both_u16(data, pos + 28) != sequence
    ):
        return None
    extent, length = _iso_both_u32(data, pos + 2), _iso_both_u32(data, pos + 10)
    return (extent, attributes, length) if extent > 0 and length >= 68 else None


def _iso_volume(data: bytes, pos: int, file_size: int) -> _IsoVolume | None:
    if data[pos + 881] != data[pos + 6] or data[pos + 156] != 34:
        return None
    block = _iso_both_u16(data, pos + 128)
    volumes, sequence = _iso_both_u16(data, pos + 120), _iso_both_u16(data, pos + 124)
    if block not in (512, 1024, 2048) or not 1 <= sequence <= volumes:
        return None
    size = _iso_both_u32(data, pos + 80) * block
    if not _ISO_SYSTEM_BYTES + 2 * _ISO_SECTOR <= size <= file_size or size % _ISO_SECTOR:
        return None
    paths_size = _iso_both_u32(data, pos + 132)
    if paths_size < 10:
        return None
    root = _iso_directory_record(data, pos + 156, 0, sequence)
    if root is None:
        return None
    extent, attributes, length = root
    root_pos = extent * block
    if root_pos % _ISO_SECTOR:
        return None
    paths = (
        _LE_U32.unpack_from(data, pos + 140)[0] * block, _LE_U32.unpack_from(data, pos + 144)[0] * block,
        _ISO_BE_U32.unpack_from(data, pos + 148)[0] * block, _ISO_BE_U32.unpack_from(data, pos + 152)[0] * block,
    )
    if not paths[0] or not paths[2]:
        return None
    ranges = [(root_pos, root_pos + attributes * block + length)]
    ranges.extend((start, start + paths_size) for start in paths if start)
    ranges.sort()
    previous = _ISO_SYSTEM_BYTES + 2 * _ISO_SECTOR
    for start, end in ranges:
        if start < previous or end > size:
            return None
        previous = end
    return _IsoVolume(size, block, volumes, sequence, extent, attributes, length, paths, ranges[0][0])


def _iso_descriptor_header(data: bytes, pos: int, visible: int) -> bool:
    kind = data[pos]
    if kind not in _ISO_DESCRIPTOR_TYPES:
        return False
    if visible > pos + 1 and not data.startswith(_ISO_STANDARD[:visible - pos - 1], pos + 1):
        return False
    return visible <= pos + 6 or data[pos + 6] == 1 or (kind == 2 and data[pos + 6] == 2)


def _iso_descriptors(
    data: bytes, base: int, primary: int, volume: _IsoVolume, work: list[int],
) -> tuple[bool, int | None, bool] | None:
    visible = len(data)
    primary_bytes = None
    earliest_metadata = base + volume.metadata_start
    catalog = None
    joliet = False
    for i in range(_ISO_DESCRIPTOR_LIMIT):
        pos = base + _ISO_SYSTEM_BYTES + i * _ISO_SECTOR
        end = pos + _ISO_SECTOR
        if end > earliest_metadata:
            return None
        if pos >= visible:
            return False, catalog, joliet
        if not work[0]:
            return None
        work[0] -= 1
        if not _iso_descriptor_header(data, pos, visible):
            return None
        kind = data[pos]
        if kind == 255:
            if _NONZERO_BYTE.search(data, pos + 7, min(end, visible)):
                return None
            return end <= visible, catalog, joliet
        if kind == 1 and pos != primary:
            # All occurrences are copies of the same primary, including the visible part of a clipped copy.
            if primary_bytes is None:
                primary_bytes = data[primary : primary + _ISO_SECTOR]
            if not data.startswith(primary_bytes[:visible - pos], pos):
                return None
        if end > visible:
            return (False, catalog, joliet) if end + _ISO_SECTOR <= earliest_metadata else None
        if kind == 2:
            other = _iso_volume(data, pos, volume.size)
            if other is None or other[:4] != volume[:4] or end >= base + other.metadata_start:
                return None
            if _iso_path_roots(data, base, other) is None or _iso_root_directory(data, base, other) is None:
                return None
            earliest_metadata = min(earliest_metadata, base + other.metadata_start)
            joliet |= data[pos + 6] == 1 and data.startswith(_ISO_JOLIET_ESCAPES, pos + 88)
        elif kind == 3:
            start, length = _iso_both_u32(data, pos + 72) * volume.block, _iso_both_u32(data, pos + 80) * volume.block
            if data[pos + 7] or not _ISO_SYSTEM_BYTES <= start < start + length <= volume.size or start % _ISO_SECTOR:
                return None
        elif kind == 0 and catalog is None and data.startswith(_ISO_EL_TORITO_ID, pos + 7):
            (catalog,) = _LE_U32.unpack_from(data, pos + 71)
    return None


def _iso_root_directory(data: bytes, base: int, volume: _IsoVolume) -> bool | None:
    pos = base + (volume.extent + volume.attributes) * volume.block
    end = pos + volume.root_size
    visible = len(data)
    for name in (0, 1):
        if pos >= visible:
            return False
        length = data[pos]
        if length < 34 or length & 1 or (pos - base) % _ISO_SECTOR + length > _ISO_SECTOR or pos + length > end:
            return None
        if pos + 34 > visible:
            return False
        if _iso_directory_record(data, pos, name, volume.sequence) != (
            volume.extent, volume.attributes, volume.root_size,
        ):
            return None
        pos += length
    return pos <= visible


def _iso_path_roots(data: bytes, base: int, volume: _IsoVolume) -> int | None:
    checked = 0
    visible = len(data)
    for index, path in enumerate(volume.paths):
        pos = base + path
        if not path or pos >= visible:
            continue
        record = _ISO_PATH_ROOT[index >= 2].pack(1, volume.attributes, volume.extent, 1, 0, 0)
        if not data.startswith(record[:visible - pos], pos):
            return None
        checked += pos + len(record) <= visible
    return checked


def _iso_boot_catalog(data: bytes, base: int, size: int, sector: int) -> dict[str, Any]:
    relative = sector * _ISO_SECTOR
    pos = base + relative
    info: dict[str, Any] = {"catalog_offset": pos, "status": "invalid"}
    if not _ISO_SYSTEM_BYTES <= relative <= size - _ISO_SECTOR:
        return info
    visible = len(data)
    if pos < visible and data[pos] != 1:
        return info
    if pos + 2 < visible and not data.startswith(b"\0\0"[:visible - pos - 2], pos + 2):
        return info
    if pos + 30 < visible and not data.startswith(b"\x55\xaa"[:visible - pos - 30], pos + 30):
        return info
    if pos + 32 <= visible and sum(_ISO_CATALOG_CHECKSUM.unpack_from(data, pos)) & 0xFFFF:
        return info
    # Only the validation and initial entries are inspected; later platform sections are opaque.
    if (
        (pos + 32 < visible and data[pos + 32] not in (0, 0x88))
        or (pos + 33 < visible and data[pos + 33] > 4)
        or (pos + 37 < visible and data[pos + 37])
    ):
        return info
    if pos + 44 <= visible and data[pos + 32]:
        (count,) = _LE_U16.unpack_from(data, pos + 38)
        (image,) = _LE_U32.unpack_from(data, pos + 40)
        start = image * _ISO_SECTOR
        if start < _ISO_SYSTEM_BYTES or start + max(1, count) * 512 > size:
            return info
    if pos + 64 > visible:
        info["status"] = "clipped"
        return info
    info["status"] = "verified"
    info["default_entry_bootable"] = bool(data[pos + 32])
    return info


def _iso_images(data: bytes, file_size: int, *, cancel: Event | None = None) -> Iterator[tuple[int, dict[str, Any]]]:
    visible = len(data)
    search = _ISO_SYSTEM_BYTES
    work = [max(2 * _ISO_DESCRIPTOR_LIMIT, 4 * (visible // _ISO_SECTOR))]
    seen: set[int] = set()
    while (primary := data.find(_ISO_PRIMARY, search)) >= 0:
        _check_cancelled(cancel)
        search = primary + len(_ISO_PRIMARY)
        if primary + _ISO_SECTOR > visible or not work[0]:
            break
        volume = _iso_volume(data, primary, file_size)
        if volume is None:
            continue
        start = primary
        while start >= _ISO_SYSTEM_BYTES + _ISO_SECTOR and primary - start < (_ISO_DESCRIPTOR_LIMIT - 1) * _ISO_SECTOR:
            prev = start - _ISO_SECTOR
            if data[prev] == 255 or not _iso_descriptor_header(data, prev, visible):
                break
            if not work[0]:
                return
            work[0] -= 1
            start = prev
        # The opaque system area may itself contain bytes resembling descriptors. Try a later
        # origin only if the earlier one's volume or recorded metadata does not fit.
        skipped_primary = False
        for first in range(start, primary + 1, _ISO_SECTOR):
            if first != start and data.startswith(_ISO_PRIMARY, first - _ISO_SECTOR):
                skipped_primary = True
            base = first - _ISO_SYSTEM_BYTES
            if base in seen:
                break
            if base + volume.size > file_size:
                break
            if not work[0]:
                return
            work[0] -= 1
            paths = _iso_path_roots(data, base, volume)
            root = _iso_root_directory(data, base, volume) if paths is not None else None
            # A shifted origin that skips a primary needs independent evidence. Otherwise a
            # conflicting repeated descriptor can masquerade as a second image in a clipped scan.
            if root is None or (skipped_primary and not (root or paths)):
                continue
            descriptors = _iso_descriptors(data, base, primary, volume, work)
            if descriptors is None:
                continue
            complete, catalog, joliet = descriptors
            info: dict[str, Any] = {
                "size_bytes": volume.size, "logical_block_size": volume.block,
                "volume_set_size": volume.volumes, "volume_sequence_number": volume.sequence,
                "volume_id": data[primary + 40 : primary + 72].rstrip(b" \0").decode("ascii", errors="replace"),
                "descriptor_set_complete": complete, "root_directory_checked": root,
                "path_table_roots_checked": paths, "joliet": joliet,
            }
            if catalog is not None:
                info["eltorito"] = _iso_boot_catalog(data, base, volume.size, catalog)
            seen.add(base)
            yield base, info
            break


def _udf_tag(
    raw: bytes | memoryview, block: int, logical: int,
) -> tuple[int, int] | Literal[False] | None:
    if len(raw) < _UDF_TAG.size:
        return False
    kind, version, checksum, reserved, _, crc, length, lba = _UDF_TAG.unpack_from(raw)
    end = _UDF_TAG.size + length
    if (
        not kind or version not in (2, 3) or reserved or lba != logical or end > block
        or (sum(raw[:_UDF_TAG.size]) - checksum) & 255 != checksum
    ):
        return None
    if end > len(raw):
        return False
    if crc_hqx(memoryview(raw)[_UDF_TAG.size:end], 0) != crc:
        return None
    return kind, end


def _udf_extent(raw: bytes | memoryview, offset: int, block: int, bound: int) -> tuple[int, int] | None:
    length, lba = _UDF_EXTENT.unpack_from(raw, offset)
    count = length // block
    return (lba, count) if lba and count and length % block == 0 and lba + count <= bound else None


def _udf_dstring(raw: bytes | memoryview) -> str | None:
    length = raw[-1]
    if not length:
        return ""
    if not 1 <= length < len(raw):
        return None
    if raw[0] == 8:
        return str(raw[1:length], "latin-1")
    if raw[0] == 16 and length & 1:
        return str(raw[1:length], "utf-16-be", errors="replace")
    return None


def _udf_partition_maps(
    lvd: bytes | memoryview, protected: int, volume: int, parts: dict[int, tuple[int, int, int, int]],
) -> list[tuple[str, int]] | None:
    length, count = _UDF_EXTENT.unpack_from(lvd, 264)
    pos = 440
    end = pos + length
    if end > protected or not 1 <= count <= min(32, length // 6):
        return None
    maps = []
    for _ in range(count):
        if pos + 2 > end:
            return None
        kind, stride = lvd[pos], lvd[pos + 1]
        if kind == 1 and stride == 6 and pos + stride <= end:
            category, entry = "physical", pos + 2
        elif kind == 2 and stride == 64 and pos + stride <= end:
            category = _UDF_MAP_TYPES.get(bytes(lvd[pos + 5:pos + 28]))
            entry = pos + 36
            if category is None:
                return None
        else:
            return None
        sequence, partition = _UDF_U16_PAIR.unpack_from(lvd, entry)
        if sequence != volume or partition not in parts:
            return None
        maps.append((category, partition))
        pos += stride
    return maps if pos == end else None


def _udf_directory_entry_valid(raw: bytes | memoryview, kind: int, protected: int) -> bool:
    header = 176 if kind == 261 else 216 if kind == 266 else 0
    if not header or protected < header or raw[27] != 4:
        return False
    attributes, allocation = _UDF_EXTENT.unpack_from(raw, header - 8)
    # A nonempty extended attribute area starts with a 24-byte header descriptor.
    if (attributes and (attributes < 24 or attributes & 3)) or header + attributes + allocation > protected:
        return False
    encoding = raw[34] & 7
    if encoding == 3:  # Inline data occupies the allocation field.
        return allocation == _LE_U64.unpack_from(raw, 56)[0]
    return encoding < 3 and allocation % (8, 16, 20)[encoding] == 0


def _udf_fileset(
    read: Callable[[int, int], bytes | memoryview], base: int, block: int, lvd: bytes | memoryview,
    maps: list[tuple[str, int]], parts: dict[int, tuple[int, int, int, int]],
) -> dict[str, Any]:
    def locate(raw: bytes | memoryview, offset: int, *, whole_blocks: bool = True) -> tuple[int | None, int] | None:
        length, logical, reference = _UDF_ADDRESS.unpack_from(raw, offset)
        # The high bits encode the extent type; these control records must be recorded and allocated.
        # A single-block root ICB may carry the File Entry descriptor length (176..block), whereas
        # multi-block or file-set extents must be whole logical blocks.
        valid_length = (
            block <= length < 1 << 30 and length % block == 0
            if whole_blocks
            else (176 <= length <= block) or (block < length < 1 << 30 and length % block == 0)
        )
        if not valid_length or reference >= len(maps):
            return None
        category, number = maps[reference]
        _, start, count, _ = parts[number]
        blocks_used = (length + block - 1) // block
        if category == "physical" and logical + blocks_used > count:
            return None
        return (base + (start + logical) * block if category == "physical" else None), logical

    address = locate(lvd, 248)
    if address is None:
        return {"fileset_status": "invalid"}
    at, logical = address
    if at is None:
        return {"fileset_status": "untranslated"}
    fsd = read(at, block)
    tag = _udf_tag(fsd, block, logical)
    if tag is False:
        return {"fileset_status": "not_visible", "fileset_offset": at}
    fsd_label = _udf_dstring(fsd[112:240])
    lvd_label = _udf_dstring(lvd[84:212])
    if (
        tag is None or tag[0] != 256 or tag[1] < 512 or fsd[417:440] != _UDF_DOMAIN
        or fsd[48:112] != lvd[20:84] or fsd_label is None or fsd_label != lvd_label
    ):
        return {"fileset_status": "invalid", "fileset_offset": at}
    root = locate(fsd, 400, whole_blocks=False)
    info: dict[str, Any] = {"fileset_status": "verified", "fileset_offset": at}
    if root is None:
        info["root_directory_status"] = "invalid"
        return info
    position, logical = root
    if position is None:
        info["root_directory_status"] = "untranslated"
        return info
    raw = read(position, block)
    tag = _udf_tag(raw, block, logical)
    if tag is False:
        status = "not_visible"
    elif tag is not None and _udf_directory_entry_valid(raw, *tag):
        status = "verified"
    else:
        status = "invalid"
    info.update(root_directory_status=status, root_directory_offset=position)
    return info


def _udf_version(revision: int) -> str:
    return f"{revision >> 8:x}.{revision & 255:02x}"


def _udf_integrity(
    read: Callable[[int, int], bytes | memoryview], base: int, block: int, bound: int,
    extent: tuple[int, int], work: list[int],
) -> dict[str, Any]:
    cursor, count = extent
    stop = cursor + count
    visited = [(cursor, stop)]
    following = None
    status = "bounded"
    info: dict[str, Any] = {}
    for _ in range(16):
        if cursor == stop:
            if following is None:
                status = "verified" if info else "invalid"
                break
            cursor, count = following
            stop = cursor + count
            if any(cursor < hi and lo < stop for lo, hi in visited):
                status = "invalid"
                break
            if len(visited) == 4:
                break
            visited.append((cursor, stop))
            following = None
        if work[0] < block:
            break
        work[0] -= block
        where = base + cursor * block
        raw = read(where, block)
        tag = _udf_tag(raw, block, cursor)
        if tag is False:
            status = "not_visible"
            break
        if tag is None:
            if _NONZERO_BYTE.search(raw) is not None:
                status = "invalid"
            elif len(raw) < block:
                status = "not_visible"
            else:
                status = "verified" if info else "invalid"
            break
        if tag[0] == 8 and tag[1] >= 512:
            cursor = stop
            continue
        if tag[0] != 9 or tag[1] < 80:
            status = "invalid"
            break
        state = _LE_U32.unpack_from(raw, 28)[0]
        parts, implementation = _UDF_EXTENT.unpack_from(raw, 72)
        imp_at = 80 + 8 * parts
        if state > 1 or not parts or implementation < 32 + _UDF_INTEGRITY_USE.size or imp_at + implementation > tag[1]:
            status = "invalid"
            break
        files, dirs, minimum_read, minimum_write, maximum_write = _UDF_INTEGRITY_USE.unpack_from(raw, imp_at + 32)
        if (
            minimum_read not in _UDF_REVISIONS or minimum_write not in _UDF_REVISIONS
            or maximum_write not in _UDF_REVISIONS or minimum_write > maximum_write
        ):
            status = "invalid"
            break
        next_length, next_block = _UDF_EXTENT.unpack_from(raw, 32)
        following = _udf_extent(raw, 32, block, bound) if next_length else None
        if (next_length or next_block) and following is None:
            status = "invalid"
            break
        info = {
            "integrity_offset": where, "integrity_state": "closed" if state else "open",
            "minimum_read_version": _udf_version(minimum_read), "minimum_write_version": _udf_version(minimum_write),
            "maximum_write_version": _udf_version(maximum_write),
            "file_count_hint": files, "directory_count_hint": dirs,
        }
        # A continuation ends the current extent; its trailing blocks are not part of the log.
        cursor = stop if following is not None else cursor + 1
    else:
        if cursor == stop and following is None:
            status = "verified" if info else "invalid"
    info["integrity_status"] = status
    return info


def _udf_sequence(
    read: Callable[[int, int], bytes | memoryview], base: int, block: int, bound: int,
    extent: tuple[int, int], nsr: bytes, work: list[int],
) -> dict[str, Any] | Literal[False] | None:
    pvd = lvd = None
    primary_seq = logical_seq = -1
    protected = 0
    parts: dict[int, tuple[int, int, int, int]] = {}
    start, count = extent
    verified = 0
    high = start + count
    seen = [(start, high)]
    cursor = start
    terminated = False
    for _ in range(_UDF_DESCRIPTOR_LIMIT):
        if cursor >= start + count:
            return None
        if work[0] < block:
            break
        work[0] -= block
        raw = read(base + cursor * block, block)
        tag = _udf_tag(raw, block, cursor)
        if tag is False:
            break
        if tag is None:
            if _NONZERO_BYTE.search(raw) is not None:
                return None
            terminated = len(raw) == block  # A complete unrecorded sector also terminates the sequence.
            break
        kind, end = tag
        verified += 1
        if kind in (1, 3, 4, 5, 8) and end < 512:
            return None
        if kind == 8:
            terminated = True
            break
        if kind == 3:
            following = _udf_extent(raw, 20, block, bound)
            if following is None:
                return None
            lo, count = following
            hi = lo + count
            if any(lo < previous_end and previous_start < hi for previous_start, previous_end in seen):
                return None
            if len(seen) == 4:
                break
            seen.append((lo, hi))
            start = cursor = lo
            high = max(high, hi)
            continue
        if end < 20:
            return None
        sequence = _LE_U32.unpack_from(raw, 16)[0]
        if kind == 1:
            if sequence > primary_seq:
                pvd, primary_seq = raw, sequence
        elif kind == 5:
            flags, number, access, first, length = _UDF_PARTITION.unpack_from(raw, 20)
            if (
                not flags & 1 or access > 4 or not length or first + length > bound
                or raw[25:31] != nsr
            ):
                return None
            old = parts.get(number)
            if old is None or sequence > old[0]:
                parts[number] = sequence, first, length, access
        elif kind == 6:
            if end < 440:
                return None
            if sequence > logical_seq:
                lvd, logical_seq, protected = raw, sequence, end
        elif kind == 7:
            if end < 24 or _LE_U32.unpack_from(raw, 20)[0] > (end - 24) // 8:
                return None
        elif kind != 4:
            return None
        cursor += 1
    if pvd is None or lvd is None or not parts:
        return None if terminated else False
    if _LE_U32.unpack_from(lvd, 212)[0] != block or lvd[217:240] != _UDF_DOMAIN or lvd[20:84] != _UDF_CHARSET:
        return None
    revision = _LE_U16.unpack_from(lvd, 240)[0]
    if revision not in _UDF_REVISIONS:
        return None
    volume, total_volumes = _UDF_U16_PAIR.unpack_from(pvd, 56)
    label, volume_id = _udf_dstring(lvd[84:212]), _udf_dstring(pvd[24:56])
    integrity = _udf_extent(lvd, 432, block, bound)
    if (
        not 1 <= volume <= total_volumes or label is None or volume_id is None
        or (integrity is None and _LE_U32.unpack_from(lvd, 432)[0])
        or not _sort_disjoint_extents([(first, first + count) for _, first, count, _ in parts.values()])
    ):
        return None
    maps = _udf_partition_maps(lvd, protected, volume, parts)
    if maps is None or any(
        (kind == "metadata" and revision < 0x0250) or (kind in ("virtual", "sparable") and revision < 0x0150)
        for kind, _ in maps
    ):
        return None
    high = max(high, *(first + count for _, first, count, _ in parts.values()))
    if integrity is not None:
        high = max(high, sum(integrity))
    info: dict[str, Any] = {
        "version": _udf_version(revision), "volume_id": volume_id, "volume_label": label,
        "volume_sequence_number": volume, "volume_set_size": total_volumes,
        "descriptor_count": verified, "descriptor_sequence_complete": terminated,
        "partition_maps": [
            {"type": kind, "number": number, "offset": base + parts[number][1] * block,
             "size_bytes": parts[number][2] * block, "access_type": parts[number][3]}
            for kind, number in maps
        ],
        "minimum_size_bytes": high * block,
    }
    info.update(_udf_fileset(read, base, block, lvd, maps, parts))
    if integrity is not None:
        info.update(_udf_integrity(read, base, block, bound, integrity, work))
    return info


def _udf_details(
    read: Callable[[int, int], bytes | memoryview], base: int, block: int, file_size: int,
    nsr: bytes, work: list[int],
) -> dict[str, Any] | None:
    bound = (file_size - base) // block
    if bound <= 256:
        return None
    partial = None
    # A sub-block artifact trailer does not change the last full logical block.
    anchors = (256, bound - 1, bound - 257)
    tried: set[tuple[int, int]] = set()
    for anchor in dict.fromkeys(anchors):
        if anchor < 256:
            continue
        if work[0] < 512:
            break
        work[0] -= 512
        at = base + anchor * block
        raw = read(at, 512)
        tag = _udf_tag(raw, block, anchor)
        if tag != (2, 512):
            continue
        main = _udf_extent(raw, 16, block, bound)
        reserve = _udf_extent(raw, 24, block, bound)
        if main is not None and reserve is not None and main[0] < sum(reserve) and reserve[0] < sum(main):
            continue
        for name, extent in (("main", main), ("reserve", reserve)):
            if extent is None or extent in tried or extent[0] <= anchor < sum(extent):
                continue
            tried.add(extent)
            info = _udf_sequence(read, base, block, bound, extent, nsr, work)
            if info is None:
                continue
            common = {
                "logical_block_size": block, "anchor_offset": at, "anchor_block": anchor,
                "sequence_offset": base + extent[0] * block, "descriptor_sequence": name,
            }
            minimum = max(anchor + 1, sum(main or (0, 0)), sum(reserve or (0, 0))) * block
            if info is False:
                if partial is None:
                    partial = dict(common, descriptor_sequence_status="unverified", minimum_size_bytes=minimum)
                continue
            info.update(common, descriptor_sequence_status="verified")
            info["minimum_size_bytes"] = max(minimum, info["minimum_size_bytes"])
            if info["descriptor_sequence_complete"]:
                return info
            if partial is None or partial["descriptor_sequence_status"] == "unverified":
                partial = info
    return partial


def _udf_recognition(data: bytes, bea: int, stride: int) -> bytes | None:
    nsr = bea + stride
    tea = nsr + stride
    if not data.startswith(_UDF_TEA, tea):
        return None
    if data.startswith(_UDF_NSR[0], nsr):
        return b"+NSR02"
    if data.startswith(_UDF_NSR[1], nsr):
        return b"+NSR03"
    return None


def _udf_vrs_prefix(data: bytes, pos: int) -> bool:
    return pos + 7 <= len(data) and (data.startswith(_UDF_BOOT, pos) or _iso_descriptor_header(data, pos, len(data)))


def _udf_bea_offsets(data: bytes) -> Iterator[int]:
    # bytes.find is faster for sparse signatures. Keep candidate-heavy inputs in the regex engine.
    start = _ISO_SYSTEM_BYTES
    for _ in range(_SIGNATURES_PER_KIND):
        pos = data.find(_UDF_BEA, start)
        if pos < 0:
            return
        yield pos
        start = pos + len(_UDF_BEA)
    for match in _UDF_VRS_MARKER.finditer(data, start):
        yield match.start()


def _udf_images(
    data: bytes, file_size: int, *, skip_root: bool = False, cancel: Event | None = None,
) -> Iterator[tuple[int, dict[str, Any]]]:
    view = memoryview(data)

    def read(pos: int, size: int) -> memoryview:
        return view[pos:pos + size]

    seen = {0} if skip_root else set()
    work = [max(256 * 1024, 4 * len(data))]
    for bea in _udf_bea_offsets(data):
        _check_cancelled(cancel)
        if work[0] < 512:
            break
        for stride, blocks in ((2048, _UDF_SECTORS[:3]), (4096, _UDF_SECTORS[3:])):
            nsr = _udf_recognition(data, bea, stride)
            if nsr is None:
                continue
            start = bea
            while (
                start >= _ISO_SYSTEM_BYTES + stride and bea - start < 63 * stride
                and work[0] >= 64 and _udf_vrs_prefix(data, start - stride)
            ):
                work[0] -= 64
                start -= stride
            for pos in range(start, bea + 1, stride):
                if work[0] < 512:
                    break
                base = pos - _ISO_SYSTEM_BYTES
                if base in seen:
                    break
                for block in blocks:
                    info = _udf_details(read, base, block, file_size, nsr, work)
                    if info is not None:
                        seen.add(base)
                        yield base, info
                        break
                if base in seen:
                    break


def _udf_root(fd: int, data: bytes, size: int, path: str, *, cancel: Event | None) -> dict[str, Any] | None:
    if len(data) >= size or len(data) < _ISO_SYSTEM_BYTES + 7:
        return None
    view = memoryview(data)

    def read(pos: int, length: int) -> bytes | memoryview:
        _check_cancelled(cancel)
        if pos + length <= len(view):
            return view[pos:pos + length]
        raw = _pread_exact(fd, length, pos, path)
        _check_cancelled(cancel)
        return raw

    work = [4 * _UDF_DESCRIPTOR_LIMIT * 4096]
    for block in _UDF_SECTORS:
        stride = max(block, _ISO_SECTOR)
        for pos in range(_ISO_SYSTEM_BYTES, _ISO_SYSTEM_BYTES + 64 * stride, stride):
            if data.startswith(_UDF_BEA, pos):
                nsr = _udf_recognition(data, pos, stride)
                if nsr is not None and (info := _udf_details(read, 0, block, size, nsr, work)) is not None:
                    return info
                break
            if not _udf_vrs_prefix(data, pos):
                break
    return None


def _qcow2_add_extent(
    extents: list[tuple[int, int]], start: int, length: int, cluster: int, bound: int,
) -> bool:
    end = start + length
    if start < cluster or start % cluster or not length or end > bound:
        return False
    if any(start < previous_end and previous < end for previous, previous_end in extents):
        return False
    extents.append((start, end))
    return True


def _qcow2_extensions(
    data: bytes, pos: int, end: int, cluster: int, bound: int,
    incompatible: int, autoclear: int, crypt: int, backing: bool, extents: list[tuple[int, int]],
    work: list[int],
) -> bool | None:
    """Return completeness, or None for contradictory visible metadata."""
    visible = len(data)
    seen: set[int] = set()
    for _ in range(_QCOW2_EXTENSION_PROBE):
        if pos == end:
            break
        if work[0] <= 0:
            return None
        work[0] -= 1
        if pos + 8 > end:
            return None
        if pos + 8 > visible:
            return False
        kind, length = _QCOW2_EXTENSION.unpack_from(data, pos)
        pos += 8
        if not kind:
            if length:
                return None
            break
        next_pos = pos + ((length + 7) & ~7)
        if kind in seen or next_pos > end:
            return None
        seen.add(kind)
        if kind == _QCOW2_BACKING_FORMAT and (not backing or not length):
            return None
        if kind == _QCOW2_FEATURE_NAMES and length % 48:
            return None
        if kind == _QCOW2_DATA_FILENAME and (not incompatible & _QCOW2_EXTERNAL or not length):
            return None
        if kind == _QCOW2_LUKS_EXTENSION and (crypt != 2 or length != _QCOW2_LUKS.size):
            return None
        if kind == _QCOW2_BITMAP_EXTENSION and length != _QCOW2_BITMAPS.size:
            return None
        if pos + length > visible:
            return False
        if kind == _QCOW2_LUKS_EXTENSION:
            start, size = _QCOW2_LUKS.unpack_from(data, pos)
            if size < 592 or not _qcow2_add_extent(extents, start, size, cluster, bound):
                return None
        elif kind == _QCOW2_BITMAP_EXTENSION and autoclear & 1:
            count, reserved, size, start = _QCOW2_BITMAPS.unpack_from(data, pos)
            if (
                not 0 < count <= 65535 or reserved or not 24 * count <= size <= 1024 * 65535
                or not _qcow2_add_extent(extents, start, size, cluster, bound)
            ):
                return None
        pos = next_pos
    else:
        if pos != end:
            return False
    if (crypt == 2 and _QCOW2_LUKS_EXTENSION not in seen) or (autoclear & 1 and _QCOW2_BITMAP_EXTENSION not in seen):
        return None
    return True


def _qcow2_refcounts_valid(
    data: bytes, base: int, cluster: int, bits: int, table: int, entries: int,
    extents: list[tuple[int, int]], l2_refs: dict[int, tuple[int, bool]], refblocks: set[int],
) -> bool:
    per_block = cluster * 8 // bits
    mask = (1 << bits) - 1

    def count(offset: int) -> int | None:
        table_index, block_index = divmod(offset // cluster, per_block)
        if table_index >= entries:
            return None  # Outside the visible table sample, not evidence of a free cluster.
        start = _QCOW2_U64.unpack_from(data, base + table + table_index * 8)[0]
        if not start:
            return 0
        byte, shift = divmod(block_index * bits, 8)
        at = base + start + byte
        if bits <= 8:
            return (data[at] >> shift) & mask if at < len(data) else None
        end = at + bits // 8
        return int.from_bytes(data[at:end], "big") if end <= len(data) else None

    if count(0) == 0 or any(count(offset) == 0 for offset in refblocks):
        return False
    for start, end in extents:
        if count(start) == 0 or end - start > cluster and count(end - 1) == 0:
            return False
    for offset, (references, copied) in l2_refs.items():
        if (recorded := count(offset)) is not None and (recorded < references or (copied and recorded != 1)):
            return False
    return True


def _qcow2_header(data: bytes, view: memoryview, base: int, bound: int, work: list[int]) -> dict[str, Any] | None:
    (
        backing, backing_length, cluster_bits, virtual_size, crypt, l1_count, l1, refcounts,
        refcount_clusters, snapshots, snapshot_table, incompatible, compatible, autoclear,
        refcount_order, header_length,
    ) = _QCOW2_HEADER.unpack_from(data, base)
    external = bool(incompatible & _QCOW2_EXTERNAL)
    extended = bool(incompatible & _QCOW2_EXTENDED_L2)
    if (
        not (14 if extended else 9) <= cluster_bits <= 21 or incompatible & ~31
        or refcount_order > 6 or crypt >= len(_QCOW2_ENCRYPTION) or not refcount_clusters
        or l1_count > (32 << 20) // 8 or snapshots > 65536
        or (autoclear & 2 and (backing or not external)) or (external and snapshots)
    ):
        return None
    cluster = 1 << cluster_bits
    l1_bytes = l1_count * 8
    refcount_bytes = refcount_clusters * cluster
    l1_coverage = cluster * (cluster // (16 if extended else 8))
    if (
        not _QCOW2_HEADER.size <= header_length <= cluster or header_length & 7
        or refcount_bytes > 8 << 20 or virtual_size > l1_count * l1_coverage
        or (backing and (not 0 < backing_length <= 1023 or not header_length <= backing <= cluster - backing_length))
    ):
        return None
    visible = len(data)
    has_compression_field = header_length > _QCOW2_HEADER.size
    nondefault_compression = bool(incompatible & _QCOW2_COMPRESSION)
    if nondefault_compression and not has_compression_field:
        return None
    compression = 0
    if has_compression_field:
        if base + _QCOW2_HEADER.size == visible:
            compression = None
        else:
            compression = data[base + _QCOW2_HEADER.size]
            if compression != int(nondefault_compression):
                return None

    extents: list[tuple[int, int]] = []
    if (
        not _qcow2_add_extent(extents, refcounts, refcount_bytes, cluster, bound)
        or (l1_count and not _qcow2_add_extent(extents, l1, l1_bytes, cluster, bound))
    ):
        return None
    # Check the first snapshot record when visible; later entries are variable-length.
    if snapshots:
        snapshot_bytes = snapshots * _QCOW2_SNAPSHOT.size
        if base + snapshot_table + _QCOW2_SNAPSHOT.size <= visible:
            start, count, id_length, name_length, extra, disk_size = _QCOW2_SNAPSHOT.unpack_from(
                data, base + snapshot_table,
            )
            if not 16 <= extra <= 1024 or count > (32 << 20) // 8 or disk_size > count * l1_coverage:
                return None
            if count and not _qcow2_add_extent(extents, start, count * 8, cluster, bound):
                return None
            variable = extra - 16 + id_length + name_length
            snapshot_bytes += ((variable + 7) & ~7) if snapshots > 1 else variable
        if not _qcow2_add_extent(extents, snapshot_table, snapshot_bytes, cluster, bound):
            return None
    extensions = _qcow2_extensions(
        data, base + header_length, base + (backing or cluster), cluster, bound,
        incompatible, autoclear, crypt, bool(backing), extents, work,
    )
    if extensions is None:
        return None
    min_size = max(end for _, end in extents)
    checked = []
    l2_refs: dict[int, tuple[int, bool]] = {}
    refblocks: set[int] = set()
    for active_l1, start, count in ((True, l1, l1_count), (False, refcounts, refcount_bytes // 8)):
        pos = base + start
        entries = max(0, min(count, (visible - pos) // 8, _QCOW2_TABLE_PROBE))
        if entries > work[0]:
            return None
        work[0] -= entries
        checked.append(entries)
        if not entries:
            continue
        words = _QCOW2_U64.iter_unpack(view[pos : pos + entries * 8])
        for (entry,) in words:
            if not entry:
                continue
            offset = entry & ~_QCOW2_COPIED if active_l1 else entry
            end = offset + cluster
            if offset < cluster or offset % cluster or end > bound or (active_l1 and offset >> 56):
                return None
            if any(offset < previous_end and previous < end for previous, previous_end in extents):
                return None
            if active_l1:
                references, copied = l2_refs.get(offset, (0, False))
                l2_refs[offset] = references + 1, copied or bool(entry & _QCOW2_COPIED)
            elif offset in l2_refs or offset in refblocks:
                return None
            else:
                refblocks.add(offset)
            min_size = max(min_size, end)

    refcount_bits = 1 << refcount_order
    if not incompatible & 3:  # Dirty or corrupt images can have stale allocation counts and copied flags.
        if min_size > refcount_bytes * cluster * cluster // refcount_bits:
            return None
        if checked[1]:
            probes = 1 + 2 * len(extents) + len(l2_refs) + len(refblocks)
            if probes > work[0]:
                return None
            work[0] -= probes
            if not _qcow2_refcounts_valid(
                data, base, cluster, refcount_bits, refcounts, checked[1], extents, l2_refs, refblocks,
            ):
                return None

    return {
        "virtual_size_bytes": virtual_size, "minimum_container_bytes": min_size, "cluster_size": cluster,
        "l1_entries": l1_count, "l1_entries_checked": checked[0], "refcount_entries_checked": checked[1],
        "refcount_bits": refcount_bits, "internal_snapshots": snapshots,
        "header_extensions_complete": extensions, "has_backing_file": bool(backing), "external_data_file": external,
        "incompatible_features": incompatible, "compatible_features": compatible, "autoclear_features": autoclear,
        "encryption": _QCOW2_ENCRYPTION[crypt], "compression": ("deflate", "zstd")[compression]
        if compression is not None else None,
    }


def _qcow2_images(data: bytes, file_size: int) -> Iterator[tuple[int, dict[str, Any]]]:
    search = 0
    limit = len(data) - _QCOW2_HEADER.size
    view = memoryview(data)
    work = [max(4096, len(data) // 64)]
    while (base := data.find(_QCOW2_V3_MAGIC, search)) >= 0:
        if base > limit or work[0] <= 0:
            return
        search = base + len(_QCOW2_V3_MAGIC)
        if (info := _qcow2_header(data, view, base, file_size - base, work)) is not None:
            yield base, info


def _vhdx_crc_ok(data: bytes, pos: int, length: int, remaining: list[int], bucket: int) -> bool:
    if remaining[bucket] < length:
        return False
    remaining[bucket] -= length
    view = memoryview(data)
    seed = _crc32c(_ZERO_CRC_WORD, _crc32c(view[pos : pos + 4]))
    return (_crc32c(view[pos + 8 : pos + length], seed) ^ 0xFFFFFFFF) == _LE_U32.unpack_from(data, pos + 4)[0]


def _sort_disjoint_extents(extents: list[tuple[int, int]]) -> bool:
    extents.sort()
    end = 0
    for start, limit in extents:
        if start < end:
            return False
        end = limit
    return True


def _vhdx_regions(
    data: bytes, base: int, pos: int, bound: int, log: tuple[int, int], count: int,
) -> tuple[int, int, int, int, list[tuple[int, int]]] | None:
    regions: dict[bytes, tuple[int, int]] = {}
    extents = [(0, _VHDX_MIB)]
    if log[0] < log[1]:
        extents.append(log)
    for entry_at in range(pos + 16, pos + 16 + count * 32, 32):
        guid, start, length, required = _VHDX_REGION_ENTRY.unpack_from(data, base + entry_at)
        end = start + length
        if (
            guid in regions or start < _VHDX_MIB or (start | length) % _VHDX_MIB or end > bound
            or required > 1 or (required and guid not in (_VHDX_BAT_GUID, _VHDX_METADATA_GUID))
        ):
            return None
        regions[guid] = start, length
        if length:
            extents.append((start, end))
    bat = regions.get(_VHDX_BAT_GUID)
    metadata = regions.get(_VHDX_METADATA_GUID)
    if bat is None or metadata is None or metadata[1] < _VHDX_MIB or not _sort_disjoint_extents(extents):
        return None
    return *bat, *metadata, extents


def _vhdx_parent(data: bytes, start: int, length: int) -> bool | None:
    """Validate locator structure without decoding or following any paths."""
    if length < _VHDX_PARENT_HEADER.size:
        return None
    if start + _VHDX_PARENT_HEADER.size > len(data):
        return False
    kind, reserved, count = _VHDX_PARENT_HEADER.unpack_from(data, start)
    table_bytes = _VHDX_PARENT_HEADER.size + count * _VHDX_PARENT_ENTRY.size
    if kind != _VHDX_PARENT_TYPE or reserved or not count or table_bytes > length:
        return None
    for index in range(min(count, 64)):
        pos = start + _VHDX_PARENT_HEADER.size + index * _VHDX_PARENT_ENTRY.size
        if pos + _VHDX_PARENT_ENTRY.size > len(data):
            return False
        key, value, key_length, value_length = _VHDX_PARENT_ENTRY.unpack_from(data, pos)
        if (
            not table_bytes <= key < key + key_length <= length
            or not table_bytes <= value < value + value_length <= length or (key_length | value_length) & 1
        ):
            return None
    return start + length <= len(data)


class _VhdxGeometry(NamedTuple):
    virtual_size: int
    block_size: int
    logical_sector: int
    physical_sector: int
    parameters: int


def _vhdx_metadata(data: bytes, base: int, length: int) -> _VhdxGeometry | Literal[False] | None:
    visible = len(data)
    if base >= visible:
        return False
    if not data.startswith(b"metadata"[:visible - base], base):
        return None
    if base + 32 > visible:
        return False
    fields = _LE_U32.unpack_from(data, base + 8)[0]
    count = fields >> 16
    if fields & 0xFFFF or not 5 <= count <= 2047 or _NONZERO_BYTE.search(data, base + 12, base + 32):
        return None
    locations: dict[bytes, tuple[int, int]] = {}
    extents: list[tuple[int, int]] = []
    seen: set[tuple[bytes, bool]] = set()
    users = 0
    available = min(count, (visible - base - 32) // 32)
    for pos in range(base + 32, base + 32 + available * 32, 32):
        guid, off, size, flags, reserved = _VHDX_METADATA_ENTRY.unpack_from(data, pos)
        user = bool(flags & 1)
        key = guid, user
        if (
            key in seen or flags > 7 or reserved or size > _VHDX_MIB
            or (size and not _VHDX_KIB64 <= off < off + size <= length) or (not size and off)
        ):
            return None
        seen.add(key)
        if user:
            users += 1
            if users > 1024:
                return None
        if size:
            extents.append((off, off + size))
        if not user and guid in _VHDX_ITEM_LAYOUTS:
            if (size, flags) != _VHDX_ITEM_LAYOUTS[guid]:
                return None
            locations[guid] = base + off, size
        elif not user and guid == _VHDX_PARENT:
            if flags != 4 or size < _VHDX_PARENT_HEADER.size:
                return None
            locations[guid] = base + off, size
        elif flags & 4:
            return None
    if not _sort_disjoint_extents(extents):
        return None
    if available < count:
        return False
    if not _VHDX_ITEM_LAYOUTS.keys() <= locations.keys():
        return None
    parameters_at = locations[_VHDX_PARAMETERS][0]
    size_at = locations[_VHDX_VIRTUAL_SIZE][0]
    logical_at = locations[_VHDX_LOGICAL_SECTOR][0]
    physical_at = locations[_VHDX_PHYSICAL_SECTOR][0]
    parent = locations.get(_VHDX_PARENT)
    block_size = parameters = None
    if parameters_at + 8 <= visible:
        block_size, parameters = _VHDX_PARAMETER_FIELDS.unpack_from(data, parameters_at)
        if parameters & ~3 or bool(parameters & 2) != (parent is not None):
            return None
    elif parameters_at + 4 <= visible:
        block_size = _LE_U32.unpack_from(data, parameters_at)[0]
    if block_size is not None and (
        not _VHDX_MIB <= block_size <= 256 * _VHDX_MIB or block_size & (block_size - 1)
    ):
        return None
    virtual_size = _LE_U64.unpack_from(data, size_at)[0] if size_at + 8 <= visible else None
    logical = _LE_U32.unpack_from(data, logical_at)[0] if logical_at + 4 <= visible else None
    physical = _LE_U32.unpack_from(data, physical_at)[0] if physical_at + 4 <= visible else None
    if (
        (logical is not None and logical not in (512, 4096))
        or (physical is not None and physical not in (512, 4096))
        or (virtual_size is not None and (virtual_size > 64 << 40 or virtual_size % (logical or 512)))
    ):
        return None
    if parent is not None:
        result = _vhdx_parent(data, *parent)
        if result is not True:
            return result
    if (
        block_size is None or parameters is None or virtual_size is None or logical is None or physical is None
        or locations[_VHDX_DISK_ID][0] + 16 > visible
    ):
        return False
    return _VhdxGeometry(virtual_size, block_size, logical, physical, parameters)


def _vhdx_bat(
    data: bytes, base: int, bound: int, start: int, length: int, geo: _VhdxGeometry, regions: list[tuple[int, int]],
) -> tuple[int, int, int] | None:
    has_parent = bool(geo.parameters & 2)
    blocks = (geo.virtual_size + geo.block_size - 1) // geo.block_size
    ratio = ((1 << 23) * geo.logical_sector) // geo.block_size
    stride = ratio + 1
    if has_parent:
        entries = ((blocks + ratio - 1) // ratio) * stride
    else:
        entries = blocks + max(0, blocks - 1) // ratio
    if entries * 8 > length:
        return None
    pos = base + start
    available = min(entries, max(0, (len(data) - pos) // 8))
    checked = min(available, _VHDX_BAT_PROBE)
    extra_checked = 0
    extents: list[tuple[int, int]] = []
    block_size = geo.block_size
    tail_bytes = geo.virtual_size % block_size
    tail_offset = None
    for chunk, first in enumerate(range(0, checked, stride)):
        bitmap = first + ratio
        needs_bitmap = False
        for index in range(first, min(checked, bitmap)):
            entry = _LE_U64.unpack_from(data, pos + index * 8)[0]
            if not entry:
                continue
            state = entry & 7
            offset = entry & -_VHDX_MIB
            block = index - chunk
            if (
                entry & (_VHDX_MIB - 8) or block >= blocks or state in (4, 5)
                or (state == 7 and not has_parent)
            ):
                return None
            if state in (0, 2):
                if offset:  # FileOffsetMB is reserved for not-present and zero payloads.
                    return None
                continue
            if state < 6 and not offset:
                continue
            needs_bitmap |= state == 7
            extents.append((offset, offset + block_size))
            if tail_bytes and block == blocks - 1:
                tail_offset = offset
        # Validate each sampled chunk's bitmap slot once, even outside the sequential sample.
        if bitmap < available:
            extra_checked += bitmap >= checked
            entry = _LE_U64.unpack_from(data, pos + bitmap * 8)[0]
            if not entry:
                if needs_bitmap:
                    return None
            elif not has_parent or entry & (_VHDX_MIB - 1) != 6:
                return None
            else:
                offset = entry & -_VHDX_MIB
                extents.append((offset, offset + _VHDX_MIB))
    if not _sort_disjoint_extents(extents):
        return None
    for left, right in extents:
        at = bisect_left(regions, (left,))
        if (at and left < regions[at - 1][1]) or (at < len(regions) and regions[at][0] < right):
            return None
    minimum = regions[-1][1]
    if extents:
        left, right = extents[-1]
        # Older images can end after the last addressable sector, but cannot reuse the block's tail.
        minimum = max(minimum, left + tail_bytes if left == tail_offset else right)
    if not has_parent and geo.parameters & 1:
        minimum = max(minimum, geo.virtual_size + sum(end - start for start, end in regions))
    return (entries, checked + extra_checked, minimum) if minimum <= bound else None


def _vhdx_image(data: bytes, base: int, bound: int, remaining: list[int]) -> dict[str, Any] | None:
    visible = len(data) - base
    active = None
    for rel in (_VHDX_KIB64, 2 * _VHDX_KIB64):
        pos = base + rel
        if rel + _VHDX_HEADER_BYTES > visible or not data.startswith(b"head", pos):
            continue
        if not _vhdx_crc_ok(data, pos, _VHDX_HEADER_BYTES, remaining, 0):
            continue
        header = _VHDX_HEADER.unpack_from(data, pos)
        if active is None or header[0] > active[0]:
            active, selected = header, rel
        elif header[0] == active[0]:
            return None
    if active is None:
        return None
    sequence, log_guid, log_version, version, log_length, log_offset = active
    pending = log_guid != _VHDX_NULL_GUID
    log_end = log_offset + log_length
    if (
        version != 1 or (pending and (log_version or not log_length)) or (log_offset | log_length) % _VHDX_MIB
        or (log_length and not _VHDX_MIB <= log_offset < log_end <= bound)
    ):
        return None
    info: dict[str, Any] = {
        "header_offset": base + selected, "header_sequence": sequence, "log_replay_required": pending,
        "header_selection_complete": visible >= 2 * _VHDX_KIB64 + _VHDX_HEADER_BYTES,
        "minimum_container_bytes": max(_VHDX_MIB, log_end if log_length else 0), "metadata_complete": False,
        "bat_entries_checked": 0,
    }
    # The on-disk metadata and BAT can be stale until log replay.
    if pending:
        return info
    for rel in (3 * _VHDX_KIB64, 4 * _VHDX_KIB64):
        if rel + _VHDX_KIB64 > visible:
            return info
        pos = base + rel
        if not data.startswith(b"regi", pos):
            continue
        count = _LE_U32.unpack_from(data, pos + 8)[0]
        if 2 <= count <= 2047 and _vhdx_crc_ok(data, pos, _VHDX_KIB64, remaining, 1):
            break
    else:
        return None
    regions = _vhdx_regions(data, base, rel, bound, (log_offset, log_end), count)
    if regions is None:
        return None
    bat, bat_length, metadata, metadata_length, extents = regions
    info["region_table_offset"] = pos
    info["minimum_container_bytes"] = extents[-1][1]
    geo = _vhdx_metadata(data, base + metadata, metadata_length)
    if geo is None:
        return None
    if geo is False:
        return info
    probes = _vhdx_bat(data, base, bound, bat, bat_length, geo, extents)
    if probes is None:
        return None
    entries, checked, minimum = probes
    info.update(
        metadata_complete=True, virtual_size_bytes=geo.virtual_size, minimum_container_bytes=minimum,
        logical_sector_size=geo.logical_sector, physical_sector_size=geo.physical_sector, block_size=geo.block_size,
        bat_entries=entries, bat_entries_checked=checked,
        disk_type="differencing" if geo.parameters & 2 else "fixed" if geo.parameters & 1 else "dynamic",
    )
    return info


def _vhdx_images(data: bytes, file_size: int) -> Iterator[tuple[int, dict[str, Any]]]:
    limit = min(file_size - _VHDX_MIB, len(data) - _VHDX_KIB64 - _VHDX_HEADER_BYTES)
    if limit < 0:
        return
    remaining = [len(data), len(data)]
    for base in _magic_offsets(data, _VHDX_MAGIC):
        if base > limit or remaining[0] < 2 * _VHDX_HEADER_BYTES:
            return
        info = _vhdx_image(data, base, file_size - base, remaining)
        if info is not None:
            yield base, info


def _luks2_uint(value: Any) -> int | None:
    if not isinstance(value, str) or not 1 <= len(value) <= 20 or not value.isascii() or not value.isdecimal():
        return None
    number = int(value)
    return number if number <= _LUKS2_U64_MAX else None


def _luks2_unique_items(items: list[tuple[str, Any]]) -> dict[str, Any]:
    unpacked = dict(items)
    if len(unpacked) != len(items):
        raise ValueError("duplicate LUKS2 metadata key")
    return unpacked


def _luks2_invalid_constant(value: str) -> Any:
    raise ValueError(f"non-JSON constant: {value}")


def _luks2_ref_list(value: Any, section: dict[str, Any]) -> bool:
    return isinstance(value, list) and all(isinstance(key, str) and key in section for key in value)


def _luks2_segments(segments: dict[str, Any], keyslots_end: int, digested: set[str]) -> tuple[int, int] | None:
    active: list[tuple[int, int]] = []
    backup_seen = dynamic_seen = False
    for index in range(len(segments)):
        segment_id = str(index)
        segment = segments.get(segment_id)
        if segment is None:
            return None
        offset = _luks2_uint(segment.get("offset"))
        raw_size = segment.get("size")
        size = _luks2_uint(raw_size) if raw_size != "dynamic" else None
        if (
            offset is None or offset % 512
            or (raw_size != "dynamic" and (not size or size % 512 or offset + size > _LUKS2_U64_MAX))
        ):
            return None
        kind = segment["type"]
        if kind in ("crypt", "hw-opal", "hw-opal-crypt") and segment_id not in digested:
            return None
        if kind in ("crypt", "hw-opal-crypt"):
            sector = segment.get("sector_size")
            if (
                type(sector) is not int or sector not in (512, 1024, 2048, 4096)
                or (size is not None and size % sector) or not isinstance(segment.get("encryption"), str)
                or not segment["encryption"] or _luks2_uint(segment.get("iv_tweak")) is None
            ):
                return None
        if kind in ("hw-opal", "hw-opal-crypt"):
            locking_size = _luks2_uint(segment.get("opal_segment_size"))
            locking_range, key_size = segment.get("opal_segment_number"), segment.get("opal_key_size")
            if (
                size is None or locking_size is None or size > locking_size
                or type(locking_range) is not int or not 1 <= locking_range < 1 << 32
                or type(key_size) is not int or not 0 < key_size < 1 << 32
            ):
                return None
        flags = segment.get("flags", [])
        if not isinstance(flags, list) or not all(isinstance(flag, str) for flag in flags):
            return None
        if any(flag.startswith("backup-") for flag in flags):
            backup_seen = True
            continue
        if backup_seen or dynamic_seen:
            return None
        dynamic_seen = size is None
        active.append((offset, offset + size if size is not None else _LUKS2_U64_MAX + 1))
    if not active or not _sort_disjoint_extents(active):
        return None
    first = active[0][0]
    if first and first < keyslots_end:
        return None
    return first, len(active)


def _luks2_json_depth_ok(data: bytes, start: int, end: int) -> bool:
    if data.count(b"{", start, end) + data.count(b"[", start, end) < _LUKS2_JSON_DEPTH:
        return True
    depth = 0
    for token in _LUKS2_JSON_STRUCTURE.finditer(data, start, end):
        char = data[token.start()]
        if char in b"{[":
            depth += 1
            # The final parser slot can hold a container only if it has no child value.
            if depth >= _LUKS2_JSON_DEPTH and not _LUKS2_JSON_CLOSE.match(data, token.end(), end):
                return False
        elif char != ord('"'):
            depth -= 1
    return True


def _luks2_metadata(raw: memoryview, header_size: int, bound: int) -> dict[str, Any] | None:
    try:
        document = json.loads(
            str(raw, "utf-8"), object_pairs_hook=_luks2_unique_items, parse_constant=_luks2_invalid_constant,
        )
    except (ValueError, RecursionError):
        return None
    if not isinstance(document, dict):
        return None
    config, keyslots, segments, digests, tokens = (
        document.get(name) for name in ("config", "keyslots", "segments", "digests", "tokens")
    )
    if not all(isinstance(section, dict) for section in (config, keyslots, segments, digests, tokens)):
        return None
    slots_size = _luks2_uint(config.get("keyslots_size"))
    if (
        _luks2_uint(config.get("json_size")) != header_size - _LUKS2_BINARY_BYTES
        or slots_size is None or slots_size > 128 << 20 or slots_size % 4096
    ):
        return None
    slots_start = 2 * header_size
    slots_end = slots_start + slots_size
    if slots_end > bound:
        return None
    for section in (keyslots, segments, digests, tokens):
        for key, item in section.items():
            if (
                _luks2_uint(key) is None or (len(key) > 1 and key[0] == "0")
                or not isinstance(item, dict) or not isinstance(item.get("type"), str) or not item["type"]
            ):
                return None
    extents = []
    for slot in keyslots.values():
        key_size, area = slot.get("key_size"), slot.get("area")
        if type(key_size) is not int or not 0 < key_size < 1 << 32 or not isinstance(area, dict):
            return None
        start, length = _luks2_uint(area.get("offset")), _luks2_uint(area.get("size"))
        if (
            start is None or not length or not slots_start <= start < start + length <= slots_end
            or not isinstance(area.get("type"), str) or not area["type"]
        ):
            return None
        if slot["type"] == "luks2":
            af, area_key_size, encryption = slot.get("af"), area.get("key_size"), area.get("encryption")
            stripes = af.get("stripes") if isinstance(af, dict) else None
            if (
                area["type"] != "raw" or (start | length) % 512
                or type(area_key_size) is not int or not 0 < area_key_size < 1 << 32
                or not isinstance(encryption, str) or not encryption
                or not isinstance(af, dict) or af.get("type") != "luks1"
                or type(stripes) is not int or not 0 < stripes <= 65536
                or length < key_size * stripes
            ):
                return None
        extents.append((start, start + length))
    if not _sort_disjoint_extents(extents):
        return None
    slot_digests: dict[str, str] = {}
    digested_segments: set[str] = set()
    for digest_id, digest in digests.items():
        if (
            not _luks2_ref_list(digest.get("keyslots"), keyslots)
            or not _luks2_ref_list(digest.get("segments"), segments)
        ):
            return None
        for key in digest["keyslots"]:
            if keyslots[key]["type"] == "luks2" and slot_digests.setdefault(key, digest_id) != digest_id:
                return None
        digested_segments.update(digest["segments"])
    if any(slot["type"] == "luks2" and key not in slot_digests for key, slot in keyslots.items()):
        return None
    for token in tokens.values():
        if not _luks2_ref_list(token.get("keyslots"), keyslots):
            return None
    layout = _luks2_segments(segments, slots_end, digested_segments)
    if layout is None:
        return None
    first, active = layout
    return {
        "keyslots_area_size_bytes": slots_size, "minimum_header_bytes": slots_end, "keyslot_count": len(keyslots),
        "active_segment_count": active, "payload_offset_bytes": first,
        "payload_start_in_artifact": 0 < first < bound, "token_count": len(tokens),
    }


def _luks2_cstring(field: bytes) -> bytes | None:
    end = field.find(b"\0")
    return field[:end] if end >= 0 else None


class _Luks2Copy(NamedTuple):
    header: dict[str, Any]
    metadata: tuple[memoryview, dict[str, Any]] | None


def _luks2_copy(
    data: bytes, base: int, size: int, relative: int, bound: int, work: list[int],
    *, peer: _Luks2Copy | None = None,
) -> _Luks2Copy | None:
    pos = base + relative
    binary_end = pos + _LUKS2_BINARY_BYTES
    visible = len(data)
    if binary_end > visible or not data.startswith(_LUKS2_SECONDARY if relative else _LUKS2_PRIMARY, pos):
        return None
    declared, seq, label_raw, algo_raw, uuid_raw, subsystem_raw, offset = _LUKS2_BINARY.unpack_from(data, pos)
    if declared != size or offset != relative:
        return None
    algorithm = _luks2_cstring(algo_raw)
    hasher = _LUKS2_CHECKSUMS.get(algorithm) if algorithm is not None else None
    uuid = _luks2_cstring(uuid_raw)
    label, subsystem = _luks2_cstring(label_raw), _luks2_cstring(subsystem_raw)
    if hasher is None or uuid is None or not _LUKS2_UUID.fullmatch(uuid) or label is None or subsystem is None:
        return None
    check_at = pos + _LUKS2_CHECKSUM_OFFSET
    check_end = check_at + len(_LUKS2_ZERO_CHECKSUM)
    state = hasher()
    if (
        _NONZERO_BYTE.search(data, pos + _LUKS2_BINARY.size, check_at)
        or _NONZERO_BYTE.search(data, check_at + state.digest_size, check_end)
        or data.count(b"\0", check_end, binary_end) != binary_end - check_end
        or (binary_end < visible and data[binary_end] != ord("{"))
    ):
        return None
    end = pos + size
    complete = end <= visible
    metadata = None
    if complete:
        bucket = size > 64 * 1024
        if work[bucket] < size:
            return None
        work[bucket] -= size
        view = memoryview(data)
        state.update(view[pos:check_at])
        state.update(_LUKS2_ZERO_CHECKSUM)
        state.update(view[check_end:end])
        if not data.startswith(state.digest(), check_at):
            return None
        nul = data.find(b"\0", binary_end, end)
        if nul < 0 or data.count(b"\0", nul, end) != end - nul:
            return None
        raw = view[binary_end:nul]
        # Verify both checksums independently; only identical JSON can share validated geometry.
        if peer is not None and peer.metadata is not None and raw == peer.metadata[0]:
            metadata = peer.metadata
        else:
            if not _luks2_json_depth_ok(data, binary_end, nul):
                return None
            geometry = _luks2_metadata(raw, size, bound)
            if geometry is None:
                return None
            metadata = raw, geometry
    info = dict(
        header_offset=pos, sequence_id=seq, copy="secondary" if relative else "primary",
        metadata_copy_size_bytes=size, checksum_algorithm=algorithm.decode("ascii"),
        metadata_checksum_verified=complete, uuid=uuid.decode("ascii").lower(),
    )
    if label:
        info["label"] = label.decode("utf-8", errors="replace")
    if subsystem:
        info["subsystem"] = subsystem.decode("utf-8", errors="replace")
    return _Luks2Copy(info, metadata)


def _luks2_images(data: bytes, file_size: int) -> Iterator[tuple[int, dict[str, Any]]]:
    limit = len(data) - _LUKS2_BINARY_BYTES
    if limit < 0:
        return
    work = [len(data), len(data)]
    verified_bases: set[int] = set()
    clipped: dict[int, dict[str, Any]] = {}
    markers = merge(_magic_offsets(data, _LUKS2_PRIMARY), _magic_offsets(data, _LUKS2_SECONDARY))
    for pos in markers:
        if pos > limit:
            break
        size = _LUKS2_SIZE.unpack_from(data, pos + 8)[0]
        if not 0x4000 <= size <= 0x400000 or size & (size - 1):
            continue
        secondary = data[pos] == ord("S")
        base = pos - size if secondary else pos
        if base < 0 or base + 2 * size > file_size or base in verified_bases:
            continue
        if secondary and data.startswith(_LUKS2_PRIMARY, base) and _LUKS2_SIZE.unpack_from(data, base + 8)[0] == size:
            # The primary marker already led to both physical copies, even if its checksum failed.
            continue
        bound = file_size - base
        primary = _luks2_copy(data, base, size, 0, bound, work)
        backup = _luks2_copy(data, base, size, size, bound, work, peer=primary)
        if primary is None and backup is None:
            continue
        primary_ok = primary is not None and primary.metadata is not None
        backup_ok = backup is not None and backup.metadata is not None
        if backup is not None and (
            primary is None or (backup_ok, backup.header["sequence_id"]) > (primary_ok, primary.header["sequence_id"])
        ):
            selected = backup
        else:
            selected = primary
        assert selected is not None
        info = selected.header
        if selected.metadata is not None:
            info.update(selected.metadata[1])
        info["metadata_copies_verified"] = primary_ok + backup_ok
        if primary_ok or backup_ok:
            verified_bases.add(base)
            clipped.pop(base, None)
            yield base, info
        elif base in clipped or len(clipped) < _SIGNATURES_PER_KIND:
            clipped[base] = info
    yield from clipped.items()


class _ExfatGeometry(NamedTuple):
    size: int
    sector: int
    cluster: int
    partition_sector: int
    fat: int
    fat_size: int
    heap: int
    clusters: int
    root: int
    serial: int
    revision: int
    fats: int


def _exfat_sector(data: bytes, pos: int) -> _ExfatGeometry | None:
    if pos + 512 > len(data) or not data.startswith(b"\x55\xaa", pos + 510):
        return None
    partition, sectors, fat, fat_length, heap, clusters, root, serial, revision, _, sector_shift, shift, fats, _ = (
        _EXFAT_FIELDS.unpack_from(data, pos + 64)
    )
    if not 9 <= sector_shift <= 12 or shift > 25 - sector_shift or fats not in (1, 2) or not 0x100 <= revision <= 0x163:
        return None
    sector = 1 << sector_shift
    size = sectors * sector
    if (
        size < 1 << 20 or not 24 <= fat < fat + fat_length * fats <= heap < sectors
        or not 2 <= root <= clusters + 1 or clusters != min((sectors - heap) >> shift, 0xFFFFFFF5)
        or fat_length * sector < (clusters + 2) * 4
    ):
        return None
    return _ExfatGeometry(
        size, sector, sector << shift, partition, fat * sector, fat_length * sector, heap * sector,
        clusters, root, serial, revision, fats,
    )


def _exfat_rotate_sum(data: bytes, start: int, end: int, state: int = 0) -> int:
    view = memoryview(data)
    if end - start < 128 or data.count(b"\0", start, end) * 8 < (end - start) * 7:
        for value in view[start:end]:
            state = (((state >> 1) | ((state & 1) << 31)) + value) & 0xFFFFFFFF
        return state
    # A zero byte only rotates the state; don't visit long stretches of reserved padding one byte at a time.
    for run in _EXFAT_NONZERO_RUN.finditer(data, start, end):
        rotate = (run.start() - start) & 31
        state = (state >> rotate) | ((state << ((-rotate) & 31)) & 0xFFFFFFFF)
        start = run.end()
        for value in view[run.start():start]:
            state = (((state >> 1) | ((state & 1) << 31)) + value) & 0xFFFFFFFF
    rotate = (end - start) & 31
    return (state >> rotate) | ((state << ((-rotate) & 31)) & 0xFFFFFFFF)


def _exfat_boot_region(data: bytes, pos: int, sector: int, work: list[int]) -> bool | None:
    visible = len(data)
    for index in range(2, 10):
        signature = pos + index * sector - 4
        if signature >= visible:
            break
        if not data.startswith(_EXFAT_EXT_SIGNATURE[:visible - signature], signature):
            return None
    check_at = pos + 11 * sector
    if check_at >= visible:
        return False
    bucket = sector > 1024
    if work[bucket] < 11 * sector:
        return False
    work[bucket] -= 11 * sector
    state = _exfat_rotate_sum(data, pos, pos + 106)
    state = _exfat_rotate_sum(data, pos + 108, pos + 112, state)
    pattern = _LE_U32.pack(_exfat_rotate_sum(data, pos + 113, check_at, state))
    end = min(visible, check_at + sector)
    words, remaining = divmod(end - check_at, 4)
    if (
        data.count(pattern, check_at, end) != words
        or (remaining and not data.startswith(pattern[:remaining], end - remaining))
    ):
        return None
    return end == check_at + sector


def _exfat_link(data: bytes, fat: int, cluster: int, limit: int) -> int | None:
    pos = fat + cluster * 4
    if pos + 4 > len(data):
        return None
    entry = _LE_U32.unpack_from(data, pos)[0]
    return entry if 2 <= entry <= limit or entry == _EXFAT_LAST_CLUSTER else 0


def _exfat_chain(
    data: bytes, fat: int, limit: int, cluster: int, count: int | None, occupied: set[int], work: list[int],
) -> tuple[list[int], bool] | None:
    chain: list[int] = []
    if cluster in occupied:
        return None
    for index in range(min(_EXFAT_CHAIN_PROBE, work[4])):
        chain.append(cluster)
        occupied.add(cluster)
        work[4] -= 1
        following = _exfat_link(data, fat, cluster, limit)
        if following is None:
            break
        last = following == _EXFAT_LAST_CLUSTER
        if not following or following in occupied or (count is not None and last != (index + 1 == count)):
            return None
        if last:
            return chain, True
        cluster = following
    return chain, False


def _exfat_upcase(
    data: bytes, heap: int, cluster_size: int, chain: list[int], complete: bool, size: int, expected: int,
    work: list[int],
) -> bool | None:
    if work[2] < size:
        return False
    work[2] -= size
    checksum = codepoint = 0
    identity_run = False
    view = memoryview(data)
    for cluster in chain:
        count = min(size, cluster_size)
        start = heap + (cluster - 2) * cluster_size
        available = max(0, min(count, (len(data) - start) & ~1))
        end = start + available
        if codepoint >= 128 and not identity_run and data.find(b"\xff\xff", start, end) < 0:
            # Outside ASCII, a window without run markers consists entirely of literal words.
            codepoint += available // 2
            if codepoint > 65536:
                return None
        else:
            for (value,) in _LE_U16.iter_unpack(view[start:end]):
                if codepoint == 65536:
                    return None
                if identity_run:
                    run_end = codepoint + value
                    if not value or run_end > 65536 or (codepoint < 123 and run_end > 97):
                        return None
                    codepoint, identity_run = run_end, False
                elif value == 0xFFFF and codepoint != 0xFFFF:
                    identity_run = True
                else:
                    if codepoint < 128 and value != (codepoint - 32 if 97 <= codepoint <= 122 else codepoint):
                        return None
                    codepoint += 1
        if available < count:
            return False
        checksum = _exfat_rotate_sum(data, start, start + count, checksum)
        size -= count
    if size or not complete:
        return False
    return True if codepoint == 65536 and not identity_run and checksum == expected else None


def _exfat_root(
    data: bytes, base: int, geo: _ExfatGeometry, index: int, work: list[int],
) -> dict[str, Any] | None:
    fat = base + geo.fat + index * geo.fat_size
    visible = len(data)
    if fat + 1 < visible and not data.startswith(_EXFAT_FAT_PREFIX[:visible - fat - 1], fat + 1):
        return None
    info: dict[str, Any] = {
        "fat_probe_index": index, "fat_prefix_verified": fat + 8 <= visible,
        "root_metadata_checked": False, "root_directory_complete": False,
        "upcase_checksum_verified": False, "bitmap_bits_checked": 0, "bitmap_chain_checked": False,
    }
    heap = base + geo.heap
    limit = geo.clusters + 1
    occupied: set[int] = set()
    result = _exfat_chain(data, fat, limit, geo.root, None, occupied, work)
    if result is None:
        return None
    root_chain, chain_complete = result
    info["root_chain_checked"] = chain_complete
    remaining = min(_EXFAT_ROOT_PROBE_ENTRIES, work[3])
    bitmap: list[tuple[int, int] | None] = [None] * geo.fats
    upcase = None
    label = None
    for cluster in root_chain:
        if not remaining:
            break
        start = heap + (cluster - 2) * geo.cluster
        end = start + geo.cluster
        stop = min(end, visible, start + remaining * 32)
        for pos in range(start, stop - 31, 32):
            remaining -= 1
            work[3] -= 1
            kind = data[pos]
            if not kind:
                info["root_directory_complete"] = True
                break
            if kind == 0x83:
                length = data[pos + 1]
                if label is not None or length > 11:
                    return None
                label = data[pos + 2 : pos + 2 + length * 2].decode("utf-16-le", errors="replace")
            if kind not in (0x81, 0x82):
                continue
            first, size = _EXFAT_SYSTEM_ENTRY.unpack_from(data, pos + 20)
            if not 2 <= first <= limit or not 0 < size <= geo.clusters * geo.cluster:
                return None
            if kind == 0x81:
                which = data[pos + 1] & 1
                if which >= geo.fats or bitmap[which] is not None or size < (geo.clusters + 7) // 8:
                    return None
                bitmap[which] = first, size
            else:
                if upcase is not None or size & 1 or size > 2 * 65536:
                    return None
                upcase = first, size, _LE_U32.unpack_from(data, pos + 4)[0]
        if info["root_directory_complete"] or stop < end:
            break
    else:
        info["root_directory_complete"] = chain_complete
    if label is not None:
        info["volume_label"] = label
    checked = upcase is not None and None not in bitmap
    if info["root_directory_complete"] and not checked:
        return None
    info["root_metadata_checked"] = checked
    # The inactive TexFAT bitmap's contents and FAT links are stale; still reserve its named first cluster.
    for which, location in enumerate(bitmap):
        if location is not None and which != index:
            if location[0] in occupied:
                return None
            occupied.add(location[0])
    bitmap_chain: list[int] = []
    if (selected := bitmap[index]) is not None:
        first, size = selected
        result = _exfat_chain(data, fat, limit, first, (size + geo.cluster - 1) // geo.cluster, occupied, work)
        if result is None:
            return None
        bitmap_chain, info["bitmap_chain_checked"] = result
    if upcase is not None:
        first, size, expected = upcase
        result = _exfat_chain(data, fat, limit, first, (size + geo.cluster - 1) // geo.cluster, occupied, work)
        if result is None:
            return None
        upcase_chain, complete = result
        checksum = _exfat_upcase(data, heap, geo.cluster, upcase_chain, complete, size, expected, work)
        if checksum is None:
            return None
        info["upcase_checksum_verified"] = checksum
    if bitmap_chain:
        bits_checked = 0
        for allocated in occupied:
            octet, bit = divmod(allocated - 2, 8)
            chunk, offset = divmod(octet, geo.cluster)
            if chunk < len(bitmap_chain):
                at = heap + (bitmap_chain[chunk] - 2) * geo.cluster + offset
                if at < visible:
                    if not data[at] & (1 << bit):
                        return None
                    bits_checked += 1
        info["bitmap_bits_checked"] = bits_checked
    return info


def _exfat_origin(
    data: bytes, base: int, geo: _ExfatGeometry, pos: int, checksum: bool | None, work: list[int],
) -> tuple[tuple[bool, bool, bool, bool], dict[str, Any]] | None:
    backup_at = base + 12 * geo.sector
    from_backup = pos != base
    other = base if from_backup else backup_at
    companion = _exfat_sector(data, other) if data.startswith(_EXFAT_MARKER, other) else None
    paired = companion == geo
    other_ok = None
    if paired:
        other_ok = _exfat_boot_region(data, other, geo.sector, work)
    elif checksum is True and companion is not None and companion.sector == geo.sector:
        if _exfat_boot_region(data, other, geo.sector, work) is True:
            return None
    main, backup = (other_ok, checksum) if from_backup else (checksum, other_ok)
    flags = percent = None
    if main is not None:
        flags = _LE_U16.unpack_from(data, base + 106)[0]
        percent = data[base + 112]
        if (flags & 1 and geo.fats == 1) or 100 < percent < 255:
            main = flags = percent = None
    if main is None and backup is not True:
        return None
    active = 0 if geo.fats == 1 else flags & 1 if main is True and flags is not None else None
    best = None
    for index in range(geo.fats) if active is None else (active,):
        candidate = _exfat_root(data, base, geo, index, work)
        if candidate is not None and (
            best is None or (candidate["root_metadata_checked"], candidate["fat_prefix_verified"])
            > (best["root_metadata_checked"], best["fat_prefix_verified"])
        ):
            best = candidate
    if best is None:
        return None
    verified = (main is True) + (backup is True)
    best.update(
        size_bytes=geo.size, bytes_per_sector=geo.sector, cluster_size=geo.cluster, cluster_count=geo.clusters,
        partition_offset_sectors=geo.partition_sector, root_cluster=geo.root, volume_serial=geo.serial,
        version=f"{geo.revision >> 8}.{geo.revision & 255:02d}", fat_count=geo.fats, active_fat_index=active,
        boot_region="backup" if backup is True and main is not True else "main",
        boot_regions_verified=verified, boot_checksum_verified=bool(verified),
    )
    if main is True:
        best["volume_flags"] = flags
        if percent != 255:
            best["percent_in_use"] = percent
    return (verified == 2, best["root_metadata_checked"], best["fat_prefix_verified"], paired), best


def _exfat_filesystems(data: bytes, file_size: int) -> Iterator[tuple[int, dict[str, Any]]]:
    if file_size < 1 << 20:
        return
    # Slots: small-sector boot sum, large-sector boot sum, upcase bytes, root entries, FAT links.
    probes = max(4096, len(data) // 32)
    work = [len(data), len(data), len(data), probes, probes]
    consumed: set[int] = set()
    for pos in _magic_offsets(data, _EXFAT_MARKER):
        if pos in consumed or (geo := _exfat_sector(data, pos)) is None:
            continue
        earlier = pos - 12 * geo.sector
        origins = tuple(base for base in (pos, earlier) if 0 <= base <= file_size - geo.size)
        if not origins:
            continue
        checksum = _exfat_boot_region(data, pos, geo.sector, work)
        best = None
        tied = False
        for base in origins:
            result = _exfat_origin(data, base, geo, pos, checksum, work)
            if result is None:
                continue
            rank, info = result
            if not any(rank) and len(origins) > 1:
                continue  # An isolated boot region is identical at either position.
            if best is None or rank > best[0]:
                best = rank, base, info
                tied = False
            elif rank == best[0]:
                tied = True
        if best is not None and not tied:
            _, base, info = best
            consumed.add(base)
            consumed.add(base + 12 * geo.sector)
            yield base, info


class _Fat32Geometry(NamedTuple):
    sector: int
    cluster: int
    reserved: int
    copies: int
    fat_sectors: int
    active: int | None
    media: int
    hidden: int
    size: int
    clusters: int
    root: int
    info: int
    backup: int

    @property
    def data_offset(self) -> int:
        return (self.reserved + self.copies * self.fat_sectors) * self.sector


class _Fat32Chain(NamedTuple):
    status: int | None
    clusters: list[int]
    tail: int  # Normalized EOC, or the next cluster whose FAT entry was not read.

    @property
    def complete(self) -> bool:
        return self.tail == _FAT32_EOC


def _fat32_geometry(data: bytes | memoryview, pos: int, *, matched: bool = False) -> _Fat32Geometry | None:
    if not matched and _FAT32_MARKER.match(data, pos + _FAT32_SIGNATURE_OFFSET) is None:
        return None
    sector, spc, reserved, copies, media, hidden, total, fat, flags, version, root, info, backup = (
        _FAT32_BPB.unpack_from(data, pos + 11)
    )
    cluster = sector * spc
    clusters = (total - reserved - copies * fat) // spc
    active = flags & 15 if flags & 0x80 else None
    if info == 0xFFFF:
        info = 0
    if backup == 0xFFFF:
        backup = 0
    if (
        not reserved or not fat or cluster > 65536 or version or flags & 0xFF70
        or (active is not None and active >= copies)
        or not _FAT32_MIN_CLUSTERS <= clusters < 0x0FFFFFEF
        or fat * sector // 4 < clusters + 2 or not 2 <= root <= clusters + 1
        or info >= reserved or backup >= reserved or (info and backup == info)
    ):
        return None
    return _Fat32Geometry(
        sector, cluster, reserved, copies, fat, active, media, hidden, total * sector, clusters, root, info, backup,
    )


def _fat32_chain(
    read: Callable[[int, int], bytes | memoryview], fat: int, geo: _Fat32Geometry, work: list[int],
) -> _Fat32Chain | None:
    window = read(fat, geo.sector)
    if len(window) < _FAT32_HEADER.size:
        if len(window) >= 4 and _LE_U32.unpack_from(window)[0] & _FAT32_MASK != (0x0FFFFF00 | geo.media):
            return None
        return _Fat32Chain(None, [], geo.root)
    entry, status = _FAT32_HEADER.unpack_from(window)
    if entry & _FAT32_MASK != (0x0FFFFF00 | geo.media) or status & 0x03FFFFFF != 0x03FFFFFF:
        return None
    chain: list[int] = []
    seen = None
    cluster = geo.root
    page = 0
    for _ in range(min(work[0], _FAT32_CHAIN_LIMIT)):
        offset = cluster * 4
        next_page = offset & -geo.sector
        if next_page != page:
            page = next_page
            window = read(fat + page, geo.sector)
        index = offset - page
        if index + 4 > len(window):
            break
        work[0] -= 1
        chain.append(cluster)
        link = _LE_U32.unpack_from(window, index)[0] & _FAT32_MASK
        if link >= _FAT32_EOC:
            return _Fat32Chain(status & _FAT32_MASK, chain, _FAT32_EOC)
        if not 2 <= link <= geo.clusters + 1 or link == cluster or (seen is not None and link in seen):
            return None
        if seen is None:
            seen = {cluster}
        else:
            seen.add(cluster)
        cluster = link
    return _Fat32Chain(status & _FAT32_MASK, chain, cluster)


def _fat32_chain_agreement(left: _Fat32Chain, right: _Fat32Chain) -> bool | None:
    if left.complete and right.complete:
        return left.clusters == right.clusters
    if len(left.clusters) > len(right.clusters):
        left, right = right, left
    for lcluster, rcluster in zip(left.clusters, right.clusters, strict=False):
        if lcluster != rcluster:
            return False
    n = len(left.clusters)
    other_tail = right.clusters[n] if n < len(right.clusters) else right.tail
    return None if left.tail == other_tail else False


def _fat32_label(raw: bytes | memoryview) -> str:
    return str(raw, "ascii", errors="replace").rstrip(" ")


def _fat32_directory(
    read: Callable[[int, int], bytes | memoryview], start: int, geo: _Fat32Geometry,
    chain: _Fat32Chain, work: list[int],
) -> tuple[bool, int, str | None] | None:
    remaining = min(work[1], _FAT32_DIR_LIMIT)
    checked = 0
    label = None
    used: set[int] | None = None
    for cluster in chain.clusters:
        at = start + (cluster - 2) * geo.cluster
        if not remaining:
            break
        window = read(at, min(geo.cluster, remaining * 32))
        for pos in range(0, len(window) - 31, 32):
            checked += 1
            work[1] -= 1
            lead = window[pos]
            if not lead:
                return True, checked, label
            attrs = window[pos + 11]
            # FAT32 spec masks low 6 bits (ATTR_LONG_NAME_MASK = 0x3F) for LFN entries.
            if lead == 0xE5 or (attrs & 0x3F) == 0x0F:
                continue
            hi = _LE_U16.unpack_from(window, pos + 20)[0] & 0x0FFF
            first, size = _FAT32_SHORT_ENTRY.unpack_from(window, pos + 26)
            first |= hi << 16
            if attrs & 0x08:
                if attrs & 0x10 or first or size or label is not None:
                    return None
                label = _fat32_label(window[pos:pos + 11])
            elif (
                (first and not 2 <= first <= geo.clusters + 1) or (size and not first)
                or (attrs & 0x10 and (not first or size)) or size > geo.clusters * geo.cluster
            ):
                return None
            elif first:
                if used is None:
                    used = set(chain.clusters)
                    if not chain.complete:
                        used.add(chain.tail)
                if first in used:
                    return None
                used.add(first)
        if len(window) < geo.cluster:
            return False, checked, label
        remaining -= geo.cluster // 32
    return chain.complete and checked == len(chain.clusters) * (geo.cluster // 32), checked, label


def _fat32_fsinfo(
    read: Callable[[int, int], bytes | memoryview], base: int, geo: _Fat32Geometry, allocated: int,
) -> dict[str, Any]:
    if not geo.info:
        return {"fsinfo_status": "absent"}
    status = "not_visible"
    for sector in (geo.info, geo.backup + geo.info if geo.backup else 0):
        if not 0 < sector < geo.reserved:
            continue
        pos = base + sector * geo.sector
        info = read(pos, _FAT32_BOOT_BYTES)
        if len(info) < _FAT32_BOOT_BYTES:
            continue
        signature, free, next_free = _FAT32_INFO.unpack_from(info, 484)
        if (
            _LE_U32.unpack_from(info)[0] != 0x41615252 or signature != 0x61417272
            or _LE_U32.unpack_from(info, 508)[0] != 0xAA550000
        ):
            status = "invalid"
            continue
        result: dict[str, Any] = {"fsinfo_status": "verified", "fsinfo_offset": pos}
        # Hints age independently; do not replace the primary structure with a stale backup.
        if free <= geo.clusters - allocated:
            result["free_clusters_hint"] = free
        if 2 <= next_free <= geo.clusters + 1:
            result["next_free_cluster_hint"] = next_free
        return result
    return {"fsinfo_status": status}


def _fat32_origin(
    read: Callable[[int, int], bytes | memoryview], record: bytes | memoryview, base: int,
    geo: _Fat32Geometry, from_backup: bool, work: list[int],
) -> tuple[tuple[bool, bool, bool, bool], dict[str, Any]] | None:
    backup_status = "absent"
    if geo.backup:
        other = read(base if from_backup else base + geo.backup * geo.sector, _FAT32_BOOT_BYTES)
        if len(other) < _FAT32_BOOT_BYTES:
            backup_status = "not_visible"
        else:
            geometry = _fat32_geometry(other, 0)
            backup_status = "verified" if geometry == geo else "invalid" if geometry is None else "mismatch"
    if from_backup:
        # This record is the backup. Status describes the other copy, not the chosen record.
        boot_copy_status = {"primary_boot_status": backup_status}
    else:
        boot_copy_status = {"backup_boot_status": backup_status}
    indices = range(geo.copies) if geo.active is None else (geo.active,)
    chains = []
    invalid = False
    for index in indices:
        chain = _fat32_chain(read, base + (geo.reserved + index * geo.fat_sectors) * geo.sector, geo, work)
        if chain is None:
            invalid = True
        else:
            chains.append((index, chain))
    if not chains or (invalid and not any(chain.status is not None for _, chain in chains)):
        return None
    chains.sort(key=lambda pair: (pair[1].complete, len(pair[1].clusters), pair[1].status is not None), reverse=True)
    start = base + geo.data_offset
    selected = root = None
    examined = None
    for candidate in chains:
        candidate_chain = candidate[1]
        if (
            examined is not None and candidate_chain.clusters == examined.clusters
            and candidate_chain.tail == examined.tail
        ):
            continue
        examined = candidate_chain
        candidate_root = _fat32_directory(read, start, geo, candidate_chain, work)
        if candidate_root is not None and (root is None or candidate_root[0]):
            selected, root = candidate, candidate_root
            if root[0]:
                break
    if selected is None or root is None:
        return None
    index, chain = selected
    if from_backup and not chain.clusters and backup_status != "verified":
        return None
    root_checked, root_entries, label = root
    fsinfo = _fat32_fsinfo(read, base, geo, len(chain.clusters))
    info: dict[str, Any] = {
        "size_bytes": geo.size, "bytes_per_sector": geo.sector, "cluster_size": geo.cluster,
        "cluster_count": geo.clusters, "fat_sectors": geo.fat_sectors, "fat_count": geo.copies,
        "reserved_sectors": geo.reserved, "hidden_sectors": geo.hidden,
        "root_cluster": geo.root, "fat_mirrored": geo.active is None,
        "fat_copy": index, "fat_header_checked": chain.status is not None,
        "root_chain_checked": chain.complete, "root_clusters_checked": len(chain.clusters),
        "root_directory_checked": root_checked, "root_entries_checked": root_entries,
        "boot_copy": "backup" if from_backup else "primary", **boot_copy_status, **fsinfo,
    }
    if geo.backup:
        info["backup_boot_offset"] = base + geo.backup * geo.sector
    if geo.active is None and geo.copies > 1:
        if invalid:
            info["fat_root_chains_agree"] = False
        else:
            agreement = _fat32_chain_agreement(chains[0][1], chains[1][1])
            if agreement is not None:
                info["fat_root_chains_agree"] = agreement
    if chain.status is not None:
        info["clean_shutdown"] = bool(chain.status & 0x08000000)
        info["no_io_errors"] = bool(chain.status & 0x04000000)
    if record[66] == 0x29:
        info["volume_id"] = f"{_LE_U32.unpack_from(record, 67)[0]:08x}"
        if label is None:
            boot_label = _fat32_label(record[71:82])
            if boot_label and boot_label != "NO NAME":
                info.update(volume_label=boot_label, volume_label_source="boot")
    if label:
        info.update(volume_label=label, volume_label_source="root")
    rank = (root_checked, bool(chain.clusters), backup_status == "verified", fsinfo["fsinfo_status"] == "verified")
    return rank, info


def _fat32_filesystems(data: bytes, file_size: int, *, skip_root: bool = False) -> Iterator[tuple[int, dict[str, Any]]]:
    if file_size < _FAT32_MIN_CLUSTERS * _FAT32_BOOT_BYTES:
        return
    view = memoryview(data)

    def read(pos: int, length: int) -> memoryview:
        return view[pos:pos + length]

    work = [len(data) // 8, len(data) // 16]
    consumed: set[int] = set()
    for match in _FAT32_MARKER.finditer(data):
        pos = match.start() - _FAT32_SIGNATURE_OFFSET
        if pos in consumed or (geo := _fat32_geometry(data, pos, matched=True)) is None:
            continue
        backup_distance = geo.backup * geo.sector
        candidate_bases = (pos, pos - backup_distance) if backup_distance else (pos,)
        origins = tuple(base for base in candidate_bases if 0 <= base <= file_size - geo.size)
        best = None
        tied = False
        record = read(pos, _FAT32_BOOT_BYTES)
        for base in origins:
            if base in consumed or (skip_root and not base):
                continue
            result = _fat32_origin(read, record, base, geo, pos != base, work)
            if result is None:
                continue
            rank, info = result
            if not any(rank) and len(origins) > 1:
                continue
            if best is None or rank > best[0]:
                best, tied = (rank, base, info), False
            elif rank == best[0]:
                tied = True
        if best is not None and not tied:
            _, base, info = best
            consumed.add(base)
            if backup_distance:
                consumed.add(base + backup_distance)
            yield base, info


def _fat32_root(fd: int, data: bytes, size: int, path: str) -> dict[str, Any] | None:
    if len(data) >= size or size < _FAT32_MIN_CLUSTERS * _FAT32_BOOT_BYTES:
        return None
    view = memoryview(data)

    def read(pos: int, length: int) -> bytes | memoryview:
        if pos + length <= len(data):
            return view[pos:pos + length]
        return _pread_exact(fd, length, pos, path)

    work = [10 * _FAT32_CHAIN_LIMIT, 10 * _FAT32_DIR_LIMIT]
    record = read(0, _FAT32_BOOT_BYTES)
    geo = _fat32_geometry(record, 0)
    if geo is not None and geo.size <= size:
        result = _fat32_origin(read, record, 0, geo, False, work)
        if result is not None:
            return result[1]
    # Sector six is the recommended backup location when the primary BPB is unreadable.
    for sector in (512, 1024, 2048, 4096):
        if size < _FAT32_MIN_CLUSTERS * sector:
            break
        record = read(6 * sector, _FAT32_BOOT_BYTES)
        geo = _fat32_geometry(record, 0)
        if geo is not None and geo.sector == sector and geo.backup == 6 and geo.size <= size:
            result = _fat32_origin(read, record, 0, geo, True, work)
            if result is not None:
                return result[1]
    return None


class _LittlefsGeometry(NamedTuple):
    version: int
    block_size: int
    block_count: int
    name_max: int
    file_max: int
    attr_max: int

    @property
    def size(self) -> int:
        return self.block_size * self.block_count


class _LittlefsLog(NamedTuple):
    offset: int
    revision: int
    block_size: int
    superblock_present: bool
    geo: _LittlefsGeometry | None
    tail: tuple[int, int] | None
    commits: int
    complete: bool


def _littlefs_log(
    view: memoryview, start: int, work: list[int], block_size: int = 0,
) -> _LittlefsLog | None:
    at = start + 4
    if start < 0 or at + 4 > len(view):
        return None
    # Discovery requires the magic; peers and tail targets can be ordinary metadata blocks.
    name_end = at + len(_LITTLEFS_MARKER)
    live = view[at:name_end] == _LITTLEFS_MARKER
    if not live and not block_size:
        return None
    prev = _LITTLEFS_NAME_TAG if live else 0xFFFFFFFF
    if live:
        at = name_end
    confirmed_block_size = block_size
    budget = work[0]
    physical = start + block_size if block_size else None
    visible = min(len(view), start + min(block_size or _LITTLEFS_METADATA_LIMIT, _LITTLEFS_METADATA_LIMIT))
    crc_from = start
    commits = 0
    committed_live = False
    geometry = confirmed = None
    tail = committed_tail = None
    complete = False
    while at + 4 <= visible and budget >= 4:
        budget -= 4
        tag = _LITTLEFS_TAG.unpack_from(view, at)[0] ^ prev
        if not tag or tag & 0x80000000:
            complete = True
            break
        kind, ident, size = tag >> 20, (tag >> 10) & 0x3FF, tag & 0x3FF
        body = at + 4
        end = body + (size if size != 0x3FF else 0)
        if physical is not None and end > physical:
            complete = True
            break
        if kind in (0x500, 0x501):
            if ident != 0x3FF or not 4 <= size < 0x3FF:
                complete = True
                break
            if body + 4 > visible or budget < 4:
                break
            budget -= 4
            # littlefs stores the raw reflected CRC state. Neither the CRC word nor its padding is hashed.
            if zlib.crc32(view[crc_from:body]) ^ 0xFFFFFFFF != _LE_U32.unpack_from(view, body)[0]:
                complete = True
                break
            commits += 1
            committed_live = live
            confirmed = geometry if live else None
            if confirmed is not None and confirmed.block_size == block_size:
                confirmed_block_size = block_size
            committed_tail = tail
            prev = tag ^ ((kind & 1) << 31)
            crc_from = at = end
            continue
        if end > visible or end - body > budget:
            break
        budget -= end - body
        if ident == 0:
            if kind < 0x100:
                live = kind == 0x0FF and size == 8 and view[body:end] == b"littlefs"
            elif kind in (0x401, 0x4FF):
                live, geometry = False, None
            elif kind in (0x200, 0x201, 0x202):
                geometry = _LittlefsGeometry(*_LITTLEFS_SUPER.unpack_from(view, body)) if (
                    kind == 0x201 and size == _LITTLEFS_SUPER.size
                ) else None
                if geometry is not None and physical is None:
                    block_size = geometry.block_size
                    if not _LITTLEFS_MIN_BLOCK <= block_size or end > start + block_size:
                        break
                    physical = start + block_size
                    visible = min(visible, physical)
        elif kind in (0x600, 0x601) and ident == 0x3FF:
            if size != _LITTLEFS_PAIR.size:
                complete = True
                break
            pair = _LITTLEFS_PAIR.unpack_from(view, body)
            tail = None if pair == (0xFFFFFFFF, 0xFFFFFFFF) else pair
        # Forward CRCs govern append safety, not the validity of the current commit.
        prev, at = tag, end
    work[0] = budget
    if not commits or not confirmed_block_size:
        return None
    complete |= physical is not None and visible == physical and at + 4 > physical
    return _LittlefsLog(
        start, _LE_U32.unpack_from(view, start)[0], block_size, committed_live, confirmed, committed_tail,
        commits, complete,
    )


def _littlefs_pick(first: _LittlefsLog | None, second: _LittlefsLog | None) -> _LittlefsLog | None:
    if first is None or (second is not None and 0 < ((second.revision - first.revision) & 0xFFFFFFFF) < 1 << 31):
        return second
    return first


def _littlefs_peer_header(view: memoryview, start: int, block_size: int) -> bool:
    # A damaged CRC can leave enough of the adjacent superblock to identify the origin.
    at = start + 4 + len(_LITTLEFS_SUPER_PREFIX)
    return (
        at + _LITTLEFS_PAIR.size <= len(view)
        and view[start + 4:at] == _LITTLEFS_SUPER_PREFIX
        and _LITTLEFS_PAIR.unpack_from(view, at) == (_LITTLEFS_VERSION, block_size)
    )


def _littlefs_fits(geo: _LittlefsGeometry, size: int) -> bool:
    return (
        geo.version == _LITTLEFS_VERSION and geo.block_count >= 2 and geo.size <= size
        and 1 <= geo.name_max <= 1022 and 1 <= geo.file_max <= 0x7FFFFFFF and 1 <= geo.attr_max <= 1022
    )


def _littlefs_chain(
    view: memoryview, base: int, bound: int, first: _LittlefsLog, copies: int, work: list[int],
) -> tuple[dict[str, Any], set[int]] | None:
    block_size = first.block_size
    selected = first
    pair = (0, 1)
    seen = {0, 1}
    pairs = 1
    available_blocks = (bound - base) // block_size
    furthest = 1
    latest: tuple[_LittlefsLog, tuple[int, int], int] | None = None
    status = "end"
    while True:
        if selected.superblock_present:
            geo = selected.geo
            if (
                geo is None or geo.block_size != block_size or not _littlefs_fits(geo, bound - base)
                or furthest >= geo.block_count
            ):
                return None
            available_blocks = geo.block_count
            latest = selected, pair, copies
        if selected.tail is None:
            break
        left, right = selected.tail
        last = max(left, right)
        if left == right or left in seen or right in seen or last >= available_blocks:
            return None
        if pairs == _LITTLEFS_PAIR_LIMIT:
            status = "bounded"
            break
        a, b = base + left * block_size, base + right * block_size
        first_log = _littlefs_log(view, a, work, block_size)
        second_log = _littlefs_log(view, b, work, block_size)
        following = _littlefs_pick(first_log, second_log)
        if following is None:
            status = "not_visible" if max(a, b) + block_size > len(view) else "no_verified_metadata"
            break
        pair, selected = (left, right), following
        copies = sum(log is not None and log.geo is not None for log in (first_log, second_log))
        seen.update(pair)
        furthest = max(furthest, last)
        pairs += 1
    if latest is None:
        return None
    selected, pair, copies = latest
    geo = selected.geo
    assert geo is not None
    return {
        "version": "2.1", "size_bytes": geo.size, "block_size": block_size, "block_count": geo.block_count,
        "name_max": geo.name_max, "file_max": geo.file_max, "attr_max": geo.attr_max,
        "superblock_offset": selected.offset, "superblock_revision": selected.revision,
        "superblock_commits_verified": selected.commits, "superblock_log_complete": selected.complete,
        "superblock_copy_offsets": [base + block * block_size for block in pair], "superblock_copies_verified": copies,
        "superblock_pairs_checked": pairs, "superblock_chain_status": status,
    }, {base + block * block_size for block in seen}


def _littlefs_filesystems(data: bytes, file_size: int) -> Iterator[tuple[int, dict[str, Any]]]:
    if file_size < 2 * _LITTLEFS_MIN_BLOCK:
        return
    view = memoryview(data)
    work = [2 * len(data)]
    consumed: set[int] = set()
    for match in _magic_offsets(data, _LITTLEFS_MARKER):
        pos = match - 4
        if pos in consumed or (candidate := _littlefs_log(view, pos, work)) is None:
            continue
        block = candidate.block_size
        candidates = tuple(base for base in (pos, pos - block) if 0 <= base <= file_size - 2 * block)
        best = None
        tied = False
        for base in candidates:
            if base in consumed:
                continue
            primary = base == pos
            peer_at = pos + block if primary else base
            peer = _littlefs_log(view, peer_at, work, block)
            selected = _littlefs_pick(candidate, peer) if primary else _littlefs_pick(peer, candidate)
            assert selected is not None  # one copy is the discovered candidate
            paired = peer is not None
            rank = paired, paired or _littlefs_peer_header(view, peer_at, block), base == 0
            alternate = pos - block if primary else pos
            required = candidate.geo.size if candidate.geo is not None else 2 * block
            if not any(rank) and 0 <= alternate <= file_size - required:
                continue
            copies = int(candidate.geo is not None) + int(peer is not None and peer.geo is not None)
            if best is None or rank > best[0]:
                best, tied = (rank, base, selected, copies), False
            elif rank == best[0]:
                tied = True
        if best is not None and not tied:
            _, base, selected, copies = best
            result = _littlefs_chain(view, base, file_size, selected, copies, work)
            if result is not None:
                info, claimed = result
                consumed.update(claimed)
                yield base, info


class _NtfsGeometry(NamedTuple):
    size: int
    sector: int
    cluster: int
    mft: int
    mirror: int
    record: int
    index: int
    hidden_sectors: int
    serial: int

    @property
    def backup_offsets(self) -> tuple[int, ...]:
        # The BPB can be at the beginning or in the last 512 bytes of the reserved logical sector.
        return (self.size,) if self.sector == 512 else (self.size, self.size + self.sector - 512)


class _NtfsBoot(NamedTuple):
    geometry: _NtfsGeometry
    signed: bool
    checksummed: bool


def _ntfs_boot(data: bytes, pos: int) -> _NtfsBoot | None:
    if pos + _NTFS_BOOT_BYTES > len(data) or not data.startswith(_NTFS_MAGIC, pos + 3):
        return None
    sector = _LE_U16.unpack_from(data, pos + 11)[0]
    spc = data[pos + 13]
    if (
        sector not in (512, 1024, 2048, 4096) or not spc or 128 < spc < 244
        or _NONZERO_BYTE.search(data, pos + 14, pos + 21)
        or _LE_U16.unpack_from(data, pos + 22)[0] or _LE_U32.unpack_from(data, pos + 32)[0]
    ):
        return None
    spc = 1 << (256 - spc) if spc > 128 else spc
    cluster = sector * spc
    if spc & (spc - 1) or cluster > 2 << 20:
        return None
    sectors, mft, mirror, record_code, index_code, serial, checksum = _NTFS_BOOT_FIELDS.unpack_from(data, pos + 40)
    record = 1 << -record_code if record_code < 0 else record_code * cluster
    index = 1 << -index_code if index_code < 0 else index_code * cluster
    if (
        not 512 <= record <= _NTFS_MAX_RECORD or record & (record - 1)
        or not 512 <= index <= 2 << 20 or index & (index - 1)
        or not 0 < sectors < 1 << 63 or not mft or not mirror
    ):
        return None
    size = sectors * sector
    first, second = mft * cluster, mirror * cluster
    mirror_length = max(4 * record, cluster)
    if (
        min(first, second) < 8192 or first + max(record, cluster) > size or second + mirror_length > size
        or (first < second + mirror_length and second < first + record)
        or (checksum and sum(_NTFS_BOOT_WORDS.unpack_from(data, pos)) & 0xFFFFFFFF != checksum)
    ):
        return None
    hidden = _LE_U32.unpack_from(data, pos + 28)[0]
    geometry = _NtfsGeometry(size, sector, cluster, mft, mirror, record, index, hidden, serial)
    return _NtfsBoot(geometry, data.startswith(b"\x55\xaa", pos + 510), bool(checksum))


def _ntfs_record(
    raw: bytes | bytearray | memoryview, number: int, length: int, work: list[int],
) -> tuple[bytes | bytearray | memoryview, int, int] | Literal[False] | None:
    visible = len(raw)
    if visible < 4:
        return False if raw == b"FILE"[:visible] else None
    if _LE_U32.unpack_from(raw)[0] != _NTFS_FILE_MAGIC:
        return None
    if visible < _NTFS_RECORD_FIELDS.size:
        return False
    usa, count, attr, flags, used, total, parent, entry = _NTFS_RECORD_FIELDS.unpack_from(raw)
    usa_end = usa + 2 * count
    if (
        entry != number or parent or flags & 3 != 1 or total != length or count != length // _NTFS_MST_STRIDE + 1
        or usa < _NTFS_RECORD_FIELDS.size or usa & 1 or usa_end > _NTFS_MST_STRIDE - 2
        or not usa_end <= attr <= used - 4 or attr & 7 or used > length
    ):
        return None
    if usa_end > visible:
        return False
    sentinel = _LE_U16.unpack_from(raw, usa)[0]
    if sentinel in (0, 0xFFFF):
        return None
    bucket = length > 4096
    if work[bucket] < visible:
        return False
    work[bucket] -= visible
    for end in range(_NTFS_MST_STRIDE, visible + 1, _NTFS_MST_STRIDE):
        if _LE_U16.unpack_from(raw, end - 2)[0] != sentinel:
            return None
    if visible < length:
        if visible % _NTFS_MST_STRIDE == _NTFS_MST_STRIDE - 1 and raw[-1] != sentinel & 0xFF:
            return None
        return False
    if used > _NTFS_MST_STRIDE - 2:
        fixed = bytearray(memoryview(raw)[: (used + 1) & ~1])
        for i, word in enumerate(range(_NTFS_MST_STRIDE - 2, used, _NTFS_MST_STRIDE), 1):
            fixed[word:word + 2] = raw[usa + i * 2:usa + i * 2 + 2]
        raw = fixed
    return raw, attr, used


def _ntfs_mft_runs(
    raw: bytes | bytearray | memoryview, pos: int, end: int, clusters: int, geo: _NtfsGeometry,
) -> list[tuple[int, int]] | None:
    runs = []
    lcn = 0
    cluster_count = geo.size // geo.cluster
    remaining = clusters
    mirror_end = geo.mirror + max(1, (4 * geo.record + geo.cluster - 1) // geo.cluster)
    view = memoryview(raw)
    while pos < end:
        field = raw[pos]
        if not field:
            break
        length_bytes, offset_bytes = field & 15, field >> 4
        pos += 1
        mid = pos + length_bytes
        stop = mid + offset_bytes
        if not 1 <= length_bytes <= 8 or not 1 <= offset_bytes <= 8 or stop > end:
            return None
        length = int.from_bytes(view[pos:mid], "little", signed=True)
        lcn += int.from_bytes(view[mid:stop], "little", signed=True)
        limit = lcn + length
        if (
            not 0 < length <= remaining or not 0 < lcn < limit <= cluster_count
            or (lcn < mirror_end and geo.mirror < limit)
        ):
            return None
        # Keep half-open physical extents in VCN order, merging adjacent mapping pairs.
        if runs and runs[-1][1] == lcn:
            runs[-1] = runs[-1][0], limit
        else:
            runs.append((lcn, limit))
        remaining -= length
        pos = stop
    if (
        pos == end or remaining or not runs or runs[0][0] != geo.mft
        or (runs[0][1] - geo.mft) * geo.cluster < geo.record
        or (len(runs) > 1 and not _sort_disjoint_extents(runs.copy()))
    ):
        return None
    return runs


def _ntfs_system_record(
    raw: bytes | bytearray | memoryview, number: int, geo: _NtfsGeometry, work: list[int],
) -> dict[str, Any] | Literal[False] | None:
    record = _ntfs_record(raw, number, geo.record, work)
    if record is None or record is False:
        return record
    raw, pos, used = record
    standard = filename = has_attribute_list = more_extents = False
    info: dict[str, Any] = {}
    expected_name = b"$\0M\0F\0T\0" if number == 0 else b"$\0V\0o\0l\0u\0m\0e\0"
    while pos + 4 <= used:
        kind = _LE_U32.unpack_from(raw, pos)[0]
        if kind == 0xFFFFFFFF:
            required = "runs" if number == 0 else "version"
            if more_extents and not has_attribute_list:
                return None
            return info if standard and filename and required in info else None
        if pos + _NTFS_ATTR.size > used:
            return None
        kind, size, nonresident, name_length, name_at, flags, _ = _NTFS_ATTR.unpack_from(raw, pos)
        minimum = 64 if nonresident else 24
        if (
            not 0x10 <= kind <= 0x100 or kind & 15 or nonresident > 1
            or size < minimum or size & 7 or pos + size > used
        ):
            return None
        name_end = minimum
        if name_length:
            name_end = name_at + 2 * name_length
            if not minimum <= name_at < name_end <= size:
                return None
        if kind == 0x20 and not name_length:
            has_attribute_list = True
        if nonresident:
            low, high, run_at, allocated, length, initialized = _NTFS_NONRESIDENT.unpack_from(raw, pos + 16)
            if not name_end <= run_at < size:
                return None
            if number == 0 and kind == 0x80 and not name_length and not low:
                if (
                    "runs" in info or flags or allocated % geo.cluster
                    or not 4 * geo.record <= initialized <= length <= allocated <= geo.size
                    or not high < allocated // geo.cluster
                ):
                    return None
                runs = _ntfs_mft_runs(raw, pos + run_at, pos + size, high + 1, geo)
                if runs is None:
                    return None
                more_extents = high + 1 < allocated // geo.cluster
                info["runs"] = runs
        else:
            value_len = _LE_U32.unpack_from(raw, pos + 16)[0]
            value_at = _LE_U16.unpack_from(raw, pos + 20)[0]
            if not name_end <= value_at <= value_at + value_len <= size:
                return None
            at = pos + value_at
            if kind == 0x10 and not name_length:
                standard = value_len >= 48
            elif kind == 0x30 and not name_length:
                if value_len < 66 or 66 + 2 * raw[at + 64] > value_len:
                    return None
                if (
                    raw[at + 64] * 2 == len(expected_name)
                    and raw[at + 66:at + 66 + len(expected_name)] == expected_name
                ):
                    filename = True
            elif number == 3 and kind == 0x60 and not name_length:
                if value_len & 1:
                    return None
                info["volume_label"] = str(memoryview(raw)[at:at + value_len], "utf-16-le", errors="replace")
            elif number == 3 and kind == 0x70 and not name_length:
                if value_len < 12 or "version" in info:
                    return None
                info["version"] = raw[at + 8], raw[at + 9]
                info["volume_flags"] = _LE_U16.unpack_from(raw, at + 10)[0]
        pos += size
    return None


def _ntfs_record_bytes(
    data: bytes, pos: int, size: int, probe: Callable[[int, int], bytes] | None,
) -> bytes | memoryview:
    if probe is not None and pos + size > len(data):
        return probe(pos, size)
    return memoryview(data)[pos:pos + size]


def _ntfs_volume_record(
    data: bytes, base: int, geo: _NtfsGeometry, runs: list[tuple[int, int]], probe: Callable[[int, int], bytes] | None,
) -> bytes | bytearray | memoryview:
    skip = 3 * geo.record
    remaining = geo.record
    joined = None
    for start, limit in runs:
        extent_bytes = (limit - start) * geo.cluster
        if skip >= extent_bytes:
            skip -= extent_bytes
            continue
        length = min(remaining, extent_bytes - skip)
        fragment = _ntfs_record_bytes(data, base + start * geo.cluster + skip, length, probe)
        if length == geo.record:
            return fragment
        if joined is None:
            joined = bytearray()
        joined.extend(fragment)
        remaining -= length
        if not remaining or len(fragment) < length:
            break
        skip = 0
    return joined if joined is not None else b""


def _ntfs_details(
    data: bytes, base: int, boot: _NtfsBoot, from_backup: bool, backup_at: int | None, work: list[int],
    probe: Callable[[int, int], bytes] | None = None,
) -> dict[str, Any] | None:
    geo = boot.geometry
    primary = _ntfs_system_record(
        _ntfs_record_bytes(data, base + geo.mft * geo.cluster, geo.record, probe), 0, geo, work,
    )
    mirror = _ntfs_system_record(
        _ntfs_record_bytes(data, base + geo.mirror * geo.cluster, geo.record, probe), 0, geo, work,
    )
    active = primary or mirror
    if not active and (primary is None or mirror is None or not (boot.signed or boot.checksummed)):
        return None
    info: dict[str, Any] = {
        "size_bytes": geo.size, "bytes_per_sector": geo.sector, "cluster_size": geo.cluster,
        "mft_cluster": geo.mft, "mft_mirror_cluster": geo.mirror,
        "mft_record_size": geo.record, "index_record_size": geo.index,
        "volume_serial": f"{geo.serial:016x}", "hidden_sectors": geo.hidden_sectors,
        "boot_copy": "backup" if from_backup else "primary", "boot_signature_present": boot.signed,
        "boot_checksum_verified": boot.checksummed,
        "mft_record_copy": "primary" if primary else "mirror" if mirror else None,
        "mft_records_verified": bool(primary) + bool(mirror), "volume_record_checked": False,
    }
    if backup_at is not None:
        info["backup_boot_offset"] = backup_at
    if not active:
        return info
    volume = _ntfs_system_record(_ntfs_volume_record(data, base, geo, active["runs"], probe), 3, geo, work)
    source = "primary"
    if not volume:
        mirror_volume = _ntfs_record_bytes(data, base + geo.mirror * geo.cluster + 3 * geo.record, geo.record, probe)
        other = _ntfs_system_record(mirror_volume, 3, geo, work)
        if other:
            volume, source = other, "mirror"
        elif volume is None and other is None:
            return None
    if volume:
        if volume.pop("version") != (3, 1):
            return None
        info.update(volume, version="3.1", volume_record_checked=True, volume_record_copy=source)
    return info


def _ntfs_backup(
    data: bytes, base: int, geo: _NtfsGeometry, bound: int, probe: Callable[[int, int], bytes] | None = None,
) -> int | None:
    for relative in geo.backup_offsets:
        pos = base + relative
        if pos + _NTFS_BOOT_BYTES > bound:
            continue
        if pos + _NTFS_BOOT_BYTES <= len(data):
            copy = _ntfs_boot(data, pos)
        elif probe is not None:
            copy = _ntfs_boot(probe(pos, _NTFS_BOOT_BYTES), 0)
        else:
            continue
        if copy is not None and copy.geometry == geo and (copy.signed or copy.checksummed):
            return pos
    return None


def _ntfs_filesystems(data: bytes, file_size: int, *, skip_root: bool = False) -> Iterator[tuple[int, dict[str, Any]]]:
    work = [2 * len(data), 2 * len(data)]
    consumed: set[int] = set()
    for found in _NTFS_MARKER.finditer(data, 3):
        pos = found.start() - 3
        if pos in consumed or (boot := _ntfs_boot(data, pos)) is None:
            continue
        geo = boot.geometry
        origins = tuple(base for base in (pos, *(pos - off for off in geo.backup_offsets))
                        if 0 <= base <= file_size - geo.size)
        best = None
        tied = False
        for base in origins:
            if base in consumed or (skip_root and not base):
                continue
            from_backup = base != pos
            if from_backup:
                if not (boot.signed or boot.checksummed):
                    continue
                backup_at = pos
                primary = _ntfs_boot(data, base)
                paired = primary is not None and primary.geometry == geo
            else:
                backup_at = _ntfs_backup(data, base, geo, file_size)
                paired = backup_at is not None
            info = _ntfs_details(data, base, boot, from_backup, backup_at, work)
            if info is None:
                continue
            rank = info["volume_record_checked"], bool(info["mft_records_verified"]), paired
            if not any(rank) and (from_backup or len(origins) != 1):
                continue
            if best is None or rank > best[0]:
                best, tied = (rank, base, info), False
            elif rank == best[0]:
                tied = True
        if best is not None and not tied:
            _, base, info = best
            consumed.add(base)
            consumed.update(base + off for off in geo.backup_offsets)
            yield base, info


def _ntfs_root(fd: int, data: bytes, size: int, path: str) -> dict[str, Any] | None:
    if len(data) >= size or size < 8192:
        return None

    def probe(offset: int, length: int) -> bytes:
        return _pread_exact(fd, length, offset, path)

    work = [8 * 4096, 8 * _NTFS_MAX_RECORD]
    boot = _ntfs_boot(data, 0)
    if boot is not None and boot.geometry.size <= size:
        backup = _ntfs_backup(data, 0, boot.geometry, size, probe)
        if (info := _ntfs_details(data, 0, boot, False, backup, work, probe)) is not None:
            return info
    # An outer volume with a lost primary can identify itself from the last logical sector.
    if size % _NTFS_BOOT_BYTES:
        return None
    tail = probe(size - 4096, 4096)
    for off in (0, 2048, 3072, 3584):
        copy = _ntfs_boot(tail, off)
        if copy is None or not (copy.signed or copy.checksummed):
            continue
        pos = size - 4096 + off
        if copy.geometry.size + copy.geometry.sector == size and pos in copy.geometry.backup_offsets:
            if (info := _ntfs_details(data, 0, copy, True, pos, work, probe)) is not None:
                return info
    return None


class _VmdkHeader(NamedTuple):
    version: int
    flags: int
    capacity: int
    grain: int
    descriptor: int
    descriptor_size: int
    entries_per_table: int
    redundant: int
    directory: int
    overhead: int
    dirty: int

    @property
    def grains(self) -> int:
        return (self.capacity + self.grain - 1) // self.grain

    @property
    def directories(self) -> int:
        return (self.grains + self.entries_per_table - 1) // self.entries_per_table


class _VmdkScan(NamedTuple):
    prefix: bytes
    size: int
    tail: bytes

    def window(self, offset: int, length: int) -> tuple[bytes, int, int]:
        """Return the available prefix of a range from the stable-read windows."""
        tail_at = self.size - len(self.tail)
        if offset >= tail_at and self.tail:
            index = offset - tail_at
            return self.tail, index, max(0, min(length, len(self.tail) - index))
        end = offset + length
        if self.tail and end > len(self.prefix) >= tail_at:
            # Only requests crossing the seam need a copy; either window alone handles the rest.
            joined = self.prefix[offset:] + self.tail[len(self.prefix) - tail_at : end - tail_at]
            return joined, 0, len(joined)
        return self.prefix, offset, max(0, min(length, len(self.prefix) - offset))

    def positions(self) -> Iterator[int]:
        yield from _magic_offsets(self.prefix, _VMDK_MARKER)
        if not self.tail:
            return
        tail_at = self.size - len(self.tail)
        joined_at = len(self.prefix) - tail_at
        if joined_at < 0:
            yield self.size - 2 * _VMDK_SECTOR
            return
        # Split the search by first visibility, including an eight-byte signature crossing the cut.
        before = self.prefix[-7:]
        seam = before + self.tail[joined_at : joined_at + 7]
        for offset in _magic_offsets(seam, _VMDK_MARKER):
            yield len(self.prefix) - len(before) + offset
        for match in _VMDK_MARKER.finditer(self.tail, joined_at):
            yield tail_at + match.start()


def _vmdk_header(data: bytes, pos: int, bound: int) -> _VmdkHeader | None:
    if pos + _VMDK_SECTOR > len(data):
        return None
    version, flags, capacity, grain, desc, desc_size, entries, mirror, gd, overhead, dirty, newline, codec = (
        _VMDK_SPARSE.unpack_from(data, pos)
    )
    compressed = bool(flags & _VMDK_COMPRESSED)
    if (
        not 1 <= version <= 3 or flags & ~0x30007 or not 0 < capacity <= 1 << 32
        or not 8 < grain <= 1 << 21 or grain & (grain - 1)
        or not 0 < entries <= 512 or entries & (entries - 1)
        or not overhead or overhead % grain or overhead * _VMDK_SECTOR > bound
        or dirty > 1 or (flags & 1 and newline != b"\n \r\n") or codec != int(compressed)
        or bool(flags & _VMDK_MARKED) != compressed or (version == 1 and flags & _VMDK_ZERO_GRAIN)
        or bool(mirror) != bool(flags & _VMDK_REDUNDANT)
        or (gd == _VMDK_GD_AT_END and not compressed) or not gd
        or bool(desc) != bool(desc_size) or desc + desc_size > overhead
        or _NONZERO_BYTE.search(data, pos + _VMDK_SPARSE.size, pos + _VMDK_SECTOR)
    ):
        return None
    return _VmdkHeader(version, flags, capacity, grain, desc, desc_size, entries, mirror, gd, overhead, dirty)


def _vmdk_descriptor(
    scan: _VmdkScan, base: int, header: _VmdkHeader, work: list[int],
) -> dict[str, Any] | None:
    if not header.descriptor:
        return {"descriptor_status": "absent"}
    offset = base + header.descriptor * _VMDK_SECTOR
    size = header.descriptor_size * _VMDK_SECTOR
    data, pos, visible = scan.window(offset, min(size, _VMDK_PROBE_BYTES))
    if visible > work[0]:
        return None
    work[0] -= visible
    end = pos + visible
    nul = data.find(b"\0", pos, end) if visible else -1
    if nul >= 0:
        if _NONZERO_BYTE.search(data, nul, end):
            return None
        if nul == pos:
            return {"descriptor_status": "empty" if visible == size else "unverified"}
    elif visible < size:
        return {"descriptor_status": "unverified"}
    values: dict[bytes, bytes] = {}
    extents = []
    text_end = nul if nul >= 0 else end
    cur = pos
    while cur < text_end:
        nl = data.find(b"\n", cur, text_end)
        if nl < 0:
            raw = data[cur:text_end]
            cur = text_end
        else:
            raw = data[cur:nl]
            cur = nl + 1
        line = raw.strip(b" \t\r")
        if not line or line.startswith(b"#"):
            continue
        if extent := _VMDK_DESC_EXTENT.fullmatch(line):
            extents.append(int(extent[1]))
            continue
        key, sep, value = line.partition(b"=")
        key = key.strip().lower()
        if not sep:
            return None
        if key in (b"version", b"cid", b"parentcid", b"createtype"):
            if key in values:
                return None
            values[key] = value.strip()
    kind = values.get(b"createtype", b"")
    compressed = bool(header.flags & _VMDK_COMPRESSED)
    if (
        values.get(b"version") not in (b"1", b"2", b"3")
        or not _VMDK_DESC_CID.fullmatch(values.get(b"cid", b""))
        or not _VMDK_DESC_CID.fullmatch(values.get(b"parentcid", b""))
        or kind.lower() != (b'"streamoptimized"' if compressed else b'"monolithicsparse"')
        or len(extents) != 1 or not 0 < extents[0] <= header.capacity < extents[0] + header.grain
    ):
        return None
    return {
        "descriptor_status": "checked", "has_parent": values[b"parentcid"].lower() != b"ffffffff",
        "virtual_size_bytes": extents[0] * _VMDK_SECTOR,
    }


def _vmdk_meta_marker(scan: _VmdkScan, offset: int, kind: int, sectors: int) -> bool | None:
    data, pos, visible = scan.window(offset, _VMDK_META_MARKER.size)
    if visible < _VMDK_META_MARKER.size:
        return False
    count, size, marker = _VMDK_META_MARKER.unpack_from(data, pos)
    return True if count == sectors and not size and marker == kind else None


def _vmdk_grain(
    scan: _VmdkScan, base: int, header: _VmdkHeader, sector: int, lba: int, bound: int,
) -> tuple[int, bool] | None:
    if sector < header.overhead:
        return None
    start = sector * _VMDK_SECTOR
    if not header.flags & _VMDK_COMPRESSED:
        end = start + header.grain * _VMDK_SECTOR
        return (end, False) if end <= bound else None
    minimum = start + _VMDK_GRAIN_MARKER.size + 8
    if minimum > bound:
        return None
    data, pos, visible = scan.window(base + start, _VMDK_GRAIN_MARKER.size + 2)
    if visible < _VMDK_GRAIN_MARKER.size:
        return minimum, False
    logical, size = _VMDK_GRAIN_MARKER.unpack_from(data, pos)
    end = start + _VMDK_GRAIN_MARKER.size + size
    if logical != lba or not 8 <= size <= 2 * header.grain * _VMDK_SECTOR or end > bound:
        return None
    if visible >= _VMDK_GRAIN_MARKER.size + 2:
        cmf, flg = data[pos + 12], data[pos + 13]
        if cmf & 15 != 8 or cmf >> 4 > 7 or flg & 32 or ((cmf << 8) | flg) % 31:
            return None
    return end, True


class _VmdkDirectoryProbe(NamedTuple):
    directories_checked: int
    grains_checked: int
    grain_markers_checked: int
    minimum_bytes: int
    values: dict[int, int]
    sparse_directories: set[int]
    table_ranges: list[tuple[int, int]]


def _vmdk_directory(
    scan: _VmdkScan, base: int, header: _VmdkHeader, directory: int, bound: int,
    occupied: list[tuple[int, int]], work: list[int], *, footer: bool,
) -> _VmdkDirectoryProbe | None:
    slots = min(header.directories, _VMDK_GD_PROBE)
    data, pos, visible = scan.window(base + directory * _VMDK_SECTOR, slots * 4)
    dirs = visible // 4
    if dirs > work[1]:
        return None
    work[1] -= dirs
    count = markers = 0
    minimum = max(header.overhead, max(end for _, end in occupied)) * _VMDK_SECTOR
    table_ranges = []
    grain_ranges = []
    values: dict[int, int] = {}
    sparse_directories: set[int] = set()
    table_sectors = (header.entries_per_table * 4 + _VMDK_SECTOR - 1) // _VMDK_SECTOR
    for index in range(dirs):
        table = _LE_U32.unpack_from(data, pos + index * 4)[0]
        if not table:
            if header.redundant:
                sparse_directories.add(index)
            continue
        entries = min(header.entries_per_table, header.grains - index * header.entries_per_table)
        start, end = table, table + table_sectors
        if footer:
            if table <= header.overhead:
                return None
            if _vmdk_meta_marker(scan, base + (table - 1) * _VMDK_SECTOR, 1, table_sectors) is None:
                return None
            start -= 1
            if end > directory - 1:
                return None
        elif end > header.overhead:
            return None
        if any(start < other_end and other_start < end for other_start, other_end in occupied):
            return None
        table_ranges.append((start, end))
        probes = min(entries, 32, _VMDK_GRAIN_PROBE - count)
        segment, at, known = scan.window(base + table * _VMDK_SECTOR, probes * 4)
        grain_probes = known // 4
        if grain_probes > work[1]:
            return None
        work[1] -= grain_probes
        for sub in range(grain_probes):
            entry = _LE_U32.unpack_from(segment, at + sub * 4)[0]
            grain = index * header.entries_per_table + sub
            count += 1
            if header.redundant:
                values[grain] = entry
            if not entry or (entry == 1 and header.flags & _VMDK_ZERO_GRAIN):
                continue
            result = _vmdk_grain(scan, base, header, entry, grain * header.grain, bound)
            if result is None:
                return None
            stop, checked = result
            if footer and stop > start * _VMDK_SECTOR:
                return None
            # Sector-align intervals for collision checks, but the final compressed grain needn't have EOF padding.
            grain_ranges.append((entry, (stop + _VMDK_SECTOR - 1) // _VMDK_SECTOR))
            minimum = max(minimum, stop)
            markers += checked
    extents = [*occupied, *table_ranges, *grain_ranges]
    if not _sort_disjoint_extents(extents):
        return None
    return _VmdkDirectoryProbe(dirs, count, markers, minimum, values, sparse_directories, table_ranges)


def _vmdk_layout(
    scan: _VmdkScan, base: int, header: _VmdkHeader, work: list[int], *, footer_at: int | None = None,
) -> dict[str, Any] | None:
    footer = footer_at is not None
    directory_sectors = (header.directories * 4 + _VMDK_SECTOR - 1) // _VMDK_SECTOR
    gd = header.directory
    marker_checked = False
    occupied = [(0, 1)]
    if header.descriptor:
        occupied.append((header.descriptor, header.descriptor + header.descriptor_size))
    if footer_at is not None:
        if (footer_at - base) % _VMDK_SECTOR:
            return None
        footer_sector = (footer_at - base) // _VMDK_SECTOR
        footer_end = footer_sector + 2
        bound = footer_end * _VMDK_SECTOR
        if (
            not header.overhead < gd < gd + directory_sectors <= footer_sector - 1
            or base + bound > scan.size
        ):
            return None
        marker = _vmdk_meta_marker(scan, base + (gd - 1) * _VMDK_SECTOR, 2, directory_sectors)
        if marker is None:
            return None
        marker_checked = marker is not False
        occupied.extend(((gd - 1, gd + directory_sectors), (footer_sector - 1, footer_end)))
    else:
        bound = scan.size - base
        if not 0 < gd < gd + directory_sectors <= header.overhead:
            return None
        occupied.append((gd, gd + directory_sectors))
    if header.redundant:
        if header.redundant + directory_sectors > header.overhead:
            return None
        occupied.append((header.redundant, header.redundant + directory_sectors))
    if not _sort_disjoint_extents(occupied):
        return None
    primary = _vmdk_directory(scan, base, header, gd, bound, occupied, work, footer=footer)
    if footer and primary is None:
        return None
    backup = (
        _vmdk_directory(scan, base, header, header.redundant, bound, occupied, work, footer=False)
        if header.redundant else None
    )
    if primary is not None and backup is not None:
        if not _sort_disjoint_extents(primary.table_ranges + backup.table_ranges):
            return None
        if not header.dirty:
            for left, right in ((primary, backup), (backup, primary)):
                if any(
                    entry != right.values.get(i, entry)
                    or (entry and i // header.entries_per_table in right.sparse_directories)
                    for i, entry in left.values.items()
                ):
                    return None
    use_backup = backup is not None and (
        primary is None or (backup.grains_checked, backup.directories_checked)
        > (primary.grains_checked, primary.directories_checked)
    )
    selected = backup if use_backup else primary
    if selected is None:
        return None
    return {
        "grain_directory_source": "redundant" if use_backup else "footer" if footer else "primary",
        "grain_directory_entries_checked": selected.directories_checked,
        "grain_entries_checked": selected.grains_checked,
        "compressed_grain_markers_checked": selected.grain_markers_checked,
        "minimum_container_bytes": max(probe.minimum_bytes for probe in (primary, backup) if probe is not None),
        "grain_directory_marker_checked": marker_checked,
    }


def _vmdk_details(header: _VmdkHeader, descriptor: dict[str, Any]) -> dict[str, Any]:
    return {
        "version": header.version, "virtual_size_bytes": header.capacity * _VMDK_SECTOR,
        "grain_size_bytes": header.grain * _VMDK_SECTOR, "grain_directory_entries": header.directories,
        "compressed_grains": bool(header.flags & _VMDK_COMPRESSED), "unclean_shutdown": bool(header.dirty),
        "minimum_container_bytes": header.overhead * _VMDK_SECTOR,
        **descriptor,
    }


def _vmdk_images(data: bytes, file_size: int, tail: bytes = b"") -> Iterator[tuple[int, dict[str, Any]]]:
    scan = _VmdkScan(data, file_size, tail)
    pending: dict[int, tuple[_VmdkHeader, dict[str, Any]]] = {}
    # Cross-hit budgets: [descriptor_bytes, directory_and_grain_probes].
    work = [max(256 * 1024, 4 * len(data)), max(4096, len(data) // 64)]
    for pos in scan.positions():
        if work[1] <= 0:
            break
        block, at, visible = scan.window(pos, _VMDK_SECTOR)
        if visible < _VMDK_SECTOR or not block.startswith(_VMDK_MAGIC, at):
            continue
        previous = _vmdk_meta_marker(scan, pos - _VMDK_SECTOR, 3, 1) if pos >= _VMDK_SECTOR else None
        if previous:
            if not pending or scan.window(pos + _VMDK_SECTOR, _VMDK_SECTOR)[2] < _VMDK_SECTOR:
                continue
            if not _vmdk_meta_marker(scan, pos + _VMDK_SECTOR, 0, 0):
                continue
            footer = _vmdk_header(block, at, file_size)
            if footer is None or footer.directory == _VMDK_GD_AT_END:
                continue
            # The footer uses relative offsets, allowing it to describe an embedded stream without EOF assumptions.
            choices = []
            for base, (head, info) in pending.items():
                if work[1] <= 0:
                    break
                if pos - base < head.overhead * _VMDK_SECTOR or (pos - base) % _VMDK_SECTOR:
                    continue
                if footer._replace(directory=_VMDK_GD_AT_END, dirty=head.dirty) != head:
                    continue
                work[1] -= 1
                layout = _vmdk_layout(scan, base, footer, work, footer_at=pos)
                if layout is not None:
                    choices.append((base, info, layout))
            if len(choices) == 1:
                base, info, layout = choices[0]
                del pending[base]
                yield base, {**info, **layout, "stream_footer_offset": pos}
            continue
        if pos >= len(data) or (head := _vmdk_header(block, at, file_size - pos)) is None:
            continue
        descriptor = _vmdk_descriptor(scan, pos, head, work)
        if descriptor is None:
            continue
        info = _vmdk_details(head, descriptor)
        if head.directory == _VMDK_GD_AT_END:
            if len(pending) < _VMDK_PENDING_LIMIT:
                pending[pos] = head, info
        elif (layout := _vmdk_layout(scan, pos, head, work)) is not None:
            yield pos, {**info, **layout}
    if len(data) + len(tail) < file_size:
        for base, (_, info) in pending.items():
            yield base, {**info, "grain_directory_source": "unverified", "grain_directory_entries_checked": 0,
                         "grain_entries_checked": 0, "compressed_grain_markers_checked": 0}


def _vmdk_root_tail(fd: int, data: bytes, file_size: int, path: str) -> bytes:
    if len(data) >= file_size or file_size % _VMDK_SECTOR or not data.startswith(_VMDK_MAGIC):
        return b""
    header = _vmdk_header(data, 0, file_size)
    if header is None or header.directory != _VMDK_GD_AT_END:
        return b""
    size = min(file_size, _VMDK_PROBE_BYTES)
    return _pread_exact(fd, size, file_size - size, path)


def _squashfs_index_bytes(entry_count: int, entry_size: int) -> int:
    entries_per_block = _SQUASHFS_METADATA_BYTES // entry_size
    return 8 * ((entry_count + entries_per_block - 1) // entries_per_block)


def _has_squashfs_id_index(data: bytes, base: int, first: int, table: int, end: int) -> bool:
    first += base
    table += base
    end += base
    previous_end = None
    for slot in range(table, min(len(data), end) - 7, _SQUASHFS_INDEX_OFFSET.size):
        block = base + _SQUASHFS_INDEX_OFFSET.unpack_from(data, slot)[0]
        if not first <= block <= table - 3 or (previous_end is not None and block != previous_end):
            return False
        (encoded,) = _SQUASHFS_METADATA_HEADER.unpack_from(data, block)
        stored_size = encoded & 0x7FFF
        previous_end = block + 2 + stored_size
        if not 1 <= stored_size <= _SQUASHFS_METADATA_BYTES or previous_end > table:
            return False
        if slot + _SQUASHFS_INDEX_OFFSET.size == end and previous_end != table:
            return False
    return True


def _squashfs_headers(data: bytes, file_size: int) -> Iterator[tuple[int, dict[str, Any]]]:
    for off in _magic_offsets(data, _SQUASHFS_MAGIC):
        if off + _SQUASHFS_HEADER.size > len(data):
            break
        (
            inodes, block_size, fragments, compression, block_log, _, ids, major, minor,
            root, size, id_table, xattr_table, inode_table, dir_table, fragment_table, lookup_table,
        ) = _SQUASHFS_HEADER.unpack_from(data, off)
        if (
            major != 4
            or minor != 0
            or not inodes
            or not ids
            or not 1 <= compression <= len(_SQUASHFS_COMPRESSORS)
            or not 12 <= block_log <= 20
            or block_size != 1 << block_log
            or not _SQUASHFS_HEADER.size <= inode_table < dir_table <= id_table < size <= file_size - off
        ):
            continue
        id_end = id_table + _squashfs_index_bytes(ids, 4)
        if xattr_table == _SQUASHFS_NO_TABLE:
            if id_end != size:
                continue
        elif not id_end <= xattr_table <= size - 16:
            continue
        next_table = id_table
        if lookup_table != _SQUASHFS_NO_TABLE:
            if not dir_table <= lookup_table <= id_table - _squashfs_index_bytes(inodes, 8):
                continue
            next_table = lookup_table
        if fragments:
            if not dir_table <= fragment_table <= next_table - _squashfs_index_bytes(fragments, 16):
                continue
        root_offset = root & 0xFFFF
        root_block = inode_table + (root >> 16)
        if root_offset >= _SQUASHFS_METADATA_BYTES or root_block + 2 >= dir_table:
            continue
        if off + root_block + 2 <= len(data):
            (encoded,) = _SQUASHFS_METADATA_HEADER.unpack_from(data, off + root_block)
            stored_size = encoded & 0x7FFF
            if not 1 <= stored_size <= min(_SQUASHFS_METADATA_BYTES, dir_table - root_block - 2):
                continue
            if encoded & 0x8000:
                if root_offset >= stored_size:
                    continue
                # A root inode can cross a metadata block boundary.
                root_start = off + root_block + 2 + root_offset
                if root_offset + 2 <= stored_size and root_start + 2 <= len(data):
                    (root_type,) = _SQUASHFS_METADATA_HEADER.unpack_from(data, root_start)
                    if root_type not in (1, 8):
                        continue
        if not _has_squashfs_id_index(data, off, dir_table, id_table, id_end):
            continue
        yield off, {
            "version": "4.0",
            "size_bytes": size,
            "block_size": block_size,
            "compression": _SQUASHFS_COMPRESSORS[compression - 1],
            "inode_count": inodes,
        }


def _has_cramfs_root_entry(data: bytes, start: int, size: int, little_endian: bool) -> bool:
    # The low six bits (LE) or high six bits (BE) of the first byte of the final word.
    packed_name_length = start + 8
    if packed_name_length >= len(data):
        return True
    bits = data[packed_name_length]
    name_words = bits & 0x3F if little_endian else bits >> 2
    name = start + _CRAMFS_INODE_BYTES
    end = name + 4 * name_words
    if not name_words or end - start > size:
        return False
    visible = min(end, len(data))
    if name >= visible:
        return True
    if data[name] == 0 or data.find(b"/", name, visible) >= 0:
        return False
    nul = data.find(b"\x00", name, visible)
    return nul < 0 or (end - nul <= 3 and data.count(0, nul, visible) == visible - nul)


def _cramfs_signatures(data: bytes, file_size: int) -> Iterator[dict[str, Any]]:
    scan_end = len(data)
    view = memoryview(data)
    budgets = [2 * scan_end] * 2
    remaining = [_SIGNATURES_PER_KIND] * 2
    next_le = next_be = -1
    start = _CRAMFS_SIGNATURE_OFFSET

    def next_magic(magic: bytes, start: int) -> int:
        off = data.find(magic, start)
        return off if off >= 0 else scan_end

    while (signature := data.find(_CRAMFS_SIGNATURE, start)) >= 0:
        off = signature - _CRAMFS_SIGNATURE_OFFSET
        start = signature + len(_CRAMFS_SIGNATURE)
        if off + _CRAMFS_LE_HEADER.size > scan_end:
            break
        if remaining[0] and data.startswith(_CRAMFS_LE_MAGIC, off):
            endian, header = 0, _CRAMFS_LE_HEADER
        elif remaining[1] and data.startswith(_CRAMFS_BE_MAGIC, off):
            endian, header = 1, _CRAMFS_BE_HEADER
        else:
            # Jump past unpaired text; cache each magic cursor so a rare byte order
            # cannot cause the suffix to be re-searched for every candidate.
            if remaining[0] and next_le <= off:
                next_le = next_magic(_CRAMFS_LE_MAGIC, off + 1)
            if remaining[1] and next_be <= off:
                next_be = next_magic(_CRAMFS_BE_MAGIC, off + 1)
            start = min(next_le if remaining[0] else scan_end, next_be if remaining[1] else scan_end)
            start += _CRAMFS_SIGNATURE_OFFSET
            if start - signature <= _CRAMFS_LE_HEADER.size:
                # Dense interleaved decoys are cheaper to join in the native matcher.
                stop = min(scan_end, start + _CRAMFS_PAIR_PROBE_BYTES)
                paired = _CRAMFS_PAIRED_SIGNATURE.search(data, start, stop)
                if paired is not None:
                    start = paired.start()
                elif stop == scan_end:
                    break
                else:
                    start = stop - len(_CRAMFS_SIGNATURE) + 1
            continue
        little_endian = endian == 0
        size, flags, expected_crc, files, inode_mode, inode_size, inode_location = header.unpack_from(data, off)
        if not flags & _CRAMFS_FSID_V2 or flags & ~_CRAMFS_SUPPORTED_FLAGS or not files:
            continue
        if little_endian:
            mode = inode_mode & 0xFFFF
            root_size = inode_size & 0xFFFFFF
            name_words = inode_location & 0x3F
            root = (inode_location >> 6) << 2
        else:
            mode = inode_mode >> 16
            root_size = inode_size >> 8
            name_words = inode_location >> 26
            root = (inode_location & 0x3FFFFFF) << 2
        if not stat.S_ISDIR(mode) or name_words or (root_size and (root_size < 16 or root_size % 4 or not root)):
            continue
        checksum_verified = None
        # CramFS size and root offsets include any boot padding, but CRC starts at the superblock.
        for padding in (0, _CRAMFS_BOOT_PADDING):
            span = size - padding
            if off < padding or not header.size <= span <= file_size - off:
                continue
            first_inode = padding + header.size
            if root and not first_inode <= root <= size - root_size:
                continue
            if root and not flags & _CRAMFS_SHIFTED_ROOT and root != first_inode:
                continue
            if root_size and not _has_cramfs_root_entry(data, off + root - padding, root_size, little_endian):
                continue
            end = off + span
            if end > len(data):
                checksum_verified = False
            elif span <= budgets[endian]:
                budgets[endian] -= span
                crc_offset = off + _CRAMFS_CRC_OFFSET
                crc = zlib.crc32(view[off:crc_offset])
                crc = zlib.crc32(_ZERO_CRC_WORD, crc)
                if zlib.crc32(view[crc_offset + 4 : end], crc) == expected_crc:
                    checksum_verified = True
                    break
        if checksum_verified is not None:
            remaining[endian] -= 1
            yield _signature_hit(
                off, "cramfs_le" if little_endian else "cramfs_be",
                "CramFS filesystem (little-endian)" if little_endian else "CramFS filesystem (big-endian)",
                {"version": 2, "size_bytes": size, "inode_count": files, "checksum_verified": checksum_verified},
            )
            if not any(remaining):
                return


def _tar_member_fits(data: bytes, off: int, payload: int, file_size: int, *, gnu: bool) -> bool:
    end = off + _TAR_BLOCK_BYTES
    if end + payload > file_size:
        return False
    if gnu and data[off + 156] == ord("S") and data[off + 482]:
        for _ in range(_TAR_SPARSE_PROBE_BLOCKS):
            extension_end = end + _TAR_BLOCK_BYTES
            if extension_end + payload > file_size:
                return False
            if end + 504 >= len(data) or not data[end + 504]:
                return True
            end = extension_end
        return end + _TAR_BLOCK_BYTES + payload <= file_size
    return True


def _first_tar_header(data: bytes, file_size: int, *, cancel: Event | None) -> int | None:
    if len(data) < _TAR_BLOCK_BYTES:
        return None
    # Only search magic positions with a complete header inside the scan prefix.
    limit = len(data) - _TAR_BLOCK_BYTES + _TAR_MAGIC_OFFSET + len(_TAR_MAGIC)
    view = memoryview(data)
    start = _TAR_MAGIC_OFFSET
    while (magic := data.find(_TAR_MAGIC, start, limit)) >= 0:
        _check_cancelled(cancel)
        start = magic + len(_TAR_MAGIC)
        gnu = data.startswith(b"  \x00", start)
        if not gnu and not data.startswith(b"\x0000", start):
            continue
        off = magic - _TAR_MAGIC_OFFSET
        checksum = _TAR_OCTAL.fullmatch(data, off + 148, off + 156)
        if checksum is None or not (digits := checksum[1]):
            continue
        expected = int(digits, 8)
        if expected > 256 + 504 * 255:
            continue
        size_start = off + 124
        if data[size_start] & 0x80:
            if data[size_start] & 0x40:  # Negative base-256 size.
                continue
            size = int.from_bytes(view[size_start:off + 136], "big") & ((1 << 95) - 1)
        else:
            size_field = _TAR_OCTAL.fullmatch(data, size_start, off + 136)
            if size_field is None:
                continue
            size = int(size_field[1] or b"0", 8)
        padded = (size + _TAR_BLOCK_BYTES - 1) & -_TAR_BLOCK_BYTES
        if not _tar_member_fits(data, off, padded, file_size, gnu=gnu):
            continue
        # The checksum field stands for eight ASCII spaces. Some TAR writers signed the input bytes.
        before = view[off:off + 148]
        after = view[off + 156:off + _TAR_BLOCK_BYTES]
        unsigned = 256 + sum(before) + sum(after)
        # Signed and unsigned sums can differ only by 256 for each high-bit byte.
        if unsigned != expected and (
            unsigned < expected or (unsigned - expected) & 0xFF
            or 256 + sum(before.cast("b")) + sum(after.cast("b")) != expected
        ):
            continue
        if all(
            data[off + field] & 0x80 or _TAR_OCTAL.fullmatch(data, off + field, off + field + width)
            for field, width in _TAR_NUMERIC_FIELDS
        ):
            return off
    return None


def _cpio_records(data: bytes, file_size: int, *, cancel: Event | None) -> Iterator[tuple[int, dict[str, Any]]]:
    visible = len(data)
    checksum_work = [max(65536, 2 * visible), max(65536, visible)]
    view = None
    continuations: set[int] = set()
    for match in _CPIO_SIGNATURE.finditer(data):
        _check_cancelled(cancel)
        off = match.start()
        name = off + _CPIO_HEADER_SIZE
        if name > visible:
            break
        continued = off in continuations
        if continued:
            continuations.remove(off)
        if not _CPIO_HEX_FIELDS.fullmatch(data, off + 6, name):
            continue
        fmt = _CPIO_FORMATS[data[off + 5]]
        name_size = int(data[off + 94 : off + 102], 16)
        if not 2 <= name_size <= _CPIO_MAX_NAME_BYTES:
            continue
        name_end = name + name_size
        payload = off + ((_CPIO_HEADER_SIZE + name_size + 3) & ~3)
        size = int(data[off + 54 : off + 62], 16)
        if fmt == "swupdate":
            size |= int(data[off + 78 : off + 86], 16) << 32
        payload_end = payload + size
        end = payload_end + (-size & 3)
        if payload > visible or end > file_size:
            continue
        terminator = data.find(b"\0", name, name_end)
        if terminator <= name or _NONZERO_BYTE.search(data, terminator + 1, payload):
            continue
        trailer = terminator - name == len(_CPIO_TRAILER) and data.startswith(_CPIO_TRAILER, name)
        file_type = stat.S_IFMT(int(data[off + 14 : off + 22], 16))
        checksum = int(data[off + 102 : name], 16)
        if trailer:
            if size or checksum:
                continue
        elif file_type not in _CPIO_TYPES or (size and file_type not in (stat.S_IFREG, stat.S_IFLNK)):
            continue
        elif file_type == stat.S_IFLNK and not size:
            continue
        if checksum and (fmt == "newc" or not size):
            continue
        if payload_end < end and _NONZERO_BYTE.search(data, payload_end, end):
            continue
        # GNU cpio and the kernel may omit symlink checksums; SWUpdate checks the payload bytes.
        checked = fmt != "newc" and not trailer and (
            file_type == stat.S_IFREG or checksum != 0 or (fmt == "swupdate" and size != 0)
        )
        verified = False
        if checked and payload_end <= visible and size <= _CPIO_CHECKSUM_BYTES:
            if size:
                bucket = size > _CPIO_SHORT_PAYLOAD_BYTES
                if size > checksum_work[bucket]:
                    continue
                checksum_work[bucket] -= size
                if view is None:
                    view = memoryview(data)
                if (sum(view[payload:payload_end]) & _CRC32_MASK) != checksum:
                    continue
            verified = True
        # Suppress subsequent members, not nested archives inside a member's data.
        if not trailer and end + 6 <= visible and data.startswith(_CPIO_MAGIC_PREFIX, end) and data[end + 5] in b"124":
            continuations.add(end)
        if not continued:
            details: dict[str, Any] = {"format": fmt, "record": "trailer" if trailer else "member", "data_size": size}
            if checked:
                details["checksum_verified"] = verified
            yield off, details


def _signature_hit(
    off: int, kind: str, description: str, details: dict[str, Any] | None = None
) -> dict[str, Any]:
    hit: dict[str, Any] = {"offset": off, "offset_hex": f"0x{off:x}", "kind": kind, "description": description}
    if details is not None:
        hit["details"] = details
    return hit


def _can_match_magic(required: bytes, present: Mapping[int, int] | None) -> bool:
    return present is None or all(byte in present for byte in required)


def _binary_signatures(
    data: bytes, elf: dict[str, Any] | None, file_size: int, counts: Mapping[int, int],
    avb_tail: tuple[int, dict[str, Any], dict[str, Any]] | None,
    btrfs_root: dict[str, Any] | None,
    xfs_root: dict[str, Any] | None,
    vmdk_tail: bytes,
    ntfs_root: dict[str, Any] | None,
    fat32_root: dict[str, Any] | None,
    udf_root: dict[str, Any] | None,
    *,
    gpt_probe: Callable[[int, int], bytes] | None = None,
    cancel: Event | None = None,
) -> list[dict[str, Any]]:
    signatures: list[dict[str, Any]] = []
    if btrfs_root is not None:
        signatures.append(_signature_hit(0, "btrfs", _BTRFS_DESCRIPTION, btrfs_root))
    if xfs_root is not None:
        signatures.append(_signature_hit(0, "xfs", _XFS_DESCRIPTION, xfs_root))
    if ntfs_root is not None:
        signatures.append(_signature_hit(0, "ntfs", "NTFS filesystem", ntfs_root))
    if fat32_root is not None:
        signatures.append(_signature_hit(0, "fat32", "FAT32 filesystem", fat32_root))
    if udf_root is not None:
        signatures.append(_signature_hit(0, "udf", _UDF_DESCRIPTION, udf_root))
    linked_vbmeta = -1
    if avb_tail is not None:
        linked_vbmeta, metadata, footer = avb_tail
        signatures.append(_signature_hit(linked_vbmeta, "avb_vbmeta", _AVB_DESCRIPTION, metadata))
        signatures.append(
            _signature_hit(file_size - _AVB_FOOTER.size, "avb_footer", "Android Verified Boot footer", footer)
        )
    # Uniform prefixes cannot contain magic, but independently located metadata can be outside them.
    if len(counts) <= 1:
        return signatures
    present = counts if len(counts) < 256 else None
    pattern = _zlib_pattern(present)
    zlib_source = ((pattern, "zlib", "zlib compressed stream"),) if pattern is not None else ()
    for magic, kind, description in chain(_MAGIC_SIGNATURES, zlib_source):
        _check_cancelled(cancel)
        if isinstance(magic, bytes) and not _can_match_magic(magic, present):
            continue
        if kind in ("gzip", "zlib"):
            remaining = 4
            # Long overlapping payloads cannot consume the budget for ordinary short streams.
            stored_work = [len(data), 2 * len(data)]
            deflate_work = [max(256 * 1024, 2 * len(data))]
            check_stream = (
                partial(
                    _has_gzip_member,
                    header_work=[max(256 * 1024, len(data)), max(256 * 1024, 4 * len(data))],
                    stored_work=stored_work,
                    deflate_work=deflate_work,
                )
                if kind == "gzip"
                else partial(_has_zlib_stream, stored_work=stored_work, deflate_work=deflate_work)
            )
        else:
            remaining = _SIGNATURES_PER_KIND
            check_stream = _STREAM_CHECKS.get(kind)
        for off in _magic_offsets(data, magic):
            _check_cancelled(cancel)
            details = None
            if kind == "elf":
                details = _parse_elf_header(data, off, file_size) if off else elf
                if details is None:
                    continue
            elif check_stream is not None and not check_stream(data, off, file_size):
                continue
            signatures.append(_signature_hit(off, kind, description, details))
            remaining -= 1
            if not remaining:
                break

    for required, kind, description, matches in (
        (_PE_DOS_MAGIC, "pe", "Portable Executable image", _pe_images(data, file_size)),
        (_TE_MAGIC, "uefi_te", "UEFI Terse Executable image", _te_images(data, file_size)),
        (_UEFI_FV_MAGIC, "uefi_fv", "UEFI firmware volume", _uefi_fv_images(data, file_size)),
        (_UIMAGE_MAGIC, "uimage", "U-Boot legacy uImage", _uimage_headers(data, file_size)),
        (_FDT_MAGIC, "fdt_fit", "Flattened Device Tree / FIT image", _fdt_headers(data, file_size)),
        (
            _ANDROID_SPARSE_MAGIC, "android_sparse", "Android sparse image",
            _android_sparse_images(data, file_size, cancel=cancel),
        ),
        (
            _ANDROID_BOOT_MAGIC, "android_boot", "Android boot image",
            _android_boot_images(data, file_size, cancel=cancel),
        ),
        (
            _ANDROID_VENDOR_BOOT_MAGIC, "android_vendor_boot", "Android vendor boot image",
            _android_vendor_boot_images(data, file_size, cancel=cancel),
        ),
        (_AVB_MAGIC, "avb_vbmeta", _AVB_DESCRIPTION, _avb_images(data, file_size, linked_vbmeta, cancel=cancel)),
        (
            _GPT_MAGIC if gpt_probe is None else b"\x55\xaa", "gpt", "GUID partition table",
            _gpt_disks(data, file_size, cancel=cancel, probe=gpt_probe),
        ),
        (_EXT4_MAGIC, "ext4", "ext4 filesystem", _ext4_filesystems(data, file_size, cancel=cancel)),
        (_EROFS_MAGIC, "erofs", "EROFS filesystem", _erofs_filesystems(data, file_size, cancel=cancel)),
        (_F2FS_MAGIC, "f2fs", "F2FS filesystem", _f2fs_filesystems(data, file_size, cancel=cancel)),
        (_SQUASHFS_MAGIC, "squashfs_le", "SquashFS filesystem", _squashfs_headers(data, file_size)),
        (_UBI_EC_PREFIX, "ubi", "UBI erase count header", _ubi_erase_headers(data, file_size, cancel=cancel)),
        (_UBIFS_MAGIC, "ubifs", "UBIFS node", _ubifs_nodes(data, cancel=cancel)),
        (_LZ4_MAGIC, "lz4", "LZ4 compressed frame", _lz4_frames(data, file_size, cancel=cancel)),
        (_BZIP2_PREFIX, "bzip2", "bzip2 compressed stream", _bzip2_streams(data, file_size, cancel=cancel)),
        (_ISO_PRIMARY, "iso9660", "ISO 9660 filesystem", _iso_images(data, file_size, cancel=cancel)),
        (_QCOW2_V3_MAGIC, "qcow2", "QCOW2 v3 disk image", _qcow2_images(data, file_size)),
        (_VHDX_MAGIC, "vhdx", "VHDX v1 disk image", _vhdx_images(data, file_size)),
        (_LUKS2_PRIMARY, "luks2", "LUKS2 encrypted volume metadata", _luks2_images(data, file_size)),
        (_LITTLEFS_MARKER, "littlefs", "littlefs v2.1 filesystem", _littlefs_filesystems(data, file_size)),
        (_EXFAT_MARKER, "exfat", "exFAT filesystem", _exfat_filesystems(data, file_size)),
        (_VMDK_MAGIC + b"\0", "vmdk", "VMDK sparse disk extent", _vmdk_images(data, file_size, vmdk_tail)),
        (b"\x00", "lzma", "LZMA-alone compressed stream", _lzma_alone_streams(data, file_size, cancel=cancel)),
        (b"PK", "zip", "ZIP record", _zip_records(data, file_size, cancel=cancel)),
        (_CPIO_MAGIC_PREFIX, "cpio", "CPIO archive (new ASCII format)", _cpio_records(data, file_size, cancel=cancel)),
        (_PEM_BEGIN, "pem", "PEM textual encoding", _pem_blocks(data, file_size)),
    ):
        _check_cancelled(cancel)
        if not _can_match_magic(required, present):
            continue
        for off, details in islice(matches, _SIGNATURES_PER_KIND):
            signatures.append(_signature_hit(off, kind, description, details))
    _check_cancelled(cancel)
    if _can_match_magic(_NTFS_MAGIC, present):
        matches = _ntfs_filesystems(data, file_size, skip_root=ntfs_root is not None)
        for off, details in islice(matches, _SIGNATURES_PER_KIND - (ntfs_root is not None)):
            signatures.append(_signature_hit(off, "ntfs", "NTFS filesystem", details))
    if _can_match_magic(b"\x55\xaa", present) and (present is None or 0xEB in present or 0xE9 in present):
        matches = _fat32_filesystems(data, file_size, skip_root=fat32_root is not None)
        for off, details in islice(matches, _SIGNATURES_PER_KIND - (fat32_root is not None)):
            signatures.append(_signature_hit(off, "fat32", "FAT32 filesystem", details))
    if _can_match_magic(_UDF_BEA, present):
        matches = _udf_images(data, file_size, skip_root=udf_root is not None, cancel=cancel)
        for off, details in islice(matches, _SIGNATURES_PER_KIND - (udf_root is not None)):
            signatures.append(_signature_hit(off, "udf", _UDF_DESCRIPTION, details))
    if _can_match_magic(_BTRFS_MAGIC, present):
        matches = _btrfs_embedded(data, file_size, cancel=cancel)
        for off, info in islice(matches, _SIGNATURES_PER_KIND - (btrfs_root is not None)):
            signatures.append(_signature_hit(off, "btrfs", _BTRFS_DESCRIPTION, info))
    if _can_match_magic(_XFS_MAGIC, present):
        matches = _xfs_filesystems(data, file_size, skip_root=xfs_root is not None, cancel=cancel)
        for off, details in islice(matches, _SIGNATURES_PER_KIND - (xfs_root is not None)):
            signatures.append(_signature_hit(off, "xfs", _XFS_DESCRIPTION, details))
    if _can_match_magic(_CRAMFS_SIGNATURE, present) and _can_match_magic(_CRAMFS_LE_MAGIC, present):
        signatures.extend(_cramfs_signatures(data, file_size))
    if _can_match_magic(b"\x85\x19", present):
        off = _first_jffs2_header(data, file_size, cancel=cancel)
        if off is not None:
            signatures.append(_signature_hit(off, "jffs2", "JFFS2 filesystem node header"))
    if _can_match_magic(_TAR_MAGIC, present):
        off = _first_tar_header(data, file_size, cancel=cancel)
        if off is not None:
            signatures.append(_signature_hit(off, "tar", "TAR member header"))

    _check_cancelled(cancel)
    signatures.extend(_detect_cortex_m_vector_tables(data))
    signatures.sort(key=itemgetter("offset"))
    return signatures[:128]


def _header_tool_outputs(
    fd: int, *, is_elf: bool, run_binwalk: bool, cancel: Event | None = None,
) -> dict[str, str | None]:
    # Use a descriptor-relative path to the same inode the built-in scanner read.
    path = f"/proc/self/fd/{fd}"
    jobs: dict[str, tuple[list[str], float]] = {}
    if file_bin := shutil.which("file"):
        jobs["file"] = ([file_bin, "-b", "-L", "--", path], 10.0)
    if is_elf and (readelf_bin := shutil.which("readelf")):
        jobs["readelf"] = ([readelf_bin, "-h", "-S", "-l", "--", path], 10.0)
    if run_binwalk and (binwalk_bin := shutil.which("binwalk")):
        # Signature scanning is the default in both binwalk v2 and Rust binwalk v3;
        # passing --signature fails on binwalk v3 with "unexpected argument '--signature'".
        jobs["binwalk"] = ([binwalk_bin, path], 20.0)

    if not jobs:
        return {}
    if len(jobs) == 1:
        key, (argv, timeout) = next(iter(jobs.items()))
        return {key: _run_readonly_tool(argv, timeout_sec=timeout, fd=fd, cancel=cancel)}
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        futures = {
            key: pool.submit(_run_readonly_tool, argv, timeout_sec=timeout, fd=fd, cancel=cancel)
            for key, (argv, timeout) in jobs.items()
        }
        return {key: future.result() for key, future in futures.items()}


def inspect_binary_headers(
    workspace: Path,
    path: str,
    *,
    run_binwalk: bool = True,
    cancel: Event | None = None,
) -> dict[str, Any]:
    """Inspect firmware headers, magic signatures, ELF/uImage/Cortex-M hints, file/readelf/binwalk."""
    _check_cancelled(cancel)
    checkpoint = partial(_check_cancelled, cancel) if cancel is not None else None
    with _pin_workspace_root(workspace) as root, open_workspace_ro(root, path) as (fh, st, clean_rel):
        total_size = st.st_size
        scan_data = _read_exact(fh, min(total_size, MAX_INSPECT_SCAN_BYTES), clean_rel)
        _check_cancelled(cancel)
        fd = fh.fileno()
        # Positional probes use the same descriptor and are covered by the stable-file check below.
        avb_tail = _avb_partition_tail(fd, scan_data, total_size, clean_rel, cancel=cancel)
        btrfs_root = _btrfs_root_superblock(fd, scan_data, st, clean_rel, cancel=cancel)
        xfs_root = _xfs_root_superblock(fd, scan_data, st, clean_rel, cancel=cancel)
        vmdk_tail = _vmdk_root_tail(fd, scan_data, total_size, clean_rel)
        ntfs_root = _ntfs_root(fd, scan_data, total_size, clean_rel)
        fat32_root = _fat32_root(fd, scan_data, total_size, clean_rel)
        udf_root = _udf_root(fd, scan_data, total_size, clean_rel, cancel=cancel)
        digest = hashlib.sha256(scan_data)
        _read_stable_file(fh, st, clean_rel, digest.update, consumed=len(scan_data), checkpoint=checkpoint)
        _check_cancelled(cancel)

        elf_info = _parse_elf_header(scan_data, 0, total_size) if scan_data.startswith(_ELF_MAGIC) else None
        counts = byte_histogram(scan_data)

        gpt_probe: Callable[[int, int], bytes] | None = None
        if total_size > len(scan_data) and scan_data.startswith(b"\x55\xaa", 510):
            def read_gpt(offset: int, size: int) -> bytes:
                _check_cancelled(cancel)
                data = _pread_exact(fd, size, offset, clean_rel)
                _assert_unchanged_file(fd, st, clean_rel)
                return data

            gpt_probe = read_gpt

        signatures = _binary_signatures(
            scan_data, elf_info, total_size, counts, avb_tail, btrfs_root, xfs_root, vmdk_tail, ntfs_root, fat32_root,
            udf_root, gpt_probe=gpt_probe, cancel=cancel,
        )
        _check_cancelled(cancel)
        tool_outputs = _header_tool_outputs(fd, is_elf=elf_info is not None, run_binwalk=run_binwalk, cancel=cancel)
        _check_cancelled(cancel)
        root.require_current()
        _require_current_workspace_file(root, clean_rel, st)

    return {
        "path": clean_rel,
        "size_bytes": total_size,
        "sha256": digest.hexdigest(),
        "overall_entropy": entropy_from_counts(counts, len(scan_data)),
        "scanned_bytes": len(scan_data),
        "elf": elf_info,
        "signatures": signatures,
        "file_output": tool_outputs.get("file"),
        "readelf_output": tool_outputs.get("readelf"),
        "binwalk_output": tool_outputs.get("binwalk"),
    }


def _entropy_samples(
    fh: BinaryIO, offsets: Iterable[int], width: int, clean_rel: str
) -> Iterator[tuple[int, float, Mapping[int, int], int]]:
    """Yield each window's entropy and a histogram of only its newly sampled bytes."""
    ring = bytearray(width)
    view = memoryview(ring)

    def histogram(start: int, length: int) -> Mapping[int, int]:
        if start == 0 and length == width:
            return byte_histogram(ring)
        stop = min(width, start + length)
        wrap = start + length - stop
        if not wrap:
            return byte_histogram(ring, start, stop)
        counts = Counter(byte_histogram(ring, start, stop))
        counts.update(byte_histogram(ring, 0, wrap))
        return counts

    head = previous = end = 0
    counts: Mapping[int, int] = {}
    for off in offsets:
        if off >= end:
            if off > end:
                fh.seek(off)
            head = 0
            _read_exact_into(fh, view, clean_rel)
            added = width
            counts = novel = histogram(0, width)
        else:
            # Only the evicted slots need reading.
            shift = off - previous
            kept = width - shift
            next_head = (head + shift) % width
            if shift <= kept:
                rolling = counts if isinstance(counts, Counter) else Counter(counts)
                rolling.subtract(histogram(head, shift))
            else:
                # For shallow overlap, count the smaller retained span instead.
                rolling = Counter(histogram(next_head, kept))
            stop = head + shift
            _read_exact_into(fh, view[head : min(width, stop)], clean_rel)
            if stop > width:
                _read_exact_into(fh, view[: stop - width], clean_rel)
            added = shift
            novel = histogram(head, added)
            rolling.update(novel)
            counts = rolling
            head = next_head

        yield off, entropy_from_counts(counts, width), novel, added
        previous, end = off, off + width


def scan_entropy(
    workspace: Path,
    path: str,
    *,
    window_size: int = 4096,
    step: int = 4096,
    max_windows: int = 512,
) -> dict[str, Any]:
    """Compute Shannon entropy for sampled windows and the union of their bytes."""
    if type(window_size) is not int or not 64 <= window_size <= 1024 * 1024:
        raise ToolInputError("window_size must be an integer in 64..1048576")
    if type(step) is not int or not 64 <= step <= 1024 * 1024:
        raise ToolInputError("step must be an integer in 64..1048576")
    if type(max_windows) is not int or not 1 <= max_windows <= MAX_ENTROPY_WINDOWS:
        raise ToolInputError(f"max_windows must be an integer in 1..{MAX_ENTROPY_WINDOWS}")

    windows: list[dict[str, Any]] = []
    regions: list[dict[str, Any]] = []
    overall_counts: Counter[int] = Counter()
    overall_bytes = 0
    with open_workspace_ro(workspace, path) as (fh, st, clean_rel):
        total_size = st.st_size
        eff_window = min(window_size, total_size)
        last = total_size - eff_window
        eff_step = step
        if last > 0 and max_windows > 1:
            # Reserve the last slot for a window ending at EOF, even on an uneven grid.
            intervals = max_windows - 1
            eff_step = max(step, (last + intervals - 1) // intervals)
            offsets: Iterable[int] = chain(range(0, last, eff_step), (last,))
        else:
            offsets = (0,) if total_size else ()

        for off, ent, novel, added in _entropy_samples(fh, offsets, eff_window, clean_rel):
            overall_counts.update(novel)
            overall_bytes += added
            cls = _classify_entropy(ent)
            windows.append(
                {
                    "offset": off,
                    "offset_hex": f"0x{off:x}",
                    "length": eff_window,
                    "entropy": ent,
                    "classification": cls,
                }
            )
            w_end = off + eff_window
            if regions and regions[-1]["classification"] == cls and off <= regions[-1]["end"]:
                reg = regions[-1]
                reg["end"] = w_end
                reg["_sum"] += ent
                reg["_count"] += 1
                reg["min_entropy"] = min(reg["min_entropy"], ent)
                reg["max_entropy"] = max(reg["max_entropy"], ent)
            else:
                regions.append(
                    {
                        "start": off,
                        "start_hex": f"0x{off:x}",
                        "end": w_end,
                        "classification": cls,
                        "min_entropy": ent,
                        "max_entropy": ent,
                        "_sum": ent,
                        "_count": 1,
                    }
                )
        _assert_unchanged_file(fh.fileno(), st, clean_rel)

    for reg in regions:
        reg["end_hex"] = f"0x{reg['end']:x}"
        reg["length"] = reg["end"] - reg["start"]
        reg["avg_entropy"] = round(reg.pop("_sum") / reg.pop("_count"), 4)

    return {
        "path": clean_rel,
        "size_bytes": total_size,
        "window_size": eff_window or window_size,
        "effective_step": eff_step,
        "overall_entropy": entropy_from_counts(overall_counts, overall_bytes),
        "windows_sampled": len(windows),
        "windows": windows,
        "regions": regions,
    }


_ASCII_UNIT = rb"[\x20-\x7e]"
_UTF16_UNIT = rb"(?:[\x20-\x7e]\x00)"
_STRING_UNITS = {1: re.compile(_ASCII_UNIT + rb"++"), 2: re.compile(_UTF16_UNIT + rb"++")}
_STRING_NEARBY_BYTES = 4096
_StringSpan = tuple[int, int, int, bytes, int]  # offset, byte length, unit width, buffer, buffer offset


@lru_cache(maxsize=128)
def _string_pattern(width: int, min_len: int) -> re.Pattern[bytes]:
    unit = _ASCII_UNIT if width == 1 else _UTF16_UNIT
    # Check the start of the run after its first unit so regex search can
    # still skip non-printable bytes using the leading character class.
    rest = b"{" + str(min_len - 1).encode("ascii") + b",}+"
    return re.compile(unit + b"(?<!" + unit + unit + b")" + unit + rest)


class _StringScanner:
    """Scan one encoding, retaining only the preview and filter state of an open run."""

    def __init__(self, width: int, min_len: int, needle: bytes) -> None:
        self.width = width
        self.min_bytes = min_len * width
        self.preview_bytes = _STRING_PREVIEW_CHARS * width
        self.pattern = _string_pattern(width, min_len) if not needle else None
        self.units = _STRING_UNITS[width]
        self.needle = needle
        self.offset = 0
        self.size = 0
        self.preview = b""
        self.filter_tail = b""
        self.matched = not needle

    def _extend(self, buf: bytes, lower: bytes, start: int, end: int) -> None:
        if len(self.preview) < self.preview_bytes:
            self.preview += buf[start : min(end, start + self.preview_bytes - len(self.preview))]
        self.size += end - start
        if self.matched:
            return
        needle = self.needle
        if lower.find(needle, start, end) != -1:
            self.matched = True
            self.filter_tail = b""
            return
        overlap = len(needle) - 1
        if not overlap:
            return
        if self.filter_tail:
            boundary = self.filter_tail + lower[start : min(end, start + overlap)]
            if needle in boundary:
                self.matched = True
                self.filter_tail = b""
                return
            if end - start < overlap:
                self.filter_tail = boundary[-overlap:]
                return
        self.filter_tail = lower[max(start, end - overlap) : end]

    def _tail_start(self, buf: bytes, start: int, end: int) -> int:
        width = self.width
        tail = end
        while tail - width >= start and 0x20 <= buf[tail - width] <= 0x7E and (width == 1 or buf[tail - 1] == 0):
            tail -= width
            if end - tail == 32:
                # Skip long runs in larger blocks, then refine the boundary.
                for block in (4096, 256):
                    while tail - block >= start and self.units.fullmatch(buf, tail - block, tail):
                        tail -= block
        return tail

    def scan(self, buf: bytes, lower: bytes, start: int, end: int, base: int, final: bool) -> Iterator[_StringSpan]:
        if self.size:
            leading = self.units.match(buf, start, end)
            if leading:
                self._extend(buf, lower, start, leading.end())
                start = leading.end()
            if start == end and not final:
                return
            if self.size >= self.min_bytes and self.matched:
                yield self.offset, self.size, self.width, self.preview, 0
            self.size = 0
            self.preview = b""
            self.filter_tail = b""
            self.matched = not self.needle

        split = end if final else self._tail_start(buf, start, end)
        if self.pattern is not None:
            for match in self.pattern.finditer(buf, start, split):
                lo, hi = match.span()
                yield base + lo, hi - lo, self.width, buf, lo
        else:
            needle = self.needle
            cursor = start
            nearby: Iterator[re.Match[bytes]] | None = None
            # Every literal occurrence is inside a run of this encoding. Yield the whole run
            # and resume after it, including when the run is too short or repeats the literal.
            while (hit := lower.find(needle, cursor, split)) >= 0:
                hi = hit + len(needle)
                if hit - cursor <= _STRING_NEARBY_BYTES:
                    # Reuse the native forward iterator for dense matches, advancing through
                    # up to 4 short intervening runs before falling back to direct boundary scan.
                    if nearby is None:
                        nearby = self.units.finditer(buf, cursor, split)
                    matched_run = None
                    for _ in range(4):
                        run = next(nearby, None)
                        if run is None:
                            break
                        if run.end() >= hi:
                            matched_run = run
                            break
                    if matched_run is not None:
                        lo, hi = matched_run.span()
                    else:
                        nearby = None
                else:
                    nearby = None
                if nearby is None:
                    lo = self._tail_start(buf, cursor, hit)
                    if hi < split and (suffix := self.units.match(buf, hi, split)):
                        hi = suffix.end()
                if hi - lo >= self.min_bytes:
                    yield base + lo, hi - lo, self.width, buf, lo
                cursor = hi
        if split < end:
            self.offset = base + split
            self._extend(buf, lower, split, end)


def extract_binary_strings(
    workspace: Path,
    path: str,
    *,
    min_len: int = 6,
    encoding: Literal["ascii", "utf16le", "ascii_and_utf16le"] = "ascii_and_utf16le",
    filter_substring: str | None = None,
    offset: int = 0,
    limit: int = 200,
) -> dict[str, Any]:
    """Extract ASCII and/or UTF-16LE strings using compiled C-regex chunk scanning."""
    if type(min_len) is not int or not 3 <= min_len <= 128:
        raise ToolInputError("min_len must be an integer in 3..128")
    if encoding not in ("ascii", "utf16le", "ascii_and_utf16le"):
        raise ToolInputError("encoding must be 'ascii', 'utf16le', or 'ascii_and_utf16le'")
    if type(offset) is not int or offset < 0:
        raise ToolInputError("offset must be a non-negative integer")
    if type(limit) is not int or not 1 <= limit <= MAX_STRINGS_LIMIT:
        raise ToolInputError(f"limit must be an integer in 1..{MAX_STRINGS_LIMIT}")
    if filter_substring is not None:
        if not isinstance(filter_substring, str):
            raise ToolInputError("filter_substring must be a string or null")
        if len(filter_substring) > MAX_STRINGS_FILTER_CHARS:
            raise ToolInputError(f"filter_substring exceeds {MAX_STRINGS_FILTER_CHARS} characters")

    needle = filter_substring or ""
    can_match = not needle or (needle.isascii() and needle.isprintable())

    matches: list[dict[str, Any]] = []
    remaining_skip = offset
    truncated = False
    with open_workspace_ro(workspace, path) as (fh, st, clean_rel):
        total_size = st.st_size
        min_chars = max(min_len, len(needle))
        # Consecutive maximal runs of the same encoding need at least one separating byte.
        ascii_capacity = (total_size + 1) // (min_chars + 1) if encoding != "utf16le" else 0
        wide_capacity = (total_size + 1) // (2 * min_chars + 1) if encoding != "ascii" else 0
        if can_match and offset < ascii_capacity + wide_capacity:
            needle = needle.lower()
            ascii_scan = _StringScanner(1, min_chars, needle.encode("ascii")) if ascii_capacity else None
            wide_scan = _StringScanner(2, min_chars, needle.encode("utf-16-le")) if wide_capacity else None
            pos = 0
            prefix = b""
            while not truncated:
                size = min(_STRINGS_CHUNK_BYTES, total_size - pos)
                raw = _read_exact(fh, size, clean_rel)
                final = pos + size == total_size
                buf = prefix + raw if prefix else raw
                base = pos - len(prefix)
                lower = buf.lower() if needle else b""
                # A trailing printable byte might be the first half of a UTF-16LE unit.
                # Give it to the next chunk's wide scanner; ASCII already sees it here.
                wide_end = len(buf)
                if wide_scan and not final and 0x20 <= buf[-1] <= 0x7E:
                    wide_end -= 1
                ascii_spans = ascii_scan.scan(buf, lower, len(prefix), len(buf), base, final) if ascii_scan else ()
                wide_spans = wide_scan.scan(buf, lower, 0, wide_end, base, final) if wide_scan else ()
                # A wide run can share only the last byte of an ASCII run. That ASCII
                # run necessarily completes before the wide run can be emitted.
                if ascii_scan and wide_scan:
                    spans = merge(ascii_spans, wide_spans, key=itemgetter(0))
                else:
                    spans = ascii_spans if ascii_scan else wide_spans
                for abs_off, byte_len, width, source, start in spans:
                    if remaining_skip:
                        remaining_skip -= 1
                        continue
                    if len(matches) == limit:
                        truncated = True
                        break
                    codec = "ascii" if width == 1 else "utf-16-le"
                    matches.append(
                        {
                            "offset": abs_off,
                            "offset_hex": f"0x{abs_off:x}",
                            "length": byte_len // width,
                            "encoding": "ascii" if width == 1 else "utf16le",
                            "text": source[start : start + min(byte_len, _STRING_PREVIEW_CHARS * width)].decode(codec),
                        }
                    )
                if final:
                    break
                prefix = buf[wide_end:]
                pos += len(raw)
            _assert_unchanged_file(fh.fileno(), st, clean_rel)

    return {
        "path": clean_rel,
        "size_bytes": total_size,
        "encoding": encoding,
        "min_len": min_len,
        "filter_substring": filter_substring,
        "offset": offset,
        "returned": len(matches),
        "has_more": truncated,
        "strings": matches,
    }


def read_binary_slice(
    workspace: Path,
    path: str,
    *,
    offset: int = 0,
    length: int = 256,
) -> dict[str, Any]:
    """Read a bounded hex + ASCII slice (max 4096 bytes) with SHA-256."""
    if type(offset) is not int or offset < 0:
        raise ToolInputError("offset must be a non-negative integer")
    if type(length) is not int or not 1 <= length <= MAX_SLICE_LENGTH:
        raise ToolInputError(f"length must be an integer in 1..{MAX_SLICE_LENGTH}")

    fd, st, clean_rel = open_workspace_fd_ro(workspace, path)
    total_size = st.st_size
    try:
        if offset >= total_size:
            data = b""
        else:
            data = _pread_exact(fd, min(length, total_size - offset), offset, clean_rel)
            _assert_unchanged_file(fd, st, clean_rel)
    finally:
        os.close(fd)

    ascii_preview = data.translate(_ASCII_TRANS).decode("ascii")
    hex_data = data.hex(" ")
    lines: list[str] = []
    for row_off in range(0, len(data), 16):
        hex_start = row_off * 3
        hex_part = hex_data[hex_start : hex_start + 47].ljust(47)
        asc_part = ascii_preview[row_off : row_off + 16]
        lines.append(f"{offset + row_off:08x}  {hex_part}  |{asc_part}|")

    return {
        "path": clean_rel,
        "offset": offset,
        "offset_hex": f"0x{offset:x}",
        "length": len(data),
        "total_size": total_size,
        "slice_sha256": hashlib.sha256(data).hexdigest(),
        "raw_hex": hex_data.upper(),
        "ascii_preview": ascii_preview,
        "hex_dump": "\n".join(lines),
    }


def _batch_file_magic(file_bin: str, paths: list[Path], *, cancel: Event | None = None) -> list[str | None]:
    """Use NUL-framed magic descriptions; only complete records survive the output cap."""
    results: list[str | None] = [None] * len(paths)
    if not paths:
        return results
    resolved = [path.resolve() for path in paths]
    common_root = Path(os.path.commonpath([path.parent for path in resolved]))
    batch_size = 128
    for start in range(0, len(paths), batch_size):
        stop = min(start + batch_size, len(paths))
        args = [file_bin, "-b", "-0", "-0", "--", *map(str, resolved[start:stop])]
        # Extraction has already successfully used bwrap; no separate capability probe is needed.
        streams = _probe_streams(args, timeout_sec=15.0, ro_bind_dirs=(common_root,), sandbox_ready=True, cancel=cancel)
        if streams is None:
            continue
        stdout, _ = streams
        pos = 0
        for i in range(start, stop):
            end = stdout.find(b"\0", pos)
            if end == -1:
                break
            results[i] = stdout[pos:end].decode("utf-8", errors="replace").strip() or None
            pos = end + 1
    return results


def _verify_reused_extraction(
    cache_fd: int,
    generation: str,
    saved: list[dict[str, Any]],
    *,
    checkpoint: Callable[[], None] | None = None,
) -> None:
    remaining = {item["rel_path"]: item for item in saved}
    directories: set[str] = set()
    for name in remaining:
        parent = name.rpartition("/")[0]
        while parent and parent not in directories:
            directories.add(parent)
            parent = parent.rpartition("/")[0]

    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC

    def stamp(st: os.stat_result) -> tuple[int, int, int, int, int, int, int]:
        return st.st_dev, st.st_ino, st.st_mode, st.st_nlink, st.st_size, st.st_mtime_ns, st.st_ctime_ns

    observed: dict[str, tuple[int, ...]] = {}

    def verify_file(dir_fd: int, name: str, relative: str, st: os.stat_result) -> None:
        item = remaining.pop(relative, None)
        if item is None:
            raise WorkspaceViolation(f"unexpected cached extraction file {relative!r}")
        error = f"cached extraction file {relative!r} does not match the staged output"
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size != item["size_bytes"]:
            raise WorkspaceViolation(error)
        try:
            fd = os.open(name, file_flags, dir_fd=dir_fd)
            try:
                if stamp(os.fstat(fd)) != stamp(st):
                    raise WorkspaceViolation(error)
                with os.fdopen(fd, "rb", buffering=0, closefd=False) as handle:
                    if _hash_open_file(handle, st, relative, checkpoint=checkpoint) != item["sha256"]:
                        raise WorkspaceViolation(error)
            finally:
                os.close(fd)
        except OSError as exc:
            raise WorkspaceViolation(error) from exc

    def walk(dir_fd: int, prefix: str, *, recheck: bool) -> None:
        with os.scandir(dir_fd) as entries:
            for entry in entries:
                if checkpoint is not None:
                    checkpoint()
                relative = prefix + entry.name
                st = entry.stat(follow_symlinks=False)
                current = stamp(st)
                is_dir = stat.S_ISDIR(st.st_mode)
                if recheck:
                    if observed.pop(relative, None) != current:
                        raise WorkspaceViolation(f"cached extraction entry {relative!r} changed during verification")
                else:
                    if is_dir:
                        if relative not in directories:
                            raise WorkspaceViolation(f"unexpected cached extraction directory {relative!r}")
                    else:
                        verify_file(dir_fd, entry.name, relative, st)
                    observed[relative] = current
                if is_dir:
                    child_fd = os.open(entry.name, dir_flags, dir_fd=dir_fd)
                    try:
                        if stamp(os.fstat(child_fd)) != current:
                            raise WorkspaceViolation(
                                f"cached extraction directory {relative!r} changed during verification"
                            )
                        walk(child_fd, relative + "/", recheck=recheck)
                    finally:
                        os.close(child_fd)

    try:
        root_fd = os.open(generation, dir_flags, dir_fd=cache_fd)
        try:
            root = stamp(os.fstat(root_fd))
            walk(root_fd, "", recheck=False)
            if remaining:
                missing = next(iter(remaining))
                raise WorkspaceViolation(
                    f"cached extraction file {missing!r} does not match the staged output (missing)"
                )
            # Hashing one file cannot prove that earlier files are still
            # current. Recheck cheap metadata for the whole pinned generation.
            walk(root_fd, "", recheck=True)
            current = os.stat(generation, dir_fd=cache_fd, follow_symlinks=False)
            if observed or stamp(current) != root:
                raise WorkspaceViolation("cached extraction directory changed during verification")
        finally:
            os.close(root_fd)
    except OSError as exc:
        raise WorkspaceViolation("cannot verify cached extraction directory") from exc


def _publish_extraction(
    workspace: Path, pending: _PendingOutput, saved: list[dict[str, Any]], *, cancel: Event | None,
) -> tuple[str, list[dict[str, Any]]]:
    """Describe a complete private generation and publish it without replacing earlier results."""
    _check_cancelled(cancel)
    checkpoint = partial(_check_cancelled, cancel) if cancel is not None else None
    saved.sort(key=itemgetter("rel_path"))
    fingerprint = hashlib.sha256()
    file_bin = shutil.which("file") if saved else None
    magics = (
        _batch_file_magic(file_bin, [pending.path / item["rel_path"] for item in saved], cancel=cancel)
        if file_bin else ()
    )
    for index, item in enumerate(saved):
        name = item["rel_path"]
        fingerprint.update(name.encode("utf-8"))
        fingerprint.update(b"\0")
        fingerprint.update(bytes.fromhex(item["sha256"]))
        item["magic"] = magics[index] if magics else None

    name = fingerprint.hexdigest()
    try:
        dest_dir = pending.publish(name, before_rename=checkpoint)
    except FileExistsError:
        with pending.existing_generation(name) as (cache_fd, dest_dir):
            _verify_reused_extraction(cache_fd, name, saved, checkpoint=checkpoint)
    except OSError as exc:
        raise WorkspaceViolation(f"cannot publish extraction cache: {exc}") from exc

    extracted_dir = dest_dir.relative_to(workspace).as_posix()
    for item in saved:
        item["rel_path"] = f"{extracted_dir}/{item['rel_path']}"
    return extracted_dir, saved


def unpack_firmware_signatures(
    workspace: Path,
    path: str,
    *,
    max_extract_mb: int = 64,
    cancel: Event | None = None,
) -> dict[str, Any]:
    """Sandbox binwalk extraction and publish its results under content-addressed paths."""
    _check_cancelled(cancel)
    if type(max_extract_mb) is not int or not 1 <= max_extract_mb <= 128:
        raise ToolInputError("max_extract_mb must be an integer in 1..128")

    checkpoint = partial(_check_cancelled, cancel) if cancel is not None else None
    with _pin_workspace_root(workspace) as root, tempfile.TemporaryDirectory(prefix="bench_bw_in_") as staging:
        snapshot, source = snapshot_workspace_file(root, path, Path(staging), checkpoint=checkpoint)
        _check_cancelled(cancel)
        with _pending_output_dir(root, "extracted", source.sha256) as pending:
            saved, stdout_text, stderr_text = run_binwalk_extract_sandboxed(
                snapshot,
                pending.path,
                max_extract_mb=max_extract_mb,
                cancel=cancel,
            )
            extracted_dir, manifest = _publish_extraction(root.path, pending, saved, cancel=cancel)

    return {
        "source_path": source.rel_path,
        "source_size_bytes": source.size_bytes,
        "source_sha256": source.sha256,
        "extracted_dir": extracted_dir,
        "file_count": len(manifest),
        "files": manifest,
        "binwalk_stdout": stdout_text[:4096],
        "binwalk_stderr": stderr_text[:4096],
    }
