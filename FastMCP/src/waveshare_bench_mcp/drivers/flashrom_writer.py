"""flashrom programming and erase with independent read-back verification."""

from __future__ import annotations

import hashlib
import os
import re
import time
from collections.abc import Callable, Iterator
from contextlib import ExitStack, closing
from functools import lru_cache

from .. import runner
from ..errors import (
    IndeterminateHardwareError,
    MissingVerifiedBackupError,
    TargetIdentityMismatchError,
    UnsupportedEraseStateError,
    VerificationError,
    WorkspaceViolation,
)
from ..models import SpiEraseResult, SpiWriteResult
from ..safety import (
    ArtifactReceipt,
    PinnedArtifact,
    PinnedDirectory,
    artifact_tag,
    bounded_file_sha256,
    decode_strict_json,
    is_private_regular_file,
    open_dump_directory,
    open_regular_file_fd,
)
from ..settings import Settings
from .discovery import require_single_ch347
from .flashrom_reader import (
    PROGRAMMER,
    VERIFICATION_RECORD_SUFFIX,
    _base_args,
    _dump_dual,
    _flashrom_fatal_diagnostic,
    _probe_candidates,
    _StatefulReads,
    _validate_chip_size_kb,
    probe,
    require_unused_dump_path,
    resolve_chip,
    run_flashrom,
)

MAX_IMAGE_BYTES = 16 * 1024 * 1024
_ERASED_CHUNK = b"\xFF" * (64 * 1024)
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_MAX_VERIFICATION_RECORD_BYTES = 16 * 1024

# Only linear, byte-addressed SPI NOR main arrays (<= 16 MiB, 3-byte addressing,
# 0xFF erased state, 4 KiB sectors and whole-array 0x60/0xC7 chip erase, no ECC/OOB/OTP
# in the main array) are in scope. Every entry matches an exact flashrom -L definition
# and datasheet specification:
# - SST25VF016B (Microchip DS20005044D §§3, 4.4.1, 4.4.7-9, 4.4.15; JEDEC BF 25 41)
# - Winbond W25Q16.V / W25Q32JV / W25Q64JV-.Q / W25Q64JV-.M (Winbond W25QxxJV/BV datasheets)
# - Macronix MX25L6405D / MX25L12805D (Macronix MX25Lxx05D datasheets)
# - GigaDevice GD25Q16(B) / GD25Q32(B) / GD25Q64(B) / GD25Q128C (GigaDevice GD25Qxx datasheets)
# Note: Ambiguous probes (e.g. multiple matching flashrom definitions) are still refused
# fail-closed by _probe_erase_geometry() even when a part family is listed here.
_ERASE_MAIN_ARRAYS = frozenset({
    ("SST", "SST25VF016B", 2048),
    ("Winbond", "W25Q16.V", 2048),
    ("Winbond", "W25Q32JV", 4096),
    ("Winbond", "W25Q64JV-.Q", 8192),
    ("Winbond", "W25Q64JV-.M", 8192),
    ("Macronix", "MX25L6405D", 8192),
    ("Macronix", "MX25L12805D", 16384),
    ("GigaDevice", "GD25Q16(B)", 2048),
    ("GigaDevice", "GD25Q32(B)", 4096),
    ("GigaDevice", "GD25Q64(B)", 8192),
    ("GigaDevice", "GD25Q128C", 16384),
})


@lru_cache(maxsize=16)
def _erased_sha256(expected_size: int) -> str:
    digest = hashlib.sha256()
    blocks, remainder = divmod(expected_size, len(_ERASED_CHUNK))
    for _ in range(blocks):
        digest.update(_ERASED_CHUNK)
    if remainder:
        digest.update(memoryview(_ERASED_CHUNK)[:remainder])
    return digest.hexdigest()


def _indeterminate(action: str, reason: str) -> IndeterminateHardwareError:
    return IndeterminateHardwareError(
        f"flashrom {action} {reason}; chip contents are indeterminate and write "
        "protection is unverified. Check protection, then re-dump and verify."
    )


def _mutate_and_verify(
    action: str,
    argv: list[str],
    *,
    reads: _StatefulReads,
    output: PinnedArtifact,
    backup: ArtifactReceipt,
    image: PinnedArtifact | None = None,
    spispeed: str,
    chip_name: str,
    programmer: str,
    expected_size: int,
    expected_sha: str,
    mismatch: str,
) -> str:
    reads.check_adapter()
    backup.require_current()
    input_fds: tuple[int, ...] = ()
    if image is not None:
        image.require_frozen_image(expected_sha)
        argv = [*argv, "-w", image.backend_path]
        input_fds = (image.fd,)
    try:
        mutation = run_flashrom(argv, timeout=600, pass_fds=input_fds)
    except runner.BackendSupervisionError as exc:
        raise _indeterminate(action, f"could not be supervised: {exc}") from exc
    if mutation.timed_out:
        raise _indeterminate(action, "timed out")
    if not mutation.ok:
        raise _indeterminate(action, f"failed (exit {mutation.returncode}): {mutation.tail()}")
    if fatal := _flashrom_fatal_diagnostic(mutation):
        raise _indeterminate(action, f"failed: {fatal}")

    try:
        readback_sha, _ = reads.read_once(
            output=output,
            spispeed=spispeed,
            chip_name=chip_name,
            programmer=programmer,
            expected_size=expected_size,
        )
        backup.require_current()
    except Exception as exc:
        # After launch, even a missing backend or a filesystem error means the
        # new contents could not be independently confirmed.
        raise _indeterminate(action, f"could not be verified: {exc}") from exc
    if readback_sha != expected_sha:
        raise _indeterminate(action, f"could not be verified: {mismatch}")
    return readback_sha


def write_verified(
    *,
    settings: Settings,
    detected: list,
    guard: Callable[[], object],
    staged_path: PinnedArtifact,
    source_label: str,
    image_sha256: str,
    chip_name: str | None,
    spispeed: str,
    programmer: str = PROGRAMMER,
) -> SpiWriteResult:
    settings.policy.require("spi_program")
    started = time.monotonic()
    base_args = _base_args(spispeed, programmer=programmer)
    require_single_ch347(detected, require="spi", require_stable=True)
    image_size = os.fstat(staged_path._require_open()).st_size
    if image_size < 1:
        raise VerificationError("staged image is missing or empty")
    if image_size > MAX_IMAGE_BYTES:
        raise VerificationError(f"staged image exceeds the {MAX_IMAGE_BYTES // (1024 * 1024)} MiB limit")
    image_size = staged_path.require_frozen_image(image_sha256).st_size
    probe_result = probe(
        spispeed=spispeed,
        detected=detected,
        guard=guard,
        chip_name=chip_name,
        programmer=programmer,
        report_ambiguity=False,
    )
    chip = resolve_chip(probe_result, chip_name)
    resolved = chip.model
    expected_size = _validate_chip_size_kb(chip.size_kb) * 1024
    if image_size > expected_size:
        raise TargetIdentityMismatchError(
            f"image is {image_size} bytes but the detected chip is {chip.size_kb} kB"
        )
    tag = artifact_tag()
    # The complete model is in the receipt; keep the display label bounded.
    safe_chip = re.sub(r"[^A-Za-z0-9._-]", "_", resolved[:64])
    with (
        open_dump_directory(settings) as dumps,
        ExitStack() as lifetime,
        _StatefulReads("programming preparation", guard) as reads,
    ):
        backup_name = require_unused_dump_path(dumps, dumps.path / f"pre_write_{safe_chip}_{tag}.bin")
        flash_image = staged_path
        expected_sha = image_sha256
        if image_size < expected_size:
            # flashrom needs a full-chip image. Pad with the erased state.
            flash_image = lifetime.enter_context(PinnedArtifact(dumps, "spi_padded"))
            blocks, remainder = divmod(expected_size - image_size, len(_ERASED_CHUNK))
            digest = hashlib.sha256()
            with (
                open(staged_path.backend_path, "rb", buffering=0) as image,
                os.fdopen(flash_image._require_open(), "wb", closefd=False) as padded,
            ):
                remaining = image_size
                while remaining:
                    chunk = image.read(min(remaining, len(_ERASED_CHUNK)))
                    if not chunk:
                        raise VerificationError("staged image became shorter before padding")
                    padded.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
                if image.read(1):
                    raise VerificationError("staged image grew before padding")
                if digest.hexdigest() != image_sha256:
                    raise VerificationError("staged image SHA-256 changed while padding")
                for _ in range(blocks):
                    padded.write(_ERASED_CHUNK)
                    digest.update(_ERASED_CHUNK)
                if remainder:
                    tail = memoryview(_ERASED_CHUNK)[:remainder]
                    padded.write(tail)
                    digest.update(tail)
            expected_sha = digest.hexdigest()
            flash_image.freeze(image_sha256=expected_sha, expected_size=expected_size)
        backup_sha, backup = _dump_dual(
            reads,
            directory=dumps,
            name=backup_name,
            lifetime=lifetime,
            spispeed=spispeed,
            chip_name=resolved,
            programmer=programmer,
            expected_size=expected_size,
        )
        try:
            readback_sha = _mutate_and_verify(
                "write",
                [*base_args, "-c", resolved],
                reads=reads,
                output=lifetime.enter_context(PinnedArtifact(dumps, "spi_readback")),
                backup=backup,
                image=flash_image,
                spispeed=spispeed,
                chip_name=resolved,
                programmer=programmer,
                expected_size=expected_size,
                expected_sha=expected_sha,
                mismatch="SPI write read-back differs from the full programmed image, including any 0xFF padding",
            )
        except BaseException as exc:
            # Preserve recovery backup coordinates on IndeterminateHardwareError and audit failure records.
            exc.add_note(f"Verified pre-write backup saved at {backup.path} (sha256={backup_sha}).")
            raise

        return SpiWriteResult(
            verified=True,
            image_path=source_label,
            image_sha256=image_sha256,
            readback_sha256=readback_sha,
            backup_path=str(backup.path),
            backup_sha256=backup_sha,
            elapsed_sec=round(time.monotonic() - started, 3),
            audit_id="",
        )


def _probe_erase_geometry(base_args: list[str], chip_name: str, guard: Callable[[], object]) -> int:
    # Do not filter the probe to the caller's selection: that hides other definitions.
    argv = [*base_args, "--flash-name"]
    guard()
    result = run_flashrom(argv, timeout=30)
    chips, ambiguous = _probe_candidates(result, filtered=False)
    if ambiguous or len(chips) > 1:
        raise TargetIdentityMismatchError("flashrom reported ambiguous chip definitions; refusing to erase")
    if not chips or chips[0].model != chip_name:
        raise TargetIdentityMismatchError(
            f"flashrom did not confirm chip_name {chip_name!r}; refusing to erase"
        )
    chip = chips[0]
    size_kb = chip.size_kb
    # The shared parser does not capture the bus or programmer; require the
    # complete SPI report as evidence for the allowlisted definition.
    expected_line = f'Found {chip.vendor} flash chip "{chip.model}" ({size_kb} kB, SPI) on {PROGRAMMER}.'
    if (
        size_kb is None
        or (chip.vendor, chip.model, size_kb) not in _ERASE_MAIN_ARRAYS
        or not result.has_unique_marker(expected_line)
    ):
        raise UnsupportedEraseStateError(
            f"no verified 0xFF erase geometry for the full SPI NOR main array of "
            f"{chip.vendor} {chip.model} ({chip.size_kb} KiB); refusing to erase"
        )
    return size_kb * 1024


def _find_backup(
    dumps: PinnedDirectory,
    digest: str,
    chip_name: str,
    expected_size: int,
    lifetime: ExitStack,
) -> ArtifactReceipt:
    uid = os.geteuid()

    def open_entry(name: str, _flags: int) -> int:
        return open_regular_file_fd(name, dir_fd=dumps.fd)

    def record_names() -> Iterator[str]:
        try:
            with os.scandir(dumps.fd) as entries:
                for entry in entries:
                    if entry.name.endswith(VERIFICATION_RECORD_SUFFIX):
                        yield entry.name
        except OSError as exc:
            raise MissingVerifiedBackupError(f"{dumps.path} has no accessible verified dumps") from exc

    with closing(record_names()) as records:
        for record_name in records:
            dump_name = record_name.removesuffix(VERIFICATION_RECORD_SUFFIX)
            if dump_name in {"", ".", ".."}:
                continue
            with ExitStack() as candidate:
                try:
                    metadata = candidate.enter_context(open(record_name, "rb", buffering=0, opener=open_entry))
                    metadata_info = os.fstat(metadata.fileno())
                    observed_size = metadata_info.st_size
                    if (
                        not is_private_regular_file(metadata_info, uid)
                        or observed_size > _MAX_VERIFICATION_RECORD_BYTES
                    ):
                        continue
                    encoded = metadata.read(min(observed_size + 1, _MAX_VERIFICATION_RECORD_BYTES + 1))
                    if len(encoded) != observed_size:
                        continue
                    record = decode_strict_json(encoded)
                    if not isinstance(record, dict):
                        continue
                    size_bytes = record.get("size_bytes")
                    # Bind the metadata to this sibling name; never open a path from JSON.
                    if (
                        record.get("tool") != "dump_spi_flash_verified"
                        or record.get("sha256") != digest
                        or type(size_bytes) is not int
                        or size_bytes != expected_size
                        or record.get("chip_name") != chip_name
                        or record.get("path") != str(dumps.path / dump_name)
                    ):
                        continue
                    data = candidate.enter_context(open(dump_name, "rb", buffering=0, opener=open_entry))
                    data_info = os.fstat(data.fileno())
                    if not is_private_regular_file(data_info, uid) or data_info.st_size != expected_size:
                        continue
                    if bounded_file_sha256(data, expected_size) != digest:
                        continue
                    receipt = ArtifactReceipt(dumps, (dump_name, data_info), (record_name, metadata_info))
                    receipt.require_current()
                except (OSError, ValueError, RecursionError, WorkspaceViolation):
                    continue
                lifetime.enter_context(candidate.pop_all())
                return receipt
    raise MissingVerifiedBackupError(
        f"no server-recorded verified dump matches sha256 {digest}, chip {chip_name!r}, "
        "and the detected chip size; use dump_spi_flash_verified (spi_acquire) "
        "or a verified backup from write_spi_flash_verified"
    )


def require_pre_erase_dump_sha256(value: str) -> str:
    """Validate the canonical digest identifying a verified pre-erase backup."""
    if not _SHA256.fullmatch(value):
        raise MissingVerifiedBackupError("pre_erase_dump_sha256 must be 64 lowercase hex characters")
    return value


def erase_verified(
    *,
    settings: Settings,
    detected: list,
    guard: Callable[[], object],
    chip_name: str,
    pre_erase_dump_sha256: str,
    spispeed: str,
    programmer: str = PROGRAMMER,
) -> SpiEraseResult:
    settings.policy.require("spi_erase")
    require_pre_erase_dump_sha256(pre_erase_dump_sha256)
    started = time.monotonic()
    base_args = _base_args(spispeed, programmer=programmer)
    require_single_ch347(detected, require="spi", require_stable=True)
    expected_size = _probe_erase_geometry(base_args, chip_name, guard)
    with ExitStack() as lifetime:
        try:
            dumps = lifetime.enter_context(open_dump_directory(settings))
        except WorkspaceViolation as exc:
            raise MissingVerifiedBackupError(f"{settings.dumps_dir} has no accessible verified dumps") from exc
        backup = _find_backup(dumps, pre_erase_dump_sha256, chip_name, expected_size, lifetime)
        reads = lifetime.enter_context(_StatefulReads("erase preparation", guard))
        with PinnedArtifact(dumps, "spi_pre_erase") as fresh:
            fresh_sha, _ = reads.read_once(
                output=fresh,
                spispeed=spispeed,
                chip_name=chip_name,
                programmer=programmer,
                expected_size=expected_size,
            )
        if fresh_sha != pre_erase_dump_sha256:
            raise TargetIdentityMismatchError(
                "the attached chip's current contents do not match the supplied backup "
                f"sha256 ({fresh_sha} != {pre_erase_dump_sha256}); refusing to erase"
            )

        _mutate_and_verify(
            "erase",
            [*base_args, "-c", chip_name, "-E"],
            reads=reads,
            output=lifetime.enter_context(PinnedArtifact(dumps, "spi_blank")),
            backup=backup,
            spispeed=spispeed,
            chip_name=chip_name,
            programmer=programmer,
            expected_size=expected_size,
            expected_sha=_erased_sha256(expected_size),
            mismatch="SPI erase blank check failed: read-back contains non-0xFF bytes",
        )
        return SpiEraseResult(
            erased=True,
            blank_verified=True,
            backup_path=str(backup.path),
            elapsed_sec=round(time.monotonic() - started, 3),
            audit_id="",
        )
