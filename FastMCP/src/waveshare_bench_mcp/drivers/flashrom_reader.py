"""flashrom probe and dual-read verified dumps for CH347 SPI."""

from __future__ import annotations

import json
import os
import re
import tempfile
import time
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path

from .. import runner
from ..errors import (
    AdapterBusyError,
    AdapterDriverBoundError,
    AdapterPermissionError,
    IndeterminateHardwareError,
    TargetIdentityMismatchError,
    VerificationError,
    WorkspaceViolation,
)
from ..models import SpiChip, SpiDumpResult, SpiProbeResult
from ..safety import (
    PinnedArtifact,
    PinnedDirectory,
    bytes_sha256,
    is_private_regular_file,
    open_dump_directory,
    require_filename,
    same_file_contents,
)
from ..settings import Settings
from .discovery import require_single_ch347

SPISPEEDS = ("60M", "30M", "15M", "7.5M", "3.75M", "1.875M", "937.5K", "468.75K")
PROGRAMMER = "ch347_spi"
VERIFICATION_RECORD_SUFFIX = ".verified.json"

# Bound full-chip disk use independently of the fixture image size limit.
_MAX_CHIP_SIZE_KIB = 256 * 1024
# Bound parsing and evidence size even on malformed reports.
_MAX_CHIP_CANDIDATES = 64
_MAX_CHIP_LINE_LENGTH = 512
_CHIP_LINE_START = re.compile(r"^Found[ \t]", re.IGNORECASE | re.MULTILINE)
_CHIP_IDENTITY = re.compile(
    r'Found[ \t]++(?P<vendor>.+?)(?<![ \t])[ \t]++flash chip[ \t]++"(?P<model>[^"\r\n]++)"',
    re.IGNORECASE,
)
_CHIP_GEOMETRY = re.compile(
    r"[ \t]++\((?P<size>[0-9]++)[ \t]*+kB,[ \t]++[^)\r\n]++\)",
    re.IGNORECASE,
)
_AMBIGUITY_MARKER = re.compile("multiple flash chip definitions", re.IGNORECASE)
_AMBIGUITY_PREFIX = "Multiple flash chip definitions match the detected chip(s): "
_AMBIGUITY_SUMMARY = re.compile(r"^" + re.escape(_AMBIGUITY_PREFIX), re.MULTILINE)
_AMBIGUITY_GUIDANCE = "Please specify which chip definition to use with the -c <chipname> option."
# Preserve exact fatal-line checks for all splitlines() boundaries, not just LF.
_LINE_BREAKS = r"\n\r\v\f\x1c-\x1e\x85\u2028\u2029"
_FATAL_PROBE_LINE = re.compile(
    rf"(?<![^{_LINE_BREAKS}])Error: (?:Programmer initialization failed|probing failed)\.(?![^{_LINE_BREAKS}])"
)
# In v1.8.0 programmers/ch347_spi.c, CS failures are logged but not returned;
# failed SPI transfers during identification can also appear as a non-match.
_CH347_TRANSPORT_ERROR = re.compile(r"^(Could not change CS!|CH347 (?:read|write) error)$", re.MULTILINE)
_ADAPTER_PERMISSION = re.compile(r"libusb_error_access|permission denied|access denied", re.IGNORECASE)
_ADAPTER_DRIVER_BOUND = re.compile(r"resource busy|could not claim", re.IGNORECASE)
_ADAPTER_BUSY = re.compile(r"libusb_error_busy|device busy", re.IGNORECASE)
_VOLTAGE_WARNING = re.compile(r"WARNING|voltage", re.IGNORECASE)


def _validate_spispeed(spispeed: str) -> str:
    if spispeed not in SPISPEEDS:
        raise VerificationError(f"spispeed {spispeed!r} is not a flashrom token: {SPISPEEDS}")
    return spispeed


def _base_args(
    spispeed: str, chip_name: str | None = None, programmer: str = PROGRAMMER
) -> list[str]:
    if programmer != PROGRAMMER:
        raise VerificationError(f"unsupported programmer {programmer!r}; only {PROGRAMMER!r}")
    args = ["flashrom", "-p", f"{programmer}:spispeed={_validate_spispeed(spispeed)}"]
    if chip_name:
        args.extend(["-c", chip_name])
    return args


def run_flashrom(
    argv: list[str], *, timeout: float, pass_fds: tuple[int, ...] = ()
) -> runner.RunResult:
    """Run flashrom inside an isolated temp cwd with C locale and stripped debug env vars.

    Why: Inheriting non-English LC_ALL/LANG breaks English error regex classification, and inherited
    LIBUSB_DEBUG logs can overflow runner's 8 MiB capture limit and SIGKILL flashrom mid-write.
    """
    clean_env = {"LC_ALL": "C", "PATH": os.environ.get("PATH", os.defpath)}
    with tempfile.TemporaryDirectory(prefix="hwbench_flashrom_", ignore_cleanup_errors=True) as tmp_cwd:
        return runner.run(
            argv,
            timeout=timeout,
            binary="flashrom",
            pass_fds=pass_fds,
            cwd=Path(tmp_cwd),
            env=clean_env,
        )


def _search_output(pattern: re.Pattern[str], result: runner.RunResult) -> re.Match[str] | None:
    return pattern.search(result.stdout) or pattern.search(result.stderr)


def _raise_for_flashrom_adapter_failure(result: runner.RunResult, action: str) -> None:
    if _search_output(_ADAPTER_PERMISSION, result):
        raise AdapterPermissionError(
            f"flashrom {action} cannot access the CH347 over libusb; install the udev "
            "rule granting plugdev access and re-plug the adapter"
        )
    if _search_output(_ADAPTER_DRIVER_BOUND, result):
        raise AdapterDriverBoundError(
            f"flashrom {action} could not claim the CH347 interface; another driver or process owns it"
        )
    if _search_output(_ADAPTER_BUSY, result):
        raise AdapterBusyError(
            f"flashrom {action} failed because the CH347 is claimed by another process"
        )


def raise_for_flashrom_failure(result: runner.RunResult, action: str) -> None:
    _raise_for_flashrom_adapter_failure(result, action)
    raise VerificationError(f"flashrom {action} failed: {result.tail()}")


def _ch347_transport_failure(result: runner.RunResult) -> str | None:
    match = _CH347_TRANSPORT_ERROR.search(result.stderr) or _CH347_TRANSPORT_ERROR.search(result.stdout)
    return match[0] if match else None


def _validate_chip_size_kb(size_kb: int | None) -> int:
    if size_kb is None:
        raise VerificationError("the detected chip size is unknown; a full image cannot be verified")
    if not 1 <= size_kb <= _MAX_CHIP_SIZE_KIB:
        raise VerificationError(
            f"detected chip size is outside the supported range of 1..{_MAX_CHIP_SIZE_KIB} KiB"
        )
    return size_kb


def parse_chips(output: str, stderr: str = "") -> list[SpiChip]:
    chips: list[SpiChip] = []
    seen = 0
    for stream in (output, stderr):
        for candidate in _CHIP_LINE_START.finditer(stream):
            seen += 1
            if seen > _MAX_CHIP_CANDIDATES:
                raise VerificationError(
                    f"flashrom probe failed: too many Found lines (limit {_MAX_CHIP_CANDIDATES})"
                )
            start = candidate.start()
            end = stream.find("\n", start, start + _MAX_CHIP_LINE_LENGTH + 1)
            if end == -1:
                end = len(stream)
                if end - start > _MAX_CHIP_LINE_LENGTH:
                    raise VerificationError("flashrom probe failed: overlong Found line")
            if not (identity := _CHIP_IDENTITY.match(stream, start, end)):
                continue
            if not (geometry := _CHIP_GEOMETRY.match(stream, identity.end(), end)):
                raise VerificationError("flashrom probe failed: invalid chip size or geometry")
            chips.append(
                SpiChip(
                    vendor=identity.group("vendor").strip(),
                    model=identity.group("model"),
                    size_kb=_validate_chip_size_kb(int(geometry.group("size"))),
                )
            )
    return chips


def _reports_ambiguous_chips(stdout: str, chips: list[SpiChip]) -> bool:
    summary = _AMBIGUITY_SUMMARY.search(stdout)
    if summary is None or _AMBIGUITY_SUMMARY.search(stdout, summary.end()) is not None:
        return False
    models = [chip.model for chip in chips]
    if len(set(models)) < 2:
        return False
    expected = _AMBIGUITY_PREFIX + ", ".join(f'"{model}"' for model in models)
    block = expected + "\n" + _AMBIGUITY_GUIDANCE
    end = summary.start() + len(block)
    return stdout.startswith(block, summary.start()) and (end == len(stdout) or stdout[end] == "\n")


def _probe_candidates(result: runner.RunResult, *, filtered: bool) -> tuple[list[SpiChip], bool]:
    if result.timed_out:
        raise VerificationError("flashrom probe timed out before the chip was confirmed")
    _raise_for_flashrom_adapter_failure(result, "probe")
    if transport_failure := _ch347_transport_failure(result):
        raise VerificationError(f"flashrom probe failed: {transport_failure}")
    # A Found line and exit 0 cannot override a fatal message in either stream.
    if fatal := _search_output(_FATAL_PROBE_LINE, result):
        raise VerificationError(f"flashrom probe failed: {fatal[0]}")
    chips = parse_chips(result.stdout, result.stderr)
    if not result.ok:
        # flashrom v1.8.0 cli_classic.c uses exit 1 for both errors and
        # ambiguous probes. Only its exact multi-definition report proves
        # ambiguity; individual Found lines can precede a probe failure.
        if result.returncode != 1 or filtered or not _reports_ambiguous_chips(result.stdout, chips):
            raise VerificationError(f"flashrom probe failed: {result.tail()}")
        return chips, True
    # An ambiguity marker on exit 0 still bars stateful I/O.
    return chips, bool(_search_output(_AMBIGUITY_MARKER, result))


def probe(
    *,
    spispeed: str,
    detected: list,
    guard: Callable[[], object],
    chip_name: str | None = None,
    programmer: str = PROGRAMMER,
    report_ambiguity: bool = True,
) -> SpiProbeResult:
    """Report diagnostic candidates; stateful callers must require a clean probe."""
    adapter = require_single_ch347(detected, require="spi")
    argv = [*_base_args(spispeed, chip_name, programmer), "--flash-name"]
    guard()
    result = run_flashrom(argv, timeout=30)
    chips, ambiguous = _probe_candidates(result, filtered=bool(chip_name))
    if ambiguous and not report_ambiguity:
        raise TargetIdentityMismatchError(
            f"multiple chip definitions matched ({[chip.model for chip in chips]}); "
            "pass a chip_name that selects exactly one definition"
        )
    warning = ""
    if _search_output(_VOLTAGE_WARNING, result):
        warning = (
            "flashrom reported warnings; verify the clip seating and target voltage "
            "(CH347 board supports 3.3V/5V selection)."
        )
    return SpiProbeResult(
        detected_chips=chips,
        adapter_pid=f"0x{(adapter.pid or adapter.spec.pid):04x}"
        if (adapter.pid or adapter.spec.pid)
        else "unknown",
        spispeed=spispeed,
        raw_stdout_tail=result.tail(),
        voltage_warning=warning,
    )


def resolve_chip(probe_result: SpiProbeResult, chip_name: str | None) -> SpiChip:
    chips = probe_result.detected_chips
    if chip_name and not any(chip.model == chip_name for chip in chips):
        raise TargetIdentityMismatchError(
            f"chip_name {chip_name!r} is not among the detected definitions: "
            f"{[chip.model for chip in chips]}"
        )
    if len(chips) == 1:
        return chips[0]
    if not chips:
        raise TargetIdentityMismatchError(
            "flashrom did not identify a chip; seat the clip and retry"
        )
    models = [chip.model for chip in chips]
    if chip_name:
        raise TargetIdentityMismatchError(
            f"chip_name {chip_name!r} did not select a unique detected definition: {models}"
        )
    raise TargetIdentityMismatchError(
        f"multiple chip definitions matched ({models}); pass chip_name explicitly"
    )


def verification_record_path(output: Path) -> Path:
    return output.with_name(output.name + VERIFICATION_RECORD_SUFFIX)


def require_dump_filename(value: str) -> str:
    """Validate a dump basename and reject reserved verification metadata suffixes."""
    name = require_filename(value)
    if name.endswith(VERIFICATION_RECORD_SUFFIX):
        raise WorkspaceViolation("filenames ending in .verified.json are reserved for dump metadata")
    return name


def require_unused_dump_path(directory: PinnedDirectory, output: Path) -> str:
    name = require_dump_filename(output.name)
    if output.absolute().parent != directory.path:
        raise WorkspaceViolation(f"dump path {output} is not inside {directory.path}")
    _require_absent(directory, name)
    _require_absent(directory, name + VERIFICATION_RECORD_SUFFIX)
    return name


def _require_absent(directory: PinnedDirectory, name: str) -> None:
    try:
        directory.stat_entry(name)
    except FileNotFoundError:
        return
    raise WorkspaceViolation(f"dump path {directory.path / name} already exists; choose a new filename")


class DumpReceipt:
    """Recheck public names against snapshots from still-open evidence."""

    def __init__(self, directory: PinnedDirectory, *entries: tuple[str, os.stat_result]) -> None:
        self.directory = directory
        self.entries = entries

    @property
    def path(self) -> Path:
        return self.directory.path / self.entries[0][0]

    def require_current(self) -> None:
        uid = os.geteuid()
        for name, before in self.entries:
            try:
                current = self.directory.stat_entry(name)
            except FileNotFoundError:
                pass
            else:
                if is_private_regular_file(current, uid) and same_file_contents(current, before):
                    continue
            raise WorkspaceViolation(f"artifact {self.directory.path / name} changed")
        self.directory.require_current()


def publish_dump_files(
    directory: PinnedDirectory,
    *files: tuple[str, PinnedArtifact, os.stat_result],
    reserved_name: str | None = None,
) -> DumpReceipt:
    """Publish exclusive durable links; roll back only links we own."""
    published: list[tuple[str, int]] = []
    entries: list[tuple[str, os.stat_result]] = []
    directory.require_current()
    uid = os.geteuid()
    # Reject already-invalid stamps before making any output name visible.
    for _, source, verified in files:
        if not is_private_regular_file(verified, uid):
            raise WorkspaceViolation(f"artifact {source.path} changed before publication")
    try:
        for name, source, verified in files:
            source.publish(directory, name, verified)
            published.append((name, source.fd))
            source.remove_private_link()
            # Linking and dropping our private name both change ctime, not
            # content metadata. Record the new stamp only after checking it.
            current = os.fstat(source.fd)
            if (
                not is_private_regular_file(current, uid)
                or not same_file_contents(current, verified, check_ctime=False)
            ):
                raise WorkspaceViolation(f"artifact {directory.path / name} changed during publication")
            entries.append((name, current))
            # Make the data durable before publishing its provenance.
            directory.sync()
        if reserved_name is not None:
            _require_absent(directory, reserved_name)
        receipt = DumpReceipt(directory, *entries)
        receipt.require_current()
        return receipt
    except BaseException as exc:
        for name, fd in reversed(published):
            try:
                if os.path.samestat(directory.stat_entry(name), os.fstat(fd)):
                    os.unlink(name, dir_fd=directory.fd)
                    directory.sync()
            except FileNotFoundError:
                pass
            except OSError as cleanup_error:
                exc.add_note(f"could not roll back dump path {directory.path / name}: {cleanup_error}")
        raise


def record_verified_dump(
    directory: PinnedDirectory,
    name: str,
    *,
    sha256: str,
    chip_name: str,
    spispeed: str,
    staged_dump: PinnedArtifact,
    dump_stat: os.stat_result,
    metadata: PinnedArtifact,
) -> DumpReceipt:
    record = {
        "tool": "dump_spi_flash_verified",
        "path": str(directory.path / name),
        "sha256": sha256,
        "size_bytes": dump_stat.st_size,
        "chip_name": chip_name,
        "spispeed": spispeed,
        "verified_at": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime()),
    }
    encoded = (json.dumps(record, sort_keys=True) + "\n").encode("utf-8")
    with os.fdopen(metadata._require_open(), "wb", closefd=False) as handle:
        handle.write(encoded)
    metadata_digest, metadata_stat = metadata.sha256(len(encoded))
    if metadata_digest != bytes_sha256(encoded):
        raise WorkspaceViolation(f"artifact {metadata.path} changed while writing verification metadata")
    return publish_dump_files(
        directory, (name, staged_dump, dump_stat),
        (name + VERIFICATION_RECORD_SUFFIX, metadata, metadata_stat),
    )


class _StatefulReads:
    """Track whether a flashrom image read could have changed chip protection."""

    def __init__(self, action: str, guard: Callable[[], object]) -> None:
        self._action = action
        self._guard = guard
        self._launched = False

    def __enter__(self) -> _StatefulReads:
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        if self._launched and isinstance(exc, Exception) and not isinstance(
            exc, IndeterminateHardwareError
        ):
            raise IndeterminateHardwareError(
                f"SPI {self._action} failed after launching flashrom read (-r): {exc}. "
                "Write-protection state is unknown; verify it before continuing."
            ) from exc

    def check_adapter(self) -> None:
        # Each flashrom process opens a CH347 afresh without a device selector.
        self._guard()

    def read_once(
        self,
        *,
        output: PinnedArtifact,
        spispeed: str,
        chip_name: str,
        programmer: str,
        expected_size: int,
    ) -> tuple[str, os.stat_result]:
        argv = [*_base_args(spispeed, chip_name, programmer), "-r", output.backend_path]
        self.check_adapter()
        try:
            result = run_flashrom(argv, timeout=120, pass_fds=(output.fd,))
        except runner.BackendSupervisionError:
            self._launched = True
            raise
        # A RunResult implies a process launched. Dependency or exec errors do
        # not. flashrom image preparation can unlock a chip even on success.
        self._launched = True
        if not result.ok:
            raise_for_flashrom_failure(result, "read")
        if transport_failure := _ch347_transport_failure(result):
            raise VerificationError(f"flashrom read failed: {transport_failure}")
        return output.sha256(expected_size)


def _dump_dual(
    reads: _StatefulReads,
    *,
    directory: PinnedDirectory,
    name: str,
    lifetime: ExitStack,
    spispeed: str,
    chip_name: str,
    programmer: str,
    expected_size: int,
) -> tuple[str, DumpReceipt]:
    directory.require_current()
    read1 = lifetime.enter_context(PinnedArtifact(directory, "spi_first", publishable=True))
    with PinnedArtifact(directory, "spi_second") as read2:
        sha1, first_stat = reads.read_once(
            output=read1,
            spispeed=spispeed,
            chip_name=chip_name,
            programmer=programmer,
            expected_size=expected_size,
        )
        sha2, _ = reads.read_once(
            output=read2,
            spispeed=spispeed,
            chip_name=chip_name,
            programmer=programmer,
            expected_size=expected_size,
        )
    if sha1 != sha2:
        raise VerificationError(
            "two consecutive SPI reads differ; lower spispeed (for example 468.75K), "
            "reseat the clip, and confirm target voltage before retrying"
        )
    metadata = lifetime.enter_context(PinnedArtifact(directory, "spi_record", publishable=True))
    receipt = record_verified_dump(
        directory, name, sha256=sha1, chip_name=chip_name, spispeed=spispeed,
        staged_dump=read1, dump_stat=first_stat, metadata=metadata,
    )
    return sha1, receipt


def dump_verified(
    *,
    settings: Settings,
    audit_id: str,
    output: Path,
    detected: list,
    guard: Callable[[], object],
    spispeed: str,
    chip_name: str | None = None,
    programmer: str = PROGRAMMER,
) -> SpiDumpResult:
    settings.policy.require("spi_acquire")
    require_single_ch347(detected, require="spi", require_stable=True)
    started = time.monotonic()
    with open_dump_directory(settings) as dumps, ExitStack() as lifetime:
        name = require_unused_dump_path(dumps, output)
        chip = resolve_chip(
            probe(
                spispeed=spispeed,
                detected=detected,
                guard=guard,
                chip_name=chip_name,
                programmer=programmer,
                report_ambiguity=False,
            ),
            chip_name,
        )
        expected_size = _validate_chip_size_kb(chip.size_kb) * 1024
        with _StatefulReads("acquisition", guard) as reads:
            digest, receipt = _dump_dual(
                reads,
                directory=dumps,
                name=name,
                lifetime=lifetime,
                spispeed=spispeed,
                chip_name=chip.model,
                programmer=programmer,
                expected_size=expected_size,
            )
        return SpiDumpResult(
            verified=True,
            output_path=str(receipt.path),
            size_bytes=expected_size,
            sha256=digest,
            elapsed_sec=round(time.monotonic() - started, 3),
            audit_id=audit_id,
        )
