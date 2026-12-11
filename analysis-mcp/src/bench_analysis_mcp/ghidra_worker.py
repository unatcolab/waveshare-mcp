"""Headless PyGhidra persistent JSON-lines worker process.

Spawned lazily by ghidra_client.py with adaptive JVM -Xmx heap cap (4096m+ on >=8 GiB hosts)
and auto-terminated after 10 minutes of inactivity. Keeps analyzed Ghidra projects warm in memory
while persisting them to workspace/analysis_cache/ghidra/ on disk.
"""

from __future__ import annotations

import fcntl
import gc
import os
import re
import struct
import sys
from collections import OrderedDict
from collections.abc import Callable, Iterator
from contextlib import ExitStack, suppress
from dataclasses import dataclass
from heapq import nsmallest
from itertools import chain, islice
from operator import itemgetter
from pathlib import Path
from typing import Any, BinaryIO, TypeVar

from .errors import GhidraError, GhidraProgramNotLoaded, ToolInputError
from .ghidra_cache import publish_project_metadata, rmtree_dir_fd
from .ghidra_protocol import (
    MAX_REQUEST_BYTES,
    MAX_SIGNATURE_ITEMS,
    MAX_STRUCT_FIELDS,
    MAX_STRUCT_OFFSET,
    decode_document,
    encode_response,
)

# Cap concurrent resident ProgramDB instances at 2: keeping 4 large firmware images open
# inside a single JVM starves analysis heap, while evicted programs reopen from disk cache fast.
DEFAULT_MAX_OPEN_PROGRAMS = 2
_LARGE_BINARY_FAST_ANALYSIS_BYTES = 8 * 1024 * 1024
_ADDRESS_OFFSET_RE = re.compile(r"(?:0[xX])?([0-9a-fA-F]{1,16})(?:\.([0-9a-fA-F]{1,3}))?")
_SEGMENTED_OFFSET_RE = re.compile(r"(?:0[xX])?[0-9a-fA-F]{1,4}:(?:0[xX])?[0-9a-fA-F]{1,4}")
_OFFSET_MASK = (1 << 64) - 1
_PROJECT_NAME = "proj"
_ALTERNATE_ACTIVE = "alternate-active"
_STRING_XREF_LIMIT = 20
_PROGRAM_INFO_TIMED_OUT_OPT = "bench.analysis_timed_out"
_MAX_DECOMPILE_C_CHARS = 2 * 1024 * 1024
_MAX_READ_MEMORY_BYTES = 4096
_MAX_SEARCH_PATTERN_BYTES = 64
_MAX_ANALYZE_RANGE_BYTES = 4 * 1024 * 1024
_MAX_ARRAY_ELEMENTS = 65536
_C_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_ARRAY_TYPE_RE = re.compile(r"^(.*)\[(\d+)\]$")
_ASCII_TRANS = bytes(b if 0x20 <= b <= 0x7E else ord(".") for b in range(256))
_T = TypeVar("_T")


def _parse_word_address(space: Any, match: re.Match[str]) -> Any:
    unit = space.getAddressableUnitSize()
    fragment = match[2]
    subword = int(fragment, 16) if fragment is not None else 0
    if fragment is not None and (unit == 1 or subword >= unit):
        return None
    offset = int(match[1], 16) * unit + subword
    # Validate the unsigned byte offset before converting to a Java long.
    if offset > (int(space.getMaxAddress().getOffset()) & _OFFSET_MASK):
        return None
    return space.getAddressInThisSpaceOnly(offset if offset < 1 << 63 else offset - (1 << 64))


def _parse_address_offset(space: Any, text: str) -> Any:
    match = _ADDRESS_OFFSET_RE.fullmatch(text)
    if match is not None:
        return _parse_word_address(space, match)

    if _SEGMENTED_OFFSET_RE.fullmatch(text):
        from ghidra.program.model.address import AddressFormatException, SegmentedAddressSpace

        if isinstance(space, SegmentedAddressSpace):
            with suppress(AddressFormatException):
                return space.getAddress(text)
    return None


def _require_address(space: Any, raw: str, target: str) -> Any:
    address = _parse_address_offset(space, raw)
    if address is None:
        raise ValueError(f"invalid address {target!r}")
    return address


def _references_from_range(ref_mgr: Any, first: Any, last: Any) -> Iterator[tuple[Any, Any]]:
    for ref in ref_mgr.getReferenceIterator(first):
        source = ref.getFromAddress()
        if source.compareTo(last) > 0:
            break
        yield source, ref


def _reverse_page_bounds(total: int, offset: int, limit: int) -> tuple[int, int]:
    end = max(0, total - offset)
    return max(0, end - limit), end


def _discard_project(name: str, dir_fd: int) -> None:
    with suppress(OSError):
        rmtree_dir_fd(dir_fd, name)


def _require_project_binding(project_dir: Path, dir_fd: int) -> None:
    try:
        if os.path.samestat(project_dir.lstat(), os.fstat(dir_fd)):
            return
    except FileNotFoundError:
        pass
    raise GhidraError("Ghidra project directory changed during open")


def _dispose_program_handles(project: Any, program: Any, decomp: Any = None) -> None:
    """Release decompiler, AutoAnalysisManager tasks, and GhidraProject consumers on close/error."""
    if decomp is not None:
        with suppress(Exception):
            decomp.dispose()
    if program is not None:
        with suppress(Exception):
            from ghidra.app.plugin.core.analysis import AutoAnalysisManager

            if AutoAnalysisManager.hasAutoAnalysisManager(program):
                mgr = AutoAnalysisManager.getAnalysisManager(program)
                mgr.cancelQueuedTasks()
                mgr.dispose()
        if project is not None:
            with suppress(Exception):
                project.close(program)


def _reclaim_jvm_memory() -> None:
    """Drop Python-held JPype JNI GlobalRefs immediately so ProgramDB graphs can be GC'd."""
    gc.collect()
    with suppress(Exception):
        import jpype

        if jpype.isJVMStarted():
            from java.lang import System

            System.gc()


def _is_fatal_worker_error(exc: BaseException) -> bool:
    stack: list[Any] = [exc]
    seen: set[int] = set()
    while stack:
        current = stack.pop()
        if current is None or id(current) in seen:
            continue
        seen.add(id(current))
        if isinstance(current, MemoryError) or any(
            cls.__name__ == "java.lang.VirtualMachineError" for cls in type(current).__mro__
        ):
            return True
        # Inspect Python and Java exception chains by type, not message text that can include arbitrary symbols.
        cause = getattr(current, "__cause__", None)
        if cause is not None:
            stack.append(cause)
        context = getattr(current, "__context__", None)
        if context is not None:
            stack.append(context)
        if hasattr(current, "getCause"):
            with suppress(Exception):
                java_cause = current.getCause()
                if java_cause is not None:
                    stack.append(java_cause)
        if hasattr(current, "getSuppressed"):
            with suppress(Exception):
                for suppressed in current.getSuppressed() or ():
                    if suppressed is not None:
                        stack.append(suppressed)
    return False


def _open_cached_project(GhidraProject: Any, active: Path) -> Any:
    """Open an active cached project; recover stale proj.lock after prior SIGKILL."""
    from ghidra.framework.store import LockException

    try:
        return GhidraProject.openProject(str(active), _PROJECT_NAME, True)
    except LockException:
        # Caller already holds exclusive fcntl.flock(lock_fd) on project_dir, proving no peer owns active.
        lock_file = active / f"{_PROJECT_NAME}.lock"
        tilde_lock = active / f"{_PROJECT_NAME}.lock~"
        if not os.path.lexists(lock_file) and not os.path.lexists(tilde_lock):
            raise
        for stale in (lock_file, tilde_lock):
            with suppress(OSError):
                stale.unlink(missing_ok=True)
        return GhidraProject.openProject(str(active), _PROJECT_NAME, True)


def _run_with_timeout_monitor(timeout_sec: int, fn: Callable[[Any], _T]) -> tuple[_T, bool]:
    """Run ``fn(monitor)`` under a TimeoutTaskMonitor and stop its GTimer cleanly in finally."""
    from ghidra.util.task import TimeoutTaskMonitor
    from java.util.concurrent import TimeUnit

    monitor = TimeoutTaskMonitor.timeoutIn(max(1, int(timeout_sec)), TimeUnit.SECONDS)
    try:
        result = fn(monitor)
        timed_out = bool(monitor.didTimeout())
        return result, timed_out
    finally:
        with suppress(Exception):
            monitor.finished()


def _get_analysis_timed_out_option(program: Any) -> bool:
    with suppress(Exception):
        opts = program.getOptions(program.PROGRAM_INFO)
        if opts.contains(_PROGRAM_INFO_TIMED_OUT_OPT):
            return bool(opts.getBoolean(_PROGRAM_INFO_TIMED_OUT_OPT, False))
    return False


def _set_analysis_timed_out_option(program: Any, timed_out: bool) -> None:
    tx = program.startTransaction("record_analysis_status")
    ok = False
    try:
        opts = program.getOptions(program.PROGRAM_INFO)
        opts.setBoolean(_PROGRAM_INFO_TIMED_OUT_OPT, bool(timed_out))
        ok = True
    finally:
        program.endTransaction(tx, ok)


def _save_program(project: Any, program: Any) -> None:
    # GhidraProject owns the outer transaction. save() closes it and starts a new
    # one, but doesn't report an abort caused by an inner transaction.
    transaction = program.getCurrentTransactionInfo()
    if transaction is None:
        raise GhidraError("Ghidra project has no transaction to save")
    project.save(program)
    if transaction.getStatus().name() != "COMMITTED":
        raise GhidraError("Ghidra project transaction was not committed")


def _parse_hex_pattern(pattern_hex: str) -> tuple[bytes, bytes, str]:
    """Parse hex bytes with optional ``??`` or single-nibble ``?`` wildcards (1..64 bytes)."""
    cleaned = re.sub(r"[\s:_-]+", "", pattern_hex.strip())
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if not cleaned or len(cleaned) % 2 != 0:
        raise ValueError("pattern_hex must contain an even number of hex digits or '?' wildcards")
    byte_len = len(cleaned) // 2
    if not 1 <= byte_len <= _MAX_SEARCH_PATTERN_BYTES:
        raise ValueError(f"pattern_hex must be 1..{_MAX_SEARCH_PATTERN_BYTES} bytes long")
    pat = bytearray(byte_len)
    mask = bytearray(byte_len)
    tokens: list[str] = []
    any_fixed = False
    for idx in range(byte_len):
        hi_ch, lo_ch = cleaned[2 * idx], cleaned[2 * idx + 1]
        b_val = 0
        b_mask = 0
        for shift, ch in ((4, hi_ch), (0, lo_ch)):
            if ch == "?":
                continue
            try:
                nib = int(ch, 16)
            except ValueError:
                raise ValueError(f"invalid hex/wildcard character {ch!r} in pattern_hex") from None
            b_val |= nib << shift
            b_mask |= 0xF << shift
            any_fixed = True
        pat[idx] = b_val
        mask[idx] = b_mask
        tokens.append((hi_ch + lo_ch).lower())
    if not any_fixed:
        raise ValueError("pattern_hex must contain at least one non-wildcard hex nibble")
    return bytes(pat), bytes(mask), " ".join(tokens)


def _to_java_byte_array(raw: bytes) -> Any:
    import jpype

    signed = struct.unpack(f"{len(raw)}b", raw)
    return jpype.JArray(jpype.JByte)(signed)


def _format_hex_dump(base_offset: int, raw: bytes) -> list[str]:
    lines: list[str] = []
    for off in range(0, len(raw), 16):
        chunk = raw[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = chunk.translate(_ASCII_TRANS).decode("ascii")
        lines.append(f"0x{base_offset + off:08x}: {hex_part:<47}  |{ascii_part}|")
    return lines


def _is_name_input_exception(exc: BaseException) -> bool:
    from ghidra.util.exception import DuplicateNameException, InvalidInputException

    return isinstance(exc, (DuplicateNameException, InvalidInputException))


@dataclass
class _LoadedProgram:
    program_id: str
    rel_path: str
    project: Any
    program: Any
    address_factory: Any
    default_space: Any
    default_space_prefix: str
    lock_fd: int
    decomp: Any = None
    analysis_timed_out: bool = False
    _function_count: int | None = None

    @property
    def function_count(self) -> int:
        if self._function_count is None:
            fm = self.program.getFunctionManager()
            # The project total includes external imports; getFunctions does not.
            self._function_count = int(fm.getFunctionCount()) - sum(1 for _ in fm.getExternalFunctions())
        return self._function_count

    def address_text(self, addr: Any) -> str:
        text = str(addr.toString(True))
        if text.startswith(self.default_space_prefix):
            offset = text[len(self.default_space_prefix):]
            if ":" not in offset:
                return f"0x{offset}"
        # Ghidra can print overlay offsets with ::, but that is reserved for symbols on the wire.
        separator = text.find("::")
        return text if separator < 0 else text[:separator] + text[separator + 1:]


class _WorkerState:
    def __init__(
        self,
        ghidra_dir: Path,
        max_heap: str = "4096m",
        max_open_programs: int = DEFAULT_MAX_OPEN_PROGRAMS,
    ) -> None:
        self.ghidra_dir = ghidra_dir
        self.max_heap = max_heap
        self.max_open_programs = max(1, int(max_open_programs))
        self.programs: OrderedDict[str, _LoadedProgram] = OrderedDict()
        self._languages_cache: list[tuple[str, dict[str, Any]]] | None = None
        self._started = False

    def start_jvm(self) -> None:
        if self._started:
            return
        from pyghidra.launcher import HeadlessPyGhidraLauncher

        launcher = HeadlessPyGhidraLauncher(verbose=False, install_dir=self.ghidra_dir)
        launcher.add_vmargs(f"-Xmx{self.max_heap}")
        launcher.start()
        self._started = True

    @staticmethod
    def _dispose_decompiler(loaded: _LoadedProgram) -> None:
        if loaded.decomp is not None:
            with suppress(Exception):
                loaded.decomp.dispose()
            loaded.decomp = None

    @staticmethod
    def _flush_decompiler(loaded: _LoadedProgram) -> None:
        if loaded.decomp is None:
            return
        try:
            loaded.decomp.flushCache()
        except Exception:
            _WorkerState._dispose_decompiler(loaded)

    def close_program(self, program_id: str, *, reclaim: bool = True) -> None:
        loaded = self.programs.pop(program_id, None)
        if loaded is None:
            return
        lock_fd = loaded.lock_fd
        try:
            try:
                _dispose_program_handles(loaded.project, loaded.program, loaded.decomp)
            finally:
                with suppress(Exception):
                    if loaded.project is not None:
                        loaded.project.close()
                loaded.decomp = None
                loaded.program = None
                loaded.project = None
                loaded.address_factory = None
                loaded.default_space = None
                del loaded
        finally:
            os.close(lock_fd)
            if reclaim:
                _reclaim_jvm_memory()

    def close_all(self) -> None:
        for pid in list(self.programs.keys()):
            with suppress(Exception):
                self.close_program(pid, reclaim=False)

    def _mutate_and_save(
        self,
        loaded: _LoadedProgram,
        tx_name: str,
        fn: Callable[[], _T],
        *,
        invalidate_functions: bool = False,
    ) -> _T:
        """Persist a mutation or discard the resident program and its caches."""
        program = loaded.program
        try:
            tx = program.startTransaction(tx_name)
            ok = False
            try:
                result = fn()
                ok = True
            finally:
                program.endTransaction(tx, ok)
            _save_program(loaded.project, program)
        except BaseException:
            # Ending a failed inner transaction doesn't roll back until the
            # outer transaction ends. Close without saving before serving again.
            with suppress(Exception):
                self.close_program(loaded.program_id)
            raise
        if invalidate_functions:
            loaded._function_count = None
        self._flush_decompiler(loaded)
        return result

    def _require_memory_address(self, loaded: _LoadedProgram, target: str) -> Any:
        addr = self._resolve_address(loaded, target)
        if not addr.isMemoryAddress() or not loaded.program.getMemory().contains(addr):
            raise ValueError(f"address {loaded.address_text(addr)} ({target!r}) is not in loaded program memory")
        return addr

    def _get(self, program_id: str) -> _LoadedProgram:
        loaded = self.programs.get(program_id)
        if loaded is None:
            raise GhidraProgramNotLoaded(f"program_id {program_id!r} is not loaded in this worker")
        self.programs.move_to_end(program_id)
        return loaded

    def _resolve_address(self, loaded: _LoadedProgram, address_or_name: str) -> Any:
        target = address_or_name.strip()
        if not target:
            raise ValueError("address_or_name must be nonempty")

        qualified = "::" in target
        if not qualified:
            prefix, separator, suffix = target.partition(":")
            if separator:
                space = loaded.address_factory.getAddressSpace(prefix) if prefix else None
                if space is not None:
                    return _require_address(space, suffix, address_or_name)
                if _SEGMENTED_OFFSET_RE.fullmatch(target):
                    return _require_address(loaded.default_space, target, address_or_name)
            if target.startswith(("0x", "0X")):
                return _require_address(loaded.default_space, target, address_or_name)

        address = self._find_symbol_address(loaded, target)
        if address is not None:
            return address
        if not qualified and not separator and (match := _ADDRESS_OFFSET_RE.fullmatch(target)):
            address = _parse_word_address(loaded.default_space, match)
            if address is not None:
                return address
            raise ValueError(f"invalid address {address_or_name!r}")
        raise ValueError(f"cannot resolve address or symbol {address_or_name!r}")

    @staticmethod
    def _find_symbol_address(loaded: _LoadedProgram, target: str) -> Any:
        if "::" in target:
            from ghidra.app.util import NamespaceUtils

            qualified = target.removeprefix("::")
            if not qualified or qualified.startswith("::") or qualified.endswith("::") or "::::" in qualified:
                return None
            # Resolve the namespace path in Ghidra instead of pulling every matching leaf across JPype.
            symbols = NamespaceUtils.getSymbols(qualified, loaded.program, False)
        else:
            symbols = loaded.program.getSymbolTable().getSymbols(target)

        found = None
        for symbol in symbols:
            address = symbol.getAddress()
            if address is None or not (address.isMemoryAddress() or address.isExternalAddress()):
                continue
            if found is not None and address != found:
                raise ValueError(
                    f"ambiguous symbol {target!r}: matches {loaded.address_text(found)} and "
                    f"{loaded.address_text(address)}; use a qualified name or an address"
                )
            found = address
        return found

    def _resolve_function(self, loaded: _LoadedProgram, address_or_name: str) -> Any:
        addr = self._resolve_address(loaded, address_or_name)
        fm = loaded.program.getFunctionManager()
        func = fm.getFunctionAt(addr) or fm.getFunctionContaining(addr)
        if func is None:
            raise ValueError(f"no function at {loaded.address_text(addr)} for {address_or_name!r}")
        return func

    # ── Operations ────────────────────────────────────────────────────────────

    def op_list_languages(self, params: dict[str, Any]) -> dict[str, Any]:
        self.start_jvm()
        query = str(params.get("query", "")).strip().lower()
        limit = max(1, min(int(params.get("limit", 30)), 200))

        if self._languages_cache is None:
            from ghidra.program.util import DefaultLanguageService

            svc = DefaultLanguageService.getLanguageService()
            descs = svc.getLanguageDescriptions(False)
            cached: list[tuple[str, dict[str, Any]]] = []
            for desc in descs:
                lang_id = str(desc.getLanguageID().getIdAsString())
                proc = str(desc.getProcessor().toString())
                variant = str(desc.getVariant())
                description = str(desc.getDescription())
                endian = str(desc.getEndian().toString())
                size = int(desc.getSize())
                haystack = f"{lang_id} {proc} {variant} {description}".lower()
                cached.append(
                    (
                        haystack,
                        {
                            "language_id": lang_id,
                            "processor": proc,
                            "endianness": endian,
                            "bits": size,
                            "variant": variant,
                            "description": description,
                        },
                    )
                )
            self._languages_cache = cached

        results: list[dict[str, Any]] = []
        total_matched = 0
        for haystack, entry in self._languages_cache:
            if query and query not in haystack:
                continue
            total_matched += 1
            if len(results) < limit:
                results.append(entry)

        return {
            "query": query,
            "total_matched": total_matched,
            "returned": len(results),
            "languages": results,
        }

    def op_open_binary(self, params: dict[str, Any]) -> dict[str, Any]:
        program_id = str(params["program_id"])
        raw_path = params["abs_path"]
        binary_path = Path(raw_path) if raw_path is not None else None
        rel_path = str(params["rel_path"])
        project_dir = Path(str(params["project_dir"]))
        language_id = params.get("language_id") or None
        base_address = params.get("base_address") or None
        force_reanalyze = bool(params.get("force_reanalyze", False))
        reopen_by_id = params["reopen_by_id"]
        analyze = bool(params.get("analyze", True))
        analysis_timeout_sec = max(5, min(int(params.get("analysis_timeout_sec", 120)), 600))

        if force_reanalyze and binary_path is None:
            raise ValueError("force_reanalyze requires a source binary")

        loaded = self.programs.get(program_id)
        if loaded is not None:
            if not force_reanalyze:
                _require_project_binding(project_dir, loaded.lock_fd)
                self.programs.move_to_end(program_id)
                if analyze:
                    from ghidra.program.util import GhidraProgramUtilities

                    if GhidraProgramUtilities.shouldAskToAnalyze(loaded.program):
                        try:
                            loaded.analysis_timed_out = self._analyze_program(
                                loaded.project,
                                loaded.program,
                                analysis_timeout_sec=analysis_timeout_sec,
                            )
                        except BaseException:
                            with suppress(Exception):
                                self.close_program(program_id)
                            raise
                        loaded._function_count = None
                        self._flush_decompiler(loaded)
                if reopen_by_id:
                    return {}
                publish_project_metadata(loaded.lock_fd, program_id, rel_path, language_id, base_address)
                loaded.rel_path = rel_path
                return self._program_summary(loaded, cached=True)
            self.close_program(program_id)

        with ExitStack() as cleanup:
            try:
                lock_fd = os.open(project_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            except FileNotFoundError:
                if binary_path is not None:
                    raise
                return {"needs_source": True}
            cleanup.callback(os.close, lock_fd)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise RuntimeError(f"program {program_id!r} is open in another worker") from None

            # Keep the new Java project at its final path. Flipping the marker
            # publishes the other slot without moving either live directory.
            _require_project_binding(project_dir, lock_fd)
            try:
                os.stat(_ALTERNATE_ACTIVE, dir_fd=lock_fd)
            except FileNotFoundError:
                alternate_active = False
            else:
                alternate_active = True
            primary = project_dir / _PROJECT_NAME
            alternate = project_dir / "alternate"
            active, inactive = (alternate, primary) if alternate_active else (primary, alternate)
            has_project = (active / f"{_PROJECT_NAME}.gpr").is_file()
            if not has_project and binary_path is None:
                _discard_project(inactive.name, lock_fd)
                return {"needs_source": True}

            self.start_jvm()
            from ghidra.base.project import GhidraProject
            from ghidra.framework.store import LockException
            from ghidra.program.util import GhidraProgramUtilities

            project = None
            if has_project and not force_reanalyze:
                try:
                    project = _open_cached_project(GhidraProject, active)
                except LockException:
                    raise
                except Exception:
                    if binary_path is None:
                        raise
                    project = None
                if project is not None:
                    try:
                        has_image = project.getRootFolder().getFile("image") is not None
                    except BaseException:
                        project.close()
                        raise
                    if not has_image:
                        project.close()
                        project = None

            fresh = project is None
            if fresh:
                if binary_path is None:
                    _discard_project(inactive.name, lock_fd)
                    return {"needs_source": True}
                # Validate language_id and base_address syntax before evicting an LRU resident program.
                self._validate_import_options(language_id, base_address)
                with suppress(FileNotFoundError):
                    rmtree_dir_fd(lock_fd, inactive.name)
                os.mkdir(inactive.name, mode=0o700, dir_fd=lock_fd)
                cleanup.callback(_discard_project, inactive.name, lock_fd)
                project = GhidraProject.createProject(str(inactive), _PROJECT_NAME, False)
            else:
                _discard_project(inactive.name, lock_fd)
            cleanup.callback(_reclaim_jvm_memory)
            cleanup.callback(project.close)

            if len(self.programs) >= self.max_open_programs:
                self.close_program(next(iter(self.programs)))

            program = None
            address_factory = None
            default_space = None
            loaded = None
            try:
                if fresh:
                    program = self._import_program(project, binary_path, rel_path, language_id, base_address)
                else:
                    program = project.openProgram("/", "image", False)
                cleanup.callback(_dispose_program_handles, project, program)

                timed_out = False if fresh else _get_analysis_timed_out_option(program)
                if analyze and GhidraProgramUtilities.shouldAskToAnalyze(program):
                    timed_out = self._analyze_program(
                        project,
                        program,
                        analysis_timeout_sec=analysis_timeout_sec,
                    )

                address_factory = program.getAddressFactory()
                default_space = address_factory.getDefaultAddressSpace()
                loaded = _LoadedProgram(
                    program_id=program_id,
                    rel_path=rel_path,
                    project=project,
                    program=program,
                    address_factory=address_factory,
                    default_space=default_space,
                    default_space_prefix=f"{default_space.getName()}:",
                    lock_fd=lock_fd,
                    analysis_timed_out=timed_out,
                )
                result = {} if reopen_by_id else self._program_summary(loaded, cached=not fresh)
                _require_project_binding(project_dir, lock_fd)
                if not reopen_by_id:
                    # A newly selected slot must already be recoverable by ID,
                    # even if the client never receives the response.
                    publish_project_metadata(lock_fd, program_id, rel_path, language_id, base_address)
                if fresh:
                    if alternate_active:
                        os.rmdir(_ALTERNATE_ACTIVE, dir_fd=lock_fd)
                    else:
                        os.mkdir(_ALTERNATE_ACTIVE, mode=0o700, dir_fd=lock_fd)
                cleanup.pop_all()
                self.programs[program_id] = loaded
                if fresh:
                    _discard_project(active.name, lock_fd)
                return result
            except BaseException:
                loaded = None
                address_factory = None
                default_space = None
                program = None
                project = None
                raise

    @staticmethod
    def _validate_import_options(language_id: str | None, base_address: str | None) -> Any:
        if base_address is not None:
            match = _ADDRESS_OFFSET_RE.fullmatch(base_address)
            if match is None or match[2] is not None:
                raise ValueError(f"invalid base_address {base_address!r}: expected hex address like '0x08000000'")
        if language_id is None:
            return None
        from ghidra.program.model.lang import LanguageID, LanguageNotFoundException
        from ghidra.program.util import DefaultLanguageService

        try:
            return DefaultLanguageService.getLanguageService().getLanguage(LanguageID(language_id))
        except LanguageNotFoundException:
            raise ValueError(f"invalid Ghidra language ID {language_id!r}") from None

    @staticmethod
    def _import_program(
        project: Any, binary_path: Path, rel_path: str, language_id: str | None, base_address: str | None
    ) -> Any:
        language = _WorkerState._validate_import_options(language_id, base_address)
        if language is None:
            program = project.importProgram(binary_path)
        else:
            program = project.importProgram(binary_path, language, language.getDefaultCompilerSpec())
        if program is None:
            raise ValueError(f"Ghidra could not import {rel_path!r} with the requested language")

        try:
            if base_address is not None:
                match = _ADDRESS_OFFSET_RE.fullmatch(base_address)
                assert match is not None
                default_space = program.getAddressFactory().getDefaultAddressSpace()
                new_base = _parse_word_address(default_space, match)
                if new_base is None:
                    raise ValueError(f"invalid base address {base_address!r} for this language")
                if program.getImageBase() != new_base:
                    tx = program.startTransaction("rebase_image")
                    rebased = False
                    try:
                        program.setImageBase(new_base, True)
                        rebased = True
                    finally:
                        program.endTransaction(tx, rebased)

            # Analyzers need the imported program attached to a domain file.
            # Keep analysis separate in _analyze_program so callers (and analyze=False) can
            # bound or defer heavy monolithic firmware auto-analysis cleanly.
            project.saveAs(program, "/", "image", False)
        except BaseException:
            _dispose_program_handles(project, program)
            _reclaim_jvm_memory()
            raise
        return program

    @staticmethod
    def _analyze_program(project: Any, program: Any, *, analysis_timeout_sec: int) -> bool:
        from ghidra.app.plugin.core.analysis import AutoAnalysisManager
        from ghidra.app.script import GhidraScriptUtil
        from ghidra.program.flatapi import FlatProgramAPI
        from ghidra.program.util import GhidraProgramUtilities

        mgr = AutoAnalysisManager.getAnalysisManager(program)
        if int(program.getMemory().getSize()) >= _LARGE_BINARY_FAST_ANALYSIS_BYTES:
            # On 8 MiB+ monolithic firmware, whole-image Call Convention ID spawns thousands of
            # native C++ decompiler runs that exhaust heap and blow RPC timeouts; on-demand
            # re_decompile_function still decompiles any target function completely.
            mgr.initializeOptions()
            opts = program.getOptions("Analyzers")
            tx = program.startTransaction("tune_large_firmware_analyzers")
            ok = False
            try:
                if opts.contains("Call Convention ID"):
                    opts.setBoolean("Call Convention ID", False)
                switch_key = "Decompiler Switch Analysis.Analysis Decompiler Timeout (sec)"
                if opts.contains(switch_key):
                    with suppress(Exception):
                        cur = int(opts.getInt(switch_key, 60))
                        opts.setInt(switch_key, min(cur, 10))
                ok = True
            finally:
                program.endTransaction(tx, ok)

        GhidraScriptUtil.acquireBundleHostReference()
        timed_out = False
        try:
            _, timed_out = _run_with_timeout_monitor(
                max(5, int(analysis_timeout_sec)),
                lambda monitor: FlatProgramAPI(program, monitor).analyzeAll(program),
            )
        except BaseException:
            with suppress(Exception):
                mgr.cancelQueuedTasks()
            raise
        finally:
            GhidraScriptUtil.releaseBundleHostReference()
            if timed_out:
                with suppress(Exception):
                    mgr.cancelQueuedTasks()

        # Persist both complete and time-bounded partial analysis results so immediate function,
        # xref, and string queries succeed without re-triggering another full pass.
        GhidraProgramUtilities.markProgramAnalyzed(program)
        _set_analysis_timed_out_option(program, timed_out)
        _save_program(project, program)
        return timed_out

    def _program_summary(
        self,
        loaded: _LoadedProgram,
        *,
        cached: bool,
    ) -> dict[str, Any]:
        from ghidra.program.util import GhidraProgramUtilities

        prog = loaded.program
        mem = prog.getMemory()
        blocks = []
        for blk in islice(mem.getBlocks(), 64):
            perms = (
                ("r" if blk.isRead() else "-")
                + ("w" if blk.isWrite() else "-")
                + ("x" if blk.isExecute() else "-")
            )
            blocks.append(
                {
                    "name": str(blk.getName()),
                    "start": loaded.address_text(blk.getStart()),
                    "end": loaded.address_text(blk.getEnd()),
                    "size": int(blk.getSize()),
                    "permissions": perms,
                }
            )
        st = prog.getSymbolTable()
        entry_points: list[str] = []
        ep_it = st.getExternalEntryPointIterator()
        while len(entry_points) < 32 and ep_it.hasNext():
            entry_points.append(loaded.address_text(ep_it.next()))

        return {
            "program_id": loaded.program_id,
            "path": loaded.rel_path,
            "cached": cached,
            "analyzed": not bool(GhidraProgramUtilities.shouldAskToAnalyze(prog)),
            "analysis_timed_out": bool(loaded.analysis_timed_out),
            "language_id": str(prog.getLanguageID().getIdAsString()),
            "compiler_spec": str(prog.getCompilerSpec().getCompilerSpecID().getIdAsString()),
            "executable_format": str(prog.getExecutableFormat() or ""),
            "image_base": loaded.address_text(prog.getImageBase()),
            "function_count": loaded.function_count,
            "memory_blocks": blocks,
            "entry_points": entry_points,
        }

    def op_list_functions(self, params: dict[str, Any]) -> dict[str, Any]:
        loaded = self._get(str(params["program_id"]))
        name_filter = str(params.get("name_filter") or "").strip().lower()
        offset = max(0, int(params.get("offset", 0)))
        limit = max(1, min(int(params.get("limit", 100)), 500))
        sort_by = str(params.get("sort_by", "address"))
        if sort_by not in ("address", "size", "xrefs"):
            raise ValueError(f"invalid function sort {sort_by!r}")

        fm = loaded.program.getFunctionManager()
        ref_mgr = loaded.program.getReferenceManager()

        def _serialize_func(
            func: Any,
            fname: str | None = None,
            qname: str | None = None,
            ep: Any = None,
            size: int | None = None,
            xrefs: int | None = None,
        ) -> dict[str, Any]:
            if ep is None:
                ep = func.getEntryPoint()
            if size is None:
                size = int(func.getBody().getNumAddresses())
            if xrefs is None:
                xrefs = int(ref_mgr.getReferenceCountTo(ep))
            return {
                "address": loaded.address_text(ep),
                "name": str(func.getName()) if fname is None else fname,
                "qualified_name": str(func.getName(True)) if qname is None else qname,
                "size": size,
                "signature": str(func.getPrototypeString(False, False)),
                "is_thunk": bool(func.isThunk()),
                "incoming_xref_count": xrefs,
            }

        page: list[dict[str, Any]] = []
        total = loaded.function_count
        stop = min(offset + limit, total)
        # A reverse walk needs fewer rows near the end of an unfiltered listing.
        # Filtered queries must walk forward to avoid sizing capacity against unfiltered totals.
        from_end = (not name_filter) and offset > total - stop

        def matches(forward: bool = True) -> Iterator[tuple[Any, str | None, str | None]]:
            for func in fm.getFunctions(forward):
                if name_filter:
                    fname = str(func.getName())
                    qname = str(func.getName(True))
                    if name_filter not in fname.lower() and name_filter not in qname.lower():
                        continue
                    yield func, fname, qname
                else:
                    yield func, None, None

        if offset >= total:
            if name_filter:
                total = sum(1 for _ in matches())
        elif sort_by == "address" and not name_filter:
            start, end = _reverse_page_bounds(total, offset, limit) if from_end else (offset, stop)
            page = [_serialize_func(func) for func in islice(fm.getFunctions(not from_end), start, end)]
        elif sort_by == "address":
            total = 0
            for func, fname, qname in matches():
                if offset <= total < stop:
                    page.append(_serialize_func(func, fname, qname))
                total += 1
        else:
            capacity = total - offset if from_end else stop
            # Use a heap only for narrow windows; sort is cheaper for wide ones.
            use_heap = capacity == 1 or capacity * 20 <= total
            rank_sign = 1 if from_end else -1
            by_size = sort_by == "size"
            total = 0

            def ranked() -> Iterator[tuple[int, Any, str | None, str | None, Any]]:
                nonlocal total
                for func, fname, qname in matches(not from_end):
                    ep = None
                    if by_size:
                        rank = int(func.getBody().getNumAddresses())
                    else:
                        ep = func.getEntryPoint()
                        rank = int(ref_mgr.getReferenceCountTo(ep))
                    total += 1
                    yield rank_sign * rank, func, fname, qname, ep

            # Stable selection over reversed addresses also reverses ties,
            # so reversing the final page restores ascending address order.
            key = itemgetter(0)
            selected = nsmallest(capacity, ranked(), key=key) if use_heap else sorted(ranked(), key=key)
            start, end = _reverse_page_bounds(total, offset, limit) if from_end else (offset, stop)
            for rank_key, func, fname, qname, ep in islice(selected, start, end):
                rank = rank_key * rank_sign
                page.append(
                    _serialize_func(
                        func, fname, qname, ep, size=rank if by_size else None, xrefs=None if by_size else rank
                    )
                )

        if from_end:
            page.reverse()

        return {
            "program_id": loaded.program_id,
            "total_matched": total,
            "offset": offset,
            "returned": len(page),
            "sort_by": sort_by,
            "functions": page,
        }

    def op_get_xrefs(self, params: dict[str, Any]) -> dict[str, Any]:
        loaded = self._get(str(params["program_id"]))
        target = str(params["address_or_name"])
        direction = str(params.get("direction", "both"))
        if direction not in ("to", "from", "both"):
            raise ValueError(f"invalid reference direction {direction!r}")
        limit = max(1, min(int(params.get("limit", 100)), 500))

        addr = self._resolve_address(loaded, target)
        if not (addr.isMemoryAddress() or addr.isExternalAddress()):
            raise ValueError("non-memory references require an instruction address")
        resolved_address = loaded.address_text(addr)
        ref_mgr = loaded.program.getReferenceManager()
        fm = loaded.program.getFunctionManager()
        entry_func = fm.getFunctionAt(addr)
        func = entry_func or fm.getFunctionContaining(addr)

        refs_to: list[dict[str, Any]] = []
        refs_from: list[dict[str, Any]] = []
        refs_to_truncated = False
        refs_from_truncated = False

        if direction in ("to", "both"):
            it = ref_mgr.getReferencesTo(addr)
            for ref in islice(it, limit):
                from_addr = ref.getFromAddress()
                caller = fm.getFunctionContaining(from_addr)
                refs_to.append(
                    {
                        "from_address": loaded.address_text(from_addr),
                        "from_function": str(caller.getName()) if caller is not None else None,
                        "to_address": resolved_address,
                        "ref_type": str(ref.getReferenceType().getName()),
                    }
                )
            refs_to_truncated = len(refs_to) == limit and it.hasNext()

        if direction in ("from", "both"):
            # An entry point represents the function; interior addresses represent one instruction.
            if entry_func is not None:
                refs = chain.from_iterable(
                    _references_from_range(ref_mgr, span.getMinAddress(), span.getMaxAddress())
                    for span in entry_func.getBody().getAddressRanges()
                )
            else:
                refs = _references_from_range(ref_mgr, addr, addr)
            for from_addr, ref in refs:
                if len(refs_from) == limit:
                    refs_from_truncated = True
                    break
                to_addr = ref.getToAddress()
                callee = fm.getFunctionAt(to_addr) or fm.getFunctionContaining(to_addr)
                refs_from.append(
                    {
                        "from_address": loaded.address_text(from_addr),
                        "to_address": loaded.address_text(to_addr),
                        "to_function": str(callee.getName()) if callee is not None else None,
                        "ref_type": str(ref.getReferenceType().getName()),
                    }
                )

        return {
            "program_id": loaded.program_id,
            "target": target,
            "resolved_address": resolved_address,
            "resolved_function": str(func.getName()) if func is not None else None,
            "direction": direction,
            "refs_to": refs_to,
            "refs_from": refs_from,
            "refs_to_truncated": refs_to_truncated,
            "refs_from_truncated": refs_from_truncated,
        }

    def op_decompile_function(self, params: dict[str, Any]) -> dict[str, Any]:
        loaded = self._get(str(params["program_id"]))

        from ghidra.app.decompiler import DecompInterface
        from ghidra.util.task import TaskMonitor

        target = str(params["address_or_name"])
        timeout_sec = max(5, min(int(params.get("timeout_sec", 30)), 120))

        func = self._resolve_function(loaded, target)
        if func.isExternal():
            raise ValueError(f"cannot decompile external function {func.getName()!r}")
        if loaded.decomp is None:
            decomp = DecompInterface()
            try:
                if not decomp.openProgram(loaded.program):
                    raise RuntimeError(f"cannot initialize decompiler: {decomp.getLastMessage()}")
            except BaseException:
                with suppress(Exception):
                    decomp.dispose()
                raise
            loaded.decomp = decomp
        monitor = TaskMonitor.DUMMY
        res = loaded.decomp.decompileFunction(func, timeout_sec, monitor)
        if res is None or not res.decompileCompleted():
            err_msg = str(res.getErrorMessage()) if res is not None else "decompiler returned null"
            # Dispose the native C++ decompiler child after failure/timeout so wedged state does not persist.
            self._dispose_decompiler(loaded)
            raise RuntimeError(f"decompilation failed for {func.getName()}: {err_msg}")

        decomp_fn = res.getDecompiledFunction()
        c_code = str(decomp_fn.getC()) if decomp_fn is not None else ""
        c_code_truncated = len(c_code) > _MAX_DECOMPILE_C_CHARS
        if c_code_truncated:
            c_code = c_code[:_MAX_DECOMPILE_C_CHARS]
        params_out = [
            {
                "name": str(p.getName()),
                "type": str(p.getDataType().getDisplayName()),
                "storage": str(p.getVariableStorage().toString()),
            }
            for p in func.getParameters()
        ]
        callees = func.getCalledFunctions(monitor)
        selected = nsmallest(100, ((callee.getEntryPoint(), callee) for callee in callees), key=itemgetter(0))
        called = [{"name": str(callee.getName()), "address": loaded.address_text(ep)} for ep, callee in selected]
        comment = func.getComment()

        return {
            "program_id": loaded.program_id,
            "name": str(func.getName()),
            "address": loaded.address_text(func.getEntryPoint()),
            "signature": str(func.getPrototypeString(False, False)),
            "comment": str(comment) if comment else None,
            "parameters": params_out,
            "called_functions": called,
            "called_functions_truncated": len(callees) > len(called),
            "c_code": c_code,
            "c_code_truncated": c_code_truncated,
        }

    def op_disassemble_function(self, params: dict[str, Any]) -> dict[str, Any]:
        loaded = self._get(str(params["program_id"]))
        from ghidra.program.model.listing import CommentType

        target = str(params["address_or_name"])
        max_insns = max(1, min(int(params.get("max_instructions", 200)), 1000))

        func = self._resolve_function(loaded, target)
        listing = loaded.program.getListing()
        it = listing.getInstructions(func.getBody(), True)
        insns: list[dict[str, Any]] = []
        truncated = False
        while it.hasNext():
            if len(insns) >= max_insns:
                truncated = True
                break
            insn = it.next()
            jbytes = insn.getBytes()
            try:
                raw_bytes = bytes(memoryview(jbytes).cast("B"))
            except TypeError:
                raw_bytes = bytes(b & 0xFF for b in jbytes)
            eol = insn.getComment(CommentType.EOL)
            insns.append(
                {
                    "address": loaded.address_text(insn.getAddress()),
                    "bytes": raw_bytes.hex(" "),
                    "text": str(insn.toString()),
                    "comment": str(eol) if eol else None,
                }
            )

        return {
            "program_id": loaded.program_id,
            "name": str(func.getName()),
            "address": loaded.address_text(func.getEntryPoint()),
            "instruction_count": len(insns),
            "truncated": truncated,
            "instructions": insns,
        }

    def op_get_strings_xrefs(self, params: dict[str, Any]) -> dict[str, Any]:
        filter_sub = params.get("filter_substring")
        if filter_sub is not None and not isinstance(filter_sub, str):
            raise ValueError("filter_substring must be a string or null")
        filter_sub = filter_sub.casefold() if filter_sub else ""
        limit = params.get("limit", 100)
        if type(limit) is not int or not 1 <= limit <= 500:
            raise ValueError("limit must be an integer in 1..500")

        loaded = self._get(str(params["program_id"]))

        from ghidra.program.model.data import StringDataInstance
        from ghidra.program.util import DefinedStringIterator

        ref_mgr = loaded.program.getReferenceManager()
        fm = loaded.program.getFunctionManager()
        callers: dict[str, tuple[str | None, str | None]] = {}

        out: list[dict[str, Any]] = []
        has_more = False
        it = DefinedStringIterator.forProgram(loaded.program)
        while it.hasNext():
            data = it.next()
            value = StringDataInstance.getStringDataInstance(data).getStringValue()
            if value is None:
                continue
            text = str(value)
            if filter_sub and filter_sub not in text.casefold():
                continue
            if len(out) >= limit:
                has_more = True
                break
            addr = data.getAddress()
            size = int(data.getLength())
            last = addr if size == 1 else data.getMaxAddress()
            address = loaded.address_text(addr)
            refs: list[dict[str, Any]] = []
            truncated = False
            # Walk the destination index rather than probing every string byte.
            destinations = (addr,) if size == 1 else ref_mgr.getReferenceDestinationIterator(addr, True)
            for dest in destinations:
                if size != 1 and dest.compareTo(last) > 0:
                    break
                remaining = _STRING_XREF_LIMIT - len(refs)
                if not remaining:
                    # Every destination from the index is already known to have a reference.
                    truncated = True
                    break
                ref_it = ref_mgr.getReferencesTo(dest)
                offset = int(dest.subtract(addr)) if size != 1 else 0
                to_address = loaded.address_text(dest) if offset else address
                for ref in islice(ref_it, remaining):
                    from_addr = ref.getFromAddress()
                    from_text = loaded.address_text(from_addr)
                    attribution = callers.get(from_text)
                    if attribution is None:
                        caller = fm.getFunctionContaining(from_addr)
                        attribution = (
                            (str(caller.getName()), loaded.address_text(caller.getEntryPoint()))
                            if caller is not None else (None, None)
                        )
                        callers[from_text] = attribution
                    refs.append(
                        {
                            "from_address": from_text,
                            "to_address": to_address,
                            "offset_bytes": offset,
                            "function": attribution[0],
                            "function_address": attribution[1],
                        }
                    )
                if len(refs) == _STRING_XREF_LIMIT and ref_it.hasNext():
                    truncated = True
                    break
            out.append(
                {
                    "address": address,
                    "length_bytes": size,
                    "text": text[:256],
                    "text_truncated": len(text) > 256,
                    "xrefs": refs,
                    "xrefs_truncated": truncated,
                }
            )

        return {
            "program_id": loaded.program_id,
            "returned": len(out),
            "has_more": has_more,
            "strings": out,
        }

    def op_annotate_function(self, params: dict[str, Any]) -> dict[str, Any]:
        loaded = self._get(str(params["program_id"]))

        from ghidra.program.model.symbol import SourceType

        target = str(params["address_or_name"])
        new_name = params.get("new_name")
        comment = params.get("comment")

        if new_name is None and comment is None:
            raise ValueError("at least one of new_name or comment must be provided")

        func = self._resolve_function(loaded, target)
        old_name = str(func.getName())

        def _apply() -> None:
            if new_name is not None:
                clean_name = str(new_name).strip()
                if not clean_name:
                    raise ValueError("new_name must not be empty")
                try:
                    func.setName(clean_name, SourceType.USER_DEFINED)
                except Exception as exc:
                    if _is_name_input_exception(exc):
                        raise ValueError(f"invalid function name {clean_name!r}: {exc}") from None
                    raise
            if comment is not None:
                func.setComment(str(comment))

        self._mutate_and_save(loaded, "re_annotate_function", _apply)
        return {
            "program_id": loaded.program_id,
            "address": loaded.address_text(func.getEntryPoint()),
            "old_name": old_name,
            "name": str(func.getName()),
            "comment": str(func.getComment()) if func.getComment() else None,
            "saved": True,
        }

    def _resolve_data_type(self, loaded: _LoadedProgram, raw_type: str) -> Any:
        from ghidra.program.model.data import (
            ArrayDataType,
            BooleanDataType,
            ByteDataType,
            CategoryPath,
            CharDataType,
            DoubleDataType,
            FloatDataType,
            IntegerDataType,
            LongDataType,
            LongLongDataType,
            PointerDataType,
            ShortDataType,
            SignedByteDataType,
            Undefined1DataType,
            Undefined2DataType,
            Undefined4DataType,
            Undefined8DataType,
            UnsignedIntegerDataType,
            UnsignedLongDataType,
            UnsignedLongLongDataType,
            UnsignedShortDataType,
            VoidDataType,
        )

        spec = str(raw_type or "").strip()
        if not spec or len(spec) > 256:
            raise ValueError(f"invalid data_type {raw_type!r}")

        dtm = loaded.program.getDataTypeManager()

        # Handle fixed array suffix e.g. "uint8_t[16]"
        array_len: int | None = None
        arr_match = _ARRAY_TYPE_RE.fullmatch(spec)
        if arr_match is not None:
            spec = arr_match.group(1).strip()
            array_len = int(arr_match.group(2))
            if not 1 <= array_len <= _MAX_ARRAY_ELEMENTS:
                raise ValueError(f"array length {array_len} must be in 1..{_MAX_ARRAY_ELEMENTS}")

        # Strip trailing pointer qualifiers & pointer stars (e.g. "const uint32_t * const")
        ptr_depth = 0
        while True:
            changed = False
            for tqual in (" const", " volatile"):
                if spec.endswith(tqual):
                    spec = spec[: -len(tqual)].strip()
                    changed = True
            if spec.endswith("*"):
                ptr_depth += 1
                if ptr_depth > 4:
                    raise ValueError(f"pointer indirection depth > 4 is not supported ({raw_type!r})")
                spec = spec[:-1].strip()
                changed = True
            if not changed:
                break

        # Strip leading qualifiers in any order (e.g. "volatile const struct Foo")
        while True:
            changed = False
            for qual in ("const ", "volatile ", "struct "):
                if spec.startswith(qual):
                    spec = spec[len(qual) :].strip()
                    changed = True
            if not changed:
                break

        if not spec:
            raise ValueError(f"invalid data_type {raw_type!r}")

        ptr_size = int(dtm.getDataOrganization().getPointerSize())
        size_t_cls = UnsignedLongLongDataType if ptr_size >= 8 else UnsignedIntegerDataType
        ssize_t_cls = LongLongDataType if ptr_size >= 8 else IntegerDataType

        builtin_classes: dict[str, Any] = {
            "void": VoidDataType,
            "bool": BooleanDataType,
            "char": CharDataType,
            "schar": SignedByteDataType,
            "signed char": SignedByteDataType,
            "int8_t": SignedByteDataType,
            "int8": SignedByteDataType,
            "byte": ByteDataType,
            "uchar": ByteDataType,
            "unsigned char": ByteDataType,
            "uint8_t": ByteDataType,
            "uint8": ByteDataType,
            "short": ShortDataType,
            "int16_t": ShortDataType,
            "int16": ShortDataType,
            "ushort": UnsignedShortDataType,
            "unsigned short": UnsignedShortDataType,
            "uint16_t": UnsignedShortDataType,
            "uint16": UnsignedShortDataType,
            "word": UnsignedShortDataType,
            "int": IntegerDataType,
            "int32_t": IntegerDataType,
            "int32": IntegerDataType,
            "uint": UnsignedIntegerDataType,
            "unsigned int": UnsignedIntegerDataType,
            "uint32_t": UnsignedIntegerDataType,
            "uint32": UnsignedIntegerDataType,
            "dword": UnsignedIntegerDataType,
            "long": LongDataType,
            "ulong": UnsignedLongDataType,
            "unsigned long": UnsignedLongDataType,
            "long long": LongLongDataType,
            "int64_t": LongLongDataType,
            "int64": LongLongDataType,
            "unsigned long long": UnsignedLongLongDataType,
            "uint64_t": UnsignedLongLongDataType,
            "uint64": UnsignedLongLongDataType,
            "qword": UnsignedLongLongDataType,
            "float": FloatDataType,
            "double": DoubleDataType,
            "size_t": size_t_cls,
            "ssize_t": ssize_t_cls,
            "uintptr_t": size_t_cls,
            "intptr_t": ssize_t_cls,
            "pointer": PointerDataType,
            "undefined1": Undefined1DataType,
            "undefined2": Undefined2DataType,
            "undefined4": Undefined4DataType,
            "undefined8": Undefined8DataType,
        }

        dt_cls = builtin_classes.get(spec.lower())
        dt = dt_cls() if dt_cls is not None else None
        if dt is None:
            if spec.startswith("/"):
                dt = dtm.getDataType(spec)
            else:
                dt = dtm.getDataType(CategoryPath("/bench"), spec) or dtm.getDataType(CategoryPath.ROOT, spec)
                if dt is None:
                    it = dtm.getAllDataTypes()
                    while it.hasNext():
                        cand = it.next()
                        if str(cand.getName()) == spec:
                            dt = cand
                            break
        if dt is None:
            raise ValueError(f"unknown data_type {raw_type!r}; define custom structs via re_define_struct first")

        for _ in range(ptr_depth):
            dt = dtm.getPointer(dt)

        if array_len is not None:
            if int(dt.getLength()) <= 0:
                raise ValueError(f"cannot create fixed array of unsized type {raw_type!r}")
            dt = ArrayDataType(dt, array_len, int(dt.getLength()), dtm)
        return dt

    def op_label_address(self, params: dict[str, Any]) -> dict[str, Any]:
        loaded = self._get(str(params["program_id"]))
        from ghidra.program.model.data import DataUtilities
        from ghidra.program.model.listing import CommentType
        from ghidra.program.model.symbol import SourceType

        target = str(params["address"])
        raw_label = params.get("label")
        comment = params.get("comment")
        comment_type_raw = str(params.get("comment_type") or "eol").strip().lower()
        data_type_raw = params.get("data_type")

        if raw_label is None and comment is None and data_type_raw is None:
            raise ValueError("at least one of label, comment, or data_type must be provided")

        comment_types = {
            "eol": CommentType.EOL,
            "plate": CommentType.PLATE,
            "pre": CommentType.PRE,
            "post": CommentType.POST,
            "repeatable": CommentType.REPEATABLE,
        }
        ctype = comment_types.get(comment_type_raw)
        if ctype is None:
            raise ValueError(f"invalid comment_type {comment_type_raw!r}; expected one of {sorted(comment_types)}")

        clean_label: str | None = None
        if raw_label is not None:
            clean_label = str(raw_label).strip()
            if not clean_label or len(clean_label) > 256:
                raise ValueError("label must be 1..256 characters when provided")

        addr = self._resolve_address(loaded, target)
        if not addr.isMemoryAddress():
            raise ValueError(f"address {target!r} is not a memory address")

        dt = self._resolve_data_type(loaded, str(data_type_raw)) if data_type_raw is not None else None
        if dt is not None and int(dt.getLength()) <= 0:
            raise ValueError(f"cannot apply unsized data_type {data_type_raw!r} at {loaded.address_text(addr)}")
        if dt is not None and not loaded.program.getMemory().contains(addr):
            raise ValueError(
                f"address {loaded.address_text(addr)} is not in loaded program memory; "
                "cannot apply data_type outside defined memory blocks (labels/comments still work)"
            )

        st = loaded.program.getSymbolTable()
        listing = loaded.program.getListing()

        def _apply() -> tuple[str | None, str | None, str | None]:
            applied_label: str | None = None
            if clean_label is not None:
                try:
                    sym = st.createLabel(addr, clean_label, SourceType.USER_DEFINED)
                    sym.setPrimary()
                    applied_label = str(sym.getName())
                except Exception as exc:
                    if _is_name_input_exception(exc):
                        raise ValueError(f"invalid label {clean_label!r}: {exc}") from None
                    raise
            if comment is not None:
                listing.setComment(addr, ctype, str(comment))
            applied_dt: str | None = None
            if dt is not None:
                try:
                    data_obj = DataUtilities.createData(
                        loaded.program,
                        addr,
                        dt,
                        -1,
                        False,
                        DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA,
                    )
                    applied_dt = str(data_obj.getDataType().getDisplayName())
                except Exception as exc:
                    raise ValueError(
                        f"cannot apply data_type {data_type_raw!r} at {loaded.address_text(addr)}: {exc}"
                    ) from None
            cur_comment = listing.getComment(ctype, addr)
            return applied_label, (str(cur_comment) if cur_comment else None), applied_dt

        applied_label, cur_comment, applied_dt = self._mutate_and_save(loaded, "re_label_address", _apply)
        primary = st.getPrimarySymbol(addr)
        return {
            "program_id": loaded.program_id,
            "address": loaded.address_text(addr),
            "label": applied_label or (str(primary.getName()) if primary is not None else None),
            "comment": cur_comment,
            "comment_type": comment_type_raw,
            "data_type": applied_dt,
            "saved": True,
        }

    def op_define_struct(self, params: dict[str, Any]) -> dict[str, Any]:
        loaded = self._get(str(params["program_id"]))
        from ghidra.program.model.data import CategoryPath, DataTypeConflictHandler, StructureDataType

        name = str(params.get("name") or "").strip()
        if not _C_IDENT_RE.fullmatch(name):
            raise ValueError(f"invalid struct name {name!r}; expected C identifier [A-Za-z_][A-Za-z0-9_]*")

        raw_category = str(params.get("category") or "/bench").strip()
        if not raw_category.startswith("/"):
            raw_category = "/" + raw_category
        cat_parts = [p for p in raw_category.split("/") if p]
        if any(p in (".", "..") or p.startswith(".") or not _C_IDENT_RE.fullmatch(p) for p in cat_parts):
            raise ValueError(f"invalid category path {raw_category!r}")
        category = "/" + "/".join(cat_parts) if cat_parts else "/bench"

        fields_raw = params.get("fields")
        if not isinstance(fields_raw, list) or not 1 <= len(fields_raw) <= MAX_STRUCT_FIELDS:
            raise ValueError(f"fields must be a list of 1..{MAX_STRUCT_FIELDS} field definitions")

        packing = bool(params.get("packing", True))
        replace = bool(params.get("replace", True))

        parsed_fields: list[tuple[str, Any, int | None, str | None]] = []
        has_explicit_offsets = False
        seen_names: set[str] = set()
        for idx, item in enumerate(fields_raw):
            if not isinstance(item, dict):
                raise ValueError(f"field {idx} must be an object with 'name' and 'type'")
            fname = str(item.get("name") or "").strip()
            if not _C_IDENT_RE.fullmatch(fname):
                raise ValueError(f"field {idx}: invalid field name {fname!r}")
            if fname in seen_names:
                raise ValueError(f"duplicate field name {fname!r}")
            seen_names.add(fname)
            ftype = item.get("type")
            if not isinstance(ftype, str) or not ftype.strip():
                raise ValueError(f"field {idx} ({fname}): 'type' string is required")
            dt = self._resolve_data_type(loaded, ftype)
            if int(dt.getLength()) <= 0:
                raise ValueError(f"field {idx} ({fname}): type {ftype!r} has non-positive length")
            raw_off = item.get("offset")
            foff: int | None = None
            if raw_off is not None:
                if type(raw_off) is not int or not 0 <= raw_off <= MAX_STRUCT_OFFSET:
                    raise ValueError(f"field {idx} ({fname}): offset must be an int in 0..{MAX_STRUCT_OFFSET}")
                foff = raw_off
                has_explicit_offsets = True
            fcomment = str(item["comment"]) if item.get("comment") is not None else None
            parsed_fields.append((fname, dt, foff, fcomment))

        if has_explicit_offsets and any(foff is None for _, _, foff, _ in parsed_fields):
            raise ValueError("either all fields or no fields may specify an explicit 'offset'")

        sorted_offset_fields: list[tuple[str, Any, int, str | None]] = []
        initial_size = 0
        if has_explicit_offsets:
            sorted_offset_fields = sorted(
                ((fname, dt, int(foff), fcomment) for fname, dt, foff, fcomment in parsed_fields if foff is not None),
                key=lambda row: row[2],
            )
            prev_end = 0
            for fname, dt, foff, _ in sorted_offset_fields:
                if foff < prev_end:
                    raise ValueError(
                        f"field {fname!r} at offset 0x{foff:x} overlaps previous field ending at 0x{prev_end:x}"
                    )
                prev_end = foff + int(dt.getLength())
            initial_size = prev_end

        dtm = loaded.program.getDataTypeManager()

        def _apply() -> Any:
            struct_dt = StructureDataType(CategoryPath(category), name, initial_size, dtm)
            if has_explicit_offsets:
                struct_dt.setPackingEnabled(False)
                for fname, dt, foff, fcomment in sorted_offset_fields:
                    struct_dt.replaceAtOffset(foff, dt, int(dt.getLength()), fname, fcomment)
            else:
                struct_dt.setPackingEnabled(packing)
                for fname, dt, _, fcomment in parsed_fields:
                    struct_dt.add(dt, int(dt.getLength()), fname, fcomment)
            handler = (
                DataTypeConflictHandler.REPLACE_HANDLER if replace else DataTypeConflictHandler.KEEP_HANDLER
            )
            return dtm.addDataType(struct_dt, handler)

        added = self._mutate_and_save(loaded, "re_define_struct", _apply)
        out_fields = [
            {
                "name": str(comp.getFieldName() or ""),
                "offset": int(comp.getOffset()),
                "offset_hex": f"0x{int(comp.getOffset()):x}",
                "length": int(comp.getLength()),
                "type": str(comp.getDataType().getDisplayName()),
                "comment": str(comp.getComment()) if comp.getComment() else None,
            }
            for comp in added.getDefinedComponents()
        ]
        return {
            "program_id": loaded.program_id,
            "struct_name": str(added.getName()),
            "category": str(added.getCategoryPath().getPath()),
            "path": str(added.getPathName()),
            "size_bytes": int(added.getLength()),
            "field_count": len(out_fields),
            "fields": out_fields,
            "saved": True,
        }

    def op_retype_function(self, params: dict[str, Any]) -> dict[str, Any]:
        loaded = self._get(str(params["program_id"]))
        from ghidra.app.decompiler import DecompInterface
        from ghidra.program.model.listing import Function, ParameterImpl, ReturnParameterImpl
        from ghidra.program.model.pcode import HighFunctionDBUtil
        from ghidra.program.model.symbol import SourceType
        from ghidra.util.task import TaskMonitor
        from java.util import ArrayList

        target = str(params["address_or_name"])
        return_type_raw = params.get("return_type")
        params_raw = params.get("parameters")
        calling_conv_raw = params.get("calling_convention")
        local_renames_raw = params.get("local_renames")

        if (
            return_type_raw is None
            and params_raw is None
            and calling_conv_raw is None
            and not local_renames_raw
        ):
            raise ValueError(
                "at least one of return_type, parameters, calling_convention, or local_renames must be provided"
            )

        func = self._resolve_function(loaded, target)
        if func.isExternal():
            raise ValueError(f"cannot retype external function {func.getName()!r}")

        ret_dt = self._resolve_data_type(loaded, str(return_type_raw)) if return_type_raw is not None else None

        parsed_params: list[tuple[str, Any]] | None = None
        if params_raw is not None:
            if not isinstance(params_raw, list) or len(params_raw) > MAX_SIGNATURE_ITEMS:
                raise ValueError(f"parameters must be a list of 0..{MAX_SIGNATURE_ITEMS} {{name, type}} objects")
            parsed_params = []
            seen_p: set[str] = set()
            for idx, item in enumerate(params_raw):
                if not isinstance(item, dict):
                    raise ValueError(f"parameter {idx} must be an object with 'name' and 'type'")
                pname = str(item.get("name") or "").strip()
                if not _C_IDENT_RE.fullmatch(pname):
                    raise ValueError(f"parameter {idx}: invalid parameter name {pname!r}")
                if pname in seen_p:
                    raise ValueError(f"duplicate parameter name {pname!r}")
                seen_p.add(pname)
                ptype = item.get("type")
                if not isinstance(ptype, str) or not ptype.strip():
                    raise ValueError(f"parameter {idx} ({pname}): 'type' string is required")
                pdt = self._resolve_data_type(loaded, ptype)
                if int(pdt.getLength()) <= 0:
                    raise ValueError(f"parameter {idx} ({pname}): type {ptype!r} has non-positive length")
                parsed_params.append((pname, pdt))

        clean_cc: str | None = None
        if calling_conv_raw is not None:
            clean_cc = str(calling_conv_raw).strip()
            if not clean_cc:
                raise ValueError("calling_convention must not be empty when provided")

        local_renames: dict[str, str] = {}
        if local_renames_raw is not None:
            if not isinstance(local_renames_raw, dict) or len(local_renames_raw) > MAX_SIGNATURE_ITEMS:
                raise ValueError(f"local_renames must map at most {MAX_SIGNATURE_ITEMS} old names to new names")
            seen_new: set[str] = set()
            for k, v in local_renames_raw.items():
                old_n = str(k).strip()
                new_n = str(v).strip()
                if not old_n or not _C_IDENT_RE.fullmatch(new_n):
                    raise ValueError(f"invalid local rename {old_n!r} -> {new_n!r}")
                if new_n in seen_new:
                    raise ValueError(f"duplicate target name {new_n!r} in local_renames")
                seen_new.add(new_n)
                local_renames[old_n] = new_n

        def _apply() -> list[dict[str, Any]]:
            if ret_dt is not None or parsed_params is not None or clean_cc is not None:
                ret_var = (
                    ReturnParameterImpl(ret_dt, loaded.program)
                    if ret_dt is not None
                    else func.getReturn()
                )
                jparams = ArrayList()
                if parsed_params is not None:
                    for pname, pdt in parsed_params:
                        jparams.add(ParameterImpl(pname, pdt, loaded.program))
                else:
                    for existing_p in func.getParameters():
                        jparams.add(existing_p)
                try:
                    func.updateFunction(
                        clean_cc if clean_cc is not None else func.getCallingConventionName(),
                        ret_var,
                        jparams,
                        Function.FunctionUpdateType.DYNAMIC_STORAGE_ALL_PARAMS,
                        True,
                        SourceType.USER_DEFINED,
                    )
                except Exception as exc:
                    raise ValueError(f"failed updating function signature: {exc}") from None

            rename_results: list[dict[str, Any]] = []
            if local_renames:
                decomp = DecompInterface()
                try:
                    if not decomp.openProgram(loaded.program):
                        raise RuntimeError(f"cannot open decompiler for local_renames: {decomp.getLastMessage()}")
                    res = decomp.decompileFunction(func, 30, TaskMonitor.DUMMY)
                    if res is None or not res.decompileCompleted() or res.getHighFunction() is None:
                        raise RuntimeError("decompilation failed before applying local_renames")
                    hf = res.getHighFunction()
                    sym_by_name: dict[str, Any] = {}
                    sym_it = hf.getLocalSymbolMap().getSymbols()
                    while sym_it.hasNext():
                        sym = sym_it.next()
                        sym_by_name[str(sym.getName())] = sym
                    for old_n, new_n in local_renames.items():
                        sym = sym_by_name.get(old_n)
                        if sym is None:
                            rename_results.append(
                                {
                                    "old_name": old_n,
                                    "new_name": new_n,
                                    "ok": False,
                                    "error": "symbol not found in decompiler output",
                                }
                            )
                            continue
                        try:
                            HighFunctionDBUtil.updateDBVariable(sym, new_n, None, SourceType.USER_DEFINED)
                            rename_results.append({"old_name": old_n, "new_name": new_n, "ok": True, "error": None})
                        except Exception as exc:
                            rename_results.append(
                                {"old_name": old_n, "new_name": new_n, "ok": False, "error": str(exc)}
                            )
                finally:
                    with suppress(Exception):
                        decomp.dispose()
            return rename_results

        local_results = self._mutate_and_save(loaded, "re_retype_function", _apply)
        params_out = [
            {
                "name": str(p.getName()),
                "type": str(p.getDataType().getDisplayName()),
                "storage": str(p.getVariableStorage().toString()),
            }
            for p in func.getParameters()
        ]
        return {
            "program_id": loaded.program_id,
            "address": loaded.address_text(func.getEntryPoint()),
            "name": str(func.getName()),
            "signature": str(func.getPrototypeString(False, False)),
            "calling_convention": str(func.getCallingConventionName()),
            "return_type": str(func.getReturnType().getDisplayName()),
            "parameters": params_out,
            "local_rename_results": local_results,
            "saved": True,
        }

    def op_define_function(self, params: dict[str, Any]) -> dict[str, Any]:
        loaded = self._get(str(params["program_id"]))

        from ghidra.app.cmd.disassemble import DisassembleCommand
        from ghidra.app.cmd.function import CreateFunctionCmd
        from ghidra.program.model.symbol import SourceType
        from ghidra.util.task import TaskMonitor
        from java.math import BigInteger

        target = str(params["address"])
        raw_name = params.get("name")
        arm_thumb = params.get("arm_thumb")
        if arm_thumb is not None and type(arm_thumb) is not bool:
            raise ValueError("arm_thumb must be a boolean or null")
        clean_name: str | None = None
        if raw_name is not None:
            clean_name = str(raw_name).strip()
            if not clean_name:
                raise ValueError("name must not be empty when provided")

        addr = self._require_memory_address(loaded, target)
        fm = loaded.program.getFunctionManager()
        listing = loaded.program.getListing()

        def _apply() -> tuple[Any, bool]:
            if arm_thumb is not None:
                ctx = loaded.program.getProgramContext()
                tmode = ctx.getRegister("TMode")
                if tmode is None:
                    raise ValueError("arm_thumb is only supported on ARM/Thumb programs with a TMode register")
                ctx.setValue(tmode, addr, addr, BigInteger.valueOf(1 if arm_thumb else 0))

            if listing.getInstructionAt(addr) is None:
                dis = DisassembleCommand(addr, None, True)
                dis.applyTo(loaded.program, TaskMonitor.DUMMY)
                if listing.getInstructionAt(addr) is None:
                    msg = str(dis.getStatusMsg() or "disassembly produced no instruction")
                    raise ValueError(f"cannot disassemble at {loaded.address_text(addr)}: {msg}")

            existing = fm.getFunctionAt(addr)
            created = False
            if existing is None:
                cmd = CreateFunctionCmd(addr)
                cmd.applyTo(loaded.program, TaskMonitor.DUMMY)
                existing = fm.getFunctionAt(addr)
                if existing is None:
                    msg = str(cmd.getStatusMsg() or "function creation failed")
                    raise ValueError(f"cannot create function at {loaded.address_text(addr)}: {msg}")
                created = True

            if clean_name is not None:
                try:
                    existing.setName(clean_name, SourceType.USER_DEFINED)
                except Exception as exc:
                    if _is_name_input_exception(exc):
                        raise ValueError(f"invalid function name {clean_name!r}: {exc}") from None
                    raise
            return existing, created

        func, created = self._mutate_and_save(
            loaded, "re_define_function", _apply, invalidate_functions=True
        )
        body = func.getBody()
        insn_count = sum(1 for _ in islice(listing.getInstructions(body, True), 10000))
        return {
            "program_id": loaded.program_id,
            "address": loaded.address_text(func.getEntryPoint()),
            "name": str(func.getName()),
            "qualified_name": str(func.getName(True)),
            "size": int(body.getNumAddresses()),
            "signature": str(func.getPrototypeString(False, False)),
            "created": created,
            "instruction_count": insn_count,
            "saved": True,
        }

    def op_read_memory(self, params: dict[str, Any]) -> dict[str, Any]:
        loaded = self._get(str(params["program_id"]))
        import jpype

        target = str(params["address"])
        length = params.get("length", 256)
        if type(length) is not int or not 1 <= length <= _MAX_READ_MEMORY_BYTES:
            raise ValueError(f"length must be an integer in 1..{_MAX_READ_MEMORY_BYTES}")

        addr = self._require_memory_address(loaded, target)
        mem = loaded.program.getMemory()
        blk = mem.getBlock(addr)
        if blk is None:
            raise ValueError(f"no memory block contains {loaded.address_text(addr)}")
        if not blk.isInitialized():
            raise ValueError(f"memory block {blk.getName()!r} at {loaded.address_text(addr)} is uninitialized")

        avail = int(blk.getEnd().subtract(addr)) + 1
        to_read = min(length, avail)
        jbuf = jpype.JArray(jpype.JByte)(to_read)
        n_read = int(mem.getBytes(addr, jbuf))
        raw = bytes(memoryview(jbuf)[:n_read].cast("B"))
        perms = (
            ("r" if blk.isRead() else "-")
            + ("w" if blk.isWrite() else "-")
            + ("x" if blk.isExecute() else "-")
        )
        base_off = int(addr.getOffset()) & _OFFSET_MASK
        return {
            "program_id": loaded.program_id,
            "address": loaded.address_text(addr),
            "block_name": str(blk.getName()),
            "permissions": perms,
            "requested_length": length,
            "length": len(raw),
            "truncated_at_block_end": len(raw) < length,
            "raw_hex": raw.hex(),
            "ascii_preview": raw.translate(_ASCII_TRANS).decode("ascii"),
            "hex_dump": _format_hex_dump(base_off, raw),
        }

    def op_search_bytes(self, params: dict[str, Any]) -> dict[str, Any]:
        loaded = self._get(str(params["program_id"]))
        from ghidra.program.model.address import AddressSet

        pattern_raw = str(params.get("pattern_hex") or "")
        pattern_bytes, mask_bytes, canonical = _parse_hex_pattern(pattern_raw)
        alignment = params.get("alignment", 1)
        if type(alignment) is not int or not 1 <= alignment <= 4096:
            raise ValueError("alignment must be an integer in 1..4096")
        limit = params.get("limit", 50)
        if type(limit) is not int or not 1 <= limit <= 200:
            raise ValueError("limit must be an integer in 1..200")
        timeout_sec = params.get("timeout_sec", 30)
        if type(timeout_sec) is not int or not 5 <= timeout_sec <= 120:
            raise ValueError("timeout_sec must be an integer in 5..120")

        mem = loaded.program.getMemory()
        fm = loaded.program.getFunctionManager()
        search_set = mem.getLoadedAndInitializedAddressSet()

        start_raw = params.get("start_address")
        end_raw = params.get("end_address")
        if start_raw is not None or end_raw is not None:
            start_addr = (
                self._require_memory_address(loaded, str(start_raw))
                if start_raw is not None
                else search_set.getMinAddress()
            )
            end_addr = (
                self._require_memory_address(loaded, str(end_raw))
                if end_raw is not None
                else search_set.getMaxAddress()
            )
            if start_addr is None or end_addr is None:
                return {
                    "program_id": loaded.program_id,
                    "pattern": canonical,
                    "length_bytes": len(pattern_bytes),
                    "alignment": alignment,
                    "returned": 0,
                    "truncated": False,
                    "timed_out": False,
                    "matches": [],
                }
            if start_addr.getAddressSpace() != end_addr.getAddressSpace():
                raise ValueError("start_address and end_address must be in the same address space")
            if start_addr.compareTo(end_addr) > 0:
                raise ValueError("start_address must be <= end_address")
            search_set = search_set.intersect(AddressSet(start_addr, end_addr))

        jpat = _to_java_byte_array(pattern_bytes)
        jmask = _to_java_byte_array(mask_bytes)
        matches: list[dict[str, Any]] = []
        truncated = False

        def _search(monitor: Any) -> None:
            nonlocal truncated
            for span in search_set.getAddressRanges():
                if monitor.isCancelled():
                    break
                cur = span.getMinAddress()
                span_max = span.getMaxAddress()
                while cur is not None and cur.compareTo(span_max) <= 0:
                    if monitor.isCancelled():
                        return
                    hit = mem.findBytes(cur, span_max, jpat, jmask, True, monitor)
                    if hit is None:
                        break
                    hit_off = int(hit.getOffset()) & _OFFSET_MASK
                    if alignment == 1 or (hit_off % alignment) == 0:
                        if len(matches) >= limit:
                            truncated = True
                            return
                        blk = mem.getBlock(hit)
                        fn = fm.getFunctionContaining(hit)
                        matches.append(
                            {
                                "address": loaded.address_text(hit),
                                "block_name": str(blk.getName()) if blk is not None else None,
                                "function": str(fn.getName()) if fn is not None else None,
                                "function_address": loaded.address_text(fn.getEntryPoint()) if fn is not None else None,
                            }
                        )
                    if hit.equals(span_max):
                        break
                    cur = hit.next()

        _, timed_out = _run_with_timeout_monitor(timeout_sec, _search)
        return {
            "program_id": loaded.program_id,
            "pattern": canonical,
            "length_bytes": len(pattern_bytes),
            "alignment": alignment,
            "returned": len(matches),
            "truncated": truncated,
            "timed_out": timed_out,
            "matches": matches,
        }

    def op_analyze_range(self, params: dict[str, Any]) -> dict[str, Any]:
        loaded = self._get(str(params["program_id"]))
        from ghidra.app.cmd.disassemble import DisassembleCommand
        from ghidra.app.plugin.core.analysis import AutoAnalysisManager
        from ghidra.app.script import GhidraScriptUtil
        from ghidra.program.model.address import AddressOverflowException, AddressSet

        start_raw = str(params["start_address"])
        end_raw = params.get("end_address")
        length = params.get("length")
        disassemble = bool(params.get("disassemble", True))
        timeout_sec = params.get("timeout_sec", 60)
        if type(timeout_sec) is not int or not 5 <= timeout_sec <= 300:
            raise ValueError("timeout_sec must be an integer in 5..300")
        if (end_raw is None) == (length is None):
            raise ValueError("provide exactly one of end_address or length")

        start_addr = self._require_memory_address(loaded, start_raw)
        if length is not None:
            if type(length) is not int or not 1 <= length <= _MAX_ANALYZE_RANGE_BYTES:
                raise ValueError(f"length must be an integer in 1..{_MAX_ANALYZE_RANGE_BYTES}")
            try:
                end_addr = start_addr.addNoWrap(length - 1)
            except AddressOverflowException:
                raise ValueError("start_address + length overflows address space") from None
        else:
            end_addr = self._require_memory_address(loaded, str(end_raw))
            if start_addr.getAddressSpace() != end_addr.getAddressSpace():
                raise ValueError("start_address and end_address must be in the same address space")
            if end_addr.compareTo(start_addr) < 0:
                raise ValueError("end_address must be >= start_address")
            span_bytes = int(end_addr.subtract(start_addr)) + 1
            if span_bytes > _MAX_ANALYZE_RANGE_BYTES:
                raise ValueError(f"range exceeds maximum of {_MAX_ANALYZE_RANGE_BYTES} bytes")

        mem = loaded.program.getMemory()
        target_set = AddressSet(start_addr, end_addr).intersect(mem.getLoadedAndInitializedAddressSet())
        if target_set.isEmpty():
            raise ValueError("requested range contains no initialized program memory")

        funcs_before = loaded.function_count
        mgr = AutoAnalysisManager.getAnalysisManager(loaded.program)

        def _apply() -> bool:
            GhidraScriptUtil.acquireBundleHostReference()
            timed_out = False
            try:
                def _run(monitor: Any) -> None:
                    if disassemble:
                        DisassembleCommand(target_set, target_set, False).applyTo(loaded.program, monitor)
                    if not monitor.isCancelled():
                        mgr.reAnalyzeAll(target_set)
                        mgr.startAnalysis(monitor)

                _, timed_out = _run_with_timeout_monitor(timeout_sec, _run)
            except BaseException:
                with suppress(Exception):
                    mgr.cancelQueuedTasks()
                raise
            finally:
                GhidraScriptUtil.releaseBundleHostReference()
                if timed_out:
                    with suppress(Exception):
                        mgr.cancelQueuedTasks()
            return timed_out

        timed_out = self._mutate_and_save(
            loaded, "re_analyze_range", _apply, invalidate_functions=True
        )
        fm = loaded.program.getFunctionManager()
        funcs_in_range = sum(1 for _ in fm.getFunctions(target_set, True))
        total_funcs = loaded.function_count
        return {
            "program_id": loaded.program_id,
            "start_address": loaded.address_text(target_set.getMinAddress()),
            "end_address": loaded.address_text(target_set.getMaxAddress()),
            "range_bytes": int(target_set.getNumAddresses()),
            "disassembled": disassemble,
            "timed_out": timed_out,
            "functions_in_range": funcs_in_range,
            "functions_added": max(0, total_funcs - funcs_before),
            "total_functions": total_funcs,
            "saved": True,
        }


def _serve_request(
    proto_in: BinaryIO,
    proto_out: BinaryIO,
    dispatch: dict[str, Callable[[dict[str, Any]], dict[str, Any]]],
) -> bool:
    # Scope all frame and result objects to one round trip, including oversized results.
    raw_line = proto_in.readline(MAX_REQUEST_BYTES + 2)
    if not raw_line.endswith(b"\n") or len(raw_line) > MAX_REQUEST_BYTES + 1:
        return False
    try:
        req = decode_document(raw_line)
    except (ValueError, RecursionError):
        return False
    if not isinstance(req, dict) or type(req.get("id")) is not int or req["id"] < 1:
        return False

    req_id = req["id"]
    fatal = False
    response: dict[str, Any]
    try:
        op = req.get("op")
        params = req.get("params")
        if len(req) != 3 or not isinstance(op, str) or not isinstance(params, dict):
            raise ValueError("invalid worker operation or parameters")
        handler = dispatch.get(op)
        if handler is None:
            raise ValueError(f"unknown worker operation {op!r}")
        response = {"id": req_id, "ok": True, "result": handler(params)}
    except Exception as exc:
        fatal = _is_fatal_worker_error(exc)
        if fatal:
            exc.__traceback__ = None
            error_code = GhidraError.code
        elif isinstance(exc, GhidraProgramNotLoaded):
            error_code = exc.code
        else:
            error_code = ToolInputError.code if isinstance(exc, (ValueError, ToolInputError)) else GhidraError.code
        response = {"id": req_id, "ok": False, "error_code": error_code, "error": f"{type(exc).__name__}: {exc}"}
        if fatal:
            response["worker_exiting"] = True

    try:
        proto_out.write(encode_response(response))
        proto_out.write(b"\n")
        proto_out.flush()
    except BrokenPipeError:
        return False
    return not fatal


def main() -> None:
    # Reserve original stdout exclusively for JSON-lines responses; redirect JVM/Ghidra stdout to stderr.
    proto_fd = os.dup(1)
    os.dup2(2, 1)
    proto_out = os.fdopen(proto_fd, "wb")

    ghidra_dir = Path(os.environ.get("GHIDRA_INSTALL_DIR", "/opt/ghidra"))
    max_heap = (os.environ.get("BENCH_GHIDRA_MAX_HEAP") or "").strip() or "4096m"
    max_open = int((os.environ.get("BENCH_GHIDRA_MAX_PROGRAMS") or "").strip() or DEFAULT_MAX_OPEN_PROGRAMS)
    state = _WorkerState(ghidra_dir=ghidra_dir, max_heap=max_heap, max_open_programs=max_open)

    dispatch = {
        "list_languages": state.op_list_languages,
        "open_binary": state.op_open_binary,
        "list_functions": state.op_list_functions,
        "get_xrefs": state.op_get_xrefs,
        "decompile_function": state.op_decompile_function,
        "disassemble_function": state.op_disassemble_function,
        "get_strings_xrefs": state.op_get_strings_xrefs,
        "annotate_function": state.op_annotate_function,
        "label_address": state.op_label_address,
        "define_struct": state.op_define_struct,
        "retype_function": state.op_retype_function,
        "define_function": state.op_define_function,
        "read_memory": state.op_read_memory,
        "search_bytes": state.op_search_bytes,
        "analyze_range": state.op_analyze_range,
    }

    try:
        while _serve_request(sys.stdin.buffer, proto_out, dispatch):
            pass
    finally:
        state.close_all()
        with suppress(OSError):
            proto_out.close()


if __name__ == "__main__":
    main()
