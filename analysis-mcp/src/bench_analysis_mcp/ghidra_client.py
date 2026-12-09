"""On-demand warm PyGhidra worker lifecycle manager with 10-minute idle auto-exit and disk project cache."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import signal
import sys
import tempfile
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import (
    GhidraError,
    GhidraProgramNotLoaded,
    GhidraUnavailableError,
    SandboxUnavailableError,
    ToolInputError,
    WorkspaceViolation,
)
from .ghidra_protocol import MAX_RESPONSE_BYTES, decode_document, decode_response, encode_request
from .sandbox import _is_bwrap_namespace_error, _require_bwrap, build_ghidra_bwrap_args
from .workspace import (
    CACHE_DIR_NAME,
    ArtifactFingerprint,
    canonical_workspace,
    ensure_cache_dir,
    file_sha256_ro,
    open_workspace_ro,
    snapshot_workspace_file,
)

DEFAULT_GHIDRA_DIR = Path("/opt/ghidra")
DEFAULT_IDLE_TIMEOUT_SEC = 600.0  # 10 minutes -> 0 MB RAM at rest
DEFAULT_ANALYSIS_TIMEOUT_SEC = 120
_MIN_ANALYSIS_TIMEOUT_SEC = 5
_MAX_ANALYSIS_TIMEOUT_SEC = 600
_STDERR_TAIL_BYTES = 4096
_PROGRAM_ID_RE = re.compile(r"([0-9a-f]{64})_([0-9a-f]{64})")
_HEX_ADDR_RE = re.compile(r"^(?:0[xX])?([0-9a-fA-F]{1,16})$")
_META_FILENAME = "meta.json"
_META_MAX_BYTES = 32768
_GHIDRA_CACHE_DIR = Path(CACHE_DIR_NAME, "ghidra")
_FATAL_JVM_MARKERS = ("OutOfMemoryError", "VirtualMachineError", "StackOverflowError")


def _cgroup_memory_limit_mb() -> int | None:
    """Return container memory limit in MiB from cgroup v2/v1 if capped below host RAM."""
    for path in (
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ):
        try:
            raw = Path(path).read_text(encoding="ascii", errors="ignore").strip()
        except OSError:
            continue
        if not raw or raw == "max" or not raw.isdecimal():
            continue
        limit_bytes = int(raw)
        # cgroup v1 reports ~2^63-4096 when unlimited; ignore values >= 1 PiB.
        if 0 < limit_bytes < (1 << 50):
            return limit_bytes // (1024 * 1024)
    return None


def _host_total_ram_mb() -> int | None:
    host_mb: int | None = None
    try:
        with open("/proc/meminfo", encoding="ascii", errors="ignore") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdecimal():
                        host_mb = int(parts[1]) // 1024
                        break
    except OSError:
        pass
    if host_mb is None:
        try:
            pages = os.sysconf("SC_PHYS_PAGES")
            page_size = os.sysconf("SC_PAGE_SIZE")
            if pages > 0 and page_size > 0:
                host_mb = (pages * page_size) // (1024 * 1024)
        except (OSError, ValueError):
            pass
    cgroup_mb = _cgroup_memory_limit_mb()
    if cgroup_mb is not None:
        return cgroup_mb if host_mb is None else min(host_mb, cgroup_mb)
    return host_mb


def default_ghidra_max_heap() -> str:
    """Choose a PowerPC-safe JVM heap size: 2560m OOMs during SLEIGH/Constant Reference analysis."""
    env_heap = (os.environ.get("BENCH_GHIDRA_MAX_HEAP") or "").strip()
    if env_heap:
        return env_heap
    total_mb = _host_total_ram_mb()
    if total_mb is None:
        return "4096m"
    # Give >=8 GiB hosts at least 4 GiB and up to 8 GiB on 16+ GiB workstations (50% of RAM)
    # so 40 MiB monolithic firmware analysis finishes without swapping or exhausting Java heap.
    floor_mb = 4096 if total_mb >= 7500 else 2560
    heap_mb = min(8192, max(floor_mb, total_mb // 2))
    return f"{heap_mb}m"


@dataclass
class _KnownProgram:
    program_id: str
    rel_path: str
    project_dir: str
    language_id: str | None
    base_address: str | None


def _options_hash(language_id: str | None, base_address: str | None) -> str:
    options = json.dumps([language_id, base_address], separators=(",", ":"))
    return hashlib.sha256(options.encode("utf-8")).hexdigest()


def _normalize_open_options(
    language_id: str | None, base_address: str | None
) -> tuple[str | None, str | None]:
    lang = (language_id or "").strip() or None
    base = (base_address or "").strip()
    if not base:
        return lang, None
    match = _HEX_ADDR_RE.fullmatch(base)
    if match is None:
        raise ToolInputError(f"invalid base_address {base_address!r}: expected hex address like '0x08000000'")
    return lang, f"0x{int(match[1], 16):x}"


def _describe_program(
    workspace: Path, source: ArtifactFingerprint, language_id: str | None, base_address: str | None
) -> _KnownProgram:
    options_hash = _options_hash(language_id, base_address)
    return _KnownProgram(
        program_id=f"{source.sha256}_{options_hash}",
        rel_path=source.rel_path,
        project_dir=str(workspace / _GHIDRA_CACHE_DIR / source.sha256 / options_hash),
        language_id=language_id,
        base_address=base_address,
    )


def _ensure_project_dir(workspace: Path, known: _KnownProgram) -> None:
    source_hash, _, options_hash = known.program_id.partition("_")
    ensure_cache_dir(workspace, _GHIDRA_CACHE_DIR.name, source_hash, options_hash)


def _plan_open(
    root: Path, path: str, language_id: str | None, base_address: str | None, force: bool
) -> tuple[Path, _KnownProgram | None, bool]:
    workspace = canonical_workspace(root)
    if force or not (workspace / _GHIDRA_CACHE_DIR).is_dir():
        return workspace, None, False
    known = _describe_program(workspace, file_sha256_ro(workspace, path), language_id, base_address)
    can_reopen = Path(known.project_dir).is_dir()
    if can_reopen:
        _ensure_project_dir(workspace, known)
    return workspace, known, can_reopen


def discover_ghidra_dir(override: Path | str | None = None) -> Path:
    candidates: list[Path] = []
    if override is not None:
        candidates.append(Path(override))
    env_dir = os.environ.get("GHIDRA_INSTALL_DIR")
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.append(DEFAULT_GHIDRA_DIR)

    for path in candidates:
        resolved = path.expanduser()
        if resolved.is_dir() and (resolved / "Ghidra").is_dir():
            return resolved
    raise GhidraUnavailableError(
        "Ghidra installation not found. Install Ghidra 11.x into /opt/ghidra or set GHIDRA_INSTALL_DIR."
    )


class GhidraWorkerClient:
    """Manages one lazily-spawned PyGhidra worker process with idle auto-shutdown."""

    def __init__(
        self,
        workspace: Path,
        *,
        ghidra_dir: Path | str | None = None,
        idle_timeout_sec: float = DEFAULT_IDLE_TIMEOUT_SEC,
        max_heap: str | None = None,
        sandbox_ghidra: bool = False,
    ) -> None:
        self.workspace = workspace
        self._ghidra_dir_override = ghidra_dir
        self.idle_timeout_sec = max(1.0, float(idle_timeout_sec))
        self.max_heap = (max_heap or "").strip() or default_ghidra_max_heap()
        self.sandbox_ghidra = bool(sandbox_ghidra)

        self._proc: asyncio.subprocess.Process | None = None
        self._lock = asyncio.Lock()
        self._staging_lock = asyncio.Lock()
        self._req_seq = 0
        self._last_activity = 0.0
        self._idle_task: asyncio.Task[None] | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._stderr_tail = bytearray()

    @property
    def running(self) -> bool:
        return self._proc is not None and self._proc.returncode is None

    def _start_stderr_drain(self, proc: asyncio.subprocess.Process) -> None:
        self._stderr_tail.clear()
        stderr = proc.stderr
        if stderr is None:
            return

        async def _drain() -> None:
            try:
                while True:
                    chunk = await stderr.read(_STDERR_TAIL_BYTES)
                    if not chunk:
                        break
                    tail = self._stderr_tail
                    tail.extend(chunk)
                    if len(tail) > _STDERR_TAIL_BYTES:
                        del tail[:-_STDERR_TAIL_BYTES]
            except (asyncio.CancelledError, OSError, ValueError):
                return

        self._stderr_task = asyncio.create_task(_drain(), name="ghidra-worker-stderr-drain")

    async def _stop_stderr_drain(self) -> None:
        task = self._stderr_task
        self._stderr_task = None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def _ensure_started(self) -> None:
        if self.running:
            return
        if self._proc is not None:
            await self._kill_locked()
        ghidra_dir = discover_ghidra_dir(self._ghidra_dir_override)
        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("HWBENCH_ALLOW_")
            and k not in ("HWBENCH_WRITE_CAPABILITIES", "HWBENCH_RESOLVE_INDETERMINATE")
        }
        env["GHIDRA_INSTALL_DIR"] = str(ghidra_dir)
        env["BENCH_GHIDRA_MAX_HEAP"] = self.max_heap
        env["PYTHONUNBUFFERED"] = "1"

        if self.sandbox_ghidra:
            bwrap_bin = _require_bwrap()
            ws = canonical_workspace(self.workspace)
            ghidra_cache_dir = ensure_cache_dir(ws, _GHIDRA_CACHE_DIR.name)
            bwrap_cmd = [
                *build_ghidra_bwrap_args(
                    bwrap_bin,
                    ghidra_dir=ghidra_dir,
                    ghidra_cache_dir=ghidra_cache_dir,
                    env=env,
                ),
                "--",
                sys.executable,
                "-m",
                "bench_analysis_mcp.ghidra_worker",
            ]
            self._proc = await asyncio.create_subprocess_exec(
                *bwrap_cmd,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                start_new_session=True,
                limit=MAX_RESPONSE_BYTES,
                env=env,
            )
        else:
            self._proc = await asyncio.create_subprocess_exec(
                sys.executable,
                "-m",
                "bench_analysis_mcp.ghidra_worker",
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                # Own session so killing a timed-out/OOM worker also kills native decompiler children.
                start_new_session=True,
                limit=MAX_RESPONSE_BYTES,
                env=env,
            )
        self._last_activity = time.monotonic()
        self._start_stderr_drain(self._proc)
        self._ensure_idle_watcher()

    def _ensure_idle_watcher(self) -> None:
        if self._idle_task is not None and not self._idle_task.done():
            return

        async def _watch_idle() -> None:
            try:
                while True:
                    await asyncio.sleep(min(15.0, max(0.5, self.idle_timeout_sec / 4.0)))
                    if not self.running:
                        return
                    if time.monotonic() - self._last_activity >= self.idle_timeout_sec:
                        async with self._lock:
                            if self.running and (time.monotonic() - self._last_activity >= self.idle_timeout_sec):
                                await self._shutdown_locked()
                                return
            except asyncio.CancelledError:
                return

        self._idle_task = asyncio.create_task(_watch_idle(), name="ghidra-worker-idle-watchdog")

    async def _send_locked(self, op: str, params: dict[str, Any], *, timeout_sec: float = 300.0) -> dict[str, Any]:
        req_id = self._req_seq + 1
        payload = encode_request(req_id, op, params)
        await self._ensure_started()
        assert self._proc is not None
        assert self._proc.stdin is not None
        assert self._proc.stdout is not None

        self._req_seq = req_id
        try:
            async with asyncio.timeout(timeout_sec):
                self._proc.stdin.write(payload)
                self._proc.stdin.write(b"\n")
                await self._proc.stdin.drain()
                raw_line = await self._proc.stdout.readline()
        except asyncio.CancelledError:
            # An in-flight reply has no reader now. Never reuse this stream.
            await self._kill_locked()
            raise
        except TimeoutError as exc:
            await self._kill_locked()
            raise GhidraError(f"Ghidra worker timed out during {op} after {timeout_sec:g}s") from exc
        except (OSError, ValueError) as exc:
            await self._kill_locked()
            raise GhidraError(f"Ghidra worker I/O failure during {op}: {exc}") from exc

        self._last_activity = time.monotonic()
        if not raw_line:
            try:
                if self._stderr_task is not None:
                    with suppress(TimeoutError):
                        await asyncio.wait_for(asyncio.shield(self._stderr_task), timeout=0.5)
                stderr_tail = self._stderr_tail[-500:].decode("utf-8", errors="replace").rstrip()
            finally:
                await self._kill_locked()
            if self.sandbox_ghidra and _is_bwrap_namespace_error(stderr_tail):
                raise SandboxUnavailableError(
                    f"bwrap namespace initialization failed for sandboxed Ghidra worker ({stderr_tail})"
                )
            raise GhidraError(f"Ghidra worker exited unexpectedly during {op}: {stderr_tail}")

        try:
            resp = decode_response(raw_line, req_id)
        except (ValueError, RecursionError) as exc:
            await self._kill_locked()
            raise GhidraError(f"Invalid response from Ghidra worker during {op}: {exc}") from exc

        if not resp["ok"]:
            code, msg = resp["error_code"], resp["error"]
            # Never reuse a JVM after OutOfMemoryError/VirtualMachineError: singletons and caches
            # stay wedged near 100% heap, causing rapid cascading OOMs on even tiny inputs.
            if any(marker in msg for marker in _FATAL_JVM_MARKERS):
                await self._kill_locked()
            if code == "tool_input_error":
                raise ToolInputError(msg)
            if code == GhidraProgramNotLoaded.code:
                raise GhidraProgramNotLoaded(msg)
            raise GhidraError(msg)

        return resp["result"]

    @staticmethod
    async def _wait_for_worker(proc: asyncio.subprocess.Process) -> None:
        # A paused stdout pipe can keep asyncio's wait pending after child exit.
        if proc.stdout is not None:
            while await proc.stdout.read(64 * 1024):
                pass
        await proc.wait()

    async def _shutdown_locked(self) -> None:
        proc = self._proc
        if proc is None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
            async with asyncio.timeout(10.0):
                await self._wait_for_worker(proc)
        except asyncio.CancelledError:
            await self._kill_locked()
            raise
        except (OSError, TimeoutError):
            await self._kill_locked()
        else:
            self._proc = None
            await self._stop_stderr_drain()

    async def _kill_locked(self) -> None:
        proc = self._proc
        self._proc = None
        try:
            if proc is not None:
                # Always signal the worker's process group even when proc.returncode is already set:
                # surviving native decompiler children can otherwise hold stdout open and stall wait().
                with suppress(ProcessLookupError, PermissionError, OSError):
                    os.killpg(proc.pid, signal.SIGKILL)
                if proc.returncode is None:
                    with suppress(ProcessLookupError, PermissionError, OSError):
                        proc.kill()
                with suppress(OSError, TimeoutError):
                    async with asyncio.timeout(5.0):
                        await self._wait_for_worker(proc)
        finally:
            await self._stop_stderr_drain()

    async def shutdown(self) -> None:
        async with self._lock:
            task = self._idle_task
            self._idle_task = None
            if task is not None:
                task.cancel()
            try:
                await self._shutdown_locked()
            finally:
                if task is not None:
                    await asyncio.gather(task, return_exceptions=True)

    def _load_known_from_disk_cache(self, program_id: str) -> _KnownProgram | None:
        match = _PROGRAM_ID_RE.fullmatch(program_id)
        if match is None:
            return None
        ws_resolved = canonical_workspace(self.workspace)
        cache_rel = _GHIDRA_CACHE_DIR.joinpath(*match.groups())
        meta_rel = str(cache_rel / _META_FILENAME)
        try:
            with open_workspace_ro(ws_resolved, meta_rel, max_bytes=_META_MAX_BYTES) as (fh, _, _):
                raw = fh.read(_META_MAX_BYTES + 1)
            if len(raw) > _META_MAX_BYTES:
                return None
            meta = decode_document(raw)
        except (OSError, ValueError, RecursionError, WorkspaceViolation):
            return None
        if not isinstance(meta, dict) or meta.get("program_id") != program_id:
            return None
        rel_path = meta.get("rel_path")
        if not isinstance(rel_path, str) or not rel_path:
            return None
        language_id = meta.get("language_id")
        base_address = meta.get("base_address")
        if language_id is not None and not isinstance(language_id, str):
            return None
        if base_address is not None and not isinstance(base_address, str):
            return None
        if _options_hash(language_id, base_address) != match.group(2):
            return None
        return _KnownProgram(
            program_id=program_id,
            rel_path=rel_path,
            project_dir=str(ws_resolved / cache_rel),
            language_id=language_id,
            base_address=base_address,
        )

    def _save_known_metadata(self, known: _KnownProgram) -> None:
        meta_path = Path(known.project_dir) / _META_FILENAME
        tmp_path: Path | None = None
        payload = json.dumps(
            {
                "program_id": known.program_id,
                "rel_path": known.rel_path,
                "language_id": known.language_id,
                "base_address": known.base_address,
            }
        )
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", prefix="meta-tmp-", dir=meta_path.parent, delete=False
            ) as fh:
                tmp_path = Path(fh.name)
                fh.write(payload)
            tmp_path.replace(meta_path)
        except OSError as exc:
            if tmp_path is not None:
                with suppress(OSError):
                    tmp_path.unlink(missing_ok=True)
            raise WorkspaceViolation(f"cannot save Ghidra project metadata: {exc}") from exc

    async def _commit_metadata_locked(self, known: _KnownProgram) -> None:
        pending = asyncio.get_running_loop().run_in_executor(None, self._save_known_metadata, known)
        cancellation = None
        while not pending.done():
            try:
                await asyncio.wait((pending,))
            except asyncio.CancelledError as exc:
                # Keep the request lock until replace() finishes, including
                # when the caller cancels, so a newer save cannot overtake it.
                cancellation = exc
        if cancellation is not None:
            if not pending.cancelled():
                pending.exception()
            raise cancellation
        pending.result()

    @asynccontextmanager
    async def _stage_source(self, workspace: Path, path: str) -> AsyncIterator[tuple[Path, ArtifactFingerprint]]:
        await self._staging_lock.acquire()
        staging = None
        pending = None

        def clean_up(done: asyncio.Future[tuple[Path, ArtifactFingerprint]] | None) -> None:
            try:
                if done is not None and not done.cancelled():
                    done.exception()
                if staging is not None:
                    with suppress(OSError):
                        staging.cleanup()
            finally:
                self._staging_lock.release()

        try:
            if self.sandbox_ghidra:
                stage_parent = ensure_cache_dir(workspace, _GHIDRA_CACHE_DIR.name, "staging")
                staging = tempfile.TemporaryDirectory(prefix="in_", dir=stage_parent)
            else:
                staging = tempfile.TemporaryDirectory(prefix="bench_ghidra_in_")
            pending = asyncio.get_running_loop().run_in_executor(
                None, snapshot_workspace_file, workspace, path, Path(staging.name)
            )
            yield await asyncio.shield(pending)
        finally:
            if pending is not None and not pending.done():
                # The thread cannot be cancelled. Let it finish before
                # removing its destination or admitting another snapshot.
                pending.add_done_callback(clean_up)
            else:
                clean_up(pending)

    async def _open_program_locked(
        self,
        known: _KnownProgram,
        source: Path | None = None,
        *,
        force_reanalyze: bool = False,
        include_summary: bool = True,
        analyze: bool = True,
        analysis_timeout_sec: int = DEFAULT_ANALYSIS_TIMEOUT_SEC,
    ) -> dict[str, Any]:
        # Keep the worker wall timeout above TimeoutTaskMonitor's internal budget so partial
        # analysis saves cleanly instead of killing the worker before the MCP client's 3m cutoff.
        rpc_timeout = max(180.0, float(analysis_timeout_sec) + 60.0) if analyze else 120.0
        return await self._send_locked(
            "open_binary",
            {
                "program_id": known.program_id,
                "abs_path": str(source) if source is not None else None,
                "rel_path": known.rel_path,
                "project_dir": known.project_dir,
                "language_id": known.language_id,
                "base_address": known.base_address,
                "force_reanalyze": force_reanalyze,
                "include_summary": include_summary,
                "analyze": analyze,
                "analysis_timeout_sec": analysis_timeout_sec,
            },
            timeout_sec=rpc_timeout,
        )

    async def _request_program(
        self, op: str, params: dict[str, Any], *, timeout_sec: float = 60.0
    ) -> dict[str, Any]:
        async with self._lock:
            if self.running:
                try:
                    return await self._send_locked(op, params, timeout_sec=timeout_sec)
                except GhidraProgramNotLoaded:
                    # This error is reported only before a query touches the program.
                    pass
            program_id = params["program_id"]
            known = await asyncio.to_thread(self._load_known_from_disk_cache, program_id)
            if known is None:
                raise ToolInputError(f"unknown program_id {program_id!r}; call re_open_binary(path=...) first")
            # Query reopens should never kick off surprise auto-analysis on unanalyzed imports.
            res = await self._open_program_locked(known, include_summary=False, analyze=False)
            if res.get("needs_source"):
                raise ToolInputError(f"saved project {program_id!r} is missing; reopen the source binary")
            return await self._send_locked(op, params, timeout_sec=timeout_sec)

    # ── Public High-Level RE Operations ──────────────────────────────────────

    async def list_languages(self, query: str = "", limit: int = 30) -> dict[str, Any]:
        async with self._lock:
            return await self._send_locked("list_languages", {"query": query, "limit": limit}, timeout_sec=120.0)

    async def open_binary(
        self,
        path: str,
        *,
        language_id: str | None = None,
        base_address: str | None = None,
        force_reanalyze: bool = False,
        analyze: bool = True,
        analysis_timeout_sec: int = DEFAULT_ANALYSIS_TIMEOUT_SEC,
    ) -> dict[str, Any]:
        if type(analyze) is not bool:
            raise ToolInputError("analyze must be a boolean")
        if (
            type(analysis_timeout_sec) is not int
            or not _MIN_ANALYSIS_TIMEOUT_SEC <= analysis_timeout_sec <= _MAX_ANALYSIS_TIMEOUT_SEC
        ):
            raise ToolInputError(
                f"analysis_timeout_sec must be an integer in {_MIN_ANALYSIS_TIMEOUT_SEC}..{_MAX_ANALYSIS_TIMEOUT_SEC}"
            )
        open_options: dict[str, Any] = {}
        if not analyze:
            open_options["analyze"] = False
        if analysis_timeout_sec != DEFAULT_ANALYSIS_TIMEOUT_SEC:
            open_options["analysis_timeout_sec"] = analysis_timeout_sec
        lang, base = _normalize_open_options(language_id, base_address)
        workspace, known, can_reopen = await asyncio.to_thread(
            _plan_open, self.workspace, path, lang, base, force_reanalyze
        )
        if can_reopen and known is not None:
            async with self._lock:
                res = await self._open_program_locked(known, **open_options)
                if not res.get("needs_source"):
                    await self._commit_metadata_locked(known)
                    return res

        async with self._stage_source(workspace, path if known is None else known.rel_path) as (snapshot, source):
            if known is None:
                known = _describe_program(workspace, source, lang, base)
            elif source.sha256 != known.program_id.partition("_")[0]:
                raise WorkspaceViolation(f"file {known.rel_path!r} changed before Ghidra import")
            await asyncio.to_thread(_ensure_project_dir, workspace, known)
            async with self._lock:
                res = await self._open_program_locked(
                    known,
                    snapshot,
                    force_reanalyze=force_reanalyze,
                    **open_options,
                )
                await self._commit_metadata_locked(known)
                return res

    async def list_functions(
        self,
        program_id: str,
        *,
        name_filter: str | None = None,
        offset: int = 0,
        limit: int = 100,
        sort_by: str = "address",
    ) -> dict[str, Any]:
        return await self._request_program(
            "list_functions",
            {
                "program_id": program_id,
                "name_filter": name_filter,
                "offset": offset,
                "limit": limit,
                "sort_by": sort_by,
            },
        )

    async def get_xrefs(
        self,
        program_id: str,
        address_or_name: str,
        *,
        direction: str = "both",
        limit: int = 100,
    ) -> dict[str, Any]:
        return await self._request_program(
            "get_xrefs",
            {
                "program_id": program_id,
                "address_or_name": address_or_name,
                "direction": direction,
                "limit": limit,
            },
        )

    async def decompile_function(
        self,
        program_id: str,
        address_or_name: str,
        *,
        timeout_sec: int = 30,
    ) -> dict[str, Any]:
        if type(timeout_sec) is not int or not 5 <= timeout_sec <= 120:
            raise ToolInputError("timeout_sec must be an integer in 5..120")
        return await self._request_program(
            "decompile_function",
            {
                "program_id": program_id,
                "address_or_name": address_or_name,
                "timeout_sec": timeout_sec,
            },
            timeout_sec=float(timeout_sec) + 30.0,
        )

    async def disassemble_function(
        self,
        program_id: str,
        address_or_name: str,
        *,
        max_instructions: int = 200,
    ) -> dict[str, Any]:
        return await self._request_program(
            "disassemble_function",
            {
                "program_id": program_id,
                "address_or_name": address_or_name,
                "max_instructions": max_instructions,
            },
        )

    async def get_strings_xrefs(
        self,
        program_id: str,
        *,
        filter_substring: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        return await self._request_program(
            "get_strings_xrefs", {"program_id": program_id, "filter_substring": filter_substring, "limit": limit}
        )

    async def annotate_function(
        self,
        program_id: str,
        address_or_name: str,
        *,
        new_name: str | None = None,
        comment: str | None = None,
    ) -> dict[str, Any]:
        return await self._request_program(
            "annotate_function",
            {
                "program_id": program_id,
                "address_or_name": address_or_name,
                "new_name": new_name,
                "comment": comment,
            },
        )

    async def label_address(
        self,
        program_id: str,
        address: str,
        *,
        label: str | None = None,
        comment: str | None = None,
        comment_type: str = "eol",
        data_type: str | None = None,
    ) -> dict[str, Any]:
        return await self._request_program(
            "label_address",
            {
                "program_id": program_id,
                "address": address,
                "label": label,
                "comment": comment,
                "comment_type": comment_type,
                "data_type": data_type,
            },
        )

    async def define_struct(
        self,
        program_id: str,
        name: str,
        fields: list[dict[str, Any]],
        *,
        category: str = "/bench",
        packing: bool = True,
        replace: bool = True,
    ) -> dict[str, Any]:
        return await self._request_program(
            "define_struct",
            {
                "program_id": program_id,
                "name": name,
                "fields": fields,
                "category": category,
                "packing": packing,
                "replace": replace,
            },
        )

    async def retype_function(
        self,
        program_id: str,
        address_or_name: str,
        *,
        return_type: str | None = None,
        parameters: list[dict[str, Any]] | None = None,
        calling_convention: str | None = None,
        local_renames: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        return await self._request_program(
            "retype_function",
            {
                "program_id": program_id,
                "address_or_name": address_or_name,
                "return_type": return_type,
                "parameters": parameters,
                "calling_convention": calling_convention,
                "local_renames": local_renames,
            },
            timeout_sec=60.0,
        )

    async def define_function(
        self,
        program_id: str,
        address: str,
        *,
        name: str | None = None,
        arm_thumb: bool | None = None,
    ) -> dict[str, Any]:
        if arm_thumb is not None and type(arm_thumb) is not bool:
            raise ToolInputError("arm_thumb must be a boolean or null")
        return await self._request_program(
            "define_function",
            {
                "program_id": program_id,
                "address": address,
                "name": name,
                "arm_thumb": arm_thumb,
            },
            timeout_sec=60.0,
        )

    async def read_memory(
        self,
        program_id: str,
        address: str,
        *,
        length: int = 256,
    ) -> dict[str, Any]:
        if type(length) is not int or not 1 <= length <= 4096:
            raise ToolInputError("length must be an integer in 1..4096")
        return await self._request_program(
            "read_memory",
            {
                "program_id": program_id,
                "address": address,
                "length": length,
            },
            timeout_sec=30.0,
        )

    async def search_bytes(
        self,
        program_id: str,
        pattern_hex: str,
        *,
        start_address: str | None = None,
        end_address: str | None = None,
        alignment: int = 1,
        limit: int = 50,
        timeout_sec: int = 30,
    ) -> dict[str, Any]:
        if type(alignment) is not int or not 1 <= alignment <= 4096:
            raise ToolInputError("alignment must be an integer in 1..4096")
        if type(limit) is not int or not 1 <= limit <= 200:
            raise ToolInputError("limit must be an integer in 1..200")
        if type(timeout_sec) is not int or not 5 <= timeout_sec <= 120:
            raise ToolInputError("timeout_sec must be an integer in 5..120")
        return await self._request_program(
            "search_bytes",
            {
                "program_id": program_id,
                "pattern_hex": pattern_hex,
                "start_address": start_address,
                "end_address": end_address,
                "alignment": alignment,
                "limit": limit,
                "timeout_sec": timeout_sec,
            },
            timeout_sec=float(timeout_sec) + 15.0,
        )

    async def analyze_range(
        self,
        program_id: str,
        start_address: str,
        *,
        end_address: str | None = None,
        length: int | None = None,
        disassemble: bool = True,
        timeout_sec: int = 60,
    ) -> dict[str, Any]:
        if type(disassemble) is not bool:
            raise ToolInputError("disassemble must be a boolean")
        if length is not None and (type(length) is not int or not 1 <= length <= 4 * 1024 * 1024):
            raise ToolInputError("length must be an integer in 1..4194304")
        if type(timeout_sec) is not int or not 5 <= timeout_sec <= 300:
            raise ToolInputError("timeout_sec must be an integer in 5..300")
        return await self._request_program(
            "analyze_range",
            {
                "program_id": program_id,
                "start_address": start_address,
                "end_address": end_address,
                "length": length,
                "disassemble": disassemble,
                "timeout_sec": timeout_sec,
            },
            timeout_sec=float(timeout_sec) + 30.0,
        )
