"""FastMCP server for unprivileged firmware triage, headless Ghidra, and bwrap Python execution."""

from __future__ import annotations

import argparse
import asyncio
import os
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Any, Literal

from mcp.server.fastmcp import FastMCP
from mcp.types import Tool
from pydantic import Field, FiniteFloat, ValidationError

from . import diffing, reconstruct, sandbox, triage
from .errors import ToolInputError
from .ghidra_client import (
    DEFAULT_ANALYSIS_TIMEOUT_SEC,
    DEFAULT_IDLE_TIMEOUT_SEC,
    GhidraWorkerClient,
    default_ghidra_max_heap,
)
from .ghidra_inputs import FunctionParameter, StructureField
from .ghidra_protocol import MAX_SIGNATURE_ITEMS, MAX_STRUCT_FIELDS
from .lifecycle import run_cancellable
from .workspace import (
    MAX_LIST_FILES_LIMIT,
    MAX_TEXT_SLICE_BYTES,
    canonical_workspace,
)
from .workspace import (
    list_workspace_files as _list_workspace_files,
)
from .workspace import (
    read_workspace_text as _read_workspace_text,
)


class _AnalysisMCP(FastMCP):
    """Use the SDK's generated contracts without its legacy argument coercion."""

    async def list_tools(self) -> list[Tool]:
        tools = await super().list_tools()
        for tool in tools:
            tool.inputSchema = {**tool.inputSchema, "additionalProperties": False}
        return tools

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        tool = self._tool_manager.get_tool(name)
        if tool is None:
            raise ToolInputError("Unknown analysis tool")
        metadata = tool.fn_metadata
        try:
            parsed = metadata.arg_model.model_validate(arguments, strict=True, extra="forbid")
        except ValidationError as exc:
            count = exc.error_count()
            if count > 8:
                raise ToolInputError(f"Invalid arguments ({count} validation errors); see the tool's schema") from None
            details: list[str] = []
            for error in exc.errors(include_input=False, include_context=False, include_url=False):
                if error["type"] == "extra_forbidden":
                    details.append("Unexpected argument or object field")
                    continue
                # Only display the declared top-level parameter, not user-controlled
                # keys (such as the keys of a local variable rename map).
                location = error["loc"]
                field = location[0] if location else None
                prefix = f"{field}: " if field in metadata.arg_model.model_fields else ""
                details.append(prefix + error["msg"])
            raise ToolInputError("; ".join(details)) from None

        kwargs = parsed.model_dump_one_level()
        if tool.context_kwarg is not None:
            kwargs[tool.context_kwarg] = self.get_context()
        result = tool.fn(**kwargs)
        if tool.is_async:
            result = await result
        return metadata.convert_result(result)


def build_server(
    workspace: Path | str,
    *,
    ghidra_dir: Path | str | None = None,
    ghidra_idle_timeout_sec: float = DEFAULT_IDLE_TIMEOUT_SEC,
    ghidra_max_heap: str | None = None,
    sandbox_ghidra: bool = False,
) -> FastMCP:
    ws = canonical_workspace(workspace)
    ghidra = GhidraWorkerClient(
        workspace=ws,
        ghidra_dir=ghidra_dir,
        idle_timeout_sec=ghidra_idle_timeout_sec,
        max_heap=ghidra_max_heap,
        sandbox_ghidra=sandbox_ghidra,
    )

    @asynccontextmanager
    async def lifespan(_: FastMCP) -> AsyncIterator[None]:
        try:
            yield
        finally:
            await ghidra.shutdown()

    mcp = _AnalysisMCP("bench-analysis-mcp", lifespan=lifespan)

    # ── Phase 2A: Zero-JVM Firmware Triage ────────────────────────────────────

    @mcp.tool()
    async def list_workspace_files(
        prefix: str = "",
        glob: str = "*",
        limit: Annotated[int, Field(strict=True, ge=1, le=MAX_LIST_FILES_LIMIT)] = 200,
        include_cache: bool = False,
    ) -> dict[str, Any]:
        """List workspace capture/dump artifacts (newest first) using workspace-relative paths.

        Safely skips protected paths (.audit, devices.yaml) and symlinks. Use returned
        ``rel_path`` values directly with triage tools, ``read_workspace_text``, and
        ``run_analysis_python``.
        A partial scan sets ``scan_truncated``; only inspected files are ranked. Retry if a
        directory was replaced during listing.
        """
        return await asyncio.to_thread(
            _list_workspace_files,
            ws,
            prefix=prefix,
            glob=glob,
            limit=limit,
            include_cache=include_cache,
        )

    @mcp.tool()
    async def read_workspace_text(
        path: str,
        offset: Annotated[int, Field(strict=True, ge=0)] = 0,
        max_bytes: Annotated[int, Field(strict=True, ge=1, le=MAX_TEXT_SLICE_BYTES)] = 32768,
        revision: str | None = None,
    ) -> dict[str, Any]:
        """Read a bounded UTF-8 text slice (up to 64 KiB) from a workspace capture or log.

        Continue with ``next_offset`` and the returned ``revision`` to reject a changed file.
        Offsets and lengths count source bytes. A budget below four bytes can extend to
        complete the first UTF-8 character instead of splitting it.

        Designed for paging long UART console captures (``serial_*.bin`` / ``serial_tx_*.bin``)
        without hex-dump expansion or needing direct host filesystem access.
        """
        return await asyncio.to_thread(
            _read_workspace_text,
            ws,
            path,
            offset=offset,
            max_bytes=max_bytes,
            revision=revision,
        )

    @mcp.tool()
    async def inspect_binary_headers(
        path: str,
        run_binwalk: bool = True,
    ) -> dict[str, Any]:
        """Inspect firmware signatures and optional probe output. Cancelling stops the probes."""
        return await run_cancellable(
            lambda cancel: triage.inspect_binary_headers(ws, path, run_binwalk=run_binwalk, cancel=cancel)
        )

    @mcp.tool()
    async def scan_entropy(
        path: str,
        window_size: Annotated[int, Field(strict=True, ge=64, le=1048576)] = 4096,
        step: Annotated[int, Field(strict=True, ge=64, le=1048576)] = 4096,
        max_windows: Annotated[int, Field(strict=True, ge=1, le=triage.MAX_ENTROPY_WINDOWS)] = 512,
    ) -> dict[str, Any]:
        """Compute Shannon entropy (0.0..8.0) over sampled windows and their distinct bytes."""
        return await asyncio.to_thread(
            triage.scan_entropy,
            ws,
            path,
            window_size=window_size,
            step=step,
            max_windows=max_windows,
        )

    @mcp.tool()
    async def extract_binary_strings(
        path: str,
        min_len: Annotated[int, Field(strict=True, ge=3, le=128)] = 6,
        encoding: Literal["ascii", "utf16le", "ascii_and_utf16le"] = "ascii_and_utf16le",
        filter_substring: Annotated[str | None, Field(max_length=triage.MAX_STRINGS_FILTER_CHARS)] = None,
        offset: Annotated[int, Field(strict=True, ge=0)] = 0,
        limit: Annotated[int, Field(strict=True, ge=1, le=triage.MAX_STRINGS_LIMIT)] = 200,
    ) -> dict[str, Any]:
        """Extract printable ASCII characters stored as ASCII or UTF-16LE, with file offsets."""
        return await asyncio.to_thread(
            triage.extract_binary_strings,
            ws,
            path,
            min_len=min_len,
            encoding=encoding,
            filter_substring=filter_substring,
            offset=offset,
            limit=limit,
        )

    @mcp.tool()
    async def read_binary_slice(
        path: str,
        offset: Annotated[int, Field(strict=True, ge=0)] = 0,
        length: Annotated[int, Field(strict=True, ge=1, le=triage.MAX_SLICE_LENGTH)] = 256,
    ) -> dict[str, Any]:
        """Read a bounded hex + ASCII slice (max 4096 bytes) and slice SHA-256."""
        return await asyncio.to_thread(triage.read_binary_slice, ws, path, offset=offset, length=length)

    @mcp.tool()
    async def unpack_firmware_signatures(
        path: str,
        max_extract_mb: Annotated[int, Field(strict=True, ge=1, le=128)] = 64,
    ) -> dict[str, Any]:
        """Extract embedded firmware payloads with fail-closed sandboxed binwalk.

        The source snapshot and published outputs belong to the same workspace.
        Cancellation stops extraction and discards outputs that have not been atomically published.
        """
        return await run_cancellable(
            lambda cancel: triage.unpack_firmware_signatures(ws, path, max_extract_mb=max_extract_mb, cancel=cancel)
        )

    @mcp.tool()
    async def diff_workspace_binaries(
        path_a: str,
        path_b: str,
        max_regions: Annotated[int, Field(strict=True, ge=1, le=diffing.MAX_DIFF_REGIONS)] = 256,
        pad_byte: Annotated[int | None, Field(strict=True, ge=0, le=255)] = None,
    ) -> dict[str, Any]:
        """Stream-compare two workspace binaries with SHA-256, entropy delta, and bounded diff regions.

        Both operands are opened in one workspace and rechecked before returning the result.
        Cancelling the request stops the comparison between reads.

        Pass ``pad_byte=255`` (0xFF) when comparing a shorter patched image against a full SPI NOR
        dump so flashrom's erased tail padding is evaluated accurately.
        """
        return await run_cancellable(
            lambda cancel: diffing.diff_workspace_binaries(
                ws, path_a, path_b, max_regions=max_regions, pad_byte=pad_byte, cancel=cancel,
            )
        )

    @mcp.tool()
    async def diff_can_logs(
        baseline_path: str,
        action_path: str,
        max_ids: Annotated[int, Field(strict=True, ge=1, le=diffing.MAX_CAN_DIFF_IDS)] = 512,
    ) -> dict[str, Any]:
        """Compare a passive baseline CAN .jsonl capture against a passive action capture.

        Identifies new/disappeared arbitration IDs, novel bit-flips (bits taking values in action
        that never occurred in baseline), constant bytes, rolling byte/nibble counters, and frequency shifts.
        Transmit logs and UDS transcripts are not passive captures and cannot be compared.
        Rates estimate host receipt, not on-bus timing. An ID needs a timestamp for every frame
        and a positive time span; a backwards clock step invalidates the log's rate estimates.
        Both log paths are rechecked before returning. A scan that hits its frame or record-read
        budget cannot establish missing IDs, complete rate evidence, or unchanged traffic.
        """
        return await run_cancellable(
            lambda cancel: diffing.diff_can_logs(ws, baseline_path, action_path, max_ids=max_ids, cancel=cancel)
        )

    @mcp.tool()
    async def reconstruct_binary_dump(
        path: str,
        format: Literal["auto", "ihex", "srec", "uboot_md", "cisco", "hexdump"] = "auto",
        word_endianness: Literal["big", "little"] = "big",
        fill_byte: Annotated[int, Field(strict=True, ge=0, le=255)] = 0xFF,
        start_address: str | None = None,
        end_address: str | None = None,
        output_name: str | None = None,
    ) -> dict[str, Any]:
        """Reconstruct a raw .bin artifact from Intel HEX, Motorola SREC, U-Boot md, Cisco, or hexdump text.

        Publishes the reconstructed binary under ``analysis_cache/scripts/`` and reports exact
        address coverage, gaps, skipped lines, endianness, and checksum verification status.
        For Intel HEX and S-records, a verified result requires a valid terminator and no invalid
        records. Malformed captures can still produce an unverified artifact from valid records.
        Canonical hexdump repeat markers need both offsets. Use ``format="hexdump"`` for xxd
        byte streams without autoskip; specify U-Boot or Cisco format for console word swapping.
        The input and output belong to the same workspace; cancellation discards uncommitted output.
        """
        return await run_cancellable(
            lambda cancel: reconstruct.reconstruct_binary_dump(
                ws,
                path,
                format=format,
                word_endianness=word_endianness,
                fill_byte=fill_byte,
                start_address=start_address,
                end_address=end_address,
                output_name=output_name,
                cancel=cancel,
            )
        )

    # ── Phase 2B: On-Demand Headless Ghidra (PyGhidra) ────────────────────────

    @mcp.tool()
    async def re_list_languages(
        query: str = "",
        limit: Annotated[int, Field(strict=True, ge=1, le=200)] = 30,
    ) -> dict[str, Any]:
        """Search Ghidra SLEIGH CPU/ISA language specs (e.g. 'cortex', 'tricore', 'mips', 'xtensa', 'riscv')."""
        return await ghidra.list_languages(query=query, limit=limit)

    @mcp.tool()
    async def re_open_binary(
        path: str,
        language_id: str | None = None,
        base_address: str | None = None,
        force_reanalyze: bool = False,
        analyze: bool = True,
        analysis_timeout_sec: Annotated[int, Field(strict=True, ge=5, le=600)] = DEFAULT_ANALYSIS_TIMEOUT_SEC,
    ) -> dict[str, Any]:
        """Import and auto-analyze a binary in Headless Ghidra (or reopen its cached project on disk).

        Auto-analysis is time-bounded by ``analysis_timeout_sec`` (default 120s) so huge
        monolithic firmware images persist partial analysis cleanly before client timeouts.
        Pass ``analyze=False`` for instant import/rebase without running auto-analysis.
        """
        return await ghidra.open_binary(
            path,
            language_id=language_id,
            base_address=base_address,
            force_reanalyze=force_reanalyze,
            analyze=analyze,
            analysis_timeout_sec=analysis_timeout_sec,
        )

    @mcp.tool()
    async def re_list_functions(
        program_id: str,
        name_filter: str | None = None,
        offset: Annotated[int, Field(strict=True, ge=0)] = 0,
        limit: Annotated[int, Field(strict=True, ge=1, le=500)] = 100,
        sort_by: Literal["address", "size", "xrefs"] = "address",
    ) -> dict[str, Any]:
        """List functions in an opened Ghidra program with pagination and sorting."""
        return await ghidra.list_functions(
            program_id,
            name_filter=name_filter,
            offset=offset,
            limit=limit,
            sort_by=sort_by,
        )

    @mcp.tool()
    async def re_get_xrefs(
        program_id: str,
        address_or_name: str,
        direction: Literal["to", "from", "both"] = "both",
        limit: Annotated[int, Field(strict=True, ge=1, le=500)] = 100,
    ) -> dict[str, Any]:
        """Retrieve cross-references (callers, callees, data/string refs) for an address or symbol."""
        return await ghidra.get_xrefs(program_id, address_or_name, direction=direction, limit=limit)

    @mcp.tool()
    async def re_decompile_function(
        program_id: str,
        address_or_name: str,
        timeout_sec: Annotated[int, Field(strict=True, ge=5, le=120)] = 30,
    ) -> dict[str, Any]:
        """Decompile a function to C pseudocode via Ghidra DecompInterface."""
        return await ghidra.decompile_function(program_id, address_or_name, timeout_sec=timeout_sec)

    @mcp.tool()
    async def re_disassemble_function(
        program_id: str,
        address_or_name: str,
        max_instructions: Annotated[int, Field(strict=True, ge=1, le=1000)] = 200,
    ) -> dict[str, Any]:
        """Return bounded disassembly listing for a function."""
        return await ghidra.disassemble_function(program_id, address_or_name, max_instructions=max_instructions)

    @mcp.tool()
    async def re_get_strings_xrefs(
        program_id: str,
        filter_substring: str | None = None,
        limit: Annotated[int, Field(strict=True, ge=1, le=500)] = 100,
    ) -> dict[str, Any]:
        """List defined strings and incoming references to their start or interior bytes."""
        return await ghidra.get_strings_xrefs(program_id, filter_substring=filter_substring, limit=limit)

    @mcp.tool()
    async def re_annotate_function(
        program_id: str,
        address_or_name: str,
        new_name: str | None = None,
        comment: str | None = None,
    ) -> dict[str, Any]:
        """Persist a function rename and/or comment into the cached Ghidra project."""
        return await ghidra.annotate_function(
            program_id,
            address_or_name,
            new_name=new_name,
            comment=comment,
        )

    @mcp.tool()
    async def re_label_address(
        program_id: str,
        address: str,
        label: str | None = None,
        comment: str | None = None,
        comment_type: Literal["eol", "plate", "pre", "post", "repeatable"] = "eol",
        data_type: str | None = None,
    ) -> dict[str, Any]:
        """Label a global/MMIO address, attach a listing comment, and/or apply a Ghidra data type."""
        return await ghidra.label_address(
            program_id,
            address,
            label=label,
            comment=comment,
            comment_type=comment_type,
            data_type=data_type,
        )

    @mcp.tool()
    async def re_define_struct(
        program_id: str,
        name: str,
        fields: Annotated[list[StructureField], Field(min_length=1, max_length=MAX_STRUCT_FIELDS)],
        category: str = "/bench",
        packing: bool = True,
        replace: bool = True,
    ) -> dict[str, Any]:
        """Define a structured C data type (e.g., peripheral MMIO register block) in Ghidra's DataTypeManager.

        Each entry in ``fields`` is ``{"name": str, "type": str, "offset"?: int, "comment"?: str}``.
        Specify explicit byte ``offset`` values on all fields for sparse MMIO register maps.
        """
        return await ghidra.define_struct(
            program_id,
            name,
            fields,
            category=category,
            packing=packing,
            replace=replace,
        )

    @mcp.tool()
    async def re_retype_function(
        program_id: str,
        address_or_name: str,
        return_type: str | None = None,
        parameters: Annotated[list[FunctionParameter] | None, Field(max_length=MAX_SIGNATURE_ITEMS)] = None,
        calling_convention: str | None = None,
        local_renames: Annotated[dict[str, str] | None, Field(max_length=MAX_SIGNATURE_ITEMS)] = None,
    ) -> dict[str, Any]:
        """Retype a function's return/parameter types (including custom structs/pointers) and/or rename locals."""
        return await ghidra.retype_function(
            program_id,
            address_or_name,
            return_type=return_type,
            parameters=parameters,
            calling_convention=calling_convention,
            local_renames=local_renames,
        )

    @mcp.tool()
    async def re_define_function(
        program_id: str,
        address: str,
        name: str | None = None,
        arm_thumb: bool | None = None,
    ) -> dict[str, Any]:
        """Disassemble and create a function at a virtual address, then persist the Ghidra project.

        Essential for raw firmware images opened with ``analyze=False`` or when auto-analysis
        missed an entry point (such as a function pointer table or interrupt vector).
        Pass ``arm_thumb=True``/``False`` on ARM/Thumb binaries to set the ``TMode`` context bit.
        """
        return await ghidra.define_function(
            program_id,
            address,
            name=name,
            arm_thumb=arm_thumb,
        )

    @mcp.tool()
    async def re_read_memory(
        program_id: str,
        address: str,
        length: Annotated[int, Field(strict=True, ge=1, le=4096)] = 256,
    ) -> dict[str, Any]:
        """Read initialized bytes from a loaded Ghidra program by virtual address (1..4096 bytes)."""
        return await ghidra.read_memory(program_id, address, length=length)

    @mcp.tool()
    async def re_search_bytes(
        program_id: str,
        pattern_hex: str,
        start_address: str | None = None,
        end_address: str | None = None,
        alignment: Annotated[int, Field(strict=True, ge=1, le=4096)] = 1,
        limit: Annotated[int, Field(strict=True, ge=1, le=200)] = 50,
        timeout_sec: Annotated[int, Field(strict=True, ge=5, le=120)] = 30,
    ) -> dict[str, Any]:
        """Search initialized Ghidra program memory for a hex byte pattern with optional ``??`` wildcards."""
        return await ghidra.search_bytes(
            program_id,
            pattern_hex,
            start_address=start_address,
            end_address=end_address,
            alignment=alignment,
            limit=limit,
            timeout_sec=timeout_sec,
        )

    @mcp.tool()
    async def re_analyze_range(
        program_id: str,
        start_address: str,
        end_address: str | None = None,
        length: Annotated[int | None, Field(strict=True, ge=1, le=4194304)] = None,
        disassemble: bool = True,
        timeout_sec: Annotated[int, Field(strict=True, ge=5, le=300)] = 60,
    ) -> dict[str, Any]:
        """Run bounded disassembly and Ghidra auto-analysis on a specific address range (up to 4 MiB).

        Ideal for huge monolithic firmware opened with ``analyze=False``: analyze just the driver
        or subsystem region of interest in seconds without whole-image analysis overhead.
        """
        return await ghidra.analyze_range(
            program_id,
            start_address,
            end_address=end_address,
            length=length,
            disassemble=disassemble,
            timeout_sec=timeout_sec,
        )

    # ── Phase 3: Kernel-Enforced bwrap Python Sandbox ─────────────────────────

    @mcp.tool()
    async def run_analysis_python(
        code: str,
        input_files: Annotated[list[str], Field(default_factory=list, max_length=sandbox.MAX_INPUT_FILES)],
        timeout_sec: FiniteFloat = sandbox.DEFAULT_TIMEOUT_SEC,
        allow_save_outputs: bool = False,
    ) -> dict[str, Any]:
        """Run custom Python analysis code inside a kernel-enforced bwrap Linux namespace sandbox.

        Mounts up to 64 private read-only snapshots (128 MiB total) from one workspace under /in.
        ``INPUTS`` is a ``dict[str, pathlib.Path]`` mapping each workspace-relative path and
        each unique basename to its ``Path`` under ``/in`` (use ``str(p)`` or ``p.name`` /
        ``p.read_bytes()``, not string methods directly on values). ``OUT_DIR`` is
        ``pathlib.Path('/work/out')``. The sandbox has no network or host device access,
        a 128 MiB /work tmpfs, and resource limits (128 MiB max file/output size). With
        ``allow_save_outputs``, validated files from ``OUT_DIR`` are published together
        under ``analysis_cache/scripts/`` in that same workspace after a successful run.
        Refuses publication if the workspace was replaced. Fails closed if bubblewrap is unavailable.
        Cancellation stops the sandbox and discards outputs until atomic publication starts.
        """
        return await run_cancellable(
            lambda cancel: sandbox.run_analysis_python(
                ws,
                code,
                input_files=input_files,
                timeout_sec=timeout_sec,
                allow_save_outputs=allow_save_outputs,
                cancel=cancel,
            )
        )

    return mcp


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bench-analysis-mcp",
        description="Unprivileged firmware triage, headless PyGhidra, and bwrap-sandboxed Python MCP server.",
    )
    parser.add_argument(
        "--workspace",
        default=os.environ.get("HWBENCH_WORKSPACE", "./workspace"),
        help="Read-only hardware workspace directory (cache stored in analysis_cache/)",
    )
    parser.add_argument(
        "--ghidra-dir",
        default=os.environ.get("GHIDRA_INSTALL_DIR"),
        help="Path to Ghidra installation directory (default: $GHIDRA_INSTALL_DIR or /opt/ghidra)",
    )
    parser.add_argument(
        "--ghidra-idle-timeout",
        type=float,
        default=float((os.environ.get("BENCH_GHIDRA_IDLE_TIMEOUT") or "").strip() or DEFAULT_IDLE_TIMEOUT_SEC),
        help="Idle timeout in seconds before headless Ghidra worker auto-exits (default: 600)",
    )
    parser.add_argument(
        "--ghidra-max-heap",
        default=default_ghidra_max_heap(),
        help="JVM -Xmx heap size passed to PyGhidra worker (default: $BENCH_GHIDRA_MAX_HEAP or 4096m..8192m)",
    )
    parser.add_argument(
        "--sandbox-ghidra",
        action="store_true",
        default=(os.environ.get("BENCH_ANALYSIS_SANDBOX_GHIDRA") or "").strip().lower() in ("1", "true", "yes"),
        help="Run headless PyGhidra worker inside a fail-closed bwrap namespace (no /dev hardware, no network)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    ns = _build_arg_parser().parse_args(list(argv) if argv is not None else None)
    server = build_server(
        workspace=ns.workspace,
        ghidra_dir=ns.ghidra_dir,
        ghidra_idle_timeout_sec=ns.ghidra_idle_timeout,
        ghidra_max_heap=ns.ghidra_max_heap,
        sandbox_ghidra=ns.sandbox_ghidra,
    )
    server.run(transport="stdio")


if __name__ == "__main__":
    main()
