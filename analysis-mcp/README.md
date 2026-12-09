# analysis-mcp — Unprivileged Firmware Triage, Headless PyGhidra & `bwrap` Sandbox MCP

Standalone companion MCP server (`bench-analysis-mcp`) designed to run as an unprivileged process alongside [`../FastMCP`](../FastMCP/README.md) and multiplexed into a single `/mcp` endpoint by [`../webpanel`](../webpanel/README.md).

## Security & Isolation Invariants

- **No Hardware or Audit Code Paths:** Has no USB/serial dependencies and never opens `/dev/tty*`, `/dev/bus/usb/*`, or `workspace/.audit/*`. Pass `--sandbox-ghidra` (plus `BENCH_ANALYSIS_SANDBOX_PROBES=1`) to isolate Headless Ghidra and read-only triage probes inside `bwrap` without `/dev` hardware or network; use `--analysis-cmd` to run the outer companion itself under a dedicated OS user or container if full process-level UID isolation is required.
- **Symlink-Refusing Read-Only Workspace (`workspace.py`):** Every workspace read walks path segments with `O_NOFOLLOW | O_DIRECTORY` / `O_NOFOLLOW`, rejecting path traversal, symlinks, non-regular files, `.audit/`, `.panel/`, and `devices.yaml`.
- **Private Cache (`workspace/analysis_cache/`):** Ghidra projects (`ghidra/`), unpacked payloads (`extracted/`), and validated Python script / reconstructed binary outputs (`scripts/`) are written inside `0700` cache subdirectories with `0600` files (non-dotted directory name because Ghidra 12+ rejects dot-prefixed project path segments).
- **Kernel-Enforced `bwrap` Sandbox (`sandbox.py`, fail-closed):** `run_analysis_python` and `unpack_firmware_signatures` execute strictly inside `bubblewrap` (`--unshare-all`, `--unshare-user`, `--disable-userns`, `--uid 65534 --gid 65534`, `--cap-drop ALL`, `--clearenv`, `--die-with-parent`, `--new-session`, `--dev /dev`, `--size 128MiB --tmpfs /work`, read-only `/in/*`, kernel `RLIMIT_CPU`/`RLIMIT_AS=512MiB`/`RLIMIT_FSIZE=128MiB`/`RLIMIT_NOFILE=64`/`RLIMIT_NPROC=16`, wall-clock watchdog, 64 KiB stream caps). Read-only `file`/`readelf`/`binwalk` probes in `triage.py` (including `_batch_file_magic` on extracted payloads) also run inside `bwrap` when available and fail closed when `BENCH_ANALYSIS_SANDBOX_PROBES=1`. Passing `--sandbox-ghidra` (or `BENCH_ANALYSIS_SANDBOX_GHIDRA=1`) isolates `ghidra_worker.py` in its own `bwrap` namespace with no `/dev` hardware nodes, no network, ephemeral `--tmpfs /home/ghidra`, and only `workspace/analysis_cache/ghidra/` writable. If `bwrap` is missing or kernel namespaces are denied, fail-closed paths raise `sandbox_unavailable` (never falling back to unsandboxed `exec()`). External Python runtimes (`uv`, `pyenv`, `conda` outside `/usr`) and editable package checkouts are supported by read-only bind mounts of their resolved directories without ever mounting `$HOME`.

> **Proxmox LXC Note:** Inside an unprivileged LXC container, enable `pct set <CTID> -features nesting=1` on the Proxmox host (then restart the container) so the kernel permits user/mount namespaces for `bwrap`.

## Tools (26)

### Zero-JVM Workspace, Firmware Triage, Diffing & Reconstruction (`workspace.py`, `triage.py`, `diffing.py`, `reconstruct.py`)
| Tool | Purpose |
|---|---|
| `list_workspace_files` | List regular workspace capture/dump artifacts newest-first with optional `prefix`, `glob`, `limit` (≤ 500), and `include_cache`. Uses pinned `O_NOFOLLOW` traversal and skips `.audit`, `.panel`, `devices.yaml`, symlinks, and internal Ghidra DB files. |
| `read_workspace_text` | Read a bounded UTF-8 text slice (≤ 64 KiB) with `offset`/`next_offset`/`has_more` pagination and file-stability verification. Designed for paging large UART console captures (`serial_*.bin`, `serial_tx_*.bin`) without hex-dump expansion or direct host filesystem access. |
| `inspect_binary_headers` | Whole-file SHA-256 and a built-in signature scan of the first 32 MiB. ELF program and section header tables are checked against the whole artifact, even when the scan stops before the tables. U-Boot legacy uImage checks header CRCs, bounded component tables, and payload CRCs within the scan prefix. Hits whose payload crosses that prefix are marked unverified; overlapping CRC checks have a shared work limit. DTB/FIT detection checks visible reservation and tree structure, with a shared work limit for overlapping candidates. Android boot and vendor boot v3/v4 detection checks page-aligned component extents and visible vendor ramdisk entries, not signatures. Android Verified Boot detection checks vbmeta structure and follows a bounded metadata link from a footer at the end of the artifact, even beyond the scan prefix. It does not authenticate the metadata. Android sparse images report expanded size and, when the chunk layout is verified, stored size. Detection does not expand sparse chunks or verify image CRCs. Filesystem signatures check their on-disk metadata. ext4 checks the primary superblock, filesystem and group geometry, and the superblock and first group descriptor checksums when present and visible. XZ and Zstandard check stream or frame structure. Modern LZ4 frames check descriptor hashes and bounded block structure without expanding data or checking block and content checksums. Gzip checks optional header fields, with a shared work limit. Gzip and dictionary-free zlib check stored blocks directly and use bounded decoding for compressed blocks; bzip2 and LZMA-alone use bounded decoding. ZIP checks local entries (including AES metadata and descriptors at known payload ends) and empty archive footers in both ZIP and ZIP64 formats. TAR checks the member header checksum and padded extent. CPIO checks `newc`, `crc`, and SWUpdate member extents and verifies data checksums within scan and work limits. PEM checks matching boundaries and canonical base64 padding, not the decoded object. Optional `file`, `readelf`, and `binwalk --signature` probe the same open file with bounded output. Inspection rejects files that change during the call. |
| `scan_entropy` | Sliding-window Shannon entropy (`0.0..8.0`). Overall entropy counts each sampled byte once; regions never span unsampled gaps. With room for two or more windows, sampling includes both ends. Files that change during sampling are rejected. |
| `extract_binary_strings` | Paginated runs of printable ASCII characters stored as ASCII or UTF-16LE, with byte offsets, full character lengths, and previews. Case-insensitive literal filters up to 4096 characters search the full runs. Files that change during scanning are rejected. |
| `read_binary_slice` | Bounded (≤ 4096 B) canonical hex + ASCII dump + slice SHA-256. Rejects files that change while the slice is being read. |
| `unpack_firmware_signatures` | Sandboxed `binwalk --extract` of a private snapshot matching the reported SHA-256. Publishes outputs under `analysis_cache/extracted/<source_sha256>/<output_digest>/`. Identical outputs reuse the same path after checking the cached files against the new manifest; changed or missing cached files are rejected, not overwritten. Entropy samples the first MiB of each output. Magic descriptions are optional and bounded. |
| `diff_workspace_binaries` | Streaming 256 KiB chunked binary diff with C-speed XOR/regex region detection, SHA-256s, Shannon entropy delta, bounded region previews (up to 1000), optional `pad_byte` (e.g. `0xFF` for SPI NOR tail padding), and TOCTOU file-stability checks. |
| `diff_can_logs` | Offline CAN A/B differential analyzer comparing a baseline `.jsonl` capture against an action capture to rank candidate arbitration IDs by novel bit-flip masks, rolling byte/nibble counters, DLC changes, Hz delta, and newly appearing / disappearing IDs. |
| `reconstruct_binary_dump` | Reconstruct verified `.bin` artifacts (saved atomically under `analysis_cache/scripts/`) from Intel HEX, Motorola S-Record, U-Boot `md.b`/`md.w`/`md.l`, Cisco ROMMON/IOS, `hexdump -C`, or `xxd` captures (with ANSI stripping, explicit word endianness, fill byte, 32 MiB span cap, coverage/gap reporting, and checksum verification status). |

Gzip and dictionary-free zlib share checksum work across overlapping stored members, with separate budgets for short and long payloads. ZIP validates the visible fields of a clipped descriptor without requiring bytes beyond the scan prefix.

ISO 9660 detection supports cooked images, including embedded volumes. It checks both byte orders of volume geometry, descriptor termination, and the primary directory and path-table root records when visible. Joliet descriptors and El Torito catalog validation are reported separately.

UDF detection checks recognition records, anchor and descriptor CRCs, and partition maps. It can recover from reserve descriptors or an end-of-volume anchor. It reports the logical volume's format revision separately from the minimum read and write revisions in the integrity log, and verifies directly addressed file-set and root-directory records without mounting or translating virtual, sparable, or metadata partitions.

QCOW2 v3 detection checks disk geometry, in-container metadata extents, header extensions, and bounded samples of the active L1 and refcount tables. It reports the virtual size separately from the minimum container size; backing and external data files are never opened.

VHDX detection checks the redundant CRC32C headers and region tables, the disk metadata, and a bounded sample of block allocation entries. It reports when log replay is needed without replaying the log or opening parent images.

VMDK detection covers hosted sparse extents and stream-optimized images, including embedded images. It validates embedded descriptor geometry, samples grain tables and compressed grain headers, and can locate a stream footer beyond the scan prefix for a standalone image. It does not open parent or extent paths or decompress guest data.

LUKS2 detection verifies checksums and JSON geometry, including keyslot extents and segment references. It uses the newest valid metadata copy, can recover from a damaged primary copy, and distinguishes a clipped binary header from checksum-verified metadata. It does not unlock volumes, load tokens, or read detached payloads.

FAT32 detection classifies volumes by cluster count, checks FAT copies and a bounded root-directory chain, and reports FSInfo counts as hints. It recognizes embedded volumes and can recover from a backup boot sector or an unusable mirrored FAT copy without mounting the image.

exFAT detection checks main and backup boot checksums and validates visible FAT links, root system entries, up-case table checksums, and allocation bits. It can recover an embedded volume from the backup boot region when the volume origin is unambiguous.

littlefs v2.1 detection verifies metadata commit CRCs, selects the newer usable superblock copy, and follows a bounded chain of relocated superblocks. It reports the last verified commit even if an append was interrupted or the scan prefix ends in the metadata log.

NTFS detection validates boot geometry, checks update sequence fixups in `$MFT` and `$MFTMirr`, and uses the MFT run list to locate the NTFS 3.1 `$Volume` record. Bounded reads on the same file can recover a standalone image from its backup boot sector or MFT mirror beyond the scan prefix.

PE32, PE32+, and UEFI Terse Executable detection checks section layout and maps the entry point without loading the image. PE certificate records are checked for framing when visible, not authenticated. Offsets refer to the containing artifact, including for embedded executables.

UEFI firmware-volume detection checks PI revision 2 headers, block maps, and extension records, then inspects bounded samples of FFS2/FFS3 files and section framing. It reports damaged or clipped metadata separately from a valid volume header. Payloads are not decompressed or authenticated. For system NVRAM volumes it identifies the variable-store header without parsing variable records.

GPT detection reports disk-relative geometry and absolute artifact offsets for up to 32 partitions, ordered by offset. It checks the protective MBR, header CRC, and partition extents; a fully visible entry array up to 512 KiB is checked against its CRC. A valid backup in the scan prefix can identify a disk if the primary is invalid. An array outside the scan or over the probe limit is reported as unverified, without partition details.

EROFS detection checks the primary image extent, the superblock CRC32C when visible, and the directly addressable root inode. It reports external device counts without opening other artifacts, and does not decompress metadata.

F2FS detection validates segment and device geometry and verifies the superblock CRC when enabled. It reports one hit for mirrored superblocks and uses checkpoint CRCs to locate an otherwise ambiguous copy. For multi-device images it reports the declared volume size and minimum primary-device size without reading external devices.

Btrfs detection validates device geometry, all four superblock checksum types, and system chunk mappings. It reports the current device extent separately from the whole volume. When the outer image's primary superblock is invalid, fixed-offset mirrors are checked on the same open file, including beyond the scan prefix.

XFS detection supports checksummed v5 images. It checks allocation-group geometry and the CRCs of visible group headers. Checksummed group sequence numbers locate secondary copies; when a damaged outer primary still describes its geometry, a bounded set of secondary copies is probed beyond the scan prefix.

### On-Demand Headless Ghidra (`ghidra_client.py` + `ghidra_worker.py`)
Spawns lazily on the first `re_*` call with a cgroup-aware adaptive JVM heap (`2560m` floor on `< 7.5 GiB` hosts/containers; `4096m..8192m` = 50% of RAM on `>= 7.5 GiB` hosts, overrideable via `BENCH_GHIDRA_MAX_HEAP` / `--ghidra-max-heap`) in its own process group (`start_new_session=True`), keeps at most 2 concurrent open programs in heap (`DEFAULT_MAX_OPEN_PROGRAMS=2`, overrideable via `BENCH_GHIDRA_MAX_PROGRAMS`), and **auto-exits after 10 minutes idle**. Projects are keyed by full source and analysis-option (`language_id`, `base_address`) SHA-256 digests in `analysis_cache/ghidra/<source_sha256>/<options_sha256>/`. Imports analyze only private snapshots; the first import in a workspace and forced imports hash the bytes as they are copied, while existing cached opens hash without copying. Stale `proj.lock` files left behind by a killed worker are cleared safely once the exclusive project directory `flock` is held.

On `OutOfMemoryError`, `VirtualMachineError`, or `StackOverflowError`, the worker returns the error, immediately exits its JVM, and the client tears down the process group so subsequent calls always start a clean JVM rather than cascading heap exhaustion. Failed imports/evictions explicitly cancel queued `AutoAnalysisManager` tasks, release `GhidraProject` consumers, and trigger Python + Java GC to reclaim JPype JNI `GlobalRef`s.

Auto-analysis is bounded inside Ghidra by `TimeoutTaskMonitor` (`analysis_timeout_sec`, default `120s`, range `5..600`) so large monolithic binaries finish cleanly before an external 3-minute MCP RPC deadline and persist partial functions/strings/xrefs to the cached project. Monolithic binaries `>= 8 MiB` automatically disable whole-program `Call Convention ID` and cap `Decompiler Switch Analysis` timeout to `10s` per switch (`re_decompile_function` still performs full on-demand decompilation), and `analyze=False` performs an instant import + rebase without running `analyzeAll`.

Worker requests and responses are limited to 1 MiB and 16 MiB of UTF-8 JSON, respectively. Oversized requests are rejected before sending; oversized results return an error without stopping the worker.

Address-taking tools accept hex offsets, explicit `space:offset` addresses, and exact-case symbol names. `namespace::symbol` always means a symbol, even if an overlay has the same name; use the returned `qualified_name` or `space:offset` to disambiguate. Use the address for thunks that borrow their target's name.

| Tool | Purpose |
|---|---|
| `re_list_languages` | Search Ghidra SLEIGH CPU/ISA specs (e.g. `cortex`, `tricore`, `mips`, `xtensa`, `rh850`, `8051`, `riscv`) |
| `re_open_binary` | Import & auto-analyze (bounded by `analysis_timeout_sec`, or `analyze=False` for instant import/rebase) or reopen disk-cached project; returns `program_id`, `analyzed`, `analysis_timed_out`, language, memory blocks, function count, entry points |
| `re_list_functions` | Paginated list of non-external functions with `incoming_xref_count`; filter by name or sort by address, size, or incoming xref count |
| `re_get_xrefs` | Cross-references for an address or symbol, with per-direction truncation flags. Outgoing references cover the function body at an entry point and only the requested address otherwise. |
| `re_decompile_function` | C pseudocode with parameters and up to 100 callees in address order |
| `re_disassemble_function` | Bounded disassembly listing with addresses, raw bytes, instructions, and EOL comments |
| `re_get_strings_xrefs` | Case-insensitive literal search of decoded strings. Returns a 256-character preview, storage length, `has_more`, and up to 20 references to the start or interior with their destination and byte offset. |
| `re_annotate_function` | Persist function renames and/or comments directly into the cached Ghidra project (flushing `DecompInterface` caches immediately) |
| `re_label_address` | Create/update primary global symbols (e.g. MMIO registers/jump tables), comments (`eol`/`plate`/`pre`/`post`/`repeatable`), and optional data types at any virtual address and persist the project |
| `re_define_struct` | Define packed or explicit-offset sparse C structs (e.g. peripheral MMIO register blocks) in Ghidra's DataTypeManager with overlap checks and persist the project |
| `re_retype_function` | Update a function's return type, parameters (including custom structs/pointers/qualifiers), calling convention, and/or decompiler local variable names (`local_renames`), flushing decompiler caches |
| `re_define_function` | Disassemble and create/name a function at an arbitrary virtual address (with optional ARM/Thumb `TMode` override) and persist the cached project — essential for raw firmware opened with `analyze=False` or missed function-pointer targets |
| `re_read_memory` | Read 1..4096 initialized bytes from a loaded Ghidra program by virtual address, returning hex dump, ASCII preview, and block permissions |
| `re_search_bytes` | Search initialized Ghidra program memory for a 1..64 byte hex pattern with optional `??` / single-nibble `?` wildcards, optional `[start_address, end_address]` bounds, alignment, and `TimeoutTaskMonitor` bound |
| `re_analyze_range` | Run bounded disassembly and Ghidra auto-analysis on a specific address range (up to 4 MiB) without triggering whole-image analysis or marking an unanalyzed binary fully analyzed |

### Sandboxed Python (`sandbox.py`)
| Tool | Purpose |
|---|---|
| `run_analysis_python` | Run Python with `capstone` and `pycryptodome` in `bwrap`. Mounts up to 64 private read-only workspace snapshots (128 MiB cumulative cap) under `/in`. `INPUTS` is a `dict[str, pathlib.Path]` mapping each workspace-relative path and unique basename to its `/in` `Path`; `OUT_DIR` is `pathlib.Path('/work/out')` (128 MiB tmpfs / `RLIMIT_FSIZE` / output cap). On success, requested outputs are validated and published together under `analysis_cache/scripts/<tag>/`. Failed scripts publish no files. |

### Design Rationale (Real-World Bench Sessions)
- **Non-dotted `analysis_cache/` (`workspace.py`, `ghidra_worker.py`):** Ghidra 12+ throws `java.lang.IllegalArgumentException: Path element starting with '.' is not permitted` when opening or creating a project under any dot-prefixed directory such as `.analysis_cache/`.
- **128 MiB sandbox `/work` tmpfs, `RLIMIT_FSIZE`, and output cap (`sandbox.py`):** Raised from 64/32/16 MiB after unpacking a 40 MiB bzip2-compressed Cisco IOS firmware image hit `OSError: [Errno 27] File too large` inside `bwrap`.
- **`binwalk` v2 + v3 compatible invocation (`triage.py`):** Signature scanning is the default in both Python `binwalk` v2 and Rust `binwalk` v3; omitting `--signature` avoids `error: unexpected argument '--signature' found` on `binwalk` v3 while preserving identical behavior on v2.
- **External Python bind mounts (`sandbox.py`):** `uv`-managed venvs symlink `.venv/bin/python` through `~/.local/share/uv/python/cpython-3.x-... -> cpython-3.x.y-...`. Binding only the resolved interpreter/venv prefixes plus recreating the specific intermediate symlinks avoids `bwrap: execvp ... No such file or directory` without exposing `$HOME`.
- **64-file / 128 MiB sandbox input cap (`sandbox.py`):** Raised from 16 files after live UART reverse-engineering sessions routinely generated 20–100+ capture artifacts that needed correlation in a single pass, while keeping total staged bytes bounded.
- **`list_workspace_files` & `read_workspace_text` (`workspace.py`):** AI agents often run in a separate IDE workspace directory whose local file-read hooks block direct access to `hardware-decomp/workspace/`. These read-only tools expose safe, paginated text inspection without requiring 4 KiB hex slices or spawning `bwrap` Python. Cache exclusion rules apply uniformly to both `prefix=` and tree walks, and depth `10` allows browsing nested extracted firmware files without exposing `analysis_cache/ghidra/` or `.pending-*`.
- **Adaptive 4–8 GiB Ghidra Heap (cgroup-aware), `TimeoutTaskMonitor`, JNI Cleanup & Immediate OOM Recycle (`ghidra_client.py`, `ghidra_worker.py`):** Fixed `-Xmx2560m` triggered `OutOfMemoryError` during PowerPC SLEIGH + Constant Reference analysis on Cisco IOS ELF/raw firmware; dead `ProgramDB`/JNI references and keeping 4 programs resident caused cascading `71s -> 23s -> 2s` OOMs in the same persistent JVM; and unbounded synchronous `analyzeAll()` exceeded 3-minute MCP client call deadlines on 40 MiB raw binaries. Bounding analysis with `TimeoutTaskMonitor` (and calling `monitor.finished()` to stop Java `GTimer`s), capping heap against cgroup v2/v1 container memory limits, persisting `bench.analysis_timed_out` in `PROGRAM_INFO`, flushing `DecompInterface` caches after ProgramDB mutations, explicitly disposing/GC'ing closed programs, and exiting immediately on `OutOfMemoryError` keeps Ghidra fast and recoverable.
- **On-Demand Raw Firmware Ghidra Tools (`re_define_function`, `re_read_memory`, `re_search_bytes`, `re_analyze_range`):** Monolithic raw firmware blobs (e.g., 40 MiB PowerPC images) lack ELF symbol tables, so whole-image auto-analysis is slow and often misses indirect jump/driver tables. Combining `re_open_binary(..., analyze=False)` with targeted byte search, memory reads, range analysis, and manual function creation lets agents decompile specific drivers in seconds.
- **Cross-Hit Work Budgets & Two-Bucket Triage Bounds (`triage.py`):** Every complex signature probe (deflate/gzip/bzip2/LZMA/LZ4/CPIO/UBIFS/Android sparse & vendor boot/UDF/QCOW2/exFAT/VMDK) enforces cross-hit work budgets (using two-bucket small/large budgets where appropriate) so crafted or adversarial 32 MiB files cannot trigger quadratic scans or millions of decompressor instantiations, while legitimate short probes are never starved by long overlapping candidates.
- **Host-Side Live Staging Quota & External `binwalk` Bind Mount (`sandbox.py`):** Because `/work/out` is a host `TemporaryDirectory` bind mount rather than `/work`'s tmpfs, `RLIMIT_FSIZE` only limits individual files. Polling the staging directory with `O_NOFOLLOW` (failing closed on unreadable directories and deduplicating hardlinks by `(st_dev, st_ino)`) stops cumulative output bombs early during execution, and wrapping `binwalk` via `RLIMIT_AS`/`RLIMIT_FSIZE`/`RLIMIT_CPU`/`RLIMIT_NOFILE`/`RLIMIT_NPROC` (plus read-only binding resolved external binaries at `/in/binwalk` without exposing `$HOME`) enforces identical bounds on `unpack_firmware_signatures`.

## Setup & Tests

Requires Java 21 (`openjdk-21-jdk-headless`), `bubblewrap`, `binwalk`, and Ghidra 11.x / 12.x installed at `/opt/ghidra` (or `GHIDRA_INSTALL_DIR`).

```bash
# Recommended: locked environment sync with uv (matches ./run-panel.sh)
uv sync --locked --extra dev

# Or manual venv install using Ghidra's bundled PyGhidra wheel:
# python3 -m venv .venv
# .venv/bin/pip install --find-links /opt/ghidra/Ghidra/Features/PyGhidra/pypkg/dist -e ".[dev]"

# Run full suite (including live compiled-ELF PyGhidra test) & lint
.venv/bin/pytest -v
.venv/bin/ruff check src tests
```

Run standalone over stdio:

```bash
.venv/bin/bench-analysis-mcp --workspace /path/to/workspace
```

### CLI & Environment Reference

| CLI Flag | Environment Variable | Default |
|---|---|---|
| `--workspace` | `HWBENCH_WORKSPACE` | `./workspace` |
| `--ghidra-dir` | `GHIDRA_INSTALL_DIR` | `/opt/ghidra` (auto-discovered) |
| `--ghidra-idle-timeout` | `BENCH_GHIDRA_IDLE_TIMEOUT` | `600.0` (10 min idle shutdown) |
| `--ghidra-max-heap` | `BENCH_GHIDRA_MAX_HEAP` | Cgroup-aware adaptive (`2560m` floor `< 7.5 GiB`; `4096m..8192m` = 50% RAM on `>= 7.5 GiB` hosts) |
| `--sandbox-ghidra` | `BENCH_ANALYSIS_SANDBOX_GHIDRA` | `false` (isolate `ghidra_worker.py` in `bwrap` with no `/dev` hardware or network) |
| — | `BENCH_ANALYSIS_SANDBOX_PROBES` | `false` (`1` forces read-only `file`/`readelf`/`binwalk` probes to fail closed if `bwrap` is unavailable) |
| — | `BENCH_GHIDRA_MAX_PROGRAMS` | `2` (maximum concurrent open programs kept in the PyGhidra JVM heap before LRU eviction) |
| — | `JAVA_HOME` | system JDK (bound read-only inside `--sandbox-ghidra` when outside `/usr`) |

See [`../LAUNCH_OPTIONS.md`](../LAUNCH_OPTIONS.md) for the full launch reference across all workbench components.
