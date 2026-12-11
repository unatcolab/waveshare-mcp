# analysis-mcp — Unprivileged Firmware Triage, Headless PyGhidra & `bwrap` Sandbox MCP

Standalone companion MCP server (`bench-analysis-mcp`) designed to run as an unprivileged process alongside [`../FastMCP`](../FastMCP/README.md) and multiplexed into a single `/mcp` endpoint by [`../webpanel`](../webpanel/README.md).

## Security & Isolation Invariants

- **No Hardware or Audit Code Paths:** Has no USB/serial dependencies and never opens `/dev/tty*`, `/dev/bus/usb/*`, or `workspace/.audit/*`. Pass `--sandbox-ghidra` (plus `BENCH_ANALYSIS_SANDBOX_PROBES=1`) to isolate Headless Ghidra and read-only triage probes inside `bwrap` without `/dev` hardware or network; use `--analysis-cmd` to run the outer companion itself under a dedicated OS user or container if full process-level UID isolation is required.
- **Symlink-Refusing Read-Only Workspace (`workspace.py`):** Every workspace read walks path segments with `O_NOFOLLOW | O_DIRECTORY` / `O_NOFOLLOW`, rejecting path traversal, symlinks, non-regular files, `.audit/`, `.panel/`, and `devices.yaml`.
- **Private Cache (`workspace/analysis_cache/`):** Ghidra projects (`ghidra/`), unpacked payloads (`extracted/`), and validated Python script / reconstructed binary outputs (`scripts/`) are written inside `0700` cache subdirectories with `0600` files (non-dotted directory name because Ghidra 12+ rejects dot-prefixed project path segments).
- **Kernel-Enforced `bwrap` Sandbox (`sandbox.py`, fail-closed):** `run_analysis_python` and `unpack_firmware_signatures` execute strictly inside `bubblewrap` (`--unshare-all`, `--unshare-user`, `--disable-userns`, `--uid 65534 --gid 65534`, `--cap-drop ALL`, `--clearenv`, `--die-with-parent`, `--new-session`, `--dev /dev`, `--size 128MiB --tmpfs /work`, read-only `/in/*`, kernel `RLIMIT_CPU`/`RLIMIT_AS=512MiB`/`RLIMIT_FSIZE=128MiB`/`RLIMIT_NOFILE=64`/`RLIMIT_NPROC=16`, wall-clock watchdog, 64 KiB stream caps). Read-only `file`/`readelf`/`binwalk` probes in `triage.py` (including `_batch_file_magic` on extracted payloads) also run inside `bwrap` when available and fail closed when `BENCH_ANALYSIS_SANDBOX_PROBES=1`. Passing `--sandbox-ghidra` (or `BENCH_ANALYSIS_SANDBOX_GHIDRA=1`) isolates `ghidra_worker.py` in its own `bwrap` namespace with no `/dev` hardware nodes, no network, ephemeral `--tmpfs /home/ghidra`, and only `workspace/analysis_cache/ghidra/` writable. If `bwrap` is missing or kernel namespaces are denied, fail-closed paths raise `sandbox_unavailable` (never falling back to unsandboxed `exec()`). External Python runtimes (`uv`, `pyenv`, `conda` outside `/usr`) and editable package checkouts are supported by read-only bind mounts of their resolved directories without ever mounting `$HOME`.

> **Proxmox LXC Note:** Inside an unprivileged LXC container, enable `pct set <CTID> -features nesting=1` on the Proxmox host (then restart the container) so the kernel permits user/mount namespaces for `bwrap`.

## Tools (26)

Send arguments using their JSON schema types. Quoted numbers and booleans are not coerced, and unknown argument names are rejected. Validation errors return `tool_input_error` without echoing the rejected values.

### Zero-JVM Workspace, Firmware Triage, Diffing & Reconstruction (`workspace.py`, `triage.py`, `diffing.py`, `reconstruct.py`)
| Tool | Purpose |
|---|---|
| `list_workspace_files` | List regular workspace capture/dump artifacts newest-first with optional `prefix`, `glob`, `limit` (≤ 500), and `include_cache`. Skips protected paths, symlinks, and internal Ghidra DB files. Rejects replaced or changed subdirectories, and sets `scan_truncated` when scan limits or unreadable paths prevent a complete scan. |
| `read_workspace_text` | Page UART captures or other workspace logs as UTF-8 text (≤ 64 KiB per page). Continue with `next_offset` and `revision` to reject a changed file. Offsets count source bytes; a budget below four bytes may extend to finish one character. Invalid UTF-8 is replaced. |
| `inspect_binary_headers` | Whole-file SHA-256 and a built-in signature scan of the first 32 MiB covering ELF, PE/UEFI, U-Boot uImage, DTB/FIT, Android boot/vendor boot/AVB/sparse, compression (gzip/zlib/bzip2/XZ/Zstd/LZ4/LZMA), archives (ZIP/ZIP64/TAR/CPIO/SWUpdate), flash/disk filesystems (UBI/UBIFS/JFFS2/SquashFS/CramFS/ext4/EROFS/F2FS/Btrfs/XFS/ISO 9660/UDF/FAT32/exFAT/littlefs/NTFS), disk/crypto containers (GPT/QCOW2/VHDX/VMDK/LUKS2), and PEM (see format notes below). Optional `file`, `readelf`, and `binwalk` (v2/v3 compatible) probe the same open file with bounded output. Inspection rejects files that change during the call. |
| `scan_entropy` | Sliding-window Shannon entropy (`0.0..8.0`). Overall entropy counts each sampled byte once; regions never span unsampled gaps. With room for two or more windows, sampling includes both ends. Files that change during sampling are rejected. |
| `extract_binary_strings` | Paginated runs of printable ASCII characters stored as ASCII or UTF-16LE, with byte offsets, full character lengths, and previews. Case-insensitive literal filters up to 4096 characters search the full runs. Files that change during scanning are rejected. |
| `read_binary_slice` | Bounded (≤ 4096 B) canonical hex + ASCII dump + slice SHA-256. Rejects files that change while the slice is being read. |
| `unpack_firmware_signatures` | Sandboxed `binwalk --extract` of a private snapshot matching the reported SHA-256. Publishes to `analysis_cache/extracted/<source_sha256>/<output_digest>/` in the same workspace. A workspace replacement is rejected. Identical outputs reuse the same path only after verifying every cached file through the original cache directory. Cancellation stops extraction and discards uncommitted outputs. Entropy samples the first MiB of each output; magic descriptions are optional and bounded. |
| `diff_workspace_binaries` | Compare two binaries from one workspace in 256 KiB chunks. Reports SHA-256, Shannon entropy delta, and bounded region previews (up to 1000). Supports `pad_byte` (e.g. `0xFF` for SPI NOR tail padding). Both files are rechecked against their workspace paths before the tool returns. |
| `diff_can_logs` | Compare passive CAN `.jsonl` captures for ID, payload, counter, DLC and rate changes. Rejects `can_tx_*`/`uds_*` filenames upfront as well as transmit logs and UDS transcripts encountered during the scan; data-frame DLC must match the payload and remote frames carry no payload. Rechecks both workspace paths. A cap of 500,000 frames or 1,000,000 record reads per capture limits evidence: an incomplete scan cannot establish missing IDs, rates or unchanged traffic, and an incomplete baseline cannot establish payload novelty. |
| `reconstruct_binary_dump` | Reconstruct `.bin` artifacts from Intel HEX, Motorola S-Record, U-Boot `md.b`/`md.w`/`md.l`, Cisco ROMMON/IOS, `hexdump -C`, or `xxd` captures. Output is published atomically under `analysis_cache/scripts/` in the same workspace as the input. Cancellation discards uncommitted output. Supports ANSI stripping, explicit word endianness, a fill byte, a 32 MiB span cap, coverage and gaps, and checksum verification status. |

Cancelling `inspect_binary_headers` stops and joins its external probes. Inspection rejects a result if its workspace path no longer names the inspected file.

For Intel HEX and Motorola S-records, `checksum_verified` requires a valid terminator, valid record structure and checksums, and a matching data-record count if supplied. Record lines after termination invalidate verification and are not loaded. Malformed captures can still yield unverified output from valid records; ordinary console text is ignored.

Canonical `hexdump -C` repeat markers (`*`) require the previous full row and a following data offset or final offset. Use `format="hexdump"` for addressed `xxd` output so grouping is treated as bytes, not words. Disable `xxd` autoskip, and use `format="uboot_md"` or `"cisco"` for console word dumps that need byte swapping.

CAN rates estimate host receipt rather than on-bus timing. A rate needs a
timestamp on each frame for that ID and a positive span. Ties are allowed for
batched reads; a backwards timestamp anywhere in a capture invalidates its rates.

#### Built-in Signature Format Notes (`inspect_binary_headers`)

ELF program and section header tables are checked against the whole artifact even beyond the 32 MiB scan prefix. U-Boot legacy uImage checks header CRCs, bounded component tables, and payload CRCs within the scan prefix (marking clipped payloads unverified); DTB/FIT checks visible reservation and tree structure under a shared work limit; PEM checks matching boundaries and canonical base64 padding without decoding the object. XZ and Zstandard validate stream/frame framing; modern LZ4 checks descriptor hashes and bounded block structure without expanding payloads or checking content checksums; bzip2 and LZMA-alone use bounded decoding.

Gzip and dictionary-free zlib share checksum work across overlapping stored members, with separate budgets for short and long payloads. ZIP validates the visible fields of a clipped descriptor without requiring bytes beyond the scan prefix. For stored ZIP entries, the original size can locate a descriptor when the packed size is unset, including when a traditional or AES encryption header adds bytes.
An empty bzip2 member can be reported when its checksum crosses the scan limit, provided the visible checksum bytes match and the file is long enough to contain the rest.

TAR detection accepts signed and unsigned header checksums. SWUpdate CPIO detection checks visible symlink payloads against their recorded checksums within the same work limits as regular files.

UBI detection requires a plausible aligned data offset after the volume identifier header. UBIFS detection checks inode and data payload lengths before CRC verification, allowing deleted inodes without inline bytes and encrypted data with block padding.

Android sparse scans budget the chunk headers actually inspected. Vendor boot v4 checks visible ramdisk names and ranges even if the scan cuts through a table entry; the table is marked verified only when every entry was checked and the full table was visible.

AVB scans charge the shared descriptor budget for descriptors they actually read beyond each candidate's short probe. A descriptor count is reported only when the whole list was checked; this does not authenticate the metadata.

ISO 9660 detection supports cooked images, including embedded volumes. It checks both byte orders of volume geometry, descriptor termination, and visible root directory and path-table records in the primary and supplementary hierarchies. Joliet descriptors and El Torito catalog validation are reported separately.

UDF detection checks recognition records, anchor and descriptor CRCs, and partition maps. It can recover from reserve descriptors or an end-of-volume anchor, including with a trailing partial block. A full unrecorded sector can terminate the descriptor or integrity sequence. The report distinguishes the logical volume's format revision from the minimum read and write revisions in the integrity log. For direct addresses, it matches decoded `dstring` volume identity, allows descriptor-sized single-block root ICB extents (`176..block`), and checks root inode bounds within the CRC-protected record; it does not traverse directory contents or translate virtual, sparable, or metadata partitions.

QCOW2 v3 detection checks disk geometry, in-container metadata extents, header extensions, and bounded samples of the active L1 and refcount tables. For clean images, visible refcounts must agree with sampled metadata allocations and set active L1 `copied` flags (conservative `copied=0` is accepted). The report separates virtual size from the minimum container size; backing and external data files are never opened.

VHDX detection checks the redundant CRC32C headers and region tables, the disk metadata, and a bounded sample of payload allocations and their sector-bitmap pointers. It checks allocation overlap without reading guest sectors, and reports when log replay is needed without replaying the log or opening parent images.

VMDK detection covers hosted sparse extents and stream-optimized images, including embedded images. It checks full grain-table extents, sampled allocations, and stream markers. A stream that declares its grain directory at the end needs a consistent footer once the bytes are fully observed; a clipped scan can report it as unverified. The scanner does not open parent or extent paths or decompress guest data.

LUKS2 detection verifies each copy's checksum and checks keyslot extents, digest assignments, and segment geometry. It uses the newest valid metadata copy, can recover from a damaged primary copy, and distinguishes a clipped binary header from checksum-verified metadata. It does not unlock volumes, load tokens, or read detached payloads.

FAT32 detection classifies volumes by cluster count, compares visible FAT links, and prefers a mirrored copy with a verified root directory. It reports plausible FSInfo hints independently and uses backup FSInfo only when the primary record cannot be verified. It recognizes embedded volumes and can recover from a backup boot sector without mounting the image.

exFAT detection checks main and backup boot checksums, follows bounded system-file chains, and checks allocation bits in visible bitmap fragments. It verifies up-case table checksums and mapping structure. It can recover an embedded volume from the backup boot region when the volume origin is unambiguous.

littlefs v2.1 detection verifies commit CRCs and selects the newest committed metadata in each pair, even when that copy no longer contains a superblock. It follows a bounded tail chain through ordinary directory metadata and reports the last live superblock. Interrupted or clipped appends do not replace a verified commit.

NTFS detection validates boot geometry, checks update sequence fixups in `$MFT` and `$MFTMirr`, and uses the MFT run list to locate the NTFS 3.1 `$Volume` record. It accepts adjacent mapping pairs that split a record, but rejects overlapping runs and incomplete allocation maps without an attribute list. Bounded reads on the same file can recover a standalone image from its backup boot sector or MFT mirror beyond the scan prefix.

PE32, PE32+, and UEFI Terse Executable detection checks section layout and maps the entry point without loading the image. PE certificate records are checked for framing when visible, not authenticated. Offsets refer to the containing artifact, including for embedded executables.

UEFI firmware-volume detection checks PI revision 2 headers, block maps, and extension records, then inspects bounded samples of FFS2/FFS3 files and section framing. It reports damaged or clipped metadata separately from a valid volume header. Payloads are not decompressed or authenticated. For system NVRAM volumes it identifies the variable-store header without parsing variable records.

GPT detection reports disk-relative geometry and absolute artifact offsets for up to 32 partitions, ordered by offset. It checks the protective MBR, header CRC, and visible partition extents. An independently verified backup takes precedence over an unverified primary. For standalone images whose protective MBR matches the artifact size, the scanner can recover a backup beyond the scan prefix using bounded reads from the same file. Partition details require the complete array (up to 512 KiB) to pass CRC and geometry checks.

ext4 checks visible first-group metadata addresses, including before the full descriptor is visible. It requires those addresses to stay within the group unless flex groups are enabled, and verifies both CRC32C (`metadata_csum`) and CRC16 (`gdt_csum`) descriptor checksums when present.

EROFS detection checks the primary image extent, the superblock CRC32C when visible, and bounds on the directly addressable root inode and its inline data. For roots in a metadata box it checks the backing inode and root offset when visible, but does not decompress metadata or read external devices.

F2FS detection validates segment and device geometry and verifies the superblock CRC when enabled. It reports one hit for mirrored superblocks. To locate an otherwise ambiguous copy, it requires a complete checkpoint pack with matching versions and valid CRCs on its first and last blocks. For multi-device images it reports the declared volume size and minimum primary-device size without reading external devices.

Btrfs detection validates device geometry, all four superblock checksum types, and system chunk mappings, including non-overlapping stripes on the current device. It reports the current device extent separately from the whole volume. The outer image's fixed-offset copies are checked in primary-first order on the same open file, including when the primary or its mirrors lie beyond the scan prefix.

XFS detection supports checksummed v5 images. It checks allocation-group geometry, the CRCs of visible group headers, and the active allocation-group freelist when visible (including pre-Linux-4.5 wrapped 118-slot AGFL rings on 512 B sectors). Checksummed group sequence numbers locate secondary copies; when a damaged outer primary still describes its geometry, a bounded set of secondary copies is probed beyond the scan prefix.

### On-Demand Headless Ghidra (`ghidra_client.py` + `ghidra_worker.py`)
Spawns lazily on the first `re_*` call with a cgroup-aware adaptive JVM heap (`2560m` floor on `< 7.5 GiB` hosts/containers; `4096m..8192m` = 50% of RAM on `>= 7.5 GiB` hosts, overrideable via `BENCH_GHIDRA_MAX_HEAP` / `--ghidra-max-heap`) in its own process group (`start_new_session=True`), keeps at most 2 concurrent open programs in heap (`DEFAULT_MAX_OPEN_PROGRAMS=2`, overrideable via `BENCH_GHIDRA_MAX_PROGRAMS`), and **auto-exits after 10 minutes idle**. Projects are keyed by full source and analysis-option (`language_id`, `base_address`) SHA-256 digests in `analysis_cache/ghidra/<source_sha256>/<options_sha256>/`. Imports analyze only private snapshots; the first import in a workspace and forced imports hash the bytes as they are copied, while existing cached opens hash without copying. Stale `proj.lock` files left behind by a killed worker are cleared safely once the exclusive project directory `flock` is held.

The worker reports fatal JVM errors, including `OutOfMemoryError` and `StackOverflowError` (direct or wrapped inside Python or Java `Throwable.getCause()`/`getSuppressed()` chains), and the client retires that process group before the next request. The next request starts a clean JVM. Error messages that merely mention one of those names do not trigger retirement.

Failed imports and evictions cancel queued `AutoAnalysisManager` tasks, release `GhidraProject` consumers, and trigger Python and Java garbage collection to reclaim JPype JNI `GlobalRef`s.

The worker writes recovery metadata before selecting a newly imported project. A failed metadata write leaves the previous project selected; a lost reply after selection does not prevent later queries by program ID.

If an in-flight Ghidra request times out or is cancelled, the service stops that worker before accepting another Ghidra request. The next worker can reopen cached projects.

Server shutdown waits for the active Ghidra request and retires its worker even if shutdown is cancelled. Requests still waiting to send, including imports that are still staging, cannot restart the worker during teardown.

Auto-analysis is bounded inside Ghidra by `TimeoutTaskMonitor` (`analysis_timeout_sec`, default `120s`, range `5..600`) so large monolithic binaries finish cleanly before an external 3-minute MCP RPC deadline and persist partial functions/strings/xrefs to the cached project. Monolithic binaries `>= 8 MiB` automatically disable whole-program `Call Convention ID` and cap `Decompiler Switch Analysis` timeout to `10s` per switch (`re_decompile_function` still performs full on-demand decompilation), and `analyze=False` performs an instant import + rebase without running `analyzeAll`.

Worker requests and responses are limited to 1 MiB and 16 MiB of UTF-8 JSON, respectively. Oversized requests are rejected before sending; oversized results return an error without stopping the worker.

Address-taking tools accept hex offsets, explicit `space:offset` addresses, and exact-case symbol names. `namespace::symbol` always means a symbol, even if an overlay has the same name; use the returned `qualified_name` or `space:offset` to disambiguate. Use the address for thunks that borrow their target's name.

If a project edit fails, the next request reopens the last saved project rather than reading partial changes from the failed transaction. A rolled-back edit is never reported as saved.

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
| `run_analysis_python` | Run Python with `capstone` and `pycryptodome` in `bwrap`. Mounts up to 64 private read-only snapshots (128 MiB cumulative cap) from one workspace under `/in`. `INPUTS` maps each workspace-relative path and unique basename to a `pathlib.Path`; `OUT_DIR` is `pathlib.Path('/work/out')` (128 MiB tmpfs / `RLIMIT_FSIZE` / output cap). On success, requested outputs are validated and published under `analysis_cache/scripts/<tag>/` in the original workspace. Cancellation stops the sandbox and discards uncommitted outputs; once atomic publication starts, it is not rolled back. |

### Design Rationale (Real-World Bench Sessions)
- **Non-dotted `analysis_cache/` (`workspace.py`, `ghidra_worker.py`):** Ghidra 12+ throws `java.lang.IllegalArgumentException: Path element starting with '.' is not permitted` when opening or creating a project under any dot-prefixed directory such as `.analysis_cache/`.
- **Atomic artifact publication (`workspace.py`):** Extracted files, sandbox outputs, and reconstructed dumps are staged in the cache and published without replacing an existing name, even an empty directory. Publishing requires a Linux libc (`glibc >= 2.28` / `musl >= 1.2.6`) and filesystem supporting `renameat2(RENAME_NOREPLACE)`. Directory cleanup uses `dir_fd` walks compatible with Python 3.11+.
- **128 MiB sandbox `/work` tmpfs, `RLIMIT_FSIZE`, and output cap (`sandbox.py`):** Raised from 64/32/16 MiB after unpacking a 40 MiB bzip2-compressed Cisco IOS firmware image hit `OSError: [Errno 27] File too large` inside `bwrap`.
- **`binwalk` v2 + v3 compatible invocation (`triage.py`):** Signature scanning is the default in both Python `binwalk` v2 and Rust `binwalk` v3; omitting `--signature` avoids `error: unexpected argument '--signature' found` on `binwalk` v3 while preserving identical behavior on v2.
- **External Python bind mounts (`sandbox.py`):** `uv`-managed venvs symlink `.venv/bin/python` through `~/.local/share/uv/python/cpython-3.x-... -> cpython-3.x.y-...`. Binding only the resolved interpreter/venv prefixes plus recreating the specific intermediate symlinks avoids `bwrap: execvp ... No such file or directory` without exposing `$HOME`.
- **64-file / 128 MiB sandbox input cap (`sandbox.py`):** Raised from 16 files after live UART reverse-engineering sessions routinely generated 20–100+ capture artifacts that needed correlation in a single pass, while keeping total staged bytes bounded.
- **`list_workspace_files` & `read_workspace_text` (`workspace.py`):** AI agents often run in a separate IDE workspace directory whose local file-read hooks block direct access to `hardware-decomp/workspace/`. These read-only tools expose safe, paginated text inspection without requiring 4 KiB hex slices or spawning `bwrap` Python. Cache exclusion rules apply uniformly to both `prefix=` and tree walks, and depth `10` allows browsing nested extracted firmware files without exposing `analysis_cache/ghidra/` or `.pending-*`.
- **Adaptive 4–8 GiB Ghidra Heap (cgroup-aware), `TimeoutTaskMonitor`, JNI Cleanup & Immediate OOM Recycle (`ghidra_client.py`, `ghidra_worker.py`):** Fixed `-Xmx2560m` triggered `OutOfMemoryError` during PowerPC SLEIGH + Constant Reference analysis on Cisco IOS ELF/raw firmware; dead `ProgramDB`/JNI references and keeping 4 programs resident caused cascading `71s -> 23s -> 2s` OOMs in the same persistent JVM; and unbounded synchronous `analyzeAll()` exceeded 3-minute MCP client call deadlines on 40 MiB raw binaries. Bounding analysis with `TimeoutTaskMonitor` (and calling `monitor.finished()` to stop Java `GTimer`s), capping heap against cgroup v2/v1 container memory limits, persisting `bench.analysis_timed_out` in `PROGRAM_INFO`, flushing `DecompInterface` caches after ProgramDB mutations, explicitly disposing/GC'ing closed programs, and exiting immediately on `OutOfMemoryError` keeps Ghidra fast and recoverable.
- **On-Demand Raw Firmware Ghidra Tools (`re_define_function`, `re_read_memory`, `re_search_bytes`, `re_analyze_range`):** Monolithic raw firmware blobs (e.g., 40 MiB PowerPC images) lack ELF symbol tables, so whole-image auto-analysis is slow and often misses indirect jump/driver tables. Combining `re_open_binary(..., analyze=False)` with targeted byte search, memory reads, range analysis, and manual function creation lets agents decompile specific drivers in seconds.
- **Cross-Hit Work Budgets & Two-Bucket Triage Bounds (`triage.py`):** Every complex signature probe (deflate/gzip/bzip2/LZMA/LZ4/CPIO/UBIFS/Android sparse & vendor boot/UDF/QCOW2/exFAT/VMDK) enforces cross-hit work budgets (using two-bucket small/large budgets where appropriate) so crafted or adversarial 32 MiB files cannot trigger quadratic scans or millions of decompressor instantiations, while legitimate short probes are never starved by long overlapping candidates.
- **Host-Side Live Staging Quota & External `binwalk` Bind Mount (`sandbox.py`):** Because `/work/out` is a host `TemporaryDirectory` bind mount rather than `/work`'s tmpfs, `RLIMIT_FSIZE` only limits individual files. Polling the staging directory with `O_NOFOLLOW` (failing closed on unreadable directories and deduplicating hardlinks by `(st_dev, st_ino)`) stops cumulative output bombs early during execution, and wrapping `binwalk` via `RLIMIT_AS`/`RLIMIT_FSIZE`/`RLIMIT_CPU`/`RLIMIT_NOFILE`/`RLIMIT_NPROC` (plus read-only binding resolved external binaries at `/in/binwalk` without exposing `$HOME`) enforces identical bounds on `unpack_firmware_signatures`.
  Quota checks continue after stdout and stderr close. The runner stops remaining members of the command's process group before reaping the leader (requiring `SIGCHLD` at `SIG_DFL` and `waitid(WNOWAIT)`, failing closed with `sandbox_unavailable` otherwise); final quota verification must also finish within the wall-clock budget.
  The same output directory is used for quota checks and copying. Live checks tolerate entries disappearing while the tool runs, but filesystem errors and an unstable final quota scan prevent publication.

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
