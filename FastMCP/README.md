# waveshare-bench-mcp

A local [Model Context Protocol](https://modelcontextprotocol.io) server (stdio)
for a Waveshare hardware bench:

- Industrial Isolated Multi-Bus Converter (FT232RL, `0403:6001`) — UART/RS232/RS485
- USB to UART/I2C/SPI/JTAG (CH347T/CH347F; mode and host support below)
- USB to CAN Adapter Model A (STM32 + CH340, `1a86:7523`)
- Flipper Zero (`0483:5740`) — inventory only

**Read-only by default.** Only the operator can enable hardware writes, at
process startup and per capability. MCP tools cannot change that policy.

> **Before enabling writes:** programming or erasing a target can brick it, erase
> forensic evidence, or place traffic on a live CAN bus. Use an isolated bench,
> verify the wiring and target identity, and keep a verified backup. Opening a
> serial port can also toggle DTR/RTS and reset an attached MCU even without
> transmitting.

## Install and run

Run from `FastMCP/` with Python 3.11+ and [uv](https://docs.astral.sh/uv/).
External backend supervision requires Linux 5.4 or later and permission to
use `pidfd_open` and `waitid(P_PIDFD)` as well as numeric `waitid`. Keep
`SIGCHLD` at its default disposition and let the server reap its own children.

```bash
uv sync --locked --extra dev
uv run --locked waveshare-bench-mcp --help
uv run --locked waveshare-bench-mcp    # read-only with default settings, 6 tools
```

MCP client config (read-only default):

```json
{
  "mcpServers": {
    "waveshare-bench": {
      "command": "uv",
      "args": ["run", "--locked", "--directory", "/path/to/FastMCP", "waveshare-bench-mcp"],
      "env": {"HWBENCH_WORKSPACE": "/path/to/FastMCP/workspace"}
    }
  }
}
```

To enable writes, the operator adds **both** switches:

```json
"env": {
  "HWBENCH_ALLOW_WRITES": "1",
  "HWBENCH_WRITE_CAPABILITIES": "spi_program,spi_erase"
}
```

`HWBENCH_ALLOW_WRITES=1` alone registers no write tools. `all` must be spelled
out. Invalid booleans fail startup; an unknown capability fails startup
when writes are enabled. No tool can change this policy; changing it requires
restarting the server. Use `--allow-writes --write-capabilities <list>` to opt
in on the command line, or `--no-allow-writes` to override a valid environment
setting that enables writes.

Registration reflects the configured capabilities. A registered tool can still
be refused by the audit ledger or a tool-specific gate. In particular,
`can_tx` registers `send_can_frames`, `uds_request`, and `uds_sweep_dids`, but
calling them also requires the separate CAN transmit opt-in below.

| Capability | Tool |
|---|---|
| `serial_tx` | `write_serial`, `modbus_rtu_poll` |
| `can_tx` | `send_can_frames`, `uds_request`, `uds_sweep_dids` |
| `spi_acquire` | `dump_spi_flash_verified` |
| `spi_program` | `write_spi_flash_verified` |
| `spi_erase` | `erase_spi_flash_chip` |
| `jtag_program` | `jtag_write_image` |
| `jtag_control` | `control_jtag_target`, `jtag_probe_and_dump` with a target profile (including dumps) |

## Resources & Tools

### MCP Resource
- `bench://config` (`application/json`) — live detected adapters (including CH347 USB PIDs, active DIP modes, SPI/JTAG/UART eligibility), redacted `devices.yaml` metadata, `flashrom`/`openocd` toolchain status, workspace paths, immutable write policy / audit latch state, and bench safety notes (SPI voltage reminder, CH347 DIP modes, CAN silent-mode & RS485 echo notes).

### Tools

| Tool | Mode | Notes |
|---|---|---|
| `list_hardware` | read | USB IDs, CH347 mode, toolchain feature detection, write policy |
| `capture_serial` | read | UART-class aliases only; never writes payload; supports `idle_timeout_sec` (0.05..10s) and `stop_on_regex` (ReDoS-validated AST over overlapping trailing 8 KiB window) for early console completion; returns `workspace_rel_path` and `stop_reason` |
| `estimate_uart_baud` | read | Ranks text-like samples; binary or ambiguous traffic can yield no estimate. Not hardware framing telemetry. |
| `listen_can` | read | Requests commissioned silent mode on every call; logs frames to `.jsonl` and computes per-ID `id_summaries` (`frequency_hz`, `avg_period_ms`, `changing_byte_mask`) |
| `probe_spi_flash` | read | `flashrom --flash-name` only, default `1.875M` |
| `dump_spi_flash_verified` | `spi_acquire` | Two full reads + SHA-256 compare; chip write protection may change |
| `jtag_probe_and_dump` | read / `jtag_control` | Without a profile, checks attachment and backend configuration without hardware initialization; `dump_memory` halts, dumps, never resumes |
| `write_serial` | `serial_tx` | One write, bounded drain, optional read-back (`0..60s`, up to 256 KiB raw `serial_tx_*.bin`) with `idle_timeout_sec` and `stop_on_regex` (`read_back_sec > 0` required; overlapping trailing 8 KiB window); returns `workspace_rel_path` and `read_back_stop_reason` |
| `modbus_rtu_poll` | `serial_tx` | Read-only Modbus RTU polling (FC `0x01`–`0x04`, slave `1..247`), reflected CRC-16 (`0xA001`) validation, full-buffer TX echo stripping for `isolated_multibus` |
| `send_can_frames` | `can_tx` | Requires `HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1`; restores silent mode |
| `uds_request` | `can_tx` | Requires `HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1`; 11-bit/29-bit UDS/ISO-TP single-frame & multi-frame (≤ 4095 B; multi-frame refused on functional broadcast `0x7DF`), stale RX flush after arm, bounded `0x78` ResponsePending, ISO 14229 NRC decoding, mandatory silent restore |
| `uds_sweep_dids` | `can_tx` | Requires `HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1`; strictly allowlisted to read-only `0x22 ReadDataByIdentifier`, bounded to ≤ 32 DIDs (`dids` or `start_did..end_did`), paced (`10..1000 ms`), flushes stale RX/NRC frames between DIDs, aborts early on lockout/throttle NRCs (`0x21`/`0x36`/`0x37`), mandatory silent restore, writes `uds_sweep_*.jsonl` transcript |
| `write_spi_flash_verified` | `spi_program` | Mandatory pre-write backup (`path` and `sha256` preserved in failure note on write/verify error), optional `expected_sha256` TOCTOU binding, `flashrom -w` only, read-back SHA |
| `erase_spi_flash_chip` | `spi_erase` | Allowlisted ≤ 16 MiB linear SPI NOR main arrays (`SST25VF016B`, `W25Q16.V`, `W25Q32JV`, `W25Q64JV-.Q`/`.M`, `MX25L6405D`, `MX25L12805D`, `GD25Q16(B)`/`32(B)`/`64(B)`/`128C`); ambiguous probes refused; a fresh full read must match the verified backup |
| `jtag_write_image` | `jtag_program` | `.bin` only; optional `expected_sha256` TOCTOU binding; RAM must fit the configured range. Flash supports the qualified `nRF52832` and `STM32F1x` SWD profiles below. |
| `control_jtag_target` | `jtag_control` | halt/resume/reset run/reset halt |

An early negative UDS reply can reject a multi-frame request before all frames
drain (`host_submission_complete=false`). A response timeout or exhausted `0x78`
limit after all frames drain returns `post_transmit_error`: the remote outcome
is unknown. Investigate before resending.

Start with `list_hardware` and pass `{}`. For a UART row with a tty, use its
alias in `capture_serial`, for example:

```json
{"device_alias_or_port": "isolated_multibus", "baudrate": 115200, "duration_sec": 2}
```

`raw_path` points to the retained bytes and `sha256` hashes those bytes, not the
preview. An inventory row or an available backend is not a readiness check.
See the [tool contracts](SPEC.md#4-exact-mcp-tool-schemas-serverpy) for
required arguments, defaults, bounds and result fields.

SPI chip names are limited to 128 ASCII characters; SPI and JTAG dump basenames
are limited to 241. Invalid erase digests and invalid JTAG write start addresses
are refused before adapter discovery or the start of a write transaction.

Active OpenOCD sessions disable automatic JTAG startup reset recovery and
power/SRST callbacks that issue resets. They block native resets unless the
tool request explicitly asks for one. This does not suppress TAP reset
sequences or remove other hardware side effects from trusted target profiles.
Memory dumps verify the selected target is still the same and OpenOCD reports
it halted before and after reading. The receipt describes the observed state
before backend shutdown, not the target's later state.

## Hardware setup

### udev (non-root access)

```udev
# CH347 needs libusb access for flashrom/OpenOCD
SUBSYSTEM=="usb", ATTR{idVendor}=="1a86", ATTR{idProduct}=="55??", MODE="0660", GROUP="plugdev"
# USB serial: FTDI, CH347 UART, USB-CAN-A (CH340), Flipper
SUBSYSTEM=="tty", ATTRS{idVendor}=="0403", MODE="0660", GROUP="dialout"
SUBSYSTEM=="tty", ATTRS{idVendor}=="1a86", MODE="0660", GROUP="dialout"
SUBSYSTEM=="tty", ATTRS{idVendor}=="0483", MODE="0660", GROUP="dialout"
```

Add your user to `plugdev` and `dialout`. A kernel `ch341` driver may claim the
CH347 UART interface; that is fine for serial capture, but flashrom/OpenOCD must
be able to claim the SPI/JTAG interface over libusb.

USB inventory and CH347 SPI/JTAG selection require **libusb 1.0**. Without it,
serial discovery still works, but the server cannot select a USB CH347 adapter.

### CH347 red DIP switch

Set it **before power-on**; the server cannot change it.

| Adapter mode | USB PID | Bench support |
|---|---|---|
| M0 | `55da` | Two UART ttys, up to 9 Mbps; select the interface explicitly |
| M1 | `55db` | UART up to 7.5 Mbps and SPI |
| M2 | `55dc` | HID, inventory only; no supported tty or flashrom interface |
| M3 | `55dd` | UART up to 7.5 Mbps and JTAG/SWD |
| CH347F | `55de` | Eligible for SPI and JTAG/SWD |
| Other CH347 | `55e7` | Unknown mode; not eligible for SPI or JTAG/SWD |

On the DIP-switched CH347T, SPI and JTAG are mutually exclusive. A wrong mode
returns `WrongAdapterModeError` naming the DIP position and power-cycle step.
See the [CH347 qualification record](docs/ch347-usb-uart-i2c-spi-jtag-qualification.md)
for observed enumeration and host UART submission, not electrical qualification.
Optional `serial_number` and `usb_location` selectors must both match when
configured. For USB inventory rows, only real physical port topology
counts, not a temporary bus address. Tty selection also checks any
configured interface suffix. Quote serial selectors: nonblank serials
match verbatim, including spaces. The separate CH347 UART entry has its
own selectors.
`list_hardware` reports physical capabilities separately from tool routing:
use a `device_class: uart` row with a tty for serial calls, not the CH347 USB alias.

### flashrom / OpenOCD

- Check `flashrom -L` exits successfully and lists `ch347_spi` under
  `Supported programmers`. A reference to a device elsewhere in the report
  does not establish programmer support.
- Select a trusted OpenOCD binary and its matching scripts tree. Set
  `OPENOCD_SCRIPTS` to the absolute root if it is not in a standard location.
  Standard locations are searched only if the variable is unset. An empty
  or invalid override refuses target qualification.
  Keep both unchanged during an operation. Do not combine installations or
  load scripts supplied by an MCP caller. Driver availability in
  `list_hardware` is **not** certification of a target or a programming setup.
- Any JTAG call that loads a target profile requires Linux `bwrap` with
  `--ro-bind-fd` support and permission to create user namespaces. Before
  acquiring the adapter or staging an image, the server checks the selected
  configuration and installs the native reset guard with `init` forbidden
  and no access to host USB devices.
  For Nix installations, qualification requires a successful runtime closure
  query with at most 1,024 package records and 256 KiB of stdout. Only the
  closure's `lib` and `lib64` directories are added as read-only mounts.
  Missing scripts, an unsupported CH347 selector dialect, a missing native
  reset hook, or an unavailable sandbox refuse the call without latching
  writes. There is no unsandboxed fallback. Live target sessions execute the
  qualified file through a pinned descriptor and recheck the selected target
  script and scripts-root identity. Keep transitive scripts and runtime libraries
  operator-controlled. Adapter-only probing does not require qualification.
  Live target operations require ordered dispatch and completion receipts on stdout.
  Incomplete or conflicting evidence leaves the target state unknown and
  latches writes.
- `spispeed` takes only `60M 30M 15M 7.5M 3.75M 1.875M 937.5K 468.75K`.
  flashrom's 15 MHz default is unreliable on clip connections; this server
  defaults reads to `1.875M` and writes to `937.5K`.
- A flashrom ambiguity report is diagnostic only. Reads and writes require a
  clean probe; known CH347 chip-select or transfer errors invalidate any SPI
  phase even if flashrom exits successfully.
- Even `flashrom -r` can [disable chip write protection](https://github.com/flashrom/flashrom/blob/v1.8.0/flashrom.c#L1958-L2014).
  Standalone acquisition therefore needs `spi_acquire`. `spi_program` and
  `spi_erase` authorize their own mandatory reads. A matching dump hash
  verifies main-array bytes, **not** protection state. Never use this acquisition
  path where a change to protection would invalidate evidence.
- JTAG flash programming supports two qualified SWD profiles:
  - **nRF52832 (512 KiB main flash, `0x00000000`, 4 KiB pages, 4-byte aligned):** `target/nrf52.cfg` and `target/nordic/nrf52.cfg`. Checks FICR silicon ID/geometry, `BPROT` page protection, main bank, and disabled RAM work area; refuses UICR.
  - **STM32F1x Medium/High-Density (up to 512 KiB main flash, `0x08000000`, 1 KiB/2 KiB pages, 2-byte aligned):** `target/stm32f1x.cfg` and `target/st/stm32f1x.cfg`. Checks `DBGMCU_IDCODE` (`0x410`/`0x414`), `F_SIZE`, 96-bit unique device ID, `FLASH_OBR` readout protection (RDP), `FLASH_WRPR` page write protection, bank ambiguity, and disabled RAM work area.
  Before staging an image, the server checks the selected binary and profile
  without access to hardware. A package version or a matching filename is not
  sufficient. Each intersected flash page is erased; **bytes elsewhere on those
  pages are not preserved**. Other flash targets are refused. RAM downloads use
  the configured RAM range.
  A RAM download keeps the same target selected for loading and readback,
  and checks that OpenOCD reports it halted at both stages.
  Both modes compare debugger readback in the same OpenOCD session before
  optional reset, without executing a checksum routine in target RAM. The
  server independently verifies the readback length and SHA-256 before
  reporting success. The CPU remains halted unless `reset_after` is set.
  A reported power transition or unrequested SRST invalidates the result,
  even during backend shutdown. SRST is allowed only while the explicitly
  requested reset command runs; a power transition still invalidates it.
  With the target RAM work area disabled, flash programming can hold the adapter
  for up to 900 s. RAM downloads and target control have a 180 s deadline.
  Keep the board connected throughout: an adapter selector is not proof of the
  board's identity, particularly for generic RAM downloads.

### CAN adapter

The USB-CAN-A shares the CH340 VID:PID `1a86:7523` with ordinary UART bridges.
Generic UART tools reject that ID even in a custom map without a CAN alias.
To commission a CAN alias, copy the bundled `waveshare_bench_mcp/devices.yaml`
to an operator-owned path, set `HWBENCH_DEVICES` to that copy, and set one
**stable** physical selector for `waveshare_can_a`:

```yaml
serial_number: "0001"        # or
usb_location: "1-2.3"
```

Quote text selectors in YAML. Unquoted `0001`, `off`, and `false` are not
USB serial strings. Unknown keys (including misspelled selectors), duplicate
mapping keys or aliases, unknown classes and invalid USB IDs stop startup.
The devices map must be a regular UTF-8 file of at most 256 KiB.

A bare tty path is not accepted as identity because `/dev/ttyUSB*` can be
reassigned after replug. If a serial number matches several devices, add
`usb_location` to identify the commissioned unit. A tty path or indexed alias
does not resolve an ambiguous configured selector.
Use one commissioning per tty; aliases that overlap on the same tty are refused.

Without a selector the server lists the adapter as `unconfigured` and refuses
`listen_can`/`send_can_frames`/`uds_request`/`uds_sweep_dids` with `adapter_identity`; it never sends the
20-byte setup command to an unidentified tty.

Before enabling a CAN alias, independently establish the silent-mode code on
an isolated bench for that adapter and firmware. Set `silent_mode_code` to the
verified integer (`1` or `2`) alongside the physical selector. There is no
default: the [protocol table](https://www.waveshare.com/wiki/Secondary_Development_Serial_Conversion_Definition_of_CAN_Protocol#CAN_Configuration_Commands)
and the [vendor C demo](https://files.waveshare.com/wiki/USB-CAN-A/Demo/USB-CAN-A.zip)
disagree. Do not guess, copy another adapter's value, or commission on a live bus.

The host serial link defaults to **2,000,000 8N1**; mode, CAN bitrate and framing
persist across power cycles. Hold the reset button during power-up to restore
2 Mbaud defaults. Silent mode receives normally and drives only recessive bits.

The official protocol has **no acknowledgement**. `listen_can` reports silent
mode as unconfirmed; `send_can_frames`, `uds_request`, and `uds_sweep_dids` refuse unless the operator also sets:

```bash
HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1
```

`adapter_restored_silent` means the silent command was queued and the transmit
queue drained — not that the firmware confirmed the mode. If restore fails, the
call fails and writes are latched until investigated.
TX requests that firmware disable automatic retransmission; this is not a
bus-level delivery guarantee. Optional DBC input must be a regular `.dbc`
file inside the workspace (1 MiB maximum). The server refuses a DBC if it
changes during the read or defines an ID more than once in the same format.
Standard and extended IDs are distinct. Frames matched only by a CAN FD
definition or with a mismatched payload length are logged but not decoded.
`listen_can` reports `trailing_candidate_bytes` separately from the frame and
preview limits. This counts received bytes still waiting for a complete
adapter packet; it does not prove any frames were lost on the bus.

### Isolated multibus converter

It is an in-line Group A ↔ Group B bridge, not a tap. Insert it into the path;
only one pair is active at a time. RS485 direction control is automatic: readback
may contain local echo as well as remote bytes. The FTDI supports standard
rates from 300 to 921600 baud; CH347 UART starts at 1200. Give each UART
a stable selector on a multi-adapter bench; an ambiguous base alias is refused.
UART selectors combine serial number, USB location and any configured port.
The Linux tty is checked before configuration or traffic; the kernel open itself
can still toggle modem lines. This binding identifies a USB attachment, not
the authenticity of the downstream device.

Self-test without any target: jumper **TxD↔RxD** on the Group B TTL terminal
(the 3-pin `TxD RxD GND` block next to the `3V3/5V` selector), then call
`write_serial` with `read_back_sec`. This round-trips USB → FT232RL →
isolation → B-side driver → jumper → receiver → USB. The RS485 `A+/B−` pair
cannot be looped back with wire: it is one differential pair with one
transceiver, so it needs a second node for a positive test. Both DB9 ports are
male and need an external mating connector.

The write budget uses the encoded payload length, baud, and full UART framing.
The optional `read_back_sec` clock (`0..60s`, up to 256 KiB raw bytes saved to
`serial_tx_*.bin`) starts after the **host transmit queue** reports empty
before the deadline, not after the last bit leaves the wire. Optional
`idle_timeout_sec` (`0.05..10s`, armed only after the first received byte) and
`stop_on_regex` (ReDoS-validated AST matched against an overlapping trailing
8 KiB window so prompt tokens split across 4 KiB read boundaries still match)
stop early as soon as an interactive prompt completes.

> **Why 60s / 256 KiB / raw `.bin` (Design Rationale):** Earlier 5s / 4 KiB
> hex-log limits caused 9600-baud interactive consoles (Cisco IOS, U-Boot) to
> close `/dev/ttyUSB0` mid-output and force `write_serial` → `capture_serial`
> handoffs, dropping bytes during port reopen, injecting NUL glitches, and
> bloating logs 3× as space-separated hex. Keeping a single uninterrupted read
> window with early idle/regex completion eliminates those handoff gaps and
> stores raw `.bin` bytes directly consumable by `analysis-mcp`.

Readback can include bytes already buffered. For loopback sizing, estimate
wire time as encoded bytes times `(1 + data bits + parity bits + stop bits) /
baudrate`, then allow margin. That estimate is not a capture-completeness
guarantee.

The receipt separates `read_back_notice` from the byte preview, and
`read_back_capture_truncated` from `read_back_preview_truncated`. The digest
covers the `read_back_bytes` retained, not the preview or rendered log.
Historical measurements are in [the multibus qualification record](docs/isolated-multibus-converter-qualification.md).

## Safety model

- Write tools are **not registered** when their capability is off; they are
  absent from `tools/list`. Driver functions also check the policy, so a direct
  Python call fails with `WriteNotPermittedError`.
- One server process owns a workspace. Exclusive locks on the workspace directory
  and audit ledger prevent another server from taking ownership even if the
  audit file or directory is replaced. Stdio replays on a worker before serving
  and joins in-flight workers before releasing both locks on shutdown.
  A latched ledger rejects gated requests before discovery or image staging;
  passive diagnostics remain available. An early admission check never
  replaces the durable `started` record under the device lock.
- Before target I/O the server durably records `started` in
  `workspace/.audit/write_audit.jsonl`. The start records intent; terminal
  records report observed backend argv and exit status, or serial write byte
  counts/digests and host-drain events, including CAN mode commands.
  Append and replay enforce limits of 640 digits per integer and 64 nested
  containers. Oversized records or ambiguous JSON are refused before append.
  An unwritten terminal record leaves its outstanding marker intact.
  A failed submission can still record a kernel-confirmed byte prefix. Neither
  that count nor a successful host drain confirms peer delivery.
  A cancelled request cannot release the adapter while I/O is live. Up to first
  dispatch, cancellation stops the request without latching writes. Once
  dispatch commits, the worker records the real outcome and trace. An MCP
  cancellation response may arrive before this cleanup; it is not permission to retry.
  If programming or erase may have begun, a failed command, failed readback,
  or verification mismatch blocks further writes in this workspace.
  A failed acquisition or backup after
  `flashrom -r` launches can also leave protection state unknown and latch.
  Uncertain serial submission and failed CAN restore also latch. If a serial or CAN transmission drained at the host but its
  readback, log, or port close failed, the ledger records host submission as
  `completed`. The tool returns `post_transmit_error`: **do not resend**.
  UDS audit outcomes keep the observed host submission and any final response
  even when silent-mode restore fails. They link to the transcript if it was
  retained and indicate whether its frame limit omitted observed traffic.
  Host submission does not confirm remote delivery.
  If an interruption carries a backend cleanup diagnostic, the failed record
  keeps it in `note` alongside the primary `error` and observed exit status.
  For a latched operation, inspect the target and audit records before a
  one-time restart with `--resolve-indeterminate` or
  `HWBENCH_RESOLVE_INDETERMINATE=1`. Remove the switch afterward, or pass
  `--no-resolve-indeterminate` to override a stale environment setting.
  Reopening the same embedded server's transport does not acknowledge new records.
  Keep the same workspace for recovery.
  Storage failures stop further admissions. `list_hardware` distinguishes configured
  policy (`writes_enabled`, `write_capabilities`) from audit admission
  (`write_audit_latched`, `effective_writes_enabled`, `effective_write_capabilities`).
  Inventory checks for ledger replacement or edits without starting a write.
  Startup refuses if the ledger or its directory is replaced while opening it.
  The effective list excludes `can_tx` without the separate CAN transmit opt-in.
  `resolve_indeterminate_on_startup` shows whether startup clearance is configured.
  Clearance refuses malformed audit IDs and marker names without rewriting
  the ledger or removing the marker. Audit IDs are canonical lowercase UUIDv4.
  A detected marker loss during clearance is latched when the ledger can
  still be written. Refusals show a bounded ID preview; inspect the ledger
  for the full history. Clearance cannot terminate a running backend.
- SPI and JTAG dumps never replace prior dumps or verification metadata.
  SPI programming requires a verified full-size backup. **A short SPI image
  replaces the rest of the chip with `0xFF`**; readback must match the whole
  programmed image, including padding. Only regular files are reopened for
  input data. Images are hashed and staged privately. Backends read the
  staged bytes through inherited read-only descriptors, not by reopening the
  caller's pathname. Staged inputs have mode `0400`.
  Programming refuses a changed frozen input or a digest that does not match
  the staged image. SPI padding checks the copied prefix against that digest.
  SPI and JTAG outputs are hashed at their exact length. Publication and
  receipt checks require server-owned, singly linked regular files with mode
  `0600`; changed artifacts are refused, not repaired. Preserve the evidence
  separately: a receipt does not protect it from later edits.
  An erase is supported only for the 11 qualified ≤ 16 MiB linear SPI NOR main
  arrays (`SST`/`SST25VF016B`, `Winbond`/`W25Q16.V`, `W25Q32JV`, `W25Q64JV-.Q`,
  `W25Q64JV-.M`, `Macronix`/`MX25L6405D`, `MX25L12805D`, `GigaDevice`/`GD25Q16(B)`,
  `GD25Q32(B)`, `GD25Q64(B)`, `GD25Q128C`), with an unambiguous probe and a
  verified backup recorded for that model and size. Both the backup and its
  verification record must be server-owned, singly linked regular files with
  mode `0600` in `dumps/`. Detected in-place changes or malformed verification
  JSON invalidate the backup, even if its filename still matches. Chip capacity
  or matching bytes alone do not establish the erased value; all other parts or
  ECC/OOB/OTP regions are refused.
- The audit directory cannot be a symlink. Capture and transmit logs are
  staged privately in an existing server-owned `0700` workspace, verified
  against their expected SHA-256 bytes before exclusive durable publication,
  and rechecked for owner, private `0600` mode, single link, and pinned
  workspace binding before returning a log path.
  For UART capture, raw bytes are verified and published before preview
  generation; if preview publication fails, the completed raw capture is
  retained.
  Generated artifact names include a UTC timestamp and a UUID suffix.
  An explicit destination name is never changed or overwritten.
  Workspace and dump directories are provisioned at startup, not repaired
  or recreated by capture, staging, or publication.
  A JTAG dump requires an integer length from 1 byte through 16 MiB and is
  published only when its actual length matches.
  Inbound DBCs and images must be regular workspace files, with no symlink
  components. Image staging copies only the opened file's observed byte count
  and rejects trailing bytes or detected metadata drift. Keep the workspace
  private to the server account.
  Use a dedicated account and a workspace whose parent directories other users
  cannot replace. Path containment is not isolation from root or from other
  programs running as the server account.
- flashrom is invoked without a shell, using `LC_ALL=C`, an isolated temporary
  working directory, and `LIBUSB_DEBUG` stripped. `-w` is never combined with
  `-v` (flashrom treats them as two operations), and `-n`/`-N`/`-f` are never
  emitted. OpenOCD configs disable GDB/Telnet/Tcl servers and pin the adapter and
  scripts directory. JTAG accepts raw binary only (not ELF/HEX/S-record).
  Backend names are looked up on the server's `PATH` before changing the
  subprocess working directory. Use trusted absolute `PATH` entries for service
  deployments.
  Backend output and runtime are bounded. Timeouts must be finite and
  nonnegative. Both output EOF and Linux pidfd readiness must be observed before
  the deadline. Normal completion collects the exit status on that same pidfd;
  a missing status is reported as unknown, never as success.
  If recovery also reports an error, the error includes that detail and
  distinguishes a collected exit status from unconfirmed termination.
  After timeout or output overflow, drain both pipes during SIGTERM grace
  so the backend can finish cleanup even when diagnostics exceed the budget.
  Truncated or unreadable diagnostics are noted without replacing the timeout result.
- Adapter locks are shared across workspaces for processes running as the same
  OS user with the same `/tmp` mount. Use a dedicated account for a shared
  bench; separate users or private container mounts are not coordinated.
  Locks use verified regular files. Acquisition refuses if the lock entry or
  its directory changed while taking the lock. Do not clean the lock directory
  while bench processes are active. All CH347 interfaces and units share one
  conservative lock, even with different USB metadata.
  A launched hardware backend retains the adapter lock if the server dies;
  a restart cannot use the adapter until the backend releases it. Inspect the
  process before recovering: the server's timeout does not survive its death.
  Use foreground backends that preserve inherited descriptors, not wrappers
  that detach or close them.
- 60 s captures, 16-frame CAN batches, 4 KB serial payloads, 512 unique CAN IDs.

## Configuration

| Setting | Env | Default |
|---|---|---|
| Workspace | `HWBENCH_WORKSPACE` | `./workspace` |
| Devices map | `HWBENCH_DEVICES` | bundled `waveshare_bench_mcp/devices.yaml`; independent of launch directory |
| Allow writes | `HWBENCH_ALLOW_WRITES` | `false` |
| Write capabilities | `HWBENCH_WRITE_CAPABILITIES` | none |
| Unconfirmed CAN TX | `HWBENCH_ALLOW_UNCONFIRMED_CAN_TX` | `false` |
| JTAG RAM range | `HWBENCH_RAM_START` + `HWBENCH_RAM_END` | unset; RAM downloads refused |
| Resolve indeterminate audit | `HWBENCH_RESOLVE_INDETERMINATE` | `false` |
| OpenOCD scripts | `OPENOCD_SCRIPTS` | distro path |

CLI: `--workspace`, `--devices`, `--allow-writes`, `--no-allow-writes`,
`--write-capabilities`, `--resolve-indeterminate`, `--no-resolve-indeterminate`.
See [`../LAUNCH_OPTIONS.md`](../LAUNCH_OPTIONS.md) for the complete launch and capability matrix across the full workbench.

## Tests

```bash
uv run --locked --extra dev pytest    # hardware-independent regression suite
uv run --locked --extra dev ruff check src tests
```

Tests cover the vendor CAN fixtures (including little-endian fixed-20 IDs),
stream resynchronisation across split reads, Modbus RTU polling, UDS/ISO-TP and
bounded `0x22` DID sweeps, `bench://config` resource output, ReDoS-safe
`stop_on_regex`, audit corruption/latch handling, dual-read SHA verification,
`expected_sha256` TOCTOU binding, expanded SPI NOR erase allowlist checks,
`nRF52832` & `STM32F1x` OpenOCD SWD flash profiles, flashrom argv restrictions,
write gating, audit fsync/indeterminate behavior, adapter-mode mapping,
Tcl-safe config generation, and process-group timeout handling.

## Known limitations

- CH347 I2C is not exposed: no standard Linux `i2c-dev` path; it needs the vendor
  libusb API.
- CAN mode changes are unconfirmed by design; verify framing/bitrate on an
  isolated bus before connecting to a live vehicle bus.
- Hardware-independent tests do not commission a bench. Verify the CAN silent
  mode on an isolated bus with a second node or scope. Check CH347 serial
  uniqueness and that a mismatched selector actually refuses connection. Measure
  full-image `nRF52832` / `STM32F1x` programming against the 900 s deadline, and establish
  flashrom's protection-bit behavior on the specific NOR part before relying
  on an acquisition to preserve evidence.
- WCH devices (`1a86`), including USB-CAN-A and CH347, share one cross-process
  lock and cannot run concurrently. Missing descriptors or mode changes
  cannot let one physical adapter be opened under different locks.
  Stop existing server processes before deploying this lock policy.
- SPI and JTAG require exactly one physically eligible CH347 in the raw USB
  census, regardless of the device map. An unreadable vendor ID, or an unreadable
  product ID on a WCH device, prevents the server from confirming uniqueness.
  The server rechecks under the lock before launching the backend. flashrom
  has no per-device CH347 selector.
  Stateful SPI operations and OpenOCD target operations require a stable serial
  number or reliable USB topology. SPI probing can use an address fallback.
  OpenOCD uses both selectors when it can represent them. A discovered port
  chain over 16 characters can fall back to a usable serial; a configured
  topology is never silently dropped.
  When available, the observed USB bus/device address must stay stable through
  revalidation; topology and transient addresses are not interchangeable.
  Keep USB connections fixed: a census is not atomic with the backend open.
- Flipper Zero is inventory-only. The generic STM32 VCP ID `0483:5740` is
  excluded from UART and CAN tools even when a custom map claims it.
