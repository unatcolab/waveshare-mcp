# Specification: `waveshare-bench-mcp` (Hardware Workbench MCP Server, Read-Only by Default)

This local Python 3.11+ Model Context Protocol (MCP) server uses the official
`mcp` Python SDK (`mcp.server.fastmcp.FastMCP`, stdio transport) for controlled
diagnostic access to:
1. Waveshare Industrial Isolated Multi-Bus Converter (USB / RS232 / RS485 / TTL - FT232RL, some SKUs FT232RNL)
2. Waveshare USB to UART/I2C/SPI/JTAG Converter (WCH CH347T/CH347F, 3.3V/5V, DIP-switched modes)
3. Waveshare USB to CAN Adapter Model A (STM32 serial-framing protocol)
4. Flipper Zero (inventory only; no CLI traffic in any mode)

The server is **read-only unless the human operator enables writes out of band**.
That is the default with no environment configuration. Operations such as
payload transmission, target-profile loading and SPI acquisition require an
explicit capability and are audited. Read-only diagnostics are not necessarily
electrically passive (see §1).

## 0. Target Hardware Facts (these drive the tool design)

The three products in scope differ in ways a generic serial/SPI/JTAG wrapper
would get wrong. The implementation MUST follow this table, not assumptions.

| Product | USB IDs | Host transport | Hard constraints |
|---|---|---|---|
| Industrial Isolated Multi-Bus Converter (FT232RL; some SKUs FT232RNL) | `0403:6001` | FTDI VCP → `/dev/ttyUSB*` | One UART channel. 300–921600 bps. RS485 direction is **hardware auto-controlled** (no RTS toggling). It is an in-line A↔B bridge: only one Group A ↔ Group B pair is active at a time, and two terminals in the same group cannot transmit simultaneously (concurrent receive is fine). |
| USB to UART/I2C/SPI/JTAG (CH347T on the Waveshare board; CH347F on some SKUs) | `1a86:55da` (M0), `55db` (M1), `55dc` (M2), `55dd` (M3), `55de` (CH347F), `55e7` (other) | libusb for SPI/JTAG; USB tty for UART | The red DIP switch is read at power-on. M0 exposes two UART ttys (1200 bps–9 Mbps); M1 exposes UART (1200 bps–7.5 Mbps) and SPI; M2 is HID and inventory-only; M3 exposes UART (1200 bps–7.5 Mbps) and JTAG. Configured bounds can narrow this range, not widen it. |
| USB to CAN Adapter Model A (STM32 + CH340/CH341 USB bridge; fixed-20 IDs are little-endian in both vendor examples; **operator-configured serial_number/usb_location is mandatory** because the VID:PID is shared with plain CH340 UARTs) | `1a86:7523` | `/dev/ttyUSB*`, **2,000,000 8N1** by default (9600–2 Mbps configurable) | Four persisted working modes: normal, loopback, silent, silent-loopback. CAN 5 kbps–1 Mbps from the fixed set 5k/10k/20k/50k/100k/125k/200k/250k/400k/500k/800k/1M. Two serial frame protocols: variable length and fixed 20-byte. Settings survive power cycles until the reset button is held during power-up. |
| Flipper Zero | `0483:5740` | USB CDC ACM | Inventory only. No CLI traffic, RF transmit or SD writes. |

The bundled CH347 UART alias configures a 1200–9 Mbps range, subject to the
tighter per-mode ceiling above. See the [CH347 enumeration record](docs/ch347-usb-uart-i2c-spi-jtag-qualification.md)
and the [multibus USB-to-TTL loopback record](docs/isolated-multibus-converter-qualification.md)
for observations on the tested units, not qualification of other paths.

Consequences the spec depends on:

- The DIP-switched CH347T cannot serve SPI and JTAG at the same time.
  `probe_spi_flash`, `dump_spi_flash_verified`, `write_spi_flash_verified` and
  `erase_spi_flash_chip` require a SPI-capable PID (`0x55db`/`0x55de`); the
  JTAG tools require `0x55dd`/`0x55de`. A mismatch is a structured
  `WrongAdapterModeError` naming the required DIP position and the power-cycle
  step. The server never tries to reconfigure the switch, reset the adapter, or
  "try anyway".
- `flashrom`'s `ch347_spi` accepts only the speed tokens `60M`, `30M`, `15M`,
  `7.5M`, `3.75M`, `1.875M`, `937.5K`, `468.75K`. Numeric kHz values are not
  parseable and silently fall back to 15 MHz, which is too fast for clip-and-
  probe reads. The spec therefore passes tokens, never integers.
- USB-CAN-A silent mode is a **persisted device setting**, so a capture must set
  it explicitly on every call instead of assuming it. Setting the mode is a
  device-configuration command, not bus traffic, and is allowed in read-only
  mode.
- Product 2's I2C interface is **out of scope**: there is no standard Linux
  `i2c-dev` path for it and driving it needs the vendor libusb API. Do not claim
  I2C support anywhere in the README or in docstrings.

## 1. Non-Negotiable Safety & Security Rules

1. **Read-only by default; writes are opt-in and enumerated:**
   - Write enablement is resolved **once at process startup** into one immutable
     `WritePolicy` object that tool registration, every tool body, and the audit
     writer all read. `HWBENCH_ALLOW_WRITES` defaults to false; only
     `1/true/yes/on` enables and `0/false/no/off`/unset disables. Any other value
     is a **startup error** (fail closed), never a silent "off". It is never
     re-read per call or derived from the device map. Changing it
     requires an operator restart. `--allow-writes` is the operator-controlled
     CLI equivalent; no MCP tool input can set it.
   - When writes are disabled, the ten capability-only tools MUST NOT be
     registered with FastMCP at all: they must be absent from
     `await mcp.list_tools()`. They are not stubs, not hidden-by-error tools, and
     not implemented-but-unreachable dead code paths that a caller can stumble
     into.
   - Gated entry points and drivers recheck the startup policy before target
     I/O. `WritePolicy.require(<capability>)` raises `WriteNotPermittedError`:
     if the master gate is off, the error names the operator switches; if the
     gate is on but the capability is missing, it names that capability.
     This check also protects direct driver calls.
   - No tool may enable writes for itself, mutate `os.environ`, write a config
     file, or restart the server. An agent cannot escalate; only a human can.
   - **Enabling writes MUST NOT change any read-only tool's behavior.** With
     writes enabled, `capture_serial` still never calls `ser.write()`,
     `listen_can` still requests silent mode, and profile-free JTAG probing
     neither loads a target profile nor initializes hardware. Standalone SPI
     acquisition is not a read-only tool: flashrom can change protection even while reading.
   - **Adapter-mode preflight is allowed in read-only mode.** Enumerating a USB
     PID, setting the USB-CAN-A to silent mode, and refusing to run against the
     wrong CH347 mode are configuration/diagnostic actions, not payload writes.
     The CAN setup command is not proof of electrical silence. Every CH347 tool
     MUST preflight the PID first and MUST NOT attempt to change the DIP mode.
   - **Serial tools are bound to an alias class, never to "any tty".**
     `capture_serial`/`write_serial` accept only aliases declared `uart` in
     `devices.yaml` (multibus, CH347 UART). Raw tty paths must resolve to such
     an alias. USB IDs `1a86:7523` (USB-CAN-A) and `0483:5740` (Flipper) are
     never usable as generic UART, even under a different map. Reject them
     with `DeviceClassError`, reject ambiguous base aliases, apply all
     configured selectors, and bind the open tty before traffic.
     The Flipper USB ID is also excluded from CAN aliases; a custom map cannot
     authorize setup bytes on that tty.
   - "Read-only" means **no payload bytes are transmitted**; it is not an
     electrical-passivity promise. Opening a serial port can toggle DTR/RTS and
     pulse a target's reset line. Open with `dsrdtr=False`, `rtscts=False`, and
     state the wiring consequence in the README.
   - **Capabilities** (each write tool is bound to exactly one):

     | Capability | Tools |
     |---|---|
     | `serial_tx` | `write_serial`, `modbus_rtu_poll` |
     | `can_tx` | `send_can_frames`, `uds_request`, `uds_sweep_dids` |
     | `spi_acquire` | `dump_spi_flash_verified` |
     | `spi_program` | `write_spi_flash_verified` |
     | `spi_erase` | `erase_spi_flash_chip` |
     | `jtag_program` | `jtag_write_image` |
     | `jtag_control` | `control_jtag_target`; `jtag_probe_and_dump` when loading any target profile or dumping memory |

     `HWBENCH_WRITE_CAPABILITIES` is a comma-separated subset of those names or
     the literal `all`. Enabling writes does **not** imply any capability:
     unset/empty means no write tools are registered, and `all` must be spelled
     out. An unknown or misspelled name is a **startup error** (fail closed,
     nonzero exit, message naming the bad token). When writes are disabled the
     variable is ignored entirely, so a stale value cannot break a read-only run.
2. **Irreversible-operation safeguards** (apply only when writes are enabled):
   - `flashrom` programming runs `flashrom ... -w <staged_image>` and nothing
     else. flashrom already verifies after write
     (`FLASHROM_FLAG_VERIFY_AFTER_WRITE`); `-n`, `-N`, `-f` and any
     verify-disabling flag are forbidden. `-w` and `-v` are **separate
     operations** and flashrom aborts when both are given ("More than one
     operation specified"), so `-v` is never emitted. After a successful write
     the server performs its own full-size `-r` and compares SHA-256 with the
     staged image; `verified` is that comparison AND the exit code.
   - Pin the inbound workspace image without opening it for data. Require a
     regular file, then copy and hash its bytes into a private, unlinked file.
     Set its mode to `0400` and lend a read-only descriptor to the backend.
     Replacing the original pathname cannot change the staged bytes; the
     mode also prevents accidental writable reopens by an unprivileged backend.
     Verify the frozen descriptor's bytes against the copy's digest, then
     bind the digest to its content stamp. Reject a claimed digest mismatch
     or a changed stamp before launching programming.
     For every gated request, check the startup capability first, then reject a
     closed, poisoned, or latched ledger before adapter selection or image staging.
     Select the adapter before copying an image. These checks do not authorize
     hardware I/O: durable admission under the adapter lock remains mandatory.
   - A pre-write backup is **mandatory, not a caller option**.
     `write_spi_flash_verified` always performs the full verified dual-read dump
     to `workspace/dumps/pre_write_<chip>_<tag>.bin`, records its SHA-256,
     and aborts before the first write byte if that verification fails.
     `erase_spi_flash_chip` additionally requires a fresh full pre-erase read
     under the same lock whose SHA-256 and size match the verified backup and the
     detected chip definition; a file merely existing on disk is not
     authorization. Reject mismatches without issuing the erase command.
   - JTAG RAM programming must compare host-side debugger readback without
     running a target checksum routine. JTAG flash must qualify the actual
     target and every affected erase sector in the programming session; a
     printable bank name is not proof. See Tool 12 for the supported profiles.
3. **Write audit log (fail closed, durable):**
   - Records go to a server-owned `HWBENCH_WORKSPACE/.audit/` directory (0700).
     Create the 0600 ledger exclusively or verify and pin the existing regular
     file before opening it for append. Acquire an exclusive non-blocking `flock`
     on the workspace directory before opening the audit ledger and separately
     lock the ledger itself. Refuse startup if the published directory or file
     no longer matches what was opened. Stdio replays on a bounded worker and
     holds both locks until all in-flight handlers finish. An embedded caller
     supplying its own context owns that context's ledger. Startup clearance
     applies to the first verified replay per server, not to transport reopens.
     Never use a caller-chosen path. One JSON object per line: `ts`
     (UTC ISO-8601), `audit_id` (canonical lowercase UUIDv4), `phase`
     (`started`/`completed`/`failed`/`denied`/`latched`/`operator_cleared`), `tool`, `capability`,
     resolved `target` (alias, USB location/serial, chip or target cfg), ordered
     `invocations`, and `input_sha256`. A `started` record contains intent;
     terminal records contain observed process launches or host serial events.
     Each serial write stores the stage, requested byte length, SHA-256,
     kernel-confirmed byte count if known, and exception type if raised.
     A failed submission can still report an accepted prefix. This count
     does not mean the host queue drained or the peer received the bytes.
     A record may occupy at most 1 MiB including its final LF. Integer
     tokens use at most 640 decimal digits, excluding the sign, regardless
     of the interpreter's integer-conversion setting. Objects and arrays
     may nest at most 64 levels, counting the root container. Replay rejects
     oversized records and non-finite JSON numbers. Only free-form `error` and `note`
     fields are clipped (to 4096 characters); an oversized structured record
     fails closed rather than dropping invocation evidence.
     Before appending, require string object keys and reject adjacent
     high/low surrogate code points that would change identity on replay.
     Unicode scalar text and lone surrogate-escaped path bytes are preserved.
     Check unusually long JSON strings in bounded chunks before allocating
     their escaped representation.
     Encode a whole record at once only when its conservative upper bound
     fits the byte budget; otherwise enforce the budget while streaming.
     A failed transaction records notes attached to the original exception
     in `note`, separately from the primary `error`. Attached cleanup
     diagnostics are retained even when an interrupt itself propagates.
   - The `started` record MUST be appended **and `fsync`ed** before any hardware
     I/O; an open/append/sync failure refuses the operation. Later phases are
     appended and synced. Failure to append the terminal record marks the
     operation `indeterminate` (hardware may have changed) and blocks further
     writes until an operator investigates.
     An uncertain append or marker write blocks further admissions in this
     process; operator clearance is not a way to skip a corrupt ledger.
     Refuse new hardware dispatch if the published ledger no longer names the
     locked private file. A detached ledger may retain terminal evidence, but
     cannot clear the outstanding marker or report a successful transaction.
     Check the ledger's size, mtime, and ctime against the last synced append
     to detect in-place changes without rereading the history. Observed drift
     blocks admission and leaves outstanding markers intact.
     First dispatch requires the same durable outstanding marker created for
     that audit ID. The marker basename embeds the same canonical UUIDv4.
     Markers are empty, singly linked, server-owned 0600 regular files.
     Startup refuses malformed IDs and markers, and refuses a changing marker
     directory during replay. Admission rechecks the full outstanding set
     against replay and durable updates by the owner. Unexpected, missing,
     edited, or substituted markers block new writes; never remove a detected
     replacement as if it were the transaction's marker. A new marker during
     clearance requires a separate inspection and acknowledgement.
     If the marker fails validation before the terminal append, preserve
     any observed backend trace on the unchanged ledger as a `latched`
     record, not a terminal. The original `started` stays unresolved.
     If marker loss is detected after a terminal or operator clearance was
     synced, append a separate latch if the ledger is still writable.
     Ordinary replay cannot clear that latch.
   - Distinguish failures before mutation from failures after a destructive
     backend has launched. If the latter exits unsuccessfully or its result
     cannot be verified, durably latch before releasing the adapter lock.
     Treat unsuccessful operations after a stateful flashrom image read as
     indeterminate even if programming/erase never began. A verified image
     does not establish that chip protection was restored.
   - After a serial or CAN transmission is fully submitted and the host queue
     drains, a subsequent readback, log, or close failure returns
     `post_transmit_error` (do not resend). Record `completed` for the host
     submission with the evidence failure noted. This does not confirm remote
     delivery. Uncertain submissions and failed CAN silent-mode restoration
     still latch.
   - On startup, a `started` record with no terminal record, or a durable
     `latched` record, is surfaced as a state-unknown prior operation. It is
     never rewritten; an explicit startup clearance appends an
     `operator_cleared` record for each after operator inspection.
     Replay rejects a `started` record after a latch that has not yet been
     cleared. It still accepts terminal evidence for operations that started
     before that latch.
     Refusal messages count unresolved operations and show a bounded sample
     of IDs. This does not limit which IDs the ledger tracks or clears.
   - Denied attempts (`WriteNotPermittedError`) and adapter-mode/identity
     refusals are logged with the reason.
   - The server never truncates, rotates, or rewrites this file. Results include
     `audit_id` so a caller can correlate.
4. **Subprocess safety:**
   - Invoke external binaries (`flashrom`, `openocd`) through one supervised
     runner: argv sequence, `shell=False`, `start_new_session=True`, monotonic
     timeout, and an 8 MiB combined raw stdout/stderr capture budget. Reject
     non-finite or negative timeouts before launch. Verify pidfds and both
     observing and reaping `waitid` modes by pidfd and PID. Use the original
     pidfd to check child ownership whenever available; PID-only checks are
     for cleanup if child pidfd acquisition fails.
     Anchor executable names found on the server's `PATH` before launch, so
     changing the child working directory or environment cannot change that
     lookup. Preserve path components for filesystem resolution, including
     when a parent traversal follows a symlink.
     Use one immutable command snapshot for launch, audit, and the result.
     The budget starts before process launch. Process creation itself cannot
     be interrupted here; a late launch still counts as a timeout. Poll in
     representable intervals without shortening the overall deadline.
     Both pipe EOFs and pidfd readiness must be observed before the deadline;
     a single status-consuming wait on that fd then confirms normal completion.
     On timeout or output overflow, signal the process group before reaping
     its leader. During TERM grace for either case, drain both pipes while
     waiting on the pidfd and discard bytes beyond the shared quota so a
     blocked diagnostic writer can still finish cleanup. Escalation requires
     a fresh non-reaping ownership check.
     Reap through the original pidfd when available. If the leader's exit
     status cannot be collected, report an unknown result and do not record
     a successful exit, even if both output streams closed on time.
     After timeout cleanup, capture only bytes immediately readable within
     the remaining quota and five-second diagnostic budget. Do not wait for
     EOF from a surviving idle writer.
     If timeout diagnostics exceed the quota or hit a pipe error, retain the
     bounded capture, annotate the loss, and return the confirmed timeout.
     Before timeout, exceeding the quota or failing to read a pipe makes the
     backend outcome unknown.
     If recovery also fails, include that detail in the reported error;
     the original failure remains its cause.
   - Never pass raw user/LLM CLI flags to subprocesses. Validate `target_cfg`
     against an allowlist of existing `.cfg` files inside OpenOCD's
     `scripts/target/` directory (prevent path traversal). `chip_name` must be
     at most 128 ASCII characters, match `[A-Za-z0-9][A-Za-z0-9._:()/+\-]*`,
     and be one of the definitions the probe reported.
     Caller-supplied JTAG profile paths and write image paths are limited
     to 4095 UTF-8 bytes before normalization.
     Addresses must match `^0x[0-9a-fA-F]{1,16}$`. Flashrom speeds are a closed
     `Literal` mapped to its tokens; no speed string is ever interpolated
     unchecked.
   - OpenOCD uses a private working directory and resolves profile scripts
     and dependencies only under the chosen trusted scripts root.
     Search standard directories only when `OPENOCD_SCRIPTS` is unset. An
     explicit value must name an existing absolute scripts directory.
     Generated configuration selects `adapter driver ch347` and the generic
     `adapter usb vid_pid` dialect. Bind both the USB serial number and
     representable port topology when available. Only an unconfigured
     overlength topology may fall back to a usable serial. Before staging an
     image or admitting any target-profile call,
     load the configuration and install the native reset guard with `init`
     forbidden in a hardware-free bubblewrap namespace. Expose the required
     runtime libraries and loader cache read-only; do not mount host `/sys`
     or USB devices. Qualification requires a fresh completion receipt with
     no rejection receipt; failure does not latch the ledger. Recheck reset
     guard installation before live `init`. A live pre-init refusal requires
     a positive exit status without timeout, one exact rejection receipt,
     and no evidence of dispatch, completion, or session invalidation.
     Flush the dispatch checkpoint before target-specific live setup and
     `init`. Live success requires exact, unique dispatch and completion
     receipts from the same run, in that order on stdout. Both are flushed.
     A rejection, invalidation, or receipt from a different phase of the
     protocol fails the live run. Both streams are checked for contradictory
     same-run receipts; split streams cannot prove dispatch order.
     After sourcing the profile, restore adapter binding, disabled
     GDB/Telnet/Tcl ports and bounded speed. Use the qualified configuration
     and verify the request binding.
     Mount OpenOCD's executable by descriptor (`bwrap --ro-bind-fd`)
     for qualification. Before the live session, verify its metadata and
     execute the pinned descriptor so later pathname replacement cannot
     redirect the launch.
     Verify the selected target script's file generation and scripts-root
     identity across qualification and at the live launch and result boundaries.
     A change before live launch refuses the operation; drift during execution
     leaves the target state indeterminate. This does not freeze installed files
     or attest transitive includes and runtime libraries.
     For Nix OpenOCD, require a successful `nix-store --query --requisites`
     response containing the selected package, at most 1,024 records, and at
     most 256 KiB of stdout. Expose only the closure's `lib` and `lib64`
     directories read-only; never truncate a closure to fit the limit.
   - OpenOCD receives only server-generated `/proc/self/fd/<n>` paths for
     staged images, readback and dumps. Validate addresses, filenames and
     adapter selectors before generating Tcl. A caller path is never a Tcl
     command or a child-process option.
   - Serialize physical adapter access across workspaces for bench processes
     sharing an effective UID and `/tmp` namespace. All WCH (`1a86`) endpoints
     share the CH347 lock, including USB-CAN-A: an unreadable USB product
     descriptor or a mode change cannot split the lock namespace.
     Lock acquisition needs search permission on its parent directory, not
     permission to list it. Validate existing lock files before opening them
     for I/O. After taking `flock`, verify that the current directory and lock
     entry still identify the objects used for acquisition. Set new private
     lock files and directories to 0600 and 0700 on checked descriptors, even
     under a more restrictive process umask. Never clean persistent lock
     files while the server or a hardware backend might hold them.
     Re-enumerate under the lock. Require exactly one eligible CH347. Stateful
     SPI and OpenOCD target operations also require a USB serial number or
     reliable USB topology; a bus/address fallback alone does not qualify.
     SPI and JTAG censuses include all raw backend-supported USB IDs absent
     from the device map. A raw device with unknown vendor, or a WCH device
     with unknown product ID, can hide a second backend, so neither SPI nor
     JTAG may use that census. Healthy inventory rows remain visible.
     Within each census, aliases share a device's observed descriptors.
     Only nonblank text serials count as attachment evidence. They match
     configured selectors verbatim on USB and tty paths.
     Direct SPI driver admission also requires the complete raw census and an
     exact match to its only eligible physical backend. The server revalidates
     under the lock before each backend launch. UART and CAN selection and
     locked revalidation use the kernel tty census without a libusb scan;
     `list_hardware` combines both censuses.
     Treat USB topology and bus/address fallback as separate namespaces; reject
     a change in observed USB bus/device address when it was available at selection.
     A hardware child inherits the held adapter lock across exec;
     server death must not grant a second process access while the child is active.
     Concurrent use returns `AdapterBusyError`; permission failures and
     kernel-driver claims are reported as `AdapterPermissionError` and
     `AdapterDriverBoundError` rather than "device not found".
   - Blocking adapter work runs on a dedicated bounded bench pool. Inventory
     and its toolchain probes use a separate bounded pool; audit admission,
     lifespan work, and durable denials use another. Reserve a worker slot
     before submitting so queued requests do not compete with the event loop's
     default executor or consume capacity from another work class.
     Cancellation discards work still waiting for a pool slot, except for
     denial records that must be written durably.
     A waiter on an already closed event loop cannot consume a released slot.
     The worker owns capacity and the physical lock through cleanup and any
     terminal audit record, including when asyncio cancels all tasks during
     shutdown. The worker takes the final identity census only after the
     request task grants admission. A request can still cancel during that
     census or ledger check before first hardware dispatch commits. If a
     `started` record exists, that cancellation records a determinate failure.
     Once dispatch commits, let the bounded operation finish and record its actual trace
     and outcome. The MCP cancellation response may arrive earlier.
     Cancellation alone does not latch writes or authorize retry.
     A write rechecks the workspace audit gate after its final identity census
     and commits first hardware dispatch under the same lock as audit latches.
     A latch that wins this ordering prevents dispatch; a committed operation
     still finishes verification and cleanup. Release the audit lock before
     any backend I/O.
   - Serial transfers poll the pinned nonblocking tty descriptor, including
     descriptors above `select()`'s limit. Advance only past bytes accepted
     by the kernel; never resend an accepted prefix. Host drain is separate.
     Tty identity discovery walks pinned sysfs parents with a bounded
     number of live descriptors, independent of ancestry depth.
   - Timeouts: probe/dump/capture as in §4; `flashrom -w`/`-E` 600 s.
     OpenOCD RAM download and target control are limited to 180 s. Qualified
     flash programming has a 900 s deadline because it writes through the
     debugger without running a flash loader in target RAM. An expired deadline
     is an indeterminate operation, not permission to retry.
5. **Filesystem containment:**
   - All logs, dumps, backups and written images MUST live strictly inside a
     configured `HWBENCH_WORKSPACE` directory (default: `./workspace`). Reject any
     path containing `..` or resolving outside `HWBENCH_WORKSPACE`.
   - The workspace leaf and its contents must not be symlinks. Resolve trusted
     installation paths above the workspace at startup; support search-only
     ancestors. Refuse a workspace location other UIDs can replace.
   - Do not follow an audit-directory symlink. Anchor ledger, replay, and
     outstanding-marker operations to a verified directory. Create ancillary
     capture/transmit files exclusively and never truncate an existing entry.
     Generated artifact names include a UTC timestamp and a UUID suffix;
     a repeated wall-clock value does not reuse a name. Explicit filenames
     remain exclusive and are never silently changed.
     Runtime artifact and DBC access rechecks the existing workspace by
     descriptor, including ownership, mode 0700, and safe ancestors. SPI/JTAG
     dump access also requires an existing private `dumps/` directory. Missing
     directories and permission drift are not repaired by an operation.
     Stage ancillary capture and transmit logs privately, verify their staged
     bytes against the expected SHA-256 digest, publish by exclusive durable
     link, and recheck the published entry, byte size, owner, mode 0600, and
     single link in the pinned workspace before returning a log path.
     Detected log drift after a drained transmission does not authorize a
     resend. An uncertain submission or failed CAN silent restore still
     takes precedence. Verification catches drift before publication, not edits
     made after verification returns.
   - Open inbound images and DBCs through no-follow directory descriptors.
     Check the opened inode is regular and read the same descriptor; do not
     validate a pathname and reopen it. Never follow an input symlink.
     Copy and hash exactly the observed source size, then check EOF with at
     most one additional byte. Reject any detected change in source metadata.
     Program only the read-only staged bytes whose SHA-256 was recorded.
6. **Bounded outputs (context-window protection):**
   - Reject non-finite intervals before device access. MCP clamps finite
     values to the documented tool ranges; direct drivers reject negative or
     over-limit intervals. A direct UART drain override is capped at 10 s.
   - Every capture tool must enforce hard upper limits:
     - `duration_sec` is capped at 60 s for both UART and CAN.
     - Return at most 4,096 UART preview characters or 200 CAN preview frames;
       direct CAN captures enforce the same preview limit as MCP. Store the
       raw capture in the workspace and return its path and SHA-256 hash.
     - `unique_arbitration_ids` is capped at 512 entries with `ids_truncated: bool`.
     - Baud estimation is capped at 8 candidates and 30 s total wall time.
   - Write tools bound their inputs: serial payload ≤ 4096 bytes, CAN batch
     ≤ 16 frames, image ≤ 16 MiB.
7. **Hardware integrity:**
   - SPI flash dumps MUST perform two consecutive full reads and compare SHA-256 hashes. If the hashes do not match, fail with an explicit wiring/clock-speed error and delete the mismatched temp files.
   - Hash only the expected byte count from each pinned SPI or JTAG output
     and require EOF. Check file identity and metadata across hashing and bind
     publication to that snapshot. These checks detect ordinary file drift,
     not adversarial edits by another process running as the server UID.
   - After an SPI program or erase, perform one fresh full `-r` read and compare
     against the expected content SHA-256 (the image, or `0xFF`-filled of the
     detected size after erase). Report `verified` from that comparison, not only
     from flashrom's exit code. The all-`0xFF` blank check applies only to plain
     SPI NOR parts whose erase state is `0xFF`; for ECC/OOB/OTP regions or any
     part whose erased state differs, the tool refuses and reports
     `UnsupportedEraseStateError` instead of asserting blankness.
8. **Out of scope even with writes enabled:**
   - Flipper Zero is inventory-only. No CLI commands, RF transmit or SD-card
     writes, regardless of write mode.
   - No arbitrary Tcl execution in OpenOCD; no raw CAN FD; no background OBD/UDS
     tester-present daemons (only bounded single-exchange ISO-TP/UDS requests
     via `uds_request` and bounded read-only `0x22` DID sweeps via
     `uds_sweep_dids`, both gated behind `can_tx` + `HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1`).
   - No generic erase, unprotect or fuse/option-byte commands. SPI image
     acquisition can affect protection and requires explicit authorization.
     Qualified JTAG flash programming may erase the admitted main-flash pages.

---

## 2. Dependencies (`pyproject.toml`)

- Python `>=3.11`
- `mcp>=1.2.0,<2` (`FastMCP`; `uv.lock` pins the version used by locked runs)
- `pydantic>=2.7`
- `pyserial>=3.5`
- `pyusb>=1.2.1`
- `cantools>=40.2.2`
- `pyyaml>=6.0`
- `anyio>=4.0`
- Dev: `pytest`, `pytest-asyncio`, `ruff`

---

## 3. Project Layout

```text
FastMCP/
├── pyproject.toml
├── src/waveshare_bench_mcp/
│   ├── __main__.py               # python -m waveshare_bench_mcp entrypoint
│   ├── devices.yaml              # Bundled device map; --devices selects an operator copy
│   ├── server.py                 # FastMCP entrypoint & conditional tool registration
│   ├── settings.py               # Startup env parsing: workspace, write gating, capabilities
│   ├── errors.py                 # Stable error codes surfaced to the agent
│   ├── audit.py                  # Append-only write audit log (fail-closed, fsync)
│   ├── runner.py                 # Supervised subprocess and process-group timeout
│   ├── models.py                 # Pydantic response schemas
│   ├── safety.py                 # Workspace guards, pinned artifacts, adapter locks
│   ├── drivers/
│   │   ├── discovery.py          # USB & serial port detection
│   │   ├── serial_capture.py     # Passive UART/RS232/RS485 capture & baud estimator
│   │   ├── serial_endpoint.py    # Kernel tty identity and attachment generation
│   │   ├── serial_writer.py      # UART/RS485 transmit (capability: serial_tx)
│   │   ├── modbus_rtu.py         # Bounded read-only Modbus RTU poller (capability: serial_tx)
│   │   ├── waveshare_can_a.py    # Waveshare USB-CAN-A framing and config command
│   │   ├── can_adapter.py        # CAN capture/transmit sessions and mode handling
│   │   ├── flashrom_reader.py    # CH347 SPI probe & verified dual-read dump
│   │   ├── flashrom_writer.py    # flashrom -w programming & -E erase (opt-in)
│   │   ├── openocd_reader.py     # Configuration-only probe and gated target dumps
│   │   └── openocd_writer.py     # OpenOCD program/load_image/halt/reset sequences (opt-in)
└── tests/
    # Stdio protocol and write gates; discovery, tty binding and adapter locks;
    # UART/CAN framing and capture; flashrom/OpenOCD verification and artifacts;
    # backend traces, cancellation, and durable audit recovery.
```

---

## 4. Exact MCP Tool Schemas (`server.py`)

The server loads `Settings` at startup, initializes
`FastMCP("waveshare-bench-mcp")`, and registers the six default tools, the
`bench://config` resource, and up to ten additional write tools according to
the configured startup capabilities.
Registration is not admission: the ledger and tool-specific checks can still
refuse a registered tool. In particular, `can_tx` controls registration, not
the additional unconfirmed CAN transmit opt-in. All tools return Pydantic types.

### Tool 1: `list_hardware`
- **Parameters:** None
- **Behavior:** Scans USB devices and Linux `/sys/class/tty` and matches
  against the configured or bundled `devices.yaml` using the §0 ID sets.
  Observe USB ancestry from the kernel tty class entry, then check that its
  generation and device number agree with `/sys/dev/char` and the `/dev` node.
  A vanished or positively non-USB tty is skipped without discarding other
  rows. A still-live, unresolved tty makes the census incomplete. Discovery
  does not open a serial session.
  For each CH347, derive mode and usable interfaces from the enumerated PID;
  list both M0 UARTs when present. A product or interface label is read only
  when a CH347 transport mapping can use it to identify a tty whose PID does
  not establish eligibility. An unavailable label is not a negative match
  unless the attributes are absent or blank; a read failure makes the tty
  census incomplete. Labels never enable SPI or JTAG. Known M2 HID is
  inventory-only. An unavailable USB PID is reported as `unknown`, not `0x0000`.
  Raw USB inventory rows must match every configured serial and topology
  selector. Topology matches require a genuine physical port chain; an
  interface suffix is checked separately on tty rows. `serial_port` is not
  valid for CH347 USB aliases.
  The map's `serial_number`, `usb_location`, and `serial_port` selectors are strings or null; quote
  numeric-looking identities such as `"0001"`. Reject unknown device-map keys
  or classes, duplicate keys or aliases, and USB IDs outside `0..0xffff`.
  Configured aliases cannot contain `/` or `#`, which are reserved for
  device paths and generated indexed aliases such as `ch347_uart#0`.
  Load the map from a pinned regular UTF-8 file of at most 256 KiB.
  Startup does not follow a symlink at the map's final path component.
  A configured `serial_port` must be an absolute path without NUL bytes and
  may be a symlink. Resolve it within each fresh census, including the census
  under the device lock; do not reuse a resolution from an earlier census.
  Attach a matched Flipper CDC port to its USB inventory record; this does
  not grant UART access.
  Feature detection does not open a programmer or target: `flashrom -L`
  must exit successfully and list the exact `ch347_spi` programmer in a
  well-formed programmer section. Validation does not copy or split the
  listing. OpenOCD must select its compiled-in `ch347` driver and configure
  generic USB VID/PID selection without initialization or sourcing scripts.
  Neither check qualifies an installed script tree or target profile, or
  signals readiness of attached hardware.
  Release each capture before starting the next probe; retain only bounded
  version strings and support results.
- **Returns (`HardwareInventory`):**
  - `devices`: list of `{alias, description, vid, pid, device_class, serial_port, bus_type, status, mode: str | None, uart_available: bool, spi_available: bool, jtag_available: bool, min_baudrate: int | None, max_baudrate: int | None, usb_location: str | None}`.
    A UART-class row needs a non-null `serial_port` to report `uart_available`.
    CH347 USB rows report their mode's hardware interfaces, but are not UART
    selectors. Use the corresponding UART-class tty for serial calls.
  - `tools_available`: `{flashrom: bool, openocd: bool}`; verified CH347 binary support.
  - `tools_detail`: `{flashrom_version: str | None, flashrom_ch347_spi: bool, flashrom_installed: bool, openocd_version: str | None, openocd_ch347: bool, openocd_installed: bool}`.
    `*_installed` means an executable was found on `PATH`, even if it cannot
    run or its feature check fails. A failed probe only affects that binary.
    Version strings retain at most 256 characters from the first nonblank line
    of stdout, falling back to stderr.
  - `workspace_dir`: str
  - `writes_enabled: bool`
  - `write_capabilities: list[str]` (`[]` when disabled)
  - `write_audit_log: str` (path, whether or not it exists yet)
  - `write_audit_latched`, `effective_writes_enabled`, `effective_write_capabilities`
    distinguish current admission from the configured startup policy. `can_tx`
    is effective only with the separate unconfirmed CAN transmit opt-in.
    Inventory checks for ledger drift without initiating a write.
  - `allow_unconfirmed_can_tx: bool`: operator opt-in, independent of whether
    `can_tx` is configured or the ledger will admit writes.
  - `resolve_indeterminate_on_startup`: startup operator-clearance switch;
    remove it from configuration after the intended one-time recovery.

### Tool 2: `capture_serial`
- **Parameters:**
  - `device_alias_or_port: str` (e.g. `"isolated_multibus"` or `"/dev/ttyUSB0"`)
  - `baudrate: int = 115200` (a standard baud within both the physical adapter range and any configured bounds; values outside the range are rejected)
  - `duration_sec: float = 5.0` (clamped `0.5..60.0`)
  - `bytesize: Literal[7, 8] = 8`
  - `parity: Literal["N", "E", "O"] = "N"`
  - `stopbits: Literal[1, 2] = 1`
  - `encoding_preview: Literal["utf8", "hex"] = "utf8"`
  - `idle_timeout_sec: float | None = None` (`0.05..10.0`; armed only after the first received byte)
  - `stop_on_regex: str | None = None` (≤ 256 ASCII chars; AST validated against ReDoS; matched against an overlapping trailing window of up to 8 KiB)
- **Behavior:** Resolve a UART endpoint; CAN and Flipper ports are refused.
  An incomplete tty census cannot establish alias uniqueness, including for
  indexed aliases. An exact observed UART path still requires a pinned endpoint.
  Capture without transmitting, for up to `duration_sec`, `idle_timeout_sec` (after
  first byte), `stop_on_regex` match, or 32 MiB, saving retained bytes to
  `workspace/serial_<tag>.bin` and a separate preview log.
  After the first byte, whichever time limit expires first determines the
  stop reason. The overall duration wins a tie. Reaching the capture byte
  cap takes precedence over a regex match in that read.
  Retain read chunks without joining the full capture, and use a bounded byte
  prefix for the preview. Stage and verify each file before publishing its
  final name without overwriting. A failed preview leaves the completed raw
  capture available. Recheck both artifacts in the pinned workspace before
  returning their paths.
  Render at most 4096 preview characters. Opening may toggle DTR/RTS.
- **Returns (`SerialCaptureResult`):**
  - `port`, `baudrate`, `bytes_captured`, `raw_path`, `workspace_rel_path`, `preview_log_path`,
    `sha256` (retained UART bytes), `preview`, `capture_truncated` (stopped at
    the byte cap), `preview_truncated`, `stop_reason` (`"timeout" | "idle_timeout" | "regex_match" | "byte_limit"`).

### Tool 3: `estimate_uart_baud`
- **Parameters:**
  - `device_alias_or_port: str`
  - `sample_sec_per_rate: float = 1.0` (clamped `0.5..3.0`)
  - `candidate_bauds: list[int] | None = None` (at most eight entries; unsupported rates are reported, not tested)
- **Behavior:** Validate the UART selector even when nothing can be sampled.
  Apply the same baud limits as UART capture. Return without locking or
  opening the port when no candidate is supported. Omitted or null
  `candidate_bauds` uses `[9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600]`;
  `[]` requests no samples. Sample each supported rate at most once. Listen
  passively and rank samples by text-likeness, stopping early on a confident
  candidate and using a 30 s total deadline. ASCII scoring and the UTF-8 path
  use the same confidence thresholds; baud is not inferred from framing telemetry.
- **Returns (`BaudEstimateResult`):**
  - `best_baud: int | None`, `candidates: list[{baud, bytes_seen, printable_ratio, sample_preview}]`, `rejected_bauds: list[int]`

### Tool 4: `listen_can`
- **Parameters:**
  - `device_alias_or_port: str = "waveshare_can_a"`
  - `can_bitrate: Literal[5000, 10000, 20000, 50000, 100000, 125000, 200000, 250000, 400000, 500000, 800000, 1000000] = 500000`
  - `frame_mode: Literal["variable", "fixed20"] = "variable"`
  - `duration_sec: float = 5.0` (clamped `1.0..60.0`)
  - `dbc_path: str | None = None` (must resolve inside `HWBENCH_WORKSPACE` if provided)
  - `max_preview_frames: int = 100` (JSON integer; clamped `1..200`)
- **Behavior:**
  - Requires a configured CAN physical selector. Refuse a named CAN alias
    without one with `AdapterIdentityError`, and a named alias for another
    device class with `DeviceClassError`, without scanning hardware.
    A physical selector matching multiple ttys is refused even if the request
    specifies an indexed alias or exact tty path. Add stable USB topology to
    distinguish otherwise identical commissioned serial numbers.
    Multiple CAN aliases commissioning the same tty are also refused, whether
    selected by alias or raw path.
    An incomplete tty census cannot establish uniqueness and is refused
    even if a matching CAN adapter appears in inventory. The locked census
    must also be complete before serial setup.
  - Open the host serial link at the configured `host_baudrate` (default
    2000000, 8N1, valid range 9600–2000000). Request commissioned silent mode
    on every call; do not assume persisted state or restore a previous normal mode.
  - Applies the full configuration transaction (mode, bitrate, framing, filters,
    retry policy). Use the operator-commissioned `silent_mode_code` for that
    physical adapter; no default. Commission on an isolated bench before
    capture or TX. The protocol has **no acknowledgement**; report
    `device_mode` as unconfirmed. `send_can_frames`, `uds_request`, and `uds_sweep_dids` additionally
    require the operator switch `HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1`, because a
    normal-mode arm cannot be verified.
  - Holds the adapter lock for the whole capture; a second call fails with
    `AdapterBusyError` instead of replacing the first call's settings.
  - Parses incoming frames (standard 11-bit and extended 29-bit IDs).
  - If requested, load the pinned `.dbc` once on a worker before taking the
    adapter lock or committing dispatch (maximum 1 MiB). Cancellation during
    DBC preparation must not open the tty. Refuse changes detected during
    the read and multiple definitions of one ID in the same standard or
    extended format.
    Decode only classic CAN definitions whose frame format, ID and payload
    length match. CAN FD definitions and missing or failed decodes yield
    `null` for the frame's decoded preview. Non-finite signals and integers
    outside finite binary64 magnitude yield `null` for that signal only.
    Other integers outside the JavaScript safe integer range are returned as
    exact decimal strings so JSON readers cannot round wide signals.
    Reuse decodes of identical preview frames within one capture. The raw
    log is unchanged.
  - Writes up to 200,000 captured frames as `.jsonl` into `HWBENCH_WORKSPACE`.
    Publishes the final log name without overwriting only after capture, preview
    generation and verification of the staged log bytes all succeed.
    Log and preview timestamps are Unix seconds anchored once at capture
    start and advanced by the monotonic host clock. Frames emitted by one
    serial read share a timestamp. Rate and period summaries estimate host
    receipt across that span; they are not on-bus inter-frame measurements.
    Both the log and preview report `dlc` from the adapter framing. A remote
    frame has an empty data payload but may request a nonzero data length.
    Report at most 512 distinct IDs in first-seen order, treating standard
    and extended identifiers as separate even when their numbers match.
- **Returns (`CanCaptureResult`):**
  - `bitrate`, `host_serial_baud`, `device_mode`, `total_frames`,
    `unique_arbitration_ids` (≤512), `ids_truncated`,
    `id_summaries: list[CanIdSummary]`, `log_path`, `log_sha256`,
    `decoded_preview`, `capture_truncated` (stopped at the frame cap),
    `preview_truncated`, `trailing_candidate_bytes`. The last field counts
    incomplete candidate bytes retained by the parser after its last read.
    It is not a lost-frame count and excludes unread bytes and discarded noise.

### Tool 5: `probe_spi_flash`
- **Parameters:**
  - `programmer: Literal["ch347_spi"] = "ch347_spi"` (this hardware set has no FT2232H; other programmers require extending the Literal, not passing a string)
  - `spispeed: Literal["60M", "30M", "15M", "7.5M", "3.75M", "1.875M", "937.5K", "468.75K"] = "1.875M"`
- **Behavior:** Require an SPI-capable CH347 PID (`0x55db`/`0x55de`); the CH347T
  DIP must be in M1, not HID mode M2. Recheck the USB census under the adapter
  lock and run `flashrom -p ch347_spi:spispeed=<token> --flash-name` with a 30 s
  timeout. The default `1.875M` is slower than flashrom's 15 MHz default for
  clip connections. Report vendor, model, and size. A recognized upstream
  ambiguous probe reports candidates only; acquisition and programming
  require a successful probe identifying exactly one definition.
  Reject fatal reports even on exit zero. Accept at most 64 chip candidates
  across both output streams, each with a size from 1 KiB through 256 MiB.
- **Returns (`SpiProbeResult`):**
  - `detected_chips: list[{vendor, model, size_kb}]`, `adapter_pid: str`, `spispeed: str`, `raw_stdout_tail: str`, `voltage_warning: str`

### Tool 6: `dump_spi_flash_verified` (capability `spi_acquire`)
- **Parameters:**
  - `output_filename: str` (bare filename, at most 241 ASCII characters to leave room for `.verified.json`; published into `HWBENCH_WORKSPACE/dumps/`)
  - `chip_name: str | None = None` (optional `-c <chip_name>` when flashrom reports multiple matching definitions; validated as in §1.4)
  - `programmer: Literal["ch347_spi"] = "ch347_spi"`
  - `spispeed: Literal["60M", "30M", "15M", "7.5M", "3.75M", "1.875M", "937.5K", "468.75K"] = "1.875M"`
- **Behavior:**
  - Requires an enabled write gate and audit admission. A full array read may
    unlock the chip; the result does not verify protection state.
  - Preflights the CH347 PID (`0x55db`/`0x55de`), raising `WrongAdapterModeError` otherwise, and takes the per-device lock.
  - Run `flashrom -p ch347_spi:spispeed=<token> -r` twice into separate pinned
    files. Require both reads to match the detected chip size and SHA-256.
    Publish the first read and its verification record only at new paths.
    Before linking any member of a verified pair, reject a verification stamp
    that is not a singly linked, server-owned regular file with mode 0600.
    SPI and JTAG publication also recheck each live staging entry before
    linking it; receipt checks enforce the same rule on the published names.
- **Returns (`SpiDumpResult`):**
  - `verified`, `output_path`, `size_bytes`, `sha256`, `elapsed_sec`, `audit_id`

### Tool 7: `jtag_probe_and_dump`
- **Parameters:**
  - `mode: Literal["probe_only", "dump_memory"] = "probe_only"`
  - `transport: Literal["jtag", "swd"] = "swd"` (the CH347 driver supports both; the FT2232H config is not applicable to this hardware set)
  - `adapter_speed_khz: int = 1000` (clamped `100..60000`; the CH347 SWD path caps at 5000 kHz)
  - `target_cfg: str | None = None` (e.g., `"target/stm32f4x.cfg"`, strictly allowlisted against OpenOCD's installed `scripts/target/` directory; **required for `dump_memory`**; optional for `probe_only` but then requires `jtag_control`, because target scripts write registers)
  - `start_address: str | None = None` (hex string like `"0x08000000"`, required only if `mode == "dump_memory"`)
  - `length_bytes: int | None = None` (strict integer `1..16777216` inclusive, required for `dump_memory`; reject invalid lengths rather than halting the target for a clamped dump)
  - `output_filename: str | None = None` (a nonempty bare filename of at most 241 ASCII characters in `HWBENCH_WORKSPACE/dumps/`; omitted means generate a name)
- **Behavior:**
  - Preflights the CH347 PID: requires `0x55dd` (CH347T mode 3) or `0x55de` (CH347F); on `0x55db` raise `WrongAdapterModeError` telling the human to move the red DIP to M3 and power-cycle.
  - Refuse a memory range outside the 32-bit address space before qualification.
  - Generates the adapter config from the §1.4 template and takes the per-device lock.
  - `probe_only` without `target_cfg` checks for a USB attachment and verifies
    OpenOCD configuration in `noinit` mode. Require a clean exit and a fresh
    completion marker. No adapter initialization, TAP scan, reset recovery,
    or target `.cfg`; `tap_ids` is empty. This does not verify electrical or
    target readiness. With `target_cfg`, an actual scan requires `jtag_control`,
    because examining a target can write debug, watchdog, or clock registers.
  - Active OpenOCD sessions disable automatic JTAG startup reset recovery and
    power/SRST callbacks that issue resets. This does not suppress TAP reset
    sequences or remove hardware side effects from trusted target profiles.
  - `dump_memory` requires `target_cfg`, halts the selected target, and never
    issues resume. `target_state_before` comes from a per-run backend report
    immediately before `halt`. Only `halted`, `running`, or `reset` are
    reported; missing, ambiguous, or other states yield null.
  - Block attempts to change the selected target during the dump. Require a
    successful backend exit, no reported power, reset, or selection transition
    through shutdown, and the same target in OpenOCD's reported halted state
    before and after the dump. Validate exactly `length_bytes` before hashing and
    publishing. `target_left_halted: true` reports the pre-shutdown observation,
    not a guarantee about later target state. To resume, use `control_jtag_target`.
  - Never executes arbitrary Tcl or any `mww`/`mmw`/flash write/erase command.
- **Returns (`JtagResult`):**
  - `mode`, `tap_ids: list[str]`, `output_path: str | None`, `sha256: str | None`, `target_state_before: str | None`, `target_left_halted: bool`, `openocd_log_tail: str`
  - `tap_ids_truncated: bool`: more than 128 valid TAP IDs were reported; only
    the first 128 are returned, in stdout-then-stderr order.
  - `audit_id: str | None`: receipt for target control; null for adapter-only probes.

---

### Write tools (registered only when the bound capability is enabled)

Each of these requires its startup capability and records a durable audit
`started` event before target I/O. Successful results include `audit_id`.
Their docstrings MUST state the required environment variable, e.g.
`"Requires HWBENCH_ALLOW_WRITES=1 and capability 'spi_program'."`

### Tool 8: `write_serial` (capability `serial_tx`)
- **Parameters:**
  - `device_alias_or_port: str`
  - `baudrate: int` (same per-device standard-baud validation as `capture_serial`; ≤ 921600 on the isolated multibus)
  - `payload: str` (`utf8` text or `hex` bytes; at most 12,288 input characters including separators)
  - `encoding: Literal["utf8", "hex"] = "utf8"`
  - `bytesize: Literal[7, 8] = 8`, `parity: Literal["N", "E", "O"] = "N"`, `stopbits: Literal[1, 2] = 1`
  - `append_newline: bool = False` (appends `\r\n` for `utf8` only)
  - `read_back_sec: float = 0.0` (clamped `0.0..60.0`; capture window after host queue drain)
  - `idle_timeout_sec: float | None = None` (`0.05..10.0`; requires `read_back_sec > 0`, armed after first byte)
  - `stop_on_regex: str | None = None` (≤ 256 ASCII chars; requires `read_back_sec > 0`, ReDoS-safe AST checked)
- **Behavior:** After checking write admission, validate the payload (≤4096
  bytes) and any stop conditions before UART discovery. Hex accepts digits, ASCII spaces and LF
  only, with an even digit count. Require a verified UART endpoint and
  supported baud. Write once. Submission allows the encoded payload's wire
  time plus 2 s; the total submission/drain budget is wire time plus 12 s.
  Use the actual start, data, parity and stop bits to estimate wire time.
  Bound each host-queue poll sleep by the remaining drain deadline. An empty
  queue observation at or after the deadline does not confirm drain.
  An empty queue does not confirm drain if the selected USB tty disconnects
  or is replaced during the queue check.
  Host queue drain does not prove that the last bit left the wire or that the
  receiver acted. Readback can mix earlier buffered or local-echo bytes and
  genuine responses. Retain up to 256 KiB raw bytes in `serial_tx_<tag>.bin`
  (when `read_back_sec > 0`) and render at most 4096 preview characters.
  Verify staged readback bytes before publishing the final file. A publication
  failure after host drain is a post-transmit error, not permission to retry.
  A readback window expiring is not evidence of completeness.
  Readback uses the same deadline and regex rules as `capture_serial`, but
  reports `byte_limit` only if it observes a byte beyond 256 KiB.
- **Returns (`SerialWriteResult`):** `bytes_written`, `payload_sha256`,
  `read_back_bytes`, `read_back_preview`, `read_back_notice | None`,
  `read_back_sha256 | None` (retained raw bytes), `log_path | None`,
  `workspace_rel_path | None`, `read_back_capture_truncated` (observed overflow),
  `read_back_preview_truncated` (rendered preview clipped),
  `read_back_stop_reason | None`, `audit_id`.

### Tool 8b: `modbus_rtu_poll` (capability `serial_tx`)
- **Parameters:** `device_alias_or_port`, `baudrate`, `slave_id` (`1..247`), `function_code` (`1..4` read-only), `start_address` (`0..65535`), `quantity`, `parity`, `stopbits`, `timeout_sec` (`0.05..5.0`), `strip_local_echo`.
- **Behavior:** Builds one reflected CRC-16 read request, transmits via `serial_writer`, optionally strips local RS485 TX echo across the buffer, decodes coils/registers, and bounds `raw_rx_hex` preview on invalid CRC.
- **Returns (`ModbusPollResult`):** `port`, `baudrate`, `slave_id`, `function_code`, `start_address`, `quantity`, `values`, `raw_tx_hex`, `raw_rx_hex`, `echo_stripped`, `crc_valid`, `exception_code`, `exception_name`, `log_path`, `audit_id`.

### Tool 9: `send_can_frames` (capability `can_tx`)
- **Parameters:**
  - `device_alias_or_port: str = "waveshare_can_a"`
  - `can_bitrate: Literal[5000, 10000, 20000, 50000, 100000, 125000, 200000, 250000, 400000, 500000, 800000, 1000000]` — **required, no default**
  - `frame_mode: Literal["variable", "fixed20"] = "variable"`
  - `frames: list[{id: str, extended: bool = False, rtr: bool = False, data_hex: str = ""}]` (1–16; `id` is unsigned ASCII hex, with optional `0x`/`0X`; `data_hex` is 0–8 bytes of hex, optionally space-separated; frame flags must be JSON booleans)
  - `inter_frame_gap_ms: int = 10` (JSON integer; clamped `1..1000` between host submissions; not a CAN bus timing guarantee)
- **Behavior:**
  - Validates **every** frame (ID range vs `extended`, RTR implies empty data, bitrate present) before opening the adapter. Any validation error aborts with the adapter untouched.
  - Refuses before writing configuration or frame bytes unless the operator enabled
    `HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1` (the protocol cannot confirm normal mode).
  - Set bitrate, framing and retry policy explicitly. Request **no automatic
    retransmission**, arm normal mode and submit the batch. Attempt silent
    restore whenever any arm bytes could have reached the adapter, even on
    failure. If tty identity is refused before the arm write accepts a byte,
    return the identity error without issuing a restore. `adapter_restored_silent`
    only means the command drained at the host. A restore failure latches the ledger.
  - Holds the adapter lock from configuration through the restore; a concurrent capture or TX cannot change mode underneath it.
  - Stages and verifies the `.jsonl` transmit log before exclusive publication.
    The audit records its path only if publication succeeded.
  - Reports frames **submitted to the adapter**, never "frames on the bus": without loopback or a second node there is no bus-level acknowledgement, and the result must not imply one.
- **Returns (`CanWriteResult`):** `bitrate`, `frames_submitted`, `frames_acked_by_adapter: int | None`, `log_path`, `adapter_restored_silent: bool`, `mode_confirmed: bool`, `audit_id`

### Tool 9b: `uds_request` (capability `can_tx` + `HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1`)
- **Parameters:** `service_id`, `data_hex`, `tx_id`, `rx_id`, `extended`, `can_bitrate`, `device_alias_or_port`, `frame_mode`, `timeout_sec`, `padding_byte`, `max_response_pending`.
- **Behavior:** Enforces physical addressing for multi-frame ISO-TP (`>7` bytes refused on functional `0x7DF`), flushes stale pre-arm RX bytes, arms normal mode with auto-retransmit disabled, runs bounded single UDS/ISO-TP exchange (`0x78 ResponsePending` bounded), writes `.jsonl` transcript, and unconditionally restores silent mode (`CanRestoreFailedError` latches audit).
  The exchange deadline bounds serial frame submission as well as response
  waits. Silent-mode restoration has a separate budget.
  The transcript is verified before publication; a storage failure does not
  invalidate an observed final response or change the restore outcome.
- **Returns (`UdsRequestResult`):** `tx_id`, `rx_id`, `service_id`, `positive_response`, `nrc_code`, `nrc_name`, `payload_hex`, `frames_tx`, `frames_rx`, `host_submission_complete`, `adapter_restored_silent`, `log_path`, `transcript_truncated`, `audit_id`.

### Tool 9c: `uds_sweep_dids` (capability `can_tx` + `HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1`)
- **Parameters:** `dids` (1..32 hex DIDs) or `start_did` + `end_did` (inclusive range ≤ 32 DIDs), `tx_id`, `rx_id`, `extended`, `can_bitrate`, `device_alias_or_port`, `frame_mode`, `timeout_sec` (`0.1..5.0`), `inter_request_gap_ms` (`10..1000`), `padding_byte`, `max_response_pending`.
- **Behavior:** Strictly allowlisted to read-only `0x22 ReadDataByIdentifier`. Holds one normal-mode session across the sweep, discards queued RX frames and partial adapter frames before each subsequent DID, filters ISO-TP First Frames by expected DID before sending Flow Control, aborts early on ECU throttle/lockout NRCs (`0x21`, `0x36`, `0x37`), logs `uds_sweep_*.jsonl`, records `log_path`/`timeout_count`/`abort_reason`/`transcript_truncated` in the write audit, and unconditionally restores silent mode (`CanRestoreFailedError` latches audit).
  As with `uds_request`, the sweep deadline bounds serial frame submission,
  without shortening the separate silent-mode restoration budget.
  The transcript is verified before publication; observed counts and the
  abort reason are preserved in the audit even if publication fails.
  A DID counts as attempted once its request may have reached the adapter,
  even if its write, drain or response collection fails. A refusal before
  submission, a flow-control frame and an unstarted DID do not count.
  Interrupted sweeps record an early abort without inventing a timeout or
  other result for an unfinished DID.
- **Returns (`UdsDidSweepResult`):** `tx_id`, `rx_ids`, `service_id`, `dids_requested`, `dids_attempted`, `positive_count`, `nrc_count`, `timeout_count`, `aborted_early`, `abort_reason`, `entries` (`UdsDidSweepEntry[]`), `frames_tx`, `frames_rx`, `adapter_restored_silent`, `log_path`, `transcript_truncated`, `audit_id`.

### Tool 10: `write_spi_flash_verified` (capability `spi_program`)
- **Parameters:**
  - `image_path: str` (must resolve inside `HWBENCH_WORKSPACE`; ≤ 16 MiB)
  - `chip_name: str | None = None` (validated as in Tool 6)
  - `programmer: Literal["ch347_spi"] = "ch347_spi"`
  - `spispeed: Literal["60M", "30M", "15M", "7.5M", "3.75M", "1.875M", "937.5K", "468.75K"] = "937.5K"` (writes default slower than reads)
  - `expected_sha256: str | None = None` (optional `^[0-9a-f]{64}$` TOCTOU binding checked against the staged image before hardware access)
- **Behavior:**
  - Preflights the CH347 PID (`0x55db`/`0x55de`), takes the per-device lock, probes, and refuses when `chip_name` is ambiguous or not among the reported definitions.
  - Copy and hash the image into an unlinked workspace file, then freeze the staged copy (see §1.2).
  - Always runs the Tool 6 dual-read verified dump to `workspace/dumps/pre_write_<chip>_<tag>.bin`; aborts if that verification fails.
  - Before appending `0xFF` to a short image, verify that the copied prefix
    hashes to the staged image digest. Freeze and verify the prepared
    full-size image before `-w`. Refuse an image larger than the reported chip.
  - Runs `flashrom -p ch347_spi:spispeed=<token> -c <resolved chip> -w <full-size staged>` via `run_flashrom` (`LC_ALL=C`, isolated temporary `cwd`, `LIBUSB_DEBUG` stripped) with a 600 s timeout. No `-v`, `-n`, `-N`, or `-f`.
  - Perform a fresh full-size `-r` read and compare it against the entire
    programmed image including padding. Verification mismatch or failure to
    obtain that readback after programming is an indeterminate operation; if
    programming or readback verification fails after the mandatory pre-write
    backup succeeds, the recorded failure note preserves the verified
    `backup.path` and `sha256` for recovery.
- **Returns (`SpiWriteResult`):** `verified`, `image_path`, `image_sha256`, `readback_sha256`, `backup_path`, `backup_sha256`, `elapsed_sec`, `audit_id`

### Tool 11: `erase_spi_flash_chip` (capability `spi_erase`)
- **Parameters:**
  - `chip_name: str` (required; must equal the probe-reported model)
  - `pre_erase_dump_sha256: str` (`^[0-9a-f]{64}$`, required)
  - `programmer: Literal["ch347_spi"] = "ch347_spi"`
  - `spispeed: Literal["60M", "30M", "15M", "7.5M", "3.75M", "1.875M", "937.5K", "468.75K"] = "937.5K"`
- **Behavior:**
  - Validate the chip name and digest before discovery, locking, or starting an audit transaction. Then preflight the CH347 PID (`0x55db`/`0x55de`) and take the per-device lock.
  - Require a server-recorded backup matching the detected chip, size and digest,
    then a fresh full read under the lock. Refuse `-E` on mismatch; after a read
    has launched, uncertainty about protection is a latched error.
  - Scan the pinned workspace `dumps/` directory until a matching verified
    pair is found. Require the opened backup and sidecar to be singly linked
    regular files owned by the server UID with mode 0600. Do not follow
    symlinks in the directory path or either filename. Skip malformed
    sidecars, including duplicate JSON keys, non-finite numbers, non-integer
    sizes, and files larger than 16 KiB. Hash exactly the expected backup
    length and require EOF. Recheck identity, link count, size, and timestamps
    for both entries before erase and after readback.
  - Require positive support for the probed vendor, model, main-array region,
    size, and erased state before `-E` (currently the 11 qualified ≤ 16 MiB
    linear SPI NOR main arrays: `SST25VF016B`, `W25Q16.V`, `W25Q32JV`,
    `W25Q64JV-.Q`, `W25Q64JV-.M`, `MX25L6405D`, `MX25L12805D`, `GD25Q16(B)`,
    `GD25Q32(B)`, `GD25Q64(B)`, `GD25Q128C`). A caller-provided name cannot
    override an ambiguous probe or establish erase support for an unknown part.
  - Runs `flashrom -p ch347_spi:spispeed=<token> -c <chip_name> -E` (600 s), then a fresh `-r` read and asserts the image is all `0xFF`.
- **Returns (`SpiEraseResult`):** `erased: bool`, `blank_verified: bool`, `backup_path`, `elapsed_sec`, `audit_id`

### Tool 12: `jtag_write_image` (capability `jtag_program`)
- **Parameters:**
  - `image_path: str` (**`.bin` only**, inside `HWBENCH_WORKSPACE`, ≤ 16 MiB; hashed and frozen before backend access)
  - `target_mode: Literal["ram_download", "flash_program"] = "flash_program"`
  - `adapter_speed_khz`, `transport`, `target_cfg` (as Tool 7; `target_cfg` required here)
  - `start_address: str` (required for both modes, `^0x[0-9a-fA-F]{1,16}$`)
  - `reset_after: bool = False`
  - `expected_sha256: str | None = None` (optional `^[0-9a-f]{64}$` TOCTOU binding checked against the staged image before hardware access)
- **Behavior:**
  - Reject an invalid start address, missing RAM bounds, or unaligned flash
    start before discovery or qualification. After qualification and staging,
    check the complete image range and alignment before locking the adapter
    or appending an audit start record.
  - Require a CH347 JTAG PID (`0x55dd`/`0x55de`); report `WrongAdapterModeError`
    on `0x55db`. Reject a missing/empty file or a size outside `1..16777216`.
  - `ram_download`: the entire image must fit the operator's RAM range.
    Halt the selected target and keep it selected and halted for loading raw
    bytes and reading them back. Compare on the host; do not execute a target
    checksum algorithm or overwrite a work area to verify the download.
  - `flash_program`: accept qualified SWD profiles only:
    - `target/nrf52.cfg` or `target/nordic/nrf52.cfg` (nRF52832 512 KiB main flash at `0x00000000`, 4 KiB pages, 4-byte aligned, FICR/BPROT checks, UICR refused)
    - `target/stm32f1x.cfg` or `target/st/stm32f1x.cfg` (STM32F1x MD/HD main flash at `0x08000000` up to 512 KiB, 1/2 KiB pages, 2-byte aligned, `DBGMCU_IDCODE` `0x410`/`0x414`, `F_SIZE`, 96-bit UID, `FLASH_OBR` RDP, and `FLASH_WRPR` checks)
    Before staging, check the selected binary and selected trusted script
    configuration without access to the target. Do not try alternate adapter
    commands or parse human-readable bank tables to make an incompatible
    installation pass.
  - In the live session check the silicon identity and geometry, revalidate the
    structured main-bank identity and size after probe, and keep the target
    RAM work area disabled at programming. Refuse protected pages and UICR.
    Verify by debugger readback and compare on the host. Recheck the device ID
    before each erase, write and requested reset. A live backend failure that
    leaves target state uncertain still latches further writes.
    Data outside the image but on those pages is not preserved.
  - Leave the CPU halted unless `reset_after` explicitly requests a reset
    after successful verification; do not reconnect to another target to reset it.
    The same-session host comparison must pass before reset. Before reporting
    success, independently require a fresh verification marker and check the
    pinned readback's size and SHA-256 against the staged image.
  - A power transition or unrequested SRST reported by OpenOCD invalidates
    the operation through shutdown, even when the backend exits successfully.
    Only the terminal explicitly requested reset permits its expected SRST.
- **Returns (`JtagWriteResult`):** `verified`, `target_mode`, `image_sha256`, `start_address`, `implies_erase: bool`, `reset_performed: bool`, `openocd_log_tail`, `audit_id`

### Tool 13: `control_jtag_target` (capability `jtag_control`)
- **Parameters:**
  - `action: Literal["halt", "resume", "reset", "reset_halt"]`
  - `adapter_speed_khz`, `transport`, `target_cfg` (required)
- **Behavior:** Preflights the CH347 PID (`0x55dd`/`0x55de`), takes the
  per-device lock, initializes without automatic reset recovery, and dispatches
  the requested action in one OpenOCD session (180 s timeout). Active sessions
  block unrequested native resets. `reset` maps to `reset run`; `reset_halt`
  maps to `reset halt`. Only SRST reported during the requested reset command
  is expected, not SRST first reported after it returns. A board in M1/M2
  cannot be reset through this tool; report `WrongAdapterModeError`.
- **Returns (`JtagControlResult`):** `action`, `ok: bool`, `openocd_log_tail`, `audit_id`

---

## 5. Configuration Reference

Resolution order: CLI flag > environment variable > default. CLI flags must
be spelled out. Settings are parsed once in `settings.py`. An invalid
`HWBENCH_ALLOW_WRITES` value, or an invalid capability
token while writes are enabled, aborts startup with a message naming the
offending token. `HWBENCH_WRITE_CAPABILITIES` is not validated when writes are
disabled, so a stale environment cannot break a read-only run. `devices.yaml`
never controls write enablement.

| Setting | CLI | Env | Default |
|---|---|---|---|
| Workspace | `--workspace PATH` | `HWBENCH_WORKSPACE` | `./workspace` |
| Allow writes | `--allow-writes` / `--no-allow-writes` | `HWBENCH_ALLOW_WRITES` | `false` |
| Write capabilities | `--write-capabilities a,b` | `HWBENCH_WRITE_CAPABILITIES` | none; `all` must be spelled out; ignored when writes are disabled |
| Unconfirmed CAN TX | — | `HWBENCH_ALLOW_UNCONFIRMED_CAN_TX` | `false` |
| JTAG RAM map | — | `HWBENCH_RAM_START` + `HWBENCH_RAM_END` | unset; `ram_download` refused |
| Resolve indeterminate/latched audit | `--resolve-indeterminate` / `--no-resolve-indeterminate` | `HWBENCH_RESOLVE_INDETERMINATE` | `false` |
| Devices map | `--devices` | `HWBENCH_DEVICES` | bundled `waveshare_bench_mcp/devices.yaml` |
| OpenOCD scripts | — | `OPENOCD_SCRIPTS` | search installed scripts trees when unset |

`--no-allow-writes` and `--no-resolve-indeterminate` override valid inherited
settings. Malformed `HWBENCH_ALLOW_WRITES` or `HWBENCH_RESOLVE_INDETERMINATE`
values still abort startup with a CLI override.

`OPENOCD_SCRIPTS` is resolved when a target profile is needed, not by the
startup settings parser. An explicit value must name an existing absolute
scripts directory other than `/`; an empty or invalid value does not fall back.

If either JTAG RAM bound is configured, set both to integer strings satisfying
`0 ≤ start < end ≤ 2³²`. The end is exclusive; empty values are invalid.

`HWBENCH_ALLOW_WRITES` is the master decision; the capability list selects which
destructive operations exist. Both are operator-controlled at process launch
(CLI or environment); neither is reachable from a tool.
Programmatic settings require actual booleans for audit clearance and
unconfirmed CAN transmission, not truthy strings or numbers.

The map declares aliases, selectors, host baud and commissioned CAN mode.
It never enables writes or restricts the physical census for SPI admission.

---

## 6. Verification

From `FastMCP/`, use the locked environment:

```bash
uv sync --locked --extra dev
uv run --locked --extra dev pytest
uv run --locked --extra dev ruff check src tests
```

| Contract | Regression coverage |
|---|---|
| Default and capability-gated tool inventory, CLI precedence, stdio invocation | [`test_stdio_mcp.py`](tests/test_stdio_mcp.py), [`test_write_gating.py`](tests/test_write_gating.py) |
| Device modes, UART baud limits, selector fallback for UART only, adapter uniqueness and shared locks | [`test_device_map.py`](tests/test_device_map.py), [`test_remediation.py`](tests/test_remediation.py), [`test_physical_adapter_locks.py`](tests/test_physical_adapter_locks.py) |
| UART capture, readback and host drain; CAN framing, mode commands and transmit refusal | [`test_serial_capture.py`](tests/test_serial_capture.py), [`test_can_parser.py`](tests/test_can_parser.py), [`test_can_safety.py`](tests/test_can_safety.py) |
| Flashrom dual reads, programming verification and artifact publication | [`test_flashrom_verify.py`](tests/test_flashrom_verify.py), [`test_flashrom_write_verify.py`](tests/test_flashrom_write_verify.py), [`test_dump_publication.py`](tests/test_dump_publication.py) |
| OpenOCD configuration and dispatch checks, refused or uncertain sessions, backend timeouts | [`test_openocd_qualification.py`](tests/test_openocd_qualification.py), [`test_openocd_indeterminate.py`](tests/test_openocd_indeterminate.py), [`test_runner_and_boundaries.py`](tests/test_runner_and_boundaries.py) |
| Durable audit records, latching, recovery and observed backend traces | [`test_write_audit.py`](tests/test_write_audit.py), [`test_write_transactions.py`](tests/test_write_transactions.py), [`test_backend_invocation_trace.py`](tests/test_backend_invocation_trace.py) |
| Modbus RTU, UDS/ISO-TP & `0x22` DID sweeps, `bench://config`, `expected_sha256`, `STM32F1x`, SPI erase allowlist, ReDoS regex | [`test_new_features.py`](tests/test_new_features.py), [`test_diagnostics_and_config.py`](tests/test_diagnostics_and_config.py), [`test_pass_regressions.py`](tests/test_pass_regressions.py) |

These tests do not require physical adapters or targets and do not qualify a
bench. See the [hardware setup](README.md#hardware-setup) and
[known limitations](README.md#known-limitations) for operator checks.
