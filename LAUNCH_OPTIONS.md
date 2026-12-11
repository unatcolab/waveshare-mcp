# Launch Options, CLI Flags & Environment Reference

Complete reference for launching `hardware-decomp` via `./run-panel.sh` / `bench-panel`, or running `waveshare-bench-mcp` (`FastMCP/`) and `bench-analysis-mcp` (`analysis-mcp/`) standalone over stdio.

## Resolution Rules & Security Boundaries

- **Precedence:** CLI flag > environment variable > built-in default (`allow_abbrev=False` on `bench-panel` and `waveshare-bench-mcp`, so flags must be spelled out).
- **Immutable Startup Policy:** Write enablement (`--allow-writes`, `--write-capabilities`), Co-Pilot gating (`--copilot-gate`), and Ghidra sandboxing (`--sandbox-ghidra`) are bound once at process startup. Neither the browser UI nor any MCP tool can widen them at runtime.
- **Environment Isolation:**
  - `bench-panel` strips `BENCH_PANEL_AUTH_TOKEN` from both child MCP environments.
  - `bench-panel` strips all `HWBENCH_*` variables from `bench-analysis-mcp` (passing only `--workspace` and optional `--sandbox-ghidra`).
  - `bench-panel` strips `HWBENCH_RESOLVE_INDETERMINATE` after the first startup attempt so a UI **Reconnect** never clears a newly latched audit ledger.
- **Strict Boolean Parsing (`FastMCP`):** `HWBENCH_ALLOW_WRITES`, `HWBENCH_RESOLVE_INDETERMINATE`, and `HWBENCH_ALLOW_UNCONFIRMED_CAN_TX` accept `1`/`true`/`yes`/`on` or `0`/`false`/`no`/`off`; any unrecognized value fails startup closed.

---

## 1. Web Panel & Multiplexed `/mcp` Launcher (`./run-panel.sh` / `bench-panel`)

`./run-panel.sh` is a thin wrapper around `webpanel/.venv/bin/bench-panel`. On first run it automatically runs `uv sync --locked` for missing local virtualenvs (`webpanel`, plus `FastMCP` unless `--observe-only` or `--mcp-cmd`/`--mcp-dir` is set, plus `analysis-mcp` unless `--disable-analysis` or `--analysis-cmd`/`--analysis-dir` is set), creates the default `./workspace` directory with mode `0700` when `--workspace` / `HWBENCH_WORKSPACE` is unset, and forwards all CLI flags verbatim to `bench-panel`.

For each MCP provider, CLI command/directory options replace the environment pair. If both are supplied at the selected level, the command selects the executable and the directory sets its working directory. An explicit directory without a command uses only that checkout (or its `FastMCP/` or `analysis-mcp/` subproject), not an unrelated executable on `PATH`. Bundled setup and checkout-based `uv` runs use the selected project's `.venv`, regardless of an inherited `UV_PROJECT_ENVIRONMENT`.

### Network & Security

| CLI Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--host <addr>` | `BENCH_PANEL_HOST` | `0.0.0.0` | HTTP bind address (`0.0.0.0` for LAN access; use `127.0.0.1` for loopback-only). |
| `--port <1..65535>` | `BENCH_PANEL_PORT` | `8745` | TCP listen port. |
| `--auth-token <secret>` | `BENCH_PANEL_AUTH_TOKEN` | unset | Require auth (`Authorization: Bearer <secret>`, `X-Bench-Token`, `HttpOnly` session cookie, or `?token=` for SSE) on `/api/*` and `/mcp`. Must be valid UTF-8, ≤ 512 characters, with no `\r`/`\n` line breaks (non-cookie-safe tokens are URL-safe base64-encoded in the cookie). Recommended when enabling writes on a shared LAN. Stripped from child processes. |
| `--allowed-hosts <csv>` | `BENCH_PANEL_ALLOWED_HOSTS` | unset | Comma-separated extra `Host` header hostnames permitted for DNS-rebinding protection beyond `localhost` and literal IP addresses (e.g. `bench.lan,lab.internal`). |

### Workspace & Hardware Map

| CLI Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--workspace <path>` | `HWBENCH_WORKSPACE` | `./workspace` | Shared bench workspace directory (stores captures, `dumps/`, `.audit/`, `.panel/`, and `analysis_cache/`). Symlinked workspace roots are refused (`O_NOFOLLOW`). |
| `--devices <path>` | `HWBENCH_DEVICES` | bundled `FastMCP` map | Operator-owned `devices.yaml` path (e.g. for commissioning `waveshare_can_a` with a physical `serial_number`/`usb_location` and verified `silent_mode_code`). |

### Companion Processes & Operating Mode

| CLI Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--observe-only` | — | `false` | Start directly in read-only **Observer Mode** without spawning `waveshare-bench-mcp` (tails `.audit/write_audit.jsonl`, inspects artifacts/hex/CAN logs; `bench-analysis-mcp` can still run unless `--disable-analysis` is also set). |
| `--mcp-dir <path>` | `BENCH_PANEL_MCP_DIR` | auto (`../FastMCP`) | Checkout directory containing `FastMCP` (`waveshare-bench-mcp`). |
| `--mcp-cmd <cmd>` | `BENCH_PANEL_MCP_CMD` | unset | Explicit shell-parsed launch command for `waveshare-bench-mcp` (at the same precedence level as `--mcp-dir`, selects the executable while `--mcp-dir` sets its working directory). |
| `--analysis-dir <path>` | `BENCH_PANEL_ANALYSIS_DIR` | auto (`../analysis-mcp`) | Checkout directory containing `analysis-mcp` (`bench-analysis-mcp`). |
| `--analysis-cmd <cmd>` | `BENCH_PANEL_ANALYSIS_CMD` | unset | Explicit shell-parsed launch command for `bench-analysis-mcp` (at the same precedence level as `--analysis-dir`, selects the executable while `--analysis-dir` sets its working directory; e.g. `sudo -u re-sandbox ...` to run under a dedicated OS user). |
| `--disable-analysis` | `BENCH_PANEL_DISABLE_ANALYSIS` (`1`/`true`/`yes`) | `false` | Skip syncing and spawning the companion `bench-analysis-mcp` process. |
| `--sandbox-ghidra` | `BENCH_PANEL_SANDBOX_GHIDRA` (`1`/`true`/`yes`) | `false` | Forward `--sandbox-ghidra` to `bench-analysis-mcp` (never to `waveshare-bench-mcp`) so Headless Ghidra runs inside a fail-closed `bwrap` namespace with no `/dev` hardware nodes and no network. |

### Co-Pilot Approval Gate (`/mcp`)

| CLI Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--copilot-gate` | `BENCH_PANEL_COPILOT_GATE` (`1`/`true`/`yes`) | `false` | Pause destructive `/mcp` agent calls (all write-capability tools plus `jtag_probe_and_dump` when `mode="dump_memory"` or `target_cfg` is set) in the Web Panel for 1-click **Approve / Deny** (requiring explicit acknowledgement before approving when the argument preview is truncated). For SPI/JTAG programming, binds the previewed image's SHA-256 into FastMCP's `expected_sha256` to prevent TOCTOU swaps. Strictly a narrowing layer—cannot enable writes. |
| `--copilot-gate-timeout <sec>` | `BENCH_PANEL_COPILOT_GATE_TIMEOUT` | `60.0` | Timeout in seconds (`5..300`) before an unapproved Co-Pilot Gate prompt aborts fail-closed. Pending prompts also auto-cancel immediately if the MCP HTTP client disconnects. |

### Hardware Write Policy Pass-Through (Forwarded to `waveshare-bench-mcp`)

| CLI Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--allow-writes` | `HWBENCH_ALLOW_WRITES` | `false` | Forward `--allow-writes` to `waveshare-bench-mcp`. Registers no write tools unless `--write-capabilities` / `HWBENCH_WRITE_CAPABILITIES` is also provided. Mutually exclusive with `--no-allow-writes`. |
| `--no-allow-writes` | — | — | Force read-only mode even if `HWBENCH_ALLOW_WRITES=1` is set in the environment. |
| `--write-capabilities <csv\|all>` | `HWBENCH_WRITE_CAPABILITIES` | unset (none) | Comma-separated capability names (see [Write Capabilities Matrix](#write-capabilities-matrix)) or literal `all`. |
| `--resolve-indeterminate` | `HWBENCH_RESOLVE_INDETERMINATE` | `false` | One-time startup clearance acknowledging latched/outstanding `.audit/write_audit.jsonl` records after physical bench inspection. Applied only on the first startup attempt—subsequent UI reconnects never clear a latched ledger. Mutually exclusive with `--no-resolve-indeterminate`. |
| `--no-resolve-indeterminate` | — | — | Prevent startup audit clearance even if `HWBENCH_RESOLVE_INDETERMINATE=1` is inherited. |

---

## 2. Hardware Bench MCP Server (`waveshare-bench-mcp` in `FastMCP/`)

Run standalone over stdio via `uv run --locked --directory FastMCP waveshare-bench-mcp [flags]` (or `FastMCP/.venv/bin/waveshare-bench-mcp [flags]`).

### CLI Flags & Environment Variables

| CLI Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--workspace <path>` | `HWBENCH_WORKSPACE` | `./workspace` | Bench workspace root (exclusive `flock` on the directory and `.audit/write_audit.jsonl`). |
| `--devices <path>` | `HWBENCH_DEVICES` | bundled `devices.yaml` | Path to operator-owned `devices.yaml` (≤ 256 KiB regular UTF-8 file, opened with `O_NOFOLLOW`). |
| `--allow-writes` / `--no-allow-writes` | `HWBENCH_ALLOW_WRITES` | `false` | Master startup write gate (strict boolean). |
| `--write-capabilities <csv\|all>` | `HWBENCH_WRITE_CAPABILITIES` | unset (none) | Allowed write capability list (only honored when writes are enabled). |
| `--resolve-indeterminate` / `--no-resolve-indeterminate` | `HWBENCH_RESOLVE_INDETERMINATE` | `false` | Acknowledge outstanding/latched write-audit records at startup after physical inspection. |
| *(env only)* | `HWBENCH_ALLOW_UNCONFIRMED_CAN_TX` | `false` | Required second opt-in (`1`/`true`/`yes`/`on`) to actually transmit CAN/UDS frames (`send_can_frames`, `uds_request`, `uds_sweep_dids`), because USB-CAN-A firmware provides no mode ACK. |
| *(env only)* | `HWBENCH_RAM_START` & `HWBENCH_RAM_END` | unset | Required pair of integer/hex bounds (e.g. `0x20000000` / `0x20020000`, `0 <= start < end <= 0x100000000`) to permit `jtag_write_image(..., target_mode="ram_download")`. |
| *(env only)* | `OPENOCD_SCRIPTS` | auto-discovered | Explicit absolute path to OpenOCD's `scripts/` directory if installed in a non-standard location. |

### Write Capabilities Matrix

Without `--allow-writes`, only the 6 read-only tools (`list_hardware`, `capture_serial`, `estimate_uart_baud`, `listen_can`, `probe_spi_flash`, and profileless `jtag_probe_and_dump`) plus the `bench://config` resource are active.

| Capability | Tools Unlocked | Additional Requirements / Notes |
|---|---|---|
| `serial_tx` | `write_serial`, `modbus_rtu_poll` | UART-class aliases only (CAN/Flipper rejected). |
| `can_tx` | `send_can_frames`, `uds_request`, `uds_sweep_dids` | Also requires `HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1` and a commissioned `waveshare_can_a` entry in `devices.yaml` with physical selector + verified `silent_mode_code`. |
| `spi_acquire` | `dump_spi_flash_verified` | Dual-read SHA-256 verified dump; `flashrom -r` can alter chip write-protection status. |
| `spi_program` | `write_spi_flash_verified` | Mandatory verified pre-write backup + readback verification; supports optional `expected_sha256` TOCTOU binding. |
| `spi_erase` | `erase_spi_flash_chip` | Allowlisted ≤ 16 MiB linear SPI NOR main arrays only; requires matching verified backup in `dumps/`. |
| `jtag_program` | `jtag_write_image` | `.bin` only; `flash_program` restricted to qualified `nRF52832` & `STM32F1x` SWD profiles; `ram_download` requires `HWBENCH_RAM_START`/`HWBENCH_RAM_END`; supports optional `expected_sha256`. |
| `jtag_control` | `control_jtag_target`, `jtag_probe_and_dump` (with `target_cfg` or `dump_memory`) | Target halt/resume/reset and profiled SWD/JTAG dumps; hardware-free `bwrap` qualification runs before adapter access. |
| `all` | All 7 capabilities above | Must be spelled out explicitly; still subject to `HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1` and `HWBENCH_RAM_START`/`END` where applicable. |

---

## 3. Analysis & Headless Ghidra MCP Server (`bench-analysis-mcp` in `analysis-mcp/`)

Run standalone over stdio via `analysis-mcp/.venv/bin/bench-analysis-mcp [flags]` (or supervised automatically by `bench-panel`). Never accesses hardware devices or `.audit/`.

| CLI Flag | Environment Variable | Default | Description |
|---|---|---|---|
| `--workspace <path>` | `HWBENCH_WORKSPACE` | `./workspace` | Workspace root (read-only access to captures/dumps; writes restricted to `analysis_cache/`). `.audit/`, `.panel/`, and `devices.yaml` are always blocked. |
| `--ghidra-dir <path>` | `GHIDRA_INSTALL_DIR` | `/opt/ghidra` (auto-discovered) | Ghidra 11.x/12.x installation directory for lazy PyGhidra worker startup. |
| `--ghidra-idle-timeout <sec>` | `BENCH_GHIDRA_IDLE_TIMEOUT` | `600.0` | Seconds of inactivity before the Headless Ghidra JVM worker auto-exits to reclaim RAM. |
| `--ghidra-max-heap <size>` | `BENCH_GHIDRA_MAX_HEAP` | cgroup-aware adaptive (`2560m..8192m`) | JVM `-Xmx` heap size passed to PyGhidra (defaults to cgroup-aware 50% host RAM, `2560m` floor on `< 7.5 GiB` hosts/containers, `4096m..8192m` on `>= 7.5 GiB` hosts). |
| `--sandbox-ghidra` | `BENCH_ANALYSIS_SANDBOX_GHIDRA` (`1`/`true`/`yes`) | `false` | Launch `ghidra_worker.py` inside a fail-closed `bubblewrap` namespace (no `/dev` hardware, no network, ephemeral `--tmpfs /home/ghidra`, only `workspace/analysis_cache/ghidra/` writable). |
| *(env only)* | `BENCH_ANALYSIS_SANDBOX_PROBES` (`1`/`true`/`yes`) | `false` | Force read-only `file`/`readelf`/`binwalk` probes in `triage.py` (including extracted-file magic checks) to fail closed with `sandbox_unavailable` if `bwrap` cannot initialize namespaces instead of falling back. |
| *(env only)* | `BENCH_GHIDRA_MAX_PROGRAMS` | `2` | Maximum concurrent open programs retained in the PyGhidra JVM heap before LRU eviction. |
| *(env only)* | `JAVA_HOME` | system JDK | Optional custom JDK 21 installation path (bound read-only inside `--sandbox-ghidra` when outside `/usr`). |

> **Note:** `run_analysis_python` and `unpack_firmware_signatures` **always** execute inside fail-closed `bubblewrap` regardless of `--sandbox-ghidra` or `BENCH_ANALYSIS_SANDBOX_PROBES`.

---

## 4. Common Launch Recipes

### Default Read-Only LAN Workbench
```bash
./run-panel.sh
```

### Loopback-Only with Auth Token & Custom Hostname (Reverse Proxy / LAN DNS)
```bash
./run-panel.sh \
  --host 127.0.0.1 \
  --port 8745 \
  --auth-token "replace-with-strong-random-token" \
  --allowed-hosts "bench.lan"
```

### Armed SPI Acquisition + Serial TX with 1-Click Co-Pilot Approval Gate
```bash
./run-panel.sh \
  --allow-writes \
  --write-capabilities spi_acquire,spi_program,serial_tx \
  --copilot-gate \
  --copilot-gate-timeout 90
```

### Hardened Analysis (Sandboxed Ghidra + Fail-Closed Read-Only Probes)
```bash
BENCH_ANALYSIS_SANDBOX_PROBES=1 ./run-panel.sh --sandbox-ghidra
```

### CAN Bus / UDS Diagnostics & Guided `0x22` DID Sweep
```bash
HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1 ./run-panel.sh \
  --devices /path/to/commissioned-devices.yaml \
  --allow-writes \
  --write-capabilities can_tx \
  --copilot-gate
```

### JTAG/SWD Programming (STM32F1x / nRF52832 Flash + RAM Download)
```bash
HWBENCH_RAM_START=0x20000000 HWBENCH_RAM_END=0x20020000 \
  ./run-panel.sh \
  --allow-writes \
  --write-capabilities jtag_control,jtag_program \
  --copilot-gate
```

### Dedicated Unprivileged OS User for `analysis-mcp`
```bash
./run-panel.sh \
  --analysis-cmd "sudo -u re-sandbox /path/to/hardware-decomp/analysis-mcp/.venv/bin/bench-analysis-mcp"
```

### Read-Only Observer Mode (Alongside Another Active MCP Server)
```bash
./run-panel.sh --observe-only --workspace /path/to/workspace
```

### One-Time Audit Latch Recovery (After Physical Hardware Inspection)
```bash
./run-panel.sh \
  --allow-writes \
  --write-capabilities spi_acquire \
  --resolve-indeterminate
```
