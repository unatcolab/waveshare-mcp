# Specification: `webpanel` (Waveshare Hardware Bench Web Panel & MCP Proxy)

A slim, dark-mode, hybrid local web cockpit and MCP Streamable HTTP proxy for
[`../FastMCP`](../FastMCP/SPEC.md) (`waveshare-bench-mcp`) and
[`../analysis-mcp`](../analysis-mcp/README.md) (`bench-analysis-mcp`).

- **Backend:** Python 3.11+ (`FastAPI` + `uvicorn` + `mcp` SDK + `watchfiles` + `cantools` + `pyyaml`)
- **Frontend:** `Vite` + `Svelte 5` + `TypeScript` + custom dark CSS (compiled into static assets under `backend/src/bench_panel/static/` and served offline by FastAPI with zero CDN dependencies)
- **Default bind:** `0.0.0.0:8745` (LAN-accessible by default)
- **One-command launcher:** `../run-panel.sh` at repository root

---

## 1. Architecture & Hybrid Operating Modes

`waveshare-bench-mcp` enforces a single-owner workspace invariant via an exclusive non-blocking `flock` on `HWBENCH_WORKSPACE/.audit/write_audit.jsonl`. The web panel preserves that invariant with two automatic operating modes:

### 1.1 Bridge + Companion Multiplexing + Proxy Mode (Default)
- Spawns **one** `waveshare-bench-mcp` stdio child process via `mcp.client.stdio.stdio_client` + `mcp.ClientSession` inside an owned background task (`backend/src/bench_panel/bridge.py`).
- Independently spawns and supervises the `bench-analysis-mcp` companion (`backend/src/bench_panel/analysis_bridge.py`) as a separate process that receives only `--workspace` (and optional `--sandbox-ghidra`) with all `HWBENCH_*` and `BENCH_PANEL_AUTH_TOKEN` env vars stripped. `run_analysis_python` and `unpack_firmware_signatures` always run inside fail-closed `bwrap`, read-only triage probes (`file`/`readelf`/`binwalk`) use `bwrap` when available (fail-closed with `BENCH_ANALYSIS_SANDBOX_PROBES=1`), and `--sandbox-ghidra` isolates the Headless Ghidra worker (`ghidra_worker.py`) in its own `bwrap` namespace; use `--analysis-cmd` under a separate OS user or container if you also want dedicated UID/device isolation on the outer companion process.
- Hydrates `tools/list` (determining which of the 16 hardware MCP tools are registered under the immutable startup write policy + up to 26 companion analysis/Ghidra/sandbox tools, 42 total) and `resources/list` (`bench://config`), then runs an initial `list_hardware` census.
- Serves both:
  - The browser cockpit (`/`, `/api/*`, `/api/events` SSE)
  - The shared **MCP Streamable HTTP proxy** (`/mcp`) so external AI agents (Claude, Codex, Antigravity, etc.) and a human operator share the **same** single `waveshare-bench-mcp` + `bench-analysis-mcp` stack behind one URL without `flock` collisions.
- Tracks every active operation (`source: "web-ui" | "mcp-client" | "system"`), lock/category group (`uart`, `wch`, `census`, `analysis`, `ghidra`, `sandbox`), and elapsed time, streaming live updates to all connected browsers via SSE.
- An HTTP waiter leaving or an MCP `notifications/cancelled` notification does not abort an already-forwarded upstream operation (the notification is acknowledged with `202`). Concurrent inventory refreshes share one upstream request. Idle stdio closure immediately removes the disconnected bridge's tools and resources.
- A bridge that closes during tool discovery or repeats a tool pagination cursor reports a startup failure instead of advertising a partial tool catalog.

### 1.2 Observer Mode (`--observe-only` or Automatic Fallback)
- Entered explicitly via `--observe-only`, or automatically if `waveshare-bench-mcp` cannot take workspace ownership (for example, when another MCP server already holds `write_audit.jsonl`'s `flock`, or `--mcp-dir` is unavailable).
- Hardware ownership is disabled and hardware tool execution endpoints return structured `observer_mode` refusals. Reconnect does not override an explicit `--observe-only` launch.
- Read-only hardware telemetry remains operational (live tailing of `workspace/.audit/write_audit.jsonl`, workspace artifact browsing, paginated Hex+ASCII & strings inspection, offline binary/hex diffing, historical CAN `.jsonl` + DBC viewing & CAN A/B diffing, read-only session journal & Markdown lab report export, downloads), along with workspace uploads and the independent analysis companion (disable the latter with `--disable-analysis`).

---

## 2. Safety, Security & Containment Invariants

The web panel is an operator interface over `waveshare-bench-mcp` and **never weakens any upstream safety guarantee**:

1. **Immutable Write Policy:**
   - Startup switches (`--allow-writes`, `--no-allow-writes`, `--write-capabilities` including explicitly empty `""`, `--no-resolve-indeterminate`) and inherited `HWBENCH_*` environment variables are forwarded to `waveshare-bench-mcp` without resolving symlinked workspace/device leaves. One-time `--resolve-indeterminate` / `HWBENCH_RESOLVE_INDETERMINATE` clearance is available only on the panel's first startup attempt, even if the hardware server could not be located or launched. Any later attempt forces `--no-resolve-indeterminate`.
   - No HTTP endpoint or UI control can enable writes, add capabilities, modify `devices.yaml`, or clear a latched audit ledger.
   - Gated UI forms check `tools/list` registration and live latch status; unregistered write tools are visibly locked and also refused server-side with `write_not_permitted`.
2. **LAN CSRF, DNS Rebinding Defense & Optional Token Guard (`backend/src/bench_panel/app.py`):**
   - `/api/*` and `/mcp` enforce `Host` header validation (`_is_trusted_host`: loopback binds allow only loopback names/IPs unless `--allowed-hosts` is set; wildcard/LAN binds allow `localhost`, IP literals, and `--allowed-hosts` while blocking external DNS names) and check `Sec-Fetch-Site` + `Origin` (with default `:80`/`:443` normalization) on `/mcp`, `/api/events`, `/api/resources/read`, and mutating `/api/*` requests — defending against DNS rebinding and cross-origin SSE slot exhaustion while letting non-browser MCP clients and LAN IP browsers connect without extra headers.
   - Streaming body limits (`≤ 1 MiB` JSON `/api/*`, `≤ 4 MiB` `/mcp`, `≤ 64 MiB + 256 KiB` `/api/artifacts/upload`) reject oversized payloads before buffering or `/tmp` spooling; SSE streams are bounded (`32` max subscribers).
   - Optional `--auth-token` / `BENCH_PANEL_AUTH_TOKEN` protects `/api/*` and `/mcp` via `Authorization: Bearer <token>`, `X-Bench-Token`, `HttpOnly; SameSite=Strict` `bench_token` cookie (`POST /api/auth/login`), or `?token=` (for `EventSource` SSE), compared in UTF-8 bytes with `hmac.compare_digest` (never leaked to child MCP environments).
   - Security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`) are set on all responses.
3. **Zero-Interference Audit Tailing (`backend/src/bench_panel/audit_tail.py`):**
   - Opens `workspace/.audit` and `write_audit.jsonl` strictly `O_RDONLY | O_NOFOLLOW`.
   - Never acquires `flock`, never writes/truncates the ledger, and never creates files or directories inside `.audit/`.
   - Parses only complete `\n`-terminated records (≤ 1 MiB per line), groups them by canonical `audit_id`, detects `.write_audit.outstanding.*` markers read-only, and computes `latched` / `unresolved_ids`.
4. **Symlink-Refusing Workspace Confinement (`backend/src/bench_panel/workspace.py`):**
   - Artifact reads refuse absolute paths, `..`, NUL bytes, symlinks, `.audit/` (served only via `/api/audit`), `.panel/` (panel's private persistent activity journal), internal analysis caches, and unpublished uploads.
   - Hex slices are hard-capped at `65,536` bytes per request; ASCII string scans are capped at `16 MiB` and `500` hits.
   - Uploads accept only bare ASCII `.dbc` (≤ 1 MiB, validated with `cantools`) and `.bin` (≤ 64 MiB) filenames. Files are published atomically with mode `0600`; an existing destination is never overwritten (`409 Conflict`).
   - UART raw captures (`serial_*.bin` / `serial_tx_*.bin`, classified as `serial_raw`) are excluded from `binary_images` so UART logs never populate destructive SPI/JTAG flash programming dropdowns.

---

## 3. Backend HTTP, SSE & MCP Proxy Contracts

### 3.1 REST Endpoints

| Method & Path | Purpose | Key Bounds / Guarantees |
|---|---|---|
| `GET /api/auth/status` | Auth requirement and session state | Public so login UI can render |
| `POST /api/auth/login` | Validate `--auth-token` and set `HttpOnly` cookie | `SameSite=Strict`, constant-time check |
| `GET /api/status` | Full panel snapshot (`mode`, `connected`, `observe_only`, `registered_tools`, `inventory`, `analysis`, `resources`, `active_operations`, `recent_activity`, `mcp_sessions`, `audit_summary`, `wch_lock_active`, `auth_required`, `copilot_gate_enabled`, `pending_approvals`) | Includes read-only `devices_map_preview` when `--devices` is set; bounded 16 KiB tool argument/result previews |
| `GET /api/tools` | Multiplexed MCP tool descriptors (`name`, `description`, `inputSchema`) | Combines live hardware + analysis `tools/list` |
| `GET /api/resources` | Cached MCP resource descriptors (`uri`, `name`, `description`, `mimeType`) | Mirrors upstream `resources/list` (`bench://config`) |
| `GET /api/resources/read` | Read a registered MCP resource (`?uri=bench://config`) | Streams `op_started`/`op_finished` into Live Feed |
| `POST /api/hardware/refresh` | Invoke `list_hardware` and push `inventory` SSE | Coalesced so concurrent tabs share one USB/toolchain probe |
| `POST /api/bridge/reconnect` | Re-attempt hardware stdio ownership when disconnected | No-op when connected; refuses while the previous session is still closing; never replays startup clearance |
| `POST /api/analysis/reconnect` | Re-attempt analysis stdio connection when disconnected | No-op when connected; refuses while the previous session is still closing; never interrupts hardware |
| `POST /api/tools/{tool_name}` | Invoke a registered hardware or analysis MCP tool (`{ "arguments": { ... } }`) | Routes to `McpBridge` or `AnalysisBridge`; normalizes errors into `{ ok: false, error_code, message, audit_id }` |
| `GET /api/artifacts` | List `workspace/`, `workspace/dumps/`, and published `analysis_cache/{scripts,extracted}/` regular files | Pairs dumps with valid `.verified.json` metadata; excludes `serial_raw` from `binary_images`. Published cache listings are bounded. |
| `GET /api/artifacts/hex` | Range-sliced bytes (`path`, `offset`, `length` 1..65536) | Returns `bytes[]`, `total_size`, `slice_sha256` at the size observed on open. Returns 409 if the artifact shrinks or changes without growing during the read. |
| `GET /api/artifacts/strings` | Streaming ASCII string extraction (`path`, `min_len` 3..64, `q`, `limit` 1..500); case-insensitive filters search full strings and preserve spaces | Returns `{ offset, text }[]` for direct hex jump; `truncated` indicates additional matches or unscanned bytes beyond the cap. Returns 409 if the file changes during scanning. |
| `GET /api/artifacts/can` | Paginated bench CAN capture, transmit, and UDS `.jsonl` reader (`path`, `offset`, `limit` 1..500, `arb_id`, `data_q`, `dbc`) | Filters IDs and payload hex case-insensitively. Reads up to the file size at open, skips malformed or oversized rows, and optionally decodes classic CAN frames using Windows-1252 DBC. Concurrent and later pages of an unchanged log share one bounded index per filter. Returns 409 if the log shrinks or changes without growing during the read. |
| `GET /api/artifacts/download` | Safe streaming download from `HWBENCH_WORKSPACE` | Regular file via `O_NOFOLLOW`, `Content-Disposition: attachment`; streams up to the size at open and closes the descriptor on completion or abort. |
| `POST /api/artifacts/upload` | Safe exclusive streaming upload (Windows-1252 `.dbc` ≤ 1 MiB, `.bin` ≤ 64 MiB) | Copies `.bin` in 64 KiB blocks; rejects invalid DBCs and duplicate frame IDs. Publishes and emits `artifact_changed` SSE only after the complete file is synced to disk. Requires Linux with `/proc` mounted and a workspace filesystem that supports hard links. |
| `GET /api/artifacts/diff` | Offline streaming binary diff (`path_a`, `path_b`, `max_regions` 1..1000, optional `pad_byte` 0..255) | Works in Observer Mode; returns SHA-256s, Shannon entropy delta, differing bytes/ratio, and coalesced region previews. |
| `GET /api/artifacts/hex_diff` | Synchronized side-by-side hex diff slice (`path_a`, `path_b`, `offset`, `length` 1..65536, optional `pad_byte`) | Returns aligned `bytes_a`/`bytes_b` and `diff_indices` for synchronized hex diffing in `ArtifactsView`. |
| `GET /api/artifacts/can/diff` | Offline CAN A/B differential analyzer (`baseline`, `action`) | Isolates new/disappeared arbitration IDs, novel bit-flip masks, rolling counters, DLC changes, and Hz deltas. |
| `GET /api/audit` | Grouped `write_audit.jsonl` transactions + audit summary | Read-only incremental tailer (with `st_size` + 50 ms settle anti-racy-stat marker check); `Cache-Control: no-store`. Unreadable state, malformed history, an incomplete trailing line, and unresolved transactions or markers block writes in the panel. Valid history remains available. |
| `GET /api/session/report` | Self-contained Markdown session lab report (`download`, `limit` 1..2000) | Combines live + persisted `workspace/.panel/activity_journal.jsonl` timeline with authoritative `.verified.json` SHA-256s, discovered headers, Ghidra annotations, and `.audit/write_audit.jsonl` citations. |
| `GET /api/approvals` / `POST /api/approvals/{id}/decide` | List pending Co-Pilot Gate requests and atomically `approve` or `deny` (single-winner across browser tabs) | Active only when started with `--copilot-gate`; image writes bind preview SHA-256 into FastMCP `expected_sha256`. |

### 3.2 Server-Sent Events (`GET /api/events`)
Emits `text/event-stream` with 15 s keepalive comments. A stream that falls more than 256 frames behind closes so the browser reconnects and gets a fresh status snapshot. Event types:
- `status` — full `PanelStatus` snapshot (sent immediately on connect and on bridge/latch transitions), with active operations ordered newest first
- `inventory` — updated `HardwareInventory` after `list_hardware`
- `analysis_status` — companion `bench-analysis-mcp` connection, tool-list, and error state transitions
- `op_started` — `{ operation, wch_lock_active }` when UI or MCP agent starts any tool (includes bounded input arguments & `session_id`)
- `op_finished` — `{ activity, wch_lock_active }` on completion/error (includes bounded arguments, bounded result or error message, and extracted `artifact_paths`)
- `mcp_sessions` — `{ mcp_sessions }` when AI MCP clients connect/call/disconnect on `/mcp`
- `audit_append` — versioned `{ summary }` when the ledger, markers, or readability change. Its `epoch` and `revision` match `/api/audit` and `/api/status`. The panel fetches full history only when the Audit Ledger tab needs it; `inventory.write_audit_latched` remains the writer's independent gate state.
- `artifact_changed` — `{ workspace_dir }` when listed artifacts change in `workspace/`, `workspace/dumps/`, or published `analysis_cache/{scripts,extracted}/`, or the workspace is replaced.
- `approval_requested` / `approval_resolved` — Co-Pilot Gate approval prompt created or resolved (`approved`, `denied`, `timeout`, `cancelled`).

### 3.3 MCP Streamable HTTP Proxy (`POST /mcp`, `DELETE /mcp`, `GET /mcp`)
JSON-RPC 2.0 endpoint (negotiating `protocolVersion` `"2025-11-25"`, `"2025-06-18"`, or `"2025-03-26"` per session so editors like Zed and newer MCP clients both connect cleanly while mismatched headers on an active session still return `400`) for single UTF-8 messages up to 4 MiB, with tools and resources capabilities (`GET /mcp` validates any `Mcp-Session-Id`/`MCP-Protocol-Version` header and returns `405 Method Not Allowed` with `Allow: POST, DELETE` because this proxy returns JSON responses to `POST` rather than offering a standalone `/mcp` SSE stream):
- `initialize` issues a server-generated `Mcp-Session-Id` (with idle-first session eviction at `_MAX_MCP_SESSIONS`); subsequent requests require an active session. DELETE closes it, and requests for closed sessions return 404.
- JSON-RPC client responses and notifications (e.g. `notifications/initialized`) return `202 Accepted`; explicit `"params": null` returns `-32602`, while omitted `"params"` defaults to `{}` and `"arguments": null` on `tools/call` defaults to `{}`. `ping` returns `{}`.
- `resources/list` (rejects non-empty pagination `cursor` with `-32602`), `resources/read` — forwards to `waveshare-bench-mcp` (`bench://config`) and streams live spectator events
- `tools/list` (rejects non-empty pagination `cursor` with `-32602`) — multiplexes live hardware and analysis tools, preserving upstream input and output schemas.
- `tools/call` — forwards upstream structured data, content blocks, metadata, and tool errors (normalizing unknown/malformed inputs and gated writes). Panel activity is tracked separately with bounded previews.

---

## 4. Dark-Mode Frontend Specification (`frontend/`)

### 4.1 Design System & Responsiveness (`src/styles/tokens.css`, `src/lib/store.svelte.ts`)
- **Palette:** High-contrast dark instrument theme (`#090b0f` canvas, `#0f131a` panel, `#151b24` surface, `#232c3b` 1 px borders) with tabular monospace numerals (`font-variant-numeric: tabular-nums`) and semantic accents only (cyan = read/active, emerald = verified/read-only/clear, amber = write armed/warnings, crimson = latch/danger/`post_transmit_error`).
- **Reactivity & Motion:** Single SSE-fed Svelte 5 `$state` rune store (`BenchStore`); 200 ms elapsed timer runs *only* while an operation is active (0% idle CPU); GPU-composited transitions (`fly`, `slide`, `scale`, `arrivalFlash`) honoring `prefers-reduced-motion`.
- **Keyboard & Tab Persistence:** `Ctrl+K` / `Cmd+K` opens the Command Palette (jump to any tab, artifact, or action); `Alt+1`..`Alt+8` switches workbench tabs (`Live Feed` is the default landing tab). Visited tabs remain mounted via `[hidden]` (`App.svelte`) so in-progress form fields, hex views, and Ghidra inspection state survive tab switches.

### 4.2 Views & Bench Widgets

| Component / View | Capabilities & Domain Details |
|---|---|
| **Live MCP Feed (Default)** (`LiveFeedView.svelte`, `narrator.ts`) | Dual-pane Active Co-Pilot Workbench: compact stream toolbar (`All/Agent/Manual/System`, `Errors`, search, `Grouped/Flat`, pause/resume with `+N` counter, clear/restore), left **Grouped Plain-English Mission Timeline** (pinned in-flight ops + collapsible workflow episodes by target bus/binary anchored to oldest op ID, memoized plain-language narration across all 42 tools, arrow-key navigation), and right sticky **Verbose Evidence Inspector** (`Follow Live` / pinned toggle, Co-Pilot Handoff bar for 1-click takeover in UART/CAN/SPI/JTAG/Ghidra/Hex/Audit, and `Decoded Output | Raw MCP JSON` switcher) |
| **Top Bar & Co-Pilot Gate Bar** (`TopBar.svelte`, `CoPilotApprovalBar.svelte`) | Three-zone header: ownership, startup write policy, and clickable audit status (`Clear`, `Pending`, `Incomplete`, or `Blocked`); live operation and elapsed time open the Live Feed; optional `Co-Pilot Gate` badge + approval prompt bar (`Approve & Execute` / `Deny` with SHA-256 preview); `Manual` / `Spectator`, Bench Info (with **Export Lab Report (.md)**), and Command Palette controls. |
| **Hardware Rail** (`HardwareRail.svelte`, `Ch347DipSvg.svelte`) | Context-adaptive 284 px collapsible rail: on `Live Feed`, shows full physical bench cards (`CH347T/F` red DIP SVG + `1a86` lock badge, Isolated Multi-Bus FT232RL, USB-CAN-A with copyable `devices.yaml` snippet, Flipper Zero) that highlight live with directional action cues (`TX → UART`, `RX ← SPI`, etc.) when touched by an in-flight call; on any **manual tab**, adapts into Co-Pilot Mode (compact hardware strip above + persistent plain-English **Live Agent Story** stream below with 1-click jump to the Verbose Inspector) |
| **Error Action Cards** (`ErrorBanner.svelte`, `narrator.ts`) | Renders structured error cards for every upstream `error_code` with tailored remediation guidance for hardware/latch/CH347-mode/write-gate/CAN/Co-Pilot-Gate (`approval_denied`/`approval_timeout`/`approval_cancelled`)/panel (`spectator_locked`/`untrusted_host`/`observer_mode`)/analysis/sandbox/Ghidra failures: `wrong_adapter_mode` renders target CH347 DIP switch + power-cycle step; `post_transmit_error` renders crimson **TRANSMITTED AT HOST — DO NOT RESEND** alert with `audit_id` link; `indeterminate_*` / `can_restore_failed` provides `--resolve-indeterminate` guidance and jumps to Audit |
| **UART Tab** (`UartView.svelte`) | `capture_serial` (300..2M baud, 7/8-bit, N/E/O, 1/2 stop, `idle_timeout_sec`, `stop_on_regex`, UTF-8/Hex preview, clickable `workspace_rel_path` hex jump), `estimate_uart_baud` (animated printable-ratio bar chart + 1-click apply), gated `write_serial` (`serial_tx`, 4096 B counter, `\r\n`, `read_back_sec` up to 60s + `idle_timeout_sec` / `stop_on_regex`, clickable `workspace_rel_path` hex jump, RS485 `read_back_notice`), and gated **Modbus RTU Poller** (`modbus_rtu_poll`, FC `0x01`–`0x04`, slave `1..247`, CRC/echo badges, decoded hex/dec/signed/binary register & coil table) |
| **CAN Tab** (`CanView.svelte`) | `listen_can` (persistent **SILENT MODE · UNCONFIRMED** badge, exact 12 Waveshare bitrates, `variable`/`fixed20`, workspace `.dbc` selector, Arb ID filter chips, per-ID **frequency/period/changing-byte-mask summary table**, **byte-change diff highlighting** vs. previous frame per ID, expandable DBC signal JSON, `trailing_candidate_bytes`), saved `.jsonl` log loader, gated `send_can_frames` (1–16 frame builder), gated **UDS Diagnostic Console** (`uds_request`) & **Guided 0x22 DID Sweep** (`uds_sweep_dids` ≤ 32 DIDs with ECU ID preset and positive/NRC/ASCII table), and offline **CAN Log A/B Differential Analyzer** |
| **SPI Flash Tab** (`SpiView.svelte`) | `probe_spi_flash` (exact 8 `flashrom` `spispeed` tokens, `voltage_warning`, clickable multi-chip `-c` picker), gated `dump_spi_flash_verified` (`spi_acquire`, dual-read SHA-256 badge), gated `write_spi_flash_verified` (`spi_program`, `.bin` selector, `0xFF` padding warning), gated `erase_spi_flash_chip` (`spi_erase`, auto-fill SHA-256 from `dumps/*.verified.json`, 11 qualified ≤ 16 MiB linear NOR allowlist notice) |
| **JTAG / SWD Tab** (`JtagView.svelte`) | `jtag_probe_and_dump` (`SWD` ≤ 5000 kHz / `JTAG`, `probe_only` vs. `dump_memory`, `target_cfg`, TAP IDs, `target_state_before` / `target_left_halted`, OpenOCD log tail), gated `control_jtag_target` (`halt`/`resume`/`reset`/`reset_halt`), gated `jtag_write_image` (`jtag_program`, `ram_download` vs. `flash_program` qualified `nRF52832` & `STM32F1x` SWD profiles) |
| **Analysis & Ghidra Tab** (`AnalysisView.svelte`) | Interactive firmware RE cockpit backed by `bench-analysis-mcp`: binary selector & `bench://config` viewer; zero-JVM triage (`inspect_binary_headers`, visual color-coded **Shannon Entropy bar & region map**, ASCII/UTF-16LE strings scanner, `binwalk` v2/v3 unpacker, **Bootloader / IHEX / SREC Dump Reconstructor**); on-demand **Headless PyGhidra Explorer** (SLEIGH language search, project cache open/reanalyze, `analyze` toggle & `analysis_timeout_sec` `5..600s` + `analyzed`/`analysis_timed_out` badges, on-demand raw firmware tools bar for `re_define_function`/`re_read_memory`/`re_search_bytes`/`re_analyze_range`, function directory + string xrefs, C decompiler, disassembly, clickable xrefs, persistent inline function rename/comment + **Rich Ghidra Annotations** for `re_label_address`/`re_define_struct`/`re_retype_function`); and **Sandboxed Python Runner** (`run_analysis_python` with up to 64 read-only inputs, 128 MiB `/work` tmpfs, presets, `stdout`/`stderr`, and saved outputs) |
| **Artifacts & Hex** (`ArtifactsView.svelte`, `HexViewer.svelte`) | Workspace & published `analysis_cache/{scripts,extracted}` file browser with kind filters, `.verified.json` badges, 1-click **Analyze** jump into `AnalysisView` and **CAN Viewer** jump for `can_log`/`uds_*.jsonl`, drag-and-drop `.dbc` (≤ 1 MiB) / `.bin` (≤ 64 MiB) upload, paginated 16-byte/row **Hex + ASCII inspector**, and synchronized **Side-by-Side Binary & Hex Diff** viewer with optional `0xFF` SPI tail pad and clickable diff region jumps |
| **Audit Ledger** (`AuditView.svelte`) | Live SSE-tailed `write_audit.jsonl` grouped by `audit_id` with phase filter chips, latch banner, outstanding-marker indicators, and expandable `target` / `input_sha256` / `invocations` traces |

---

## 5. Configuration & CLI Reference (`bench-panel`)

Resolution order: CLI flag > environment variable > default. See [`../LAUNCH_OPTIONS.md`](../LAUNCH_OPTIONS.md) for the complete cross-component CLI/env reference and launch recipes.

| Setting | CLI Flag | Environment Variable | Default |
|---|---|---|---|
| Bind host | `--host` | `BENCH_PANEL_HOST` | `0.0.0.0` (LAN) |
| Listen port | `--port` | `BENCH_PANEL_PORT` | `8745` |
| Workspace | `--workspace` | `HWBENCH_WORKSPACE` | `./workspace` |
| Devices map | `--devices` | `HWBENCH_DEVICES` | bundled `FastMCP` map |
| Upstream MCP dir | `--mcp-dir` | `BENCH_PANEL_MCP_DIR` | auto-detects sibling `../FastMCP` |
| Upstream MCP cmd | `--mcp-cmd` | `BENCH_PANEL_MCP_CMD` | unset |
| Analysis MCP dir | `--analysis-dir` | `BENCH_PANEL_ANALYSIS_DIR` | auto-detects sibling `../analysis-mcp` |
| Analysis MCP cmd | `--analysis-cmd` | `BENCH_PANEL_ANALYSIS_CMD` | unset |
| Disable analysis | `--disable-analysis` | `BENCH_PANEL_DISABLE_ANALYSIS` | `false` |
| Sandboxed Ghidra | `--sandbox-ghidra` | `BENCH_PANEL_SANDBOX_GHIDRA` | `false` |
| Co-Pilot Gate | `--copilot-gate` | `BENCH_PANEL_COPILOT_GATE` | `false` |
| Co-Pilot Gate timeout | `--copilot-gate-timeout` | `BENCH_PANEL_COPILOT_GATE_TIMEOUT` | `60` (`5..300` s) |
| Observer only | `--observe-only` | — | `false` |
| Optional auth token | `--auth-token` | `BENCH_PANEL_AUTH_TOKEN` | unset (none) |
| Extra allowed hosts | `--allowed-hosts` | `BENCH_PANEL_ALLOWED_HOSTS` | unset (localhost + IP literals) |
| Write policy pass-through | `--allow-writes` / `--no-allow-writes`, `--write-capabilities`, `--resolve-indeterminate` / `--no-resolve-indeterminate` | `HWBENCH_*` | read-only (`false`, none) |

---

## 6. Verification

From `webpanel/`:

```bash
# Backend regression suite (workspace confinement, DBC decode, audit tailing,
# mocked Bridge + /mcp proxy, CSRF + auth guards, and live stdio FastMCP smoke test)
uv sync --locked --extra dev
uv run --locked --extra dev pytest
uv run --locked --extra dev ruff check backend

# Frontend strict TypeScript/Svelte check & static bundle rebuild
npm --prefix frontend install
npm --prefix frontend run check
npm --prefix frontend run build
```
