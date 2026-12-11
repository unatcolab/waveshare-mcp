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

`waveshare-bench-mcp` enforces a single-owner workspace invariant via exclusive non-blocking locks on `HWBENCH_WORKSPACE` and its audit ledger. The web panel preserves that invariant with two automatic operating modes:

### 1.1 Bridge + Companion Multiplexing + Proxy Mode (Default)
- Spawns **one** `waveshare-bench-mcp` stdio child process via `mcp.client.stdio.stdio_client` + `mcp.ClientSession` inside an owned background task (`backend/src/bench_panel/bridge.py`).
- Independently spawns and supervises the `bench-analysis-mcp` companion (`backend/src/bench_panel/analysis_bridge.py`) as a separate process that receives only `--workspace` (and optional `--sandbox-ghidra`) with all `HWBENCH_*` and `BENCH_PANEL_AUTH_TOKEN` env vars stripped. `run_analysis_python` and `unpack_firmware_signatures` always run inside fail-closed `bwrap`, read-only triage probes (`file`/`readelf`/`binwalk`) use `bwrap` when available (fail-closed with `BENCH_ANALYSIS_SANDBOX_PROBES=1`), and `--sandbox-ghidra` isolates the Headless Ghidra worker (`ghidra_worker.py`) in its own `bwrap` namespace; use `--analysis-cmd` under a separate OS user or container if you also want dedicated UID/device isolation on the outer companion process.
- Hydrates `tools/list` (determining which of the 16 hardware MCP tools are registered under the immutable startup write policy + up to 26 companion analysis/Ghidra/sandbox tools, 42 total) and `resources/list` (`bench://config`), then runs an initial `list_hardware` census.
- Serves both:
  - The browser cockpit (`/`, `/api/*`, `/api/events` SSE)
  - The shared **MCP Streamable HTTP proxy** (`/mcp`) so external AI agents (Claude, Codex, Antigravity, etc.) and a human operator share the **same** single `waveshare-bench-mcp` + `bench-analysis-mcp` stack behind one URL without `flock` collisions.
- Tracks every active operation (`source: "web-ui" | "mcp-client" | "system"`), lock/category group (`uart`, `wch`, `census`, `analysis`, `ghidra`, `sandbox`), and elapsed time, streaming live updates to all connected browsers via SSE.
- `notifications/cancelled` returns `202` and revokes the matching pre-forward Co-Pilot request in the same MCP session, including during image preview. Neither cancellation nor an HTTP waiter leaving aborts already-forwarded work. Concurrent inventory refreshes share one upstream request. Observed stdio closure immediately stops new calls and hides the disconnected bridge's catalog; reconnect waits for both the old transport and its requests to finish.
- Discovery is limited to 64 pages and 1,024 entries per catalog. A closed transport, repeated cursor, duplicate name, or exceeded limit prevents publishing a partial tool catalog. If only resource discovery fails and the transport is still live, the panel advertises no resources and lets the upstream resolve explicit reads.
- Initialization and discovery failures are reported before SDK cleanup finishes. Startup has a 20-second deadline; a timeout stops the unfinished attempt and reports if it is still closing. Reconnect waits for the child to exit without interrupting SDK shutdown. Hardware disconnect reporting does not delay child exit while a browser status snapshot is waiting on audit I/O.
- The startup banner and status snapshots identify launch executables without their arguments or environment. Stdio lifecycle errors report the phase and error category, not raw subprocess or peer error text. Tool responses retain their normal error details.

### 1.2 Observer Mode (`--observe-only` or Automatic Fallback)
- Entered explicitly via `--observe-only`, or automatically if `waveshare-bench-mcp` cannot take workspace ownership (for example, when another MCP server holds the workspace lease or `--mcp-dir` is unavailable).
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
   - Optional `--auth-token` / `BENCH_PANEL_AUTH_TOKEN` (valid UTF-8, ≤ 512 characters, no `\r`/`\n` line breaks) protects `/api/*` and `/mcp` via `Authorization: Bearer <token>`, `X-Bench-Token`, `HttpOnly; SameSite=Strict` `bench_token` cookie (`POST /api/auth/login`), or `?token=` (for `EventSource` SSE), compared in UTF-8 bytes with `hmac.compare_digest` (never leaked to child MCP environments). RFC 6265 cookie-safe tokens are stored verbatim in `bench_token`; tokens with non-cookie-safe characters (such as spaces, quotes, semicolons, or non-ASCII UTF-8) are stored as URL-safe base64 and decoded on verification.
   - Security headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: same-origin`) are set on all responses.
3. **Zero-Interference Audit Tailing (`backend/src/bench_panel/audit_tail.py`):**
   - Opens `workspace/.audit` and `write_audit.jsonl` strictly `O_RDONLY | O_NOFOLLOW`.
   - Never acquires `flock`, never writes/truncates the ledger, and never creates files or directories inside `.audit/`.
   - Parses only complete `\n`-terminated records (≤ 1 MiB per line), groups them by canonical `audit_id`, detects `.write_audit.outstanding.*` markers read-only, and computes `latched` / `unresolved_ids`.
   - On ledger growth, verifies the full previously indexed byte prefix via SHA-256 for ledgers up to 1 MiB and O(1) head/midpoint/tail boundary samples for larger ledgers before applying appended records. Reads with an inconsistent version keep the last coherent history and block writes until a later refresh.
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
| `POST /api/auth/login` | Validate `--auth-token` and set `HttpOnly` cookie | ≤ 512-char UTF-8 token (exact or whitespace-stripped match), `SameSite=Strict`, constant-time check; URL-safe base64 cookie encoding for non-cookie-safe tokens |
| `GET /api/status` | Full panel snapshot (`mode`, `connected`, `observe_only`, `registered_tools`, `inventory`, `analysis`, `resources`, `active_operations`, `recent_activity`, `mcp_sessions`, `audit_summary`, `wch_lock_active`, `auth_required`, `copilot_gate_enabled`, `pending_approvals`) | Includes read-only `devices_map_preview` when `--devices` is set; bounded 16 KiB tool argument/result previews (nested strings clipped at 8 KiB) |
| `GET /api/tools` | Multiplexed MCP tool descriptors (`name`, `description`, `inputSchema`, plus `outputSchema`, `annotations`, `title`, `icons`, `_meta` when present) | Combines live hardware + analysis `tools/list` |
| `GET /api/resources` | Cached MCP resource descriptors (`uri`, `name`, `description`, `mimeType`) | Mirrors upstream `resources/list` (`bench://config`) |
| `GET /api/resources/read` | Read an MCP resource URI (`?uri=bench://config`, forwarding explicit valid URIs including unlisted/linked resources) | Streams `op_started`/`op_finished` into Live Feed |
| `POST /api/hardware/refresh` | Invoke `list_hardware` and push `inventory` SSE | Coalesced so concurrent tabs share one USB/toolchain probe |
| `POST /api/bridge/reconnect` | Re-attempt hardware stdio ownership when disconnected | No-op when connected; refuses while the previous session is still closing; never replays startup clearance |
| `POST /api/analysis/reconnect` | Re-attempt analysis stdio connection when disconnected | No-op when connected; refuses while the previous session is still closing; never interrupts hardware |
| `POST /api/tools/{tool_name}` | Invoke a registered hardware or analysis MCP tool (`{ "arguments": { ... } }`) | Routes to `McpBridge` or `AnalysisBridge`; normalizes errors into `{ ok: false, error_code, message, audit_id }` |
| `GET /api/artifacts` | List `workspace/`, `workspace/dumps/`, and published `analysis_cache/{scripts,extracted}/` regular files | Returns 409 if an opened workspace root, dumps directory, or analysis cache bucket or its parent is replaced during the scan. Pairs dumps with stable `.verified.json` receipts that match the path and size; lists the recorded digest without rehashing the dump. Standalone receipts are not verified artifacts. Excludes `serial_raw` from `binary_images` and bounds cache scans and results per bucket. |
| `GET /api/artifacts/hex` | Range-sliced bytes (`path`, `offset`, `length` 1..65536, optional `revision`) | Returns `bytes[]`, `total_size`, `slice_sha256` and a `revision` for the opened file version. Returns 409 if the file or workspace changes during a read, or if the revision-pinned artifact changes, disappears, or ceases to be a regular file between requests. |
| `GET /api/artifacts/strings` | Streaming ASCII string extraction (`path`, `min_len` 3..64, `q`, `limit` 1..500, optional `revision`) | Returns `{ offset, text }[]` and the same file revision as the hex endpoint. Pass the hex revision to keep offsets tied to the displayed bytes. Returns 409 for a stale revision (including disappeared or non-regular replacement) or a change during the read; stops scanning on disconnect. `truncated` indicates additional matches or unscanned bytes beyond the cap. |
| `GET /api/artifacts/can` | Paginated bench CAN capture, transmit, and UDS `.jsonl` reader (`path`, `offset`, `limit` 1..500, `arb_id`, `data_q`, `dbc`, optional `revision`) | Filters IDs and payload hex case-insensitively. The revision binds the log, normalized filters, and optional Windows-1252 DBC. Returns 409 if a pinned input or workspace changes, disappears, or ceases to be a regular file; restart without the revision for a new selection. Skips malformed JSONL rows, including duplicate JSON object keys and conflicting DLC and payload length. Exact totals require a complete index; returns 413 above 128 MiB or 1,000,000 record reads (including discarded input). Concurrent and later pages of an unchanged log share an index per filter, independent of decoding. Disconnect stops the request's scan or wait without cancelling other readers. |
| `GET /api/artifacts/download` | Safe streaming download from `HWBENCH_WORKSPACE` | Regular file via `O_NOFOLLOW`, `Content-Disposition: attachment`; returns 409 for a change detected before headers and checks the current path and workspace before sending each chunk, aborting on change. Completion, disconnect and cancellation close the pinned descriptors after in-flight file I/O finishes. |
| `POST /api/artifacts/upload` | Safe exclusive streaming upload (Windows-1252 `.dbc` ≤ 1 MiB, `.bin` ≤ 64 MiB) | Requires one multipart `file` field and a closing boundary. Copies `.bin` in 64 KiB blocks; rejects invalid DBCs and duplicate frame IDs. Before publication, cancellation discards the upload after any in-flight spool I/O finishes. Once handed to the publisher, the upload finishes even if the request is cancelled. Success and `artifact_changed` SSE require the file and directory to be synced and the published entry to be verified in the current workspace. Returns 409 if the workspace directory or the published entry changes during publication. Requires Linux with `/proc` mounted and a workspace filesystem that supports hard links. |
| `GET /api/artifacts/diff` | Offline streaming binary diff (`path_a`, `path_b`, `max_regions` 1..1000, optional `pad_byte` 0..255) | Works in Observer Mode. Returns SHA-256s, Shannon entropy delta, differing bytes/ratio, coalesced region previews, and a `revision` for this ordered file pair and padding mode. Returns 409 if either path or workspace changes during the comparison and 413 if either file exceeds 128 MiB. Stops scanning on disconnect. |
| `GET /api/artifacts/hex_diff` | Side-by-side hex diff slice (`path_a`, `path_b`, `offset`, `length` 1..65536, optional `pad_byte` and `revision`) | Returns aligned `bytes_a`/`bytes_b`, `diff_indices`, and the current pair revision. Returns 409 for a change during a read. Pass the summary revision on later pages to get 409 if an input or workspace changes, disappears, or ceases to be a regular file between requests. |
| `GET /api/artifacts/can/diff` | Offline CAN A/B differential analyzer for passive captures (`baseline`, `action`) | Detects novel bytes, frequency shifts, per-kind (`data` vs `RTR`) DLC changes (`dlc_changed`), and data/RTR frame-kind transitions (`rtr_changed`). Returns 400 for transmit logs and direction-tagged UDS transcripts encountered in the scan, 409 if an input changes, and 413 for a capture over 128 MiB. Stops scanning on disconnect. A cap of 500,000 frames or 1,000,000 record reads per capture limits evidence: an incomplete scan cannot establish missing IDs, rates or unchanged traffic, and an incomplete baseline cannot establish payload novelty. |
| `GET /api/audit` | Newest-first page of `write_audit.jsonl` transactions and audit summary | `offset`, `limit` (50 by default, 1–100), optional `phase` and `q` (ID, tool, or error; a complete ID matches that transaction only). Returns `total_matched` and per-transaction `tx_revision` (incremented when a transaction receives new records or its unfinalized marker toggles). Each response is a single revision; offsets can move when the ledger changes. A workspace, `.audit`, or ledger replacement, or a ledger edit after its sample, leaves the last verified entries in place and marks the read unavailable. Unreadable or incomplete history and unresolved transactions or markers block writes in the panel. |
| `GET /api/audit/{audit_id}` | One transaction's target, invocations, diagnostics, and recent phases | Optional zero-based `record` fetches exactly one decoded phase record in ledger order. Both forms include `epoch`, `revision`, and `tx_revision`, and return 404 when the ID or record is absent. |
| `GET /api/session/report` | Self-contained Markdown session lab report (`download`, `limit` 1..2000) | Selects the newest distinct live and persisted operations by completion time, then renders them oldest first. Reads artifact listings, the persisted journal, and audit evidence from one workspace root; live activity and hardware inventory describe the panel session. Returns 409 if the workspace binding changes during audit sampling or by report completion, or an artifact directory is replaced during inventory collection. An unreadable ledger is marked unavailable without exporting cached audit rows as current evidence. |
| `GET /api/approvals` / `POST /api/approvals/{id}/decide` | List pending Co-Pilot Gate requests and atomically `approve` or `deny` (single-winner across browser tabs) | Active only when started with `--copilot-gate`. Image writes require a current workspace image before prompting. The bridge verifies the image and workspace revisions again before forwarding, and FastMCP verifies the approved SHA-256 against the staged bytes. Client disconnect, session cancellation or loss of hardware ownership prevents forwarding until the bridge starts the upstream call. |

CAN playback preserves DBC choice labels. Decoded integers outside the JavaScript
safe integer range are exact decimal strings. Non-finite signals and integers
outside finite binary64 magnitude are `null`; neighboring signals and raw bytes
are preserved.

CAN diff rates estimate host receipt rather than on-bus timing. An ID needs a
timestamp on every frame and a positive span. Ties are allowed for batched reads;
a backwards timestamp anywhere in a capture invalidates its rates.

### 3.2 Server-Sent Events (`GET /api/events`)
Emits `text/event-stream` with 15 s keepalive comments. A stream closes on peer disconnect, after 256 queued frames or 4 MiB of queued frame data are exceeded, or if a write or initial snapshot stalls for 15 s. Concurrent stream openings share one initial status read. The browser reconnects for fresh state. On graceful `bench-panel` shutdown, open streams close and new streams receive 503. Pending Co-Pilot approvals are revoked before the server waits for already-forwarded requests.

Event types:
- `status` — full `PanelStatus` snapshot (sent immediately on connect and on bridge/latch transitions), with active operations ordered newest first
- `inventory` — updated `HardwareInventory` after `list_hardware`
- `analysis_status` — companion `bench-analysis-mcp` connection, tool-list, and error state transitions
- `op_started` — `{ operation, wch_lock_active }` when UI or MCP agent starts any tool (includes bounded input arguments & `session_id`)
- `op_finished` — `{ activity, wch_lock_active }` on completion/error (includes bounded arguments, bounded result or error message, and extracted `artifact_paths`)
- `mcp_sessions` — `{ mcp_sessions }` when AI MCP clients connect/call/disconnect on `/mcp`
- `audit_append` — versioned `{ summary }` when the ledger, markers, or readability change, including while the filesystem watch is being retried. Its `epoch` and `revision` match `/api/audit` and `/api/status`. The panel fetches full history only when the Audit Ledger tab needs it; `inventory.write_audit_latched` remains the writer's independent gate state.
- `artifact_changed` — `{ workspace_dir }` when listed artifacts change in `workspace/`, `workspace/dumps/`, or published `analysis_cache/{scripts,extracted}/`, when the workspace disappears, and after the filesystem watch attaches or reattaches. The last refresh covers files published before the watch was armed.
- `approval_requested` / `approval_resolved` — Co-Pilot Gate approval prompt created or resolved (`approved`, `denied`, `timeout`, `cancelled`).

### 3.3 MCP Streamable HTTP Proxy (`POST /mcp`, `DELETE /mcp`, `GET /mcp`)
JSON-RPC 2.0 endpoint (negotiating `protocolVersion` `"2025-11-25"`, `"2025-06-18"`, or `"2025-03-26"` per session so editors like Zed and newer MCP clients both connect cleanly while mismatched headers on an active session still return `400`) for single UTF-8 messages up to 4 MiB, with tools and resources capabilities (`GET /mcp` validates any `Mcp-Session-Id`/`MCP-Protocol-Version` header and returns `405 Method Not Allowed` with `Allow: POST, DELETE` because this proxy returns JSON responses to `POST` rather than offering a standalone `/mcp` SSE stream):
- `initialize` issues a server-generated `Mcp-Session-Id`. At capacity, the panel evicts the least-recently-used idle session first, then one awaiting Co-Pilot approval if necessary. If every session has work already forwarded upstream, initialization returns 503 with `Retry-After`. DELETE and eviction cancel pending approvals; closed sessions return 404 on new requests, and forwarded operations can finish independently.
- Valid client responses and notifications return `202 Accepted` with no body. Success responses require an ID and an object result; errors require an integer code and string message (`"id": null` is accepted on client error responses). Request and response fields cannot be mixed. Optional `"_meta": null` and cancellation `"reason": null` are accepted; malformed cancellation notifications do not revoke pending work.
- `initialize` requires a non-empty version string; unsupported offers negotiate the latest supported version. Subsequent requests without a version header use their session's negotiated version. Duplicate session or version headers are rejected.
- Explicit `"params": null` on requests returns `-32602`; omitted `"params"` defaults to `{}` and `"arguments": null` on `tools/call` defaults to `{}`. Task augmentation is not advertised and non-null `"task"` parameters return `-32601` without forwarding (`"task": null` is accepted as absent). `ping` returns `{}`.
- In-flight request IDs are unique per session across methods; duplicates return 409 (`-32600`) without forwarding or replacing the original. String and integer IDs remain distinct. Requests that await tool or resource work hold their IDs and capacity until the HTTP handler and any owned upstream task finish, even if the client leaves or deletes its session. Limits are 32 such requests per session and 256 across the proxy; excess gets 503 with `Retry-After`. New IDs for synchronous calls such as `ping` do not consume a slot.
- `resources/list` (rejects non-empty pagination `cursor` with `-32602`), `resources/read` — forwards explicit reads to the hardware provider, including linked URIs not in the list. MCP reads preserve text, blobs, and metadata supported by the negotiated revision. Panel activity uses a separate bounded preview.
- `tools/list` (rejects non-empty pagination `cursor` with `-32602`) — multiplexes callable hardware and analysis tools, preserving upstream schemas and annotation hints supported by the negotiated revision. Hardware names take precedence, including hardware tools requiring task augmentation. The analysis companion cannot register hardware write-policy names. Tools requiring task augmentation are not listed or forwarded, and catalog annotations do not change approval policy.
- `tools/call` — forwards upstream structured data, content blocks, metadata, and tool errors (normalizing unknown/malformed inputs and gated writes). Co-Pilot approval cannot be forwarded after the client disconnects or the hardware transport is replaced. Panel activity is tracked separately with bounded previews.
- For `2025-03-26` clients, the proxy omits `outputSchema`, `title`, `icons`, and `_meta` from `tools/list`, represents structured results and resource links as text, and omits newer content metadata. `2025-06-18` retains structured results, `outputSchema`, `title`, `_meta`, and resource links without the November revision's `icons`.

---

## 4. Dark-Mode Frontend Specification (`frontend/`)

### 4.1 Design System & Responsiveness (`src/styles/tokens.css`, `src/lib/store.svelte.ts`)
- **Palette:** High-contrast dark instrument theme (`#090b0f` canvas, `#0f131a` panel, `#151b24` surface, `#232c3b` 1 px borders) with tabular monospace numerals (`font-variant-numeric: tabular-nums`) and semantic accents only (cyan = read/active, emerald = verified/read-only/clear, amber = write armed/warnings, crimson = latch/danger/`post_transmit_error`).
- **Reactivity & Motion:** Single SSE-fed Svelte 5 `$state` rune store (`BenchStore`); 200 ms elapsed timer runs *only* while an operation is active (0% idle CPU); GPU-composited transitions (`fly`, `slide`, `scale`, `arrivalFlash`) honoring `prefers-reduced-motion`.
- **Keyboard, Session & Tab Persistence:** `Ctrl+K` / `Cmd+K` opens the Command Palette (jump to any tab, artifact, or action; `Re-scan USB` is hidden in Observer Mode); `Alt+1`..`Alt+8` (ignoring `Ctrl`/`Meta` chords to avoid AltGr conflicts) switches workbench tabs (`Live Feed` is the default landing tab). Visited tabs remain mounted via `[hidden]` (`App.svelte`) so in-progress form fields, hex views, and Ghidra inspection state survive tab switches. Startup connection failures (such as `untrusted_host`) display a dedicated alert card, and `401` responses immediately return to the login prompt while cancelling stale in-flight requests.

### 4.2 Views & Bench Widgets

| Component / View | Capabilities & Domain Details |
|---|---|
| **Live MCP Feed (Default)** (`LiveFeedView.svelte`, `narrator.ts`) | Dual-pane Active Co-Pilot Workbench: compact stream toolbar (`All/Agent/Manual/System`, `Errors`, search, `Grouped/Flat`, pause/resume with `+N` counter, clear/restore), left **Grouped Plain-English Mission Timeline** (pinned in-flight ops + collapsible workflow episodes by target bus/binary anchored to oldest op ID, memoized plain-language narration across all 42 tools, arrow-key navigation), and right sticky **Verbose Evidence Inspector** (`Follow Live` / pinned toggle, Co-Pilot Handoff bar for 1-click takeover in UART/CAN/SPI/JTAG/Ghidra/Hex/Audit, truncation notices when SSE clips nested strings at 8 KiB or payloads at 16 KiB, soft-failure and unconfirmed CAN silent-restore amber badges, and `Decoded Output | Raw MCP JSON` switcher) |
| **Top Bar & Co-Pilot Gate Bar** (`TopBar.svelte`, `CoPilotApprovalBar.svelte`) | Three-zone header: ownership, startup write policy, and clickable audit status (`Clear`, `Pending`, `Incomplete`, or `Blocked`); live operation and elapsed time open the Live Feed; optional `Co-Pilot Gate` badge + scrollable approval prompt bar (`Approve & Execute` / `Deny` with SHA-256 preview, per-decision progress labels, and mandatory explicit acknowledgement checkbox when `arguments_truncated` is set); `Manual` / `Spectator`, Bench Info (with **Export Lab Report (.md)**), and Command Palette controls. |
| **Hardware Rail** (`HardwareRail.svelte`, `Ch347DipSvg.svelte`) | Context-adaptive 284 px collapsible rail: on `Live Feed`, shows full physical bench cards (`CH347T/F` red DIP SVG + `1a86` lock badge, routing `M0` UART-only cards to UART; Isolated Multi-Bus FT232RL; USB-CAN-A with copyable `devices.yaml` setup guidance; Flipper Zero) that highlight live with directional action cues (`TX → UART`, `RX ← SPI`, etc.) when touched by an in-flight call; on any **manual tab**, adapts into Co-Pilot Mode (compact hardware strip above + persistent plain-English **Live Agent Story** stream below with 1-click jump to the Verbose Inspector) |
| **Error Action Cards** (`ErrorBanner.svelte`, `narrator.ts`) | Renders structured error cards for every upstream `error_code` with tailored remediation guidance for hardware/latch/CH347-mode/write-gate/CAN/Co-Pilot-Gate (`approval_denied`/`approval_timeout`/`approval_cancelled`)/panel (`spectator_locked`/`untrusted_host`/`observer_mode`)/analysis/sandbox/Ghidra failures: `wrong_adapter_mode` derives the target CH347 DIP switch from the failing tool (falling back to message text) with power-cycle guidance and a bridge-gated `Re-scan USB` button; `post_transmit_error` renders crimson **TRANSMITTED AT HOST — DO NOT RESEND** alert with `audit_id` link; `indeterminate_*` / `can_restore_failed` provides `--resolve-indeterminate` guidance and jumps to Audit |
| **UART Tab** (`UartView.svelte`) | `capture_serial` (300..2M baud, 7/8-bit, N/E/O, 1/2 stop, `idle_timeout_sec`, `stop_on_regex`, UTF-8/Hex preview, clickable `workspace_rel_path` hex jump), `estimate_uart_baud` (animated printable-ratio bar chart + 1-click apply), gated `write_serial` (`serial_tx`, 4096 B counter, `\r\n`, `read_back_sec` up to 60s + `idle_timeout_sec` / `stop_on_regex`, capture/preview truncation notices, clickable `workspace_rel_path` hex jump, RS485 `read_back_notice`), and gated **Modbus RTU Poller** (`modbus_rtu_poll`, FC `0x01`–`0x04`, slave `1..247`, CRC/echo badges, decoded hex/dec/signed/binary register & coil table) |
| **CAN Tab** (`CanView.svelte`) | `listen_can` (persistent **SILENT MODE · UNCONFIRMED** badge, exact 12 Waveshare bitrates, `variable`/`fixed20`, workspace `.dbc` selector, Arb ID filter chips, per-ID **frequency/period/changing-byte-mask summary table**, **byte-change diff highlighting** vs. previous frame per ID, capture/preview truncation notice with `Open Saved Log`, expandable DBC signal JSON, `trailing_candidate_bytes`), saved `.jsonl` log loader (abort-on-navigate), gated `send_can_frames` (1–16 frame builder), gated **UDS Diagnostic Console** (`uds_request`, auto-RX for `0x7DF`/`0x7E0–0x7E7`, `Host submission incomplete` and `Transcript truncated` badges) & **Guided 0x22 DID Sweep** (`uds_sweep_dids` ≤ 32 DIDs with ECU ID preset and positive/NRC/ASCII table), and offline **CAN Log A/B Differential Analyzer** (`EXT`/`RTR` badges and truncated-scan notices) |
| **SPI Flash Tab** (`SpiView.svelte`) | `probe_spi_flash` (exact 8 `flashrom` `spispeed` tokens, `voltage_warning`, clickable multi-chip `-c` picker), gated `dump_spi_flash_verified` (`spi_acquire`, dual-read SHA-256 badge, unused dump-name suggestion), gated `write_spi_flash_verified` (`spi_program`, `.bin` selector, `0xFF` padding warning), gated `erase_spi_flash_chip` (`spi_erase`, auto-fill SHA-256 from `dumps/*.verified.json`, 11 qualified ≤ 16 MiB linear NOR allowlist notice) |
| **JTAG / SWD Tab** (`JtagView.svelte`) | `jtag_probe_and_dump` (`SWD` ≤ 5000 kHz / `JTAG`, `probe_only` vs. `dump_memory`, `target_cfg`, TAP IDs with truncation badge, `target_state_before` / `target_left_halted`, OpenOCD log tail), gated `control_jtag_target` (`halt`/`resume`/`reset`/`reset_halt`), gated `jtag_write_image` (`jtag_program`, `ram_download` vs. `flash_program` qualified `nRF52832` & `STM32F1x` SWD profiles, intersecting flash-page erase warning) |
| **Analysis & Ghidra Tab** (`AnalysisView.svelte`) | Interactive firmware RE cockpit backed by `bench-analysis-mcp`: binary selector & `bench://config` viewer; zero-JVM triage (`inspect_binary_headers`, visual color-coded **Shannon Entropy bar & region map** with hatched unsampled-gap indicators, ASCII/UTF-16LE strings scanner, `binwalk` v2/v3 unpacker, **Bootloader / IHEX / SREC Dump Reconstructor**); on-demand **Headless PyGhidra Explorer** (SLEIGH language search, project cache open/reanalyze, `analyze` toggle & `analysis_timeout_sec` `5..600s` + `analyzed`/`analysis_timed_out` badges, on-demand raw firmware tools bar for `re_define_function`/`re_read_memory`/`re_search_bytes`/`re_analyze_range`, function directory + string xrefs, C decompiler with worker truncation notice, disassembly, clickable xrefs, persistent inline function rename/comment + **Rich Ghidra Annotations** for `re_label_address`/`re_define_struct`/`re_retype_function`); and **Sandboxed Python Runner** (`run_analysis_python` with up to 64 read-only inputs, 128 MiB `/work` tmpfs, presets, `stdout`/`stderr`, and saved outputs) |
| **Artifacts & Hex** (`ArtifactsView.svelte`, `HexViewer.svelte`) | Workspace & published `analysis_cache/{scripts,extracted}` file browser with kind filters, `.verified.json` badges, 1-click **Analyze** jump into `AnalysisView` and **CAN Viewer** jump for `can_log`/`uds_*.jsonl`, drag-and-drop `.dbc` (≤ 1 MiB) / `.bin` (≤ 64 MiB) upload, paginated 16-byte/row **Hex + ASCII inspector**, and synchronized **Side-by-Side Binary & Hex Diff** viewer with optional `0xFF` SPI tail pad, clickable diff region jumps, in-flight request cancellation on navigation/retry, and explicit stale-revision `409` reload handling |
| **Audit Ledger** (`AuditView.svelte`) | Live SSE-tailed transaction pages with ledger-wide phase/search filters, direct links by audit ID, latch, marker, and `LAST KNOWN` unreadable-ledger indicators, missing-transaction notices, and on-demand transaction evidence cached by `tx_revision` |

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

# Frontend strict TypeScript/Svelte check & production bundle freshness
npm --prefix frontend ci
npm --prefix frontend run check
npm --prefix frontend run check:bundle
```
