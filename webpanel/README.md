# webpanel — Waveshare Hardware Bench Web Panel

A slim, dark-mode **Hybrid Web Panel + Multiplexed MCP Proxy** for [`../FastMCP`](../FastMCP/README.md) (`waveshare-bench-mcp`) and the separate [`../analysis-mcp`](../analysis-mcp/README.md) (`bench-analysis-mcp`) firmware RE companion.

> **Full Specification:** See [SPEC.md](SPEC.md) for the complete architecture, safety/containment invariants, REST/SSE/`/mcp` API contracts, UI widget specs, and configuration reference.

- **LAN-accessible by default** on `0.0.0.0:8745`, with DNS-rebinding `Host` header validation (`--allowed-hosts`), `Sec-Fetch-Site` + `Origin` CSRF checks, and optional `--auth-token`.
- **Hybrid Bridge + Companion Multiplexing + Observer Fallback:**
  - **Bridge Mode (default):** Owns one `waveshare-bench-mcp` stdio process (auto-detected from sibling `../FastMCP`) and independently supervises the separate `bench-analysis-mcp` companion (auto-detected from sibling `../analysis-mcp`, with hardware write/device env vars stripped; use `--analysis-cmd` to run under a dedicated OS user/container if kernel-level UID/device isolation for triage/Ghidra is needed), multiplexing **both** behind one **MCP Streamable HTTP Proxy (`/mcp`)** with `resources/list` + `resources/read` (`bench://config`) and zero-delay Live Spectator Feed streaming.
  - **Observer Mode (`--observe-only` or automatic fallback):** If another MCP server already owns the workspace lock, the panel automatically drops into read-only live telemetry mode (tailing `.audit/write_audit.jsonl`, inspecting captures/dumps/hex/CAN logs) with a one-click **Reconnect** button.
- **Read-only by default (+ optional Co-Pilot Gate):** Write tools are only registered when you explicitly launch the panel with `--allow-writes --write-capabilities <list>` (forwarded verbatim to `waveshare-bench-mcp`; stripped from `bench-analysis-mcp`; never mutable from the browser). Enabling `--copilot-gate` pauses destructive `/mcp` agent calls in the UI with a live payload/SHA-256 preview (bound into FastMCP's `expected_sha256` to prevent TOCTOU swaps) for 1-click **Approve / Deny** (requiring explicit acknowledgement when the argument preview is truncated), failing closed on timeout or client disconnect.
- **Persistent Mission Journal & 1-Click Markdown Lab Report:** Operations admitted in Bridge Mode are recorded in completion order by a background writer. If storage falls 256 writes behind, the panel logs a warning and drops new journal entries while continuing to report live results; shutdown drains accepted writes up to a bounded 5 s grace window (with bounded journal lock waits so external lock holders cannot wedge shutdown). Rotation writes the next entry before displacing retained history. Reports read `workspace/.panel/activity_journal.jsonl` and its rotated backup (0700/0600, no symlinks, 8 MiB per file). A workspace or journal replacement during an append prevents success. Export via `GET /api/session/report` with recorded SHA-256s and `audit_id` citations.

## Quick Start

From the repository root, launch with one command. It syncs missing local environments for the panel and any enabled default companions, and creates the repo-default `./workspace` with mode `0700`. The launcher leaves explicit workspace paths for the hardware server to validate and provision; with `--observe-only`, provide an existing custom workspace.

```bash
./run-panel.sh
```

All CLI flags pass straight through, e.g.:

```bash
./run-panel.sh --allow-writes --write-capabilities spi_acquire,serial_tx
./run-panel.sh --observe-only
```

Open `http://<host-ip>:8745` (or `http://127.0.0.1:8745`).

### Common Flags

| Flag | Default | Purpose |
|---|---|---|
| `--host` | `0.0.0.0` | Bind address (LAN-accessible by default) |
| `--port` | `8745` | Listen port (default `$BENCH_PANEL_PORT` or `8745`) |
| `--mcp-dir` | auto / `$BENCH_PANEL_MCP_DIR` | Permanent `hardware-decomp` or `FastMCP/` checkout directory |
| `--mcp-cmd` | unset / `$BENCH_PANEL_MCP_CMD` | Custom launch command for `waveshare-bench-mcp` (selects executable; pairs with `--mcp-dir` cwd at the same precedence level) |
| `--analysis-dir` | auto / `$BENCH_PANEL_ANALYSIS_DIR` | Companion `analysis-mcp/` checkout directory |
| `--analysis-cmd` | unset / `$BENCH_PANEL_ANALYSIS_CMD` | Custom launch command for `bench-analysis-mcp` (selects executable; pairs with `--analysis-dir` cwd at the same precedence level) |
| `--disable-analysis` | `false` / `$BENCH_PANEL_DISABLE_ANALYSIS` | Skip setup and launch of the analysis companion |
| `--sandbox-ghidra` | `false` / `$BENCH_PANEL_SANDBOX_GHIDRA` | Forward `--sandbox-ghidra` to `bench-analysis-mcp` so Headless Ghidra runs inside `bwrap` |
| `--copilot-gate` | `false` / `$BENCH_PANEL_COPILOT_GATE` | Immutable startup Co-Pilot Gate requiring 1-click UI approval for destructive `/mcp` agent calls |
| `--copilot-gate-timeout` | `60` / `$BENCH_PANEL_COPILOT_GATE_TIMEOUT` | Seconds (`5..300`) before an unapproved Co-Pilot Gate prompt times out fail-closed |
| `--workspace` | `./workspace` / `$HWBENCH_WORKSPACE` | Hardware bench workspace directory |
| `--devices` | unset / `$HWBENCH_DEVICES` | Operator-owned `devices.yaml` path |
| `--observe-only` | `false` | Read-only hardware telemetry without starting the hardware server; analysis can still run |
| `--auth-token` | unset / `$BENCH_PANEL_AUTH_TOKEN` | Optional bearer/cookie token (valid UTF-8, ≤ 512 chars, no line breaks) for LAN access (stripped from child MCP environments) |
| `--allowed-hosts` | unset / `$BENCH_PANEL_ALLOWED_HOSTS` | Extra trusted `Host` names for DNS-rebinding protection (beyond localhost & IP literals) |
| `--allow-writes` / `--no-allow-writes` / `--write-capabilities` | read-only | Forwarded verbatim to `waveshare-bench-mcp` at startup |
| `--resolve-indeterminate` / `--no-resolve-indeterminate` | `false` | One-time latched-audit clearance for the first panel startup attempt only; reconnect never clears the audit ledger |

For the complete flag, environment variable, and write-capability matrix across all three components, see [`../LAUNCH_OPTIONS.md`](../LAUNCH_OPTIONS.md).

### Sharing with an AI Agent (`/mcp`)
While `bench-panel` is running in Bridge Mode, point MCP HTTP clients at:

```text
http://127.0.0.1:8745/mcp
```

Every agent tool call and resource read executes through the multiplexed `/mcp` proxy (`waveshare-bench-mcp` + `bench-analysis-mcp`) and streams live into the default **Live Feed** spectator view (with bounded input/output previews for UART, Modbus RTU, CAN, UDS, SPI, JTAG, `bench://config`, triage, Ghidra, and sandboxed Python, connected MCP client chips, pause/resume buffering, and an optional **Spectator Lock**).

## Development & Verification

```bash
# Bootstrap locked Python environment (if not already synced via ./run-panel.sh)
uv sync --locked --extra dev

# Backend tests & lint
.venv/bin/pytest
.venv/bin/ruff check backend

# Verify the frontend and the checked-in production assets
npm --prefix frontend ci
npm --prefix frontend run check
npm --prefix frontend run check:bundle
```

`run-panel.sh` serves the checked-in bundle without Node.js. After changing
frontend sources, run `npm --prefix frontend run build` and include the updated
`backend/src/bench_panel/static/` files in the commit. `check:bundle` (or
`bash frontend/check-bundle.sh` directly with Node) rebuilds in a temporary
directory and fails on missing, changed, or obsolete assets.
