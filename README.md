# hardware-decomp — End-to-End Hardware Bench & Firmware RE Workbench

An integrated **acquire → triage → decompile → transform → diagnose** hardware reverse-engineering workbench built around separate hardware and analysis MCP processes and a live dark-mode web cockpit.

## Architecture (Separate Hardware & Analysis Companions + Single `/mcp` Endpoint)

| Component | Path | Privilege / Scope | Capabilities |
|---|---|---|---|
| **Hardware Bench MCP** | [`FastMCP/`](FastMCP/README.md) (`waveshare-bench-mcp`) | USB / `dialout` / exclusive workspace and audit ledger locks | 16 hardware tools + live `bench://config` resource: UART capture (`idle_timeout_sec`, ReDoS-safe `stop_on_regex`) & auto-baud, Modbus RTU read-only poller, CAN bus silent monitor (per-ID frequency & byte-change summaries) + UDS/ISO-TP diagnostics + bounded `0x22` UDS DID sweep, CH347 SPI flash probe/dump/write/erase (11 qualified ≤ 16 MiB linear NOR profiles, optional `expected_sha256` TOCTOU binding), CH347 JTAG/SWD probe/dump/control/program (`nRF52832` & `STM32F1x` SWD flash profiles, optional `expected_sha256`) |
| **Analysis & Ghidra MCP** | [`analysis-mcp/`](analysis-mcp/README.md) (`bench-analysis-mcp`) | Separate process with stripped `HWBENCH_*` env vars, read-only workspace API + private `analysis_cache/`, kernel-enforced `bwrap` sandbox for Python/binwalk/probes (optional fail-closed `BENCH_ANALYSIS_SANDBOX_PROBES=1`), and optional `--sandbox-ghidra` `bwrap` isolation for Headless Ghidra | 26 RE tools (42 total across both servers): zero-JVM firmware triage (work-budgeted magic headers, entropy scan, ASCII/UTF-16LE strings, hex slice, `binwalk` v2/v3 extract), streaming binary diff (`diff_workspace_binaries`), CAN log A/B differential analyzer (`diff_can_logs`), bootloader/IHEX/SREC dump reconstructor (`reconstruct_binary_dump`), on-demand Headless Ghidra (`PyGhidra`, cgroup-aware adaptive `2.5–8 GiB` heap, 10m idle exit, OOM recycle, bounded `TimeoutTaskMonitor`, raw firmware tools + rich annotations `re_label_address` / `re_define_struct` / `re_retype_function`), and kernel-enforced `bwrap` Python sandbox (64 inputs / 128 MiB `/work`) |
| **Web Panel & MCP Proxy** | [`webpanel/`](webpanel/README.md) (`bench-panel`) | Supervises both stdio processes & multiplexes them behind one Streamable HTTP `/mcp` URL | Dark-mode Svelte 5 Active Co-Pilot workbench (dual-pane Live Feed & Verbose Evidence Inspector, UART + Modbus RTU, CAN + UDS + 0x22 DID Sweep + CAN A/B Diff, SPI, JTAG/SWD, Firmware/Dump Reconstructor & Ghidra Explorer with rich annotations, Artifacts & synchronized Side-by-Side Hex Diff, Audit Ledger), persistent `workspace/.panel/` activity journal + 1-click Markdown Lab Report export, optional immutable startup `--copilot-gate` 1-click human approval gate for destructive `/mcp` calls, `--sandbox-ghidra` pass-through, DNS-rebinding `Host`/CSRF guards, and zero-delay SSE streaming |

## Quick Start

Launch the entire stack with one command from the repository root (read-only by default on `0.0.0.0:8745`):

```bash
./run-panel.sh
```

Enable specific hardware write capabilities, Co-Pilot approval gating, or sandboxed Ghidra only when needed:

```bash
# Example: SPI dual-read acquisition + serial TX (UART write & Modbus RTU poll)
./run-panel.sh --allow-writes --write-capabilities spi_acquire,serial_tx

# Example: require 1-click human approval in the UI before forwarding destructive /mcp agent calls
./run-panel.sh --allow-writes --write-capabilities spi_program,serial_tx --copilot-gate

# Example: run Headless Ghidra worker inside bubblewrap (no /dev hardware, no network)
./run-panel.sh --sandbox-ghidra

# Example: also enable CAN TX / UDS diagnostics (requires explicit unconfirmed-TX opt-in)
HWBENCH_ALLOW_UNCONFIRMED_CAN_TX=1 ./run-panel.sh --allow-writes --write-capabilities can_tx
```

> **Network note:** `./run-panel.sh` binds `0.0.0.0:8745` by default for LAN workbench access with DNS-rebinding `Host`/CSRF guards. When enabling `--allow-writes` on a shared or untrusted network, bind loopback (`--host 127.0.0.1`) or require authentication (`--auth-token <secret>` / `BENCH_PANEL_AUTH_TOKEN`).

- **Web Cockpit & Live Spectator Feed:** `http://<host-ip>:8745/`
- **Unified MCP Streamable HTTP Endpoint (for AI agents):** `http://<host-ip>:8745/mcp`
- **All Launch Options, Flags & Env Vars:** See [LAUNCH_OPTIONS.md](LAUNCH_OPTIONS.md) for the complete reference across `./run-panel.sh` / `bench-panel`, `waveshare-bench-mcp`, and `bench-analysis-mcp`.

## Verification

```bash
cd FastMCP && .venv/bin/pytest -q && .venv/bin/ruff check src tests
cd ../analysis-mcp && .venv/bin/pytest -v && .venv/bin/ruff check src tests
cd ../webpanel && .venv/bin/pytest -v && .venv/bin/ruff check backend && npm --prefix frontend run check && npm --prefix frontend run check:bundle
```

## Documentation & Design Specifications

- [LAUNCH_OPTIONS.md](LAUNCH_OPTIONS.md) — Complete CLI flag, environment variable, write-capability matrix, and launch recipe reference across all three components
- [FastMCP/README.md](FastMCP/README.md) & [FastMCP/SPEC.md](FastMCP/SPEC.md) — Hardware identity pinning, write-audit ledger invariants, ReDoS/serial/CAN/UDS/SPI/JTAG contracts, and real-world bench design rationale
- [analysis-mcp/README.md](analysis-mcp/README.md) — Unprivileged `bwrap` confinement (`--sandbox-ghidra`, probe sandboxing), binary/CAN diffing, dump reconstruction, rich PyGhidra annotations, adaptive JVM heap/OOM recovery, and workspace triage tools
- [webpanel/README.md](webpanel/README.md) & [webpanel/SPEC.md](webpanel/SPEC.md) — DNS-rebinding & CSRF defenses, Streamable HTTP `/mcp` proxy, `--copilot-gate`, persistent session journal & Markdown lab reports, SSE event contracts, and Svelte UI architecture

## License

Licensed under the [GNU General Public License v3.0](LICENSE).
