#!/usr/bin/env bash
set -euo pipefail

# One-command launcher for the Waveshare Hardware Bench Web Panel.
# Syncs the needed local environments on first run and starts bench-panel on
# 0.0.0.0:8745 (read-only by default).
#
# Usage:
#   ./run-panel.sh
#   ./run-panel.sh --port 8745 --workspace ./workspace
#   ./run-panel.sh --allow-writes --write-capabilities spi_acquire,serial_tx
#   ./run-panel.sh --observe-only

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
FASTMCP_DIR="$SCRIPT_DIR/FastMCP"
WEBPANEL_DIR="$SCRIPT_DIR/webpanel"
ANALYSIS_DIR="$SCRIPT_DIR/analysis-mcp"

if [[ ! -d "$WEBPANEL_DIR" ]]; then
  echo "error: expected webpanel/ alongside run-panel.sh in $SCRIPT_DIR" >&2
  exit 1
fi

ensure_venv() {
  local dir="$1"
  local bin_name="$2"
  if [[ -x "$dir/.venv/bin/$bin_name" ]]; then
    return 0
  fi
  if ! command -v uv >/dev/null 2>&1; then
    echo "error: 'uv' is required for first-time setup (https://docs.astral.sh/uv/)." >&2
    exit 1
  fi
  echo "Syncing $(basename "$dir") environment with uv..." >&2
  UV_PROJECT_ENVIRONMENT="$dir/.venv" uv sync --locked --directory "$dir"
}

# The panel parses the full CLI. Only inspect the exact flags that affect
# preparing bundled dependencies or the default workspace.
disabled="${BENCH_PANEL_DISABLE_ANALYSIS:-}"
DISABLE_ANALYSIS=0
if [[ "${disabled,,}" =~ ^[[:space:]]*(1|true|yes)[[:space:]]*$ ]]; then
  DISABLE_ANALYSIS=1
fi
OBSERVE_ONLY=0
HELP=0
HAS_WS_FLAG=0
MCP_OVERRIDE="${BENCH_PANEL_MCP_CMD:-${BENCH_PANEL_MCP_DIR:-}}"
ANALYSIS_OVERRIDE="${BENCH_PANEL_ANALYSIS_CMD:-${BENCH_PANEL_ANALYSIS_DIR:-}}"
for arg in "$@"; do
  case "$arg" in
    --) break ;;
    -h|--help) HELP=1 ;;
    --observe-only) OBSERVE_ONLY=1 ;;
    --disable-analysis) DISABLE_ANALYSIS=1 ;;
    --workspace|--workspace=*) HAS_WS_FLAG=1 ;;
    --mcp-dir|--mcp-dir=*|--mcp-cmd|--mcp-cmd=*) MCP_OVERRIDE=1 ;;
    --analysis-dir|--analysis-dir=*|--analysis-cmd|--analysis-cmd=*) ANALYSIS_OVERRIDE=1 ;;
  esac
done

if [[ "$HELP" == 0 && "$OBSERVE_ONLY" == 0 && -z "$MCP_OVERRIDE" && -f "$FASTMCP_DIR/pyproject.toml" ]]; then
  ensure_venv "$FASTMCP_DIR" "waveshare-bench-mcp"
  export BENCH_PANEL_MCP_DIR="$FASTMCP_DIR"
fi
ensure_venv "$WEBPANEL_DIR" "bench-panel"

if [[ "$HELP" == 0 && "$DISABLE_ANALYSIS" == 0 && -z "$ANALYSIS_OVERRIDE" && -f "$ANALYSIS_DIR/pyproject.toml" ]]; then
  ensure_venv "$ANALYSIS_DIR" "bench-analysis-mcp"
  export BENCH_PANEL_ANALYSIS_DIR="$ANALYSIS_DIR"
fi

# Only provision the repo default. Pass configured paths through for the
# panel and FastMCP to interpret and validate without following linked leaves.
if [[ "$HELP" == 0 && "$HAS_WS_FLAG" == 0 && -z "${HWBENCH_WORKSPACE:-}" ]]; then
  export HWBENCH_WORKSPACE="$SCRIPT_DIR/workspace"
  if [[ ! -e "$HWBENCH_WORKSPACE" && ! -L "$HWBENCH_WORKSPACE" ]]; then
    mkdir -m 0700 -p -- "$HWBENCH_WORKSPACE"
  fi
fi

exec "$WEBPANEL_DIR/.venv/bin/bench-panel" "$@"
