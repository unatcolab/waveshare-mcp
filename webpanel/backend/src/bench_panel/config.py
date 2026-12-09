"""Configuration, CLI parsing, and upstream waveshare-bench-mcp command resolution."""

from __future__ import annotations

import argparse
import os
import shlex
import shutil
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8745


@dataclass(frozen=True)
class McpCommandSpec:
    command: str
    args: tuple[str, ...]
    cwd: Path | None
    env: dict[str, str]


@dataclass(frozen=True)
class PanelConfig:
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    workspace: Path = field(default_factory=lambda: Path("./workspace").absolute())
    devices: Path | None = None
    mcp_dir: Path | None = None
    mcp_cmd: str | None = None
    analysis_dir: Path | None = None
    analysis_cmd: str | None = None
    disable_analysis: bool = False
    sandbox_ghidra: bool = False
    copilot_gate: bool = False
    copilot_gate_timeout_sec: float = 60.0
    observe_only: bool = False
    auth_token: str | None = None
    allowed_hosts: tuple[str, ...] = ()
    # Pass-through operator policy flags (forwarded verbatim; immutable at runtime)
    allow_writes: bool | None = None
    write_capabilities: str | None = None
    resolve_indeterminate: bool | None = None
    extra_env: dict[str, str] = field(default_factory=dict)

    def resolve_mcp_command(self, *, allow_resolve_indeterminate: bool = True) -> McpCommandSpec | None:
        """Resolve the exact stdio command for launching waveshare-bench-mcp."""
        env = os.environ.copy()
        env.update(self.extra_env)
        env.pop("BENCH_PANEL_AUTH_TOKEN", None)
        if not allow_resolve_indeterminate:
            env.pop("HWBENCH_RESOLVE_INDETERMINATE", None)
        env["HWBENCH_WORKSPACE"] = str(self.workspace)
        if self.devices is not None:
            env["HWBENCH_DEVICES"] = str(self.devices)

        cli_flags: list[str] = ["--workspace", str(self.workspace)]
        if self.devices is not None:
            cli_flags.extend(["--devices", str(self.devices)])
        if self.allow_writes is True:
            cli_flags.append("--allow-writes")
        elif self.allow_writes is False:
            cli_flags.append("--no-allow-writes")
        if self.write_capabilities is not None:
            cli_flags.extend(["--write-capabilities", self.write_capabilities])
        if not allow_resolve_indeterminate:
            cli_flags.append("--no-resolve-indeterminate")
        elif self.resolve_indeterminate is True:
            cli_flags.append("--resolve-indeterminate")
        elif self.resolve_indeterminate is False:
            cli_flags.append("--no-resolve-indeterminate")

        # 1. Explicit custom command override
        if self.mcp_cmd:
            parts = shlex.split(self.mcp_cmd)
            if not parts:
                return None
            return McpCommandSpec(
                command=parts[0],
                args=(*parts[1:], *cli_flags),
                cwd=self.mcp_dir,
                env=env,
            )

        # 2. Explicit or auto-discovered --mcp-dir checkout folder
        candidate_dirs: list[Path] = []
        if self.mcp_dir is not None:
            candidate_dirs.append(self.mcp_dir)
            candidate_dirs.append(self.mcp_dir / "FastMCP")
        else:
            env_dir = os.environ.get("BENCH_PANEL_MCP_DIR")
            if env_dir:
                p = Path(env_dir).expanduser()
                candidate_dirs.append(p)
                candidate_dirs.append(p / "FastMCP")
            # Sibling FastMCP/ directory inside the hardware-decomp repository
            repo_sibling = Path(__file__).resolve().parents[4] / "FastMCP"
            candidate_dirs.extend(
                [
                    repo_sibling,
                    Path.cwd().parent / "FastMCP",
                    Path.cwd() / "FastMCP",
                    Path.home() / "hardware-decomp" / "FastMCP",
                ]
            )

        for directory in candidate_dirs:
            directory = directory.absolute()
            if not directory.is_dir():
                continue
            venv_bin = directory / ".venv" / "bin" / "waveshare-bench-mcp"
            if venv_bin.is_file() and os.access(venv_bin, os.X_OK):
                return McpCommandSpec(
                    command=str(venv_bin),
                    args=tuple(cli_flags),
                    cwd=directory,
                    env=env,
                )
            if (directory / "pyproject.toml").is_file() and (uv_bin := shutil.which("uv")):
                return McpCommandSpec(
                    command=os.path.abspath(uv_bin),
                    args=("run", "--locked", "--directory", str(directory), "waveshare-bench-mcp", *cli_flags),
                    cwd=directory,
                    env=env,
                )
            venv_python = directory / ".venv" / "bin" / "python"
            if venv_python.is_file() and os.access(venv_python, os.X_OK) and (directory / "src").is_dir():
                return McpCommandSpec(
                    command=str(venv_python),
                    args=("-m", "waveshare_bench_mcp", *cli_flags),
                    cwd=directory,
                    env=env,
                )

        # 3. Binary on PATH
        on_path = shutil.which("waveshare-bench-mcp")
        if on_path:
            return McpCommandSpec(
                command=on_path,
                args=tuple(cli_flags),
                cwd=None,
                env=env,
            )

        return None

    def resolve_analysis_command(self) -> McpCommandSpec | None:
        """Resolve the stdio command for the unprivileged bench-analysis-mcp companion."""
        if self.disable_analysis:
            return None

        # Only the workspace is shared; keep hardware configuration and panel auth out of analysis.
        env = {k: v for k, v in os.environ.items() if not k.startswith("HWBENCH_") and k != "BENCH_PANEL_AUTH_TOKEN"}
        env["HWBENCH_WORKSPACE"] = str(self.workspace)
        if not env.get("GHIDRA_INSTALL_DIR") and Path("/opt/ghidra").is_dir():
            env["GHIDRA_INSTALL_DIR"] = "/opt/ghidra"

        cli_flags: list[str] = ["--workspace", str(self.workspace)]
        if self.sandbox_ghidra:
            cli_flags.append("--sandbox-ghidra")

        if self.analysis_cmd:
            parts = shlex.split(self.analysis_cmd)
            if not parts:
                return None
            return McpCommandSpec(
                command=parts[0],
                args=(*parts[1:], *cli_flags),
                cwd=self.analysis_dir,
                env=env,
            )

        candidate_dirs: list[Path] = []
        if self.analysis_dir is not None:
            candidate_dirs.append(self.analysis_dir)
            candidate_dirs.append(self.analysis_dir / "analysis-mcp")
        else:
            env_dir = os.environ.get("BENCH_PANEL_ANALYSIS_DIR")
            if env_dir:
                p = Path(env_dir).expanduser()
                candidate_dirs.append(p)
                candidate_dirs.append(p / "analysis-mcp")
            repo_sibling = Path(__file__).resolve().parents[4] / "analysis-mcp"
            candidate_dirs.extend(
                [
                    repo_sibling,
                    Path.cwd().parent / "analysis-mcp",
                    Path.cwd() / "analysis-mcp",
                    Path.home() / "hardware-decomp" / "analysis-mcp",
                ]
            )

        for directory in candidate_dirs:
            directory = directory.absolute()
            if not directory.is_dir():
                continue
            venv_bin = directory / ".venv" / "bin" / "bench-analysis-mcp"
            if venv_bin.is_file() and os.access(venv_bin, os.X_OK):
                return McpCommandSpec(
                    command=str(venv_bin),
                    args=tuple(cli_flags),
                    cwd=directory,
                    env=env,
                )
            if (directory / "pyproject.toml").is_file() and (uv_bin := shutil.which("uv")):
                return McpCommandSpec(
                    command=os.path.abspath(uv_bin),
                    args=("run", "--locked", "--directory", str(directory), "bench-analysis-mcp", *cli_flags),
                    cwd=directory,
                    env=env,
                )
            venv_python = directory / ".venv" / "bin" / "python"
            if venv_python.is_file() and os.access(venv_python, os.X_OK) and (directory / "src").is_dir():
                return McpCommandSpec(
                    command=str(venv_python),
                    args=("-m", "bench_analysis_mcp", *cli_flags),
                    cwd=directory,
                    env=env,
                )

        on_path = shutil.which("bench-analysis-mcp")
        if on_path:
            return McpCommandSpec(
                command=on_path,
                args=tuple(cli_flags),
                cwd=None,
                env=env,
            )

        return None


def _env_default_port() -> int:
    raw = (os.environ.get("BENCH_PANEL_PORT") or "").strip()
    if not raw:
        return DEFAULT_PORT
    try:
        return int(raw)
    except ValueError:
        return DEFAULT_PORT


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bench-panel",
        description="Slim dark-mode hybrid web panel and MCP proxy for waveshare-bench-mcp.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("BENCH_PANEL_HOST", DEFAULT_HOST),
        help=f"Bind address (default: {DEFAULT_HOST} for LAN access)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=_env_default_port(),
        help=f"Listen port (default: {DEFAULT_PORT})",
    )
    parser.add_argument(
        "--workspace",
        default=os.environ.get("HWBENCH_WORKSPACE") or "./workspace",
        help="Hardware bench workspace directory (default: $HWBENCH_WORKSPACE or ./workspace)",
    )
    parser.add_argument(
        "--devices",
        default=os.environ.get("HWBENCH_DEVICES"),
        help="Optional operator devices.yaml path",
    )
    parser.add_argument(
        "--mcp-dir",
        default=os.environ.get("BENCH_PANEL_MCP_DIR"),
        help="Path to permanent hardware-decomp (or FastMCP/) checkout directory",
    )
    parser.add_argument(
        "--mcp-cmd",
        default=os.environ.get("BENCH_PANEL_MCP_CMD"),
        help="Explicit command to launch waveshare-bench-mcp (overrides --mcp-dir)",
    )
    parser.add_argument(
        "--analysis-dir",
        default=os.environ.get("BENCH_PANEL_ANALYSIS_DIR"),
        help="Path to analysis-mcp checkout directory",
    )
    parser.add_argument(
        "--analysis-cmd",
        default=os.environ.get("BENCH_PANEL_ANALYSIS_CMD"),
        help="Explicit command to launch bench-analysis-mcp (overrides --analysis-dir)",
    )
    parser.add_argument(
        "--disable-analysis",
        action="store_true",
        default=os.environ.get("BENCH_PANEL_DISABLE_ANALYSIS", "").strip().lower() in ("1", "true", "yes"),
        help="Disable spawning the companion bench-analysis-mcp process",
    )
    parser.add_argument(
        "--sandbox-ghidra",
        action="store_true",
        default=os.environ.get("BENCH_PANEL_SANDBOX_GHIDRA", "").strip().lower() in ("1", "true", "yes"),
        help="Forward --sandbox-ghidra to bench-analysis-mcp so Headless Ghidra runs inside bwrap",
    )
    parser.add_argument(
        "--copilot-gate",
        action="store_true",
        default=os.environ.get("BENCH_PANEL_COPILOT_GATE", "").strip().lower() in ("1", "true", "yes"),
        help="Require 1-click human approval in the Web Panel before forwarding destructive /mcp agent calls",
    )
    parser.add_argument(
        "--copilot-gate-timeout",
        type=float,
        default=None,
        help="Seconds before an unapproved Co-Pilot Gate prompt times out fail-closed (5..300, default: 60)",
    )
    parser.add_argument(
        "--observe-only",
        action="store_true",
        help="Start directly in read-only Observer Mode without spawning waveshare-bench-mcp",
    )
    parser.add_argument(
        "--auth-token",
        default=os.environ.get("BENCH_PANEL_AUTH_TOKEN"),
        help="Optional bearer/cookie auth token for LAN access (disabled by default)",
    )
    parser.add_argument(
        "--allowed-hosts",
        default=os.environ.get("BENCH_PANEL_ALLOWED_HOSTS", ""),
        help="Comma-separated extra Host header names permitted beyond IP literals and localhost",
    )

    # Pass-through write policy switches (forwarded verbatim to waveshare-bench-mcp)
    write_group = parser.add_mutually_exclusive_group()
    write_group.add_argument(
        "--allow-writes",
        dest="allow_writes",
        action="store_true",
        default=None,
        help="Forward --allow-writes to waveshare-bench-mcp (still requires --write-capabilities)",
    )
    write_group.add_argument(
        "--no-allow-writes",
        dest="allow_writes",
        action="store_false",
        help="Forward --no-allow-writes to override inherited HWBENCH_ALLOW_WRITES",
    )
    parser.add_argument(
        "--write-capabilities",
        default=None,
        help="Forward comma-separated write capabilities (e.g. spi_acquire,serial_tx) to waveshare-bench-mcp",
    )

    resolve_group = parser.add_mutually_exclusive_group()
    resolve_group.add_argument(
        "--resolve-indeterminate",
        dest="resolve_indeterminate",
        action="store_true",
        default=None,
        help="Forward one-time --resolve-indeterminate clearance flag to waveshare-bench-mcp",
    )
    resolve_group.add_argument(
        "--no-resolve-indeterminate",
        dest="resolve_indeterminate",
        action="store_false",
        help="Forward --no-resolve-indeterminate to override inherited env",
    )
    return parser


def parse_config(argv: list[str] | None = None) -> PanelConfig:
    parser = build_arg_parser()
    ns = parser.parse_args(argv)
    if not (1 <= ns.port <= 65535):
        parser.error(f"--port must be between 1 and 65535 (got {ns.port})")
    if not ns.workspace:
        parser.error("--workspace must not be empty")
    raw_gate_timeout = ns.copilot_gate_timeout
    if raw_gate_timeout is None:
        env_timeout = (os.environ.get("BENCH_PANEL_COPILOT_GATE_TIMEOUT") or "").strip()
        if env_timeout:
            try:
                raw_gate_timeout = float(env_timeout)
            except ValueError:
                parser.error(f"BENCH_PANEL_COPILOT_GATE_TIMEOUT must be a number in 5..300 (got {env_timeout!r})")
        else:
            raw_gate_timeout = 60.0
    if not (5.0 <= raw_gate_timeout <= 300.0):
        parser.error(f"--copilot-gate-timeout must be between 5 and 300 (got {raw_gate_timeout})")
    # Keep components intact for the child's path validation; resolving a
    # workspace or device symlink here would hide it from that validation.
    workspace = Path(ns.workspace).expanduser().absolute()
    devices = Path(ns.devices).expanduser().absolute() if ns.devices else None
    mcp_dir = Path(ns.mcp_dir).expanduser().resolve() if ns.mcp_dir else None
    analysis_dir = Path(ns.analysis_dir).expanduser().resolve() if ns.analysis_dir else None
    allowed_hosts = tuple(
        host.strip().lower()
        for host in (ns.allowed_hosts or "").split(",")
        if host.strip()
    )
    return PanelConfig(
        host=ns.host,
        port=ns.port,
        workspace=workspace,
        devices=devices,
        mcp_dir=mcp_dir,
        mcp_cmd=ns.mcp_cmd,
        analysis_dir=analysis_dir,
        analysis_cmd=ns.analysis_cmd,
        disable_analysis=bool(ns.disable_analysis),
        sandbox_ghidra=bool(ns.sandbox_ghidra),
        copilot_gate=bool(ns.copilot_gate),
        copilot_gate_timeout_sec=float(raw_gate_timeout),
        observe_only=bool(ns.observe_only),
        auth_token=(ns.auth_token or "").strip() or None,
        allowed_hosts=allowed_hosts,
        allow_writes=ns.allow_writes,
        write_capabilities=ns.write_capabilities,
        resolve_indeterminate=ns.resolve_indeterminate,
    )
