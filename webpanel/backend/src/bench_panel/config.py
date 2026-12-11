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
AUTH_TOKEN_MAX_LENGTH = 512


@dataclass(frozen=True)
class McpCommandSpec:
    command: str
    args: tuple[str, ...] = field(repr=False)
    cwd: Path | None
    env: dict[str, str] = field(repr=False)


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

    def __post_init__(self) -> None:
        if self.auth_token is not None:
            if len(self.auth_token) > AUTH_TOKEN_MAX_LENGTH:
                raise ValueError(f"auth_token must be at most {AUTH_TOKEN_MAX_LENGTH} characters")
            if "\r" in self.auth_token or "\n" in self.auth_token:
                raise ValueError("auth_token must not contain line breaks")
            try:
                self.auth_token.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise ValueError("auth_token must be valid UTF-8") from exc

    def resolve_mcp_command(self, *, allow_resolve_indeterminate: bool = True) -> McpCommandSpec | None:
        """Resolve the exact stdio command for launching waveshare-bench-mcp."""
        if self.observe_only:
            return None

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

        return _resolve_provider("waveshare-bench-mcp", "FastMCP", self.mcp_cmd, self.mcp_dir, cli_flags, env)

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

        return _resolve_provider(
            "bench-analysis-mcp", "analysis-mcp", self.analysis_cmd, self.analysis_dir, cli_flags, env,
        )


def _resolve_provider(
    executable: str,
    project: str,
    command: str | None,
    checkout: Path | None,
    flags: list[str],
    env: dict[str, str],
) -> McpCommandSpec | None:
    if command is not None:
        parts = shlex.split(command)
        if not parts:
            return None
        return McpCommandSpec(parts[0], (*parts[1:], *flags), checkout, env)

    if checkout is not None:
        candidates = (checkout / project, checkout)
    else:
        cwd = Path.cwd()
        candidates = (
            Path(__file__).resolve().parents[4] / project,
            cwd.parent / project,
            cwd / project,
            Path.home() / "hardware-decomp" / project,
        )

    args = tuple(flags)
    for directory in candidates:
        directory = directory.absolute()
        venv = directory / ".venv"
        binary = venv / "bin" / executable
        if binary.is_file() and os.access(binary, os.X_OK):
            return McpCommandSpec(str(binary), args, directory, env)
        if (directory / "pyproject.toml").is_file() and (uv := shutil.which("uv")):
            env["UV_PROJECT_ENVIRONMENT"] = str(venv)
            # After syncing, run this checkout's entry point, not a same-named PATH executable.
            return McpCommandSpec(
                os.path.abspath(uv),
                ("run", "--locked", "--directory", str(directory), str(binary), *args),
                directory,
                env,
            )

    if checkout is None and (on_path := shutil.which(executable)):
        return McpCommandSpec(os.path.abspath(on_path), args, None, env)
    return None


def _provider_selection(
    parser: argparse.ArgumentParser, provider: str, command: str | None, directory: str | None,
) -> tuple[str | None, Path | None]:
    if command is None and directory is None:
        prefix = f"BENCH_PANEL_{provider.upper()}"
        command = os.environ.get(f"{prefix}_CMD") or None
        directory = os.environ.get(f"{prefix}_DIR") or None
    if command is not None:
        try:
            parts = shlex.split(command)
            if not parts or not parts[0]:
                parser.error(f"--{provider}-cmd must contain an executable")
        except ValueError as exc:
            parser.error(f"Invalid --{provider}-cmd: {exc}")
    if directory == "":
        parser.error(f"--{provider}-dir must not be empty")
    return command, Path(directory).expanduser().resolve() if directory is not None else None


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
        default=(os.environ.get("BENCH_PANEL_PORT") or "").strip() or DEFAULT_PORT,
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
        help="Path to permanent hardware-decomp (or FastMCP/) checkout directory",
    )
    parser.add_argument(
        "--mcp-cmd",
        help="Explicit waveshare-bench-mcp command (use --mcp-dir to set its working directory)",
    )
    parser.add_argument(
        "--analysis-dir",
        help="Path to analysis-mcp checkout directory",
    )
    parser.add_argument(
        "--analysis-cmd",
        help="Explicit bench-analysis-mcp command (use --analysis-dir to set its working directory)",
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
    mcp_cmd, mcp_dir = (
        (None, None) if ns.observe_only else _provider_selection(parser, "mcp", ns.mcp_cmd, ns.mcp_dir)
    )
    analysis_cmd, analysis_dir = (
        (None, None) if ns.disable_analysis
        else _provider_selection(parser, "analysis", ns.analysis_cmd, ns.analysis_dir)
    )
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
        mcp_cmd=mcp_cmd,
        analysis_dir=analysis_dir,
        analysis_cmd=analysis_cmd,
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
