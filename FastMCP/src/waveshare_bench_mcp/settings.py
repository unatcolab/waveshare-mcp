"""Startup configuration and the single write policy.

Resolution order is CLI > environment > default. The policy is immutable once
built: tool registration, every tool body, and the audit writer read the same
object, so a process cannot change its own write enablement.
"""

from __future__ import annotations

import argparse
import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from .errors import StartupError
from .safety import canonical_workspace_path

CAPABILITIES: tuple[str, ...] = (
    "serial_tx",
    "can_tx",
    "spi_acquire",
    "spi_program",
    "spi_erase",
    "jtag_program",
    "jtag_control",
)

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})


def parse_bool(name: str, raw: str | None, default: bool = False) -> bool:
    """Parse an operator switch, failing closed on anything unrecognised."""
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in _TRUTHY:
        return True
    if value in _FALSY:
        return False
    raise StartupError(
        f"{name}={raw!r} is not a boolean; use one of 1/true/yes/on or "
        f"0/false/no/off. Refusing to start with an ambiguous write policy."
    )


def parse_capabilities(raw: str | None) -> frozenset[str]:
    """Parse the capability list. Unset/empty means no write tools."""
    if raw is None or not raw.strip():
        return frozenset()
    tokens = [token.strip() for token in raw.split(",") if token.strip()]
    if not tokens:
        return frozenset()
    if len(tokens) == 1 and tokens[0].lower() == "all":
        return frozenset(CAPABILITIES)
    unknown = sorted(set(tokens) - set(CAPABILITIES))
    if unknown:
        raise StartupError(
            f"Unknown write capability {', '.join(unknown)!r}. Valid names: "
            f"{', '.join(CAPABILITIES)}, or `all`."
        )
    return frozenset(tokens)


@dataclass(frozen=True)
class WritePolicy:
    """The resolved write gate. Constructed once, never mutated."""

    enabled: bool
    capabilities: frozenset[str]

    def __post_init__(self) -> None:
        if type(self.enabled) is not bool or type(self.capabilities) is not frozenset:
            raise StartupError("write policy requires a boolean and an immutable capability set")
        if self.capabilities.difference(CAPABILITIES):
            raise StartupError("write policy contains an unknown capability")
        if not self.enabled and self.capabilities:
            object.__setattr__(self, "capabilities", frozenset())

    @classmethod
    def read_only(cls) -> WritePolicy:
        return cls(enabled=False, capabilities=frozenset())

    def allows(self, capability: str) -> bool:
        return self.enabled and capability in self.capabilities

    def require(self, capability: str) -> None:
        if self.allows(capability):
            return
        from .errors import WriteNotPermittedError

        if not self.enabled:
            raise WriteNotPermittedError(
                "Writes are disabled. An operator must restart the server with "
                "HWBENCH_ALLOW_WRITES=1 and an explicit "
                "HWBENCH_WRITE_CAPABILITIES list; a tool cannot enable this."
            )
        raise WriteNotPermittedError(
            f"Capability {capability!r} is not enabled. An operator must restart "
            f"the server with HWBENCH_WRITE_CAPABILITIES including {capability!r}. "
            f"Enabled: {', '.join(sorted(self.capabilities)) or 'none'}."
        )


@dataclass(frozen=True)
class Settings:
    workspace: Path
    devices_path: Path
    policy: WritePolicy
    resolve_indeterminate: bool = False
    allow_unconfirmed_can_tx: bool = False
    ram_range: tuple[int, int] | None = None

    def __post_init__(self) -> None:
        if type(self.policy) is not WritePolicy:
            raise StartupError("policy must be a validated WritePolicy")
        if type(self.resolve_indeterminate) is not bool:
            raise StartupError("resolve_indeterminate must be a boolean")
        if type(self.allow_unconfirmed_can_tx) is not bool:
            raise StartupError("allow_unconfirmed_can_tx must be a boolean")
        if self.ram_range is not None:
            if not isinstance(self.ram_range, tuple) or len(self.ram_range) != 2:
                raise StartupError("ram_range must be a (start, end) tuple")
            start, end = self.ram_range
            if type(start) is not int or type(end) is not int or not 0 <= start < end <= 0x1_0000_0000:
                raise StartupError(
                    "HWBENCH_RAM_START/END must use integers with 0 <= start < end <= 0x100000000"
                )
        object.__setattr__(self, "workspace", canonical_workspace_path(self.workspace))
        # Leave the configured leaf intact so load_devices can open it with O_NOFOLLOW.
        object.__setattr__(self, "devices_path", self.devices_path.expanduser().absolute())

    @property
    def audit_dir(self) -> Path:
        return self.workspace / ".audit"

    @property
    def dumps_dir(self) -> Path:
        return self.workspace / "dumps"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="waveshare-bench-mcp",
        description="Read-only-by-default MCP server for Waveshare bench adapters.",
        allow_abbrev=False,
    )
    parser.add_argument("--workspace", default=None, help="Workspace directory (default ./workspace)")
    parser.add_argument("--devices", default=None, help="Devices YAML path")
    parser.add_argument(
        "--allow-writes",
        dest="allow_writes",
        action="store_true",
        default=None,
        help="Enable the write gate (still needs --write-capabilities)",
    )
    parser.add_argument(
        "--no-allow-writes",
        dest="allow_writes",
        action="store_false",
        help="Force read-only even if the environment enables writes",
    )
    parser.add_argument(
        "--write-capabilities",
        default=None,
        help="Comma-separated capabilities or `all`",
    )
    parser.add_argument(
        "--resolve-indeterminate",
        dest="resolve_indeterminate",
        action="store_true",
        default=None,
        help="At startup, acknowledge outstanding or latched audit records after inspection",
    )
    parser.add_argument(
        "--no-resolve-indeterminate",
        dest="resolve_indeterminate",
        action="store_false",
        help="Prevent audit clearance even if HWBENCH_RESOLVE_INDETERMINATE enables it",
    )
    return parser


def load_settings(
    argv: Sequence[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> Settings:
    env = os.environ if env is None else env
    args = _build_parser().parse_args(list(argv) if argv is not None else None)

    workspace_raw = args.workspace or env.get("HWBENCH_WORKSPACE") or "./workspace"
    workspace = Path(workspace_raw)

    devices_raw = args.devices or env.get("HWBENCH_DEVICES")
    devices_path = Path(devices_raw) if devices_raw else Path(__file__).with_name("devices.yaml")

    allow_raw = env.get("HWBENCH_ALLOW_WRITES")
    if args.allow_writes is None:
        enabled = parse_bool("HWBENCH_ALLOW_WRITES", allow_raw, default=False)
    else:
        # CLI is operator-controlled and wins; still validate an env typo so a
        # broken config cannot masquerade as intentional read-only.
        parse_bool("HWBENCH_ALLOW_WRITES", allow_raw, default=False)
        enabled = bool(args.allow_writes)

    if enabled:
        caps_raw = args.write_capabilities
        if caps_raw is None:
            caps_raw = env.get("HWBENCH_WRITE_CAPABILITIES")
        capabilities = parse_capabilities(caps_raw)
    else:
        # Ignored entirely so a stale environment cannot break a read-only run.
        capabilities = frozenset()

    resolve_indeterminate = parse_bool(
        "HWBENCH_RESOLVE_INDETERMINATE", env.get("HWBENCH_RESOLVE_INDETERMINATE"), default=False
    )
    if args.resolve_indeterminate is not None:
        resolve_indeterminate = args.resolve_indeterminate

    allow_unconfirmed_can_tx = parse_bool(
        "HWBENCH_ALLOW_UNCONFIRMED_CAN_TX",
        env.get("HWBENCH_ALLOW_UNCONFIRMED_CAN_TX"),
        default=False,
    )

    ram_start = env.get("HWBENCH_RAM_START")
    ram_end = env.get("HWBENCH_RAM_END")
    ram_range: tuple[int, int] | None = None
    if ram_start is not None or ram_end is not None:
        if ram_start is None or ram_end is None:
            raise StartupError("set both HWBENCH_RAM_START and HWBENCH_RAM_END")
        try:
            ram_range = (int(ram_start, 0), int(ram_end, 0))
        except ValueError as exc:
            raise StartupError("HWBENCH_RAM_START/END must be integers such as 0x20000000") from exc

    return Settings(
        workspace=workspace,
        devices_path=devices_path,
        policy=WritePolicy(enabled=enabled, capabilities=capabilities),
        resolve_indeterminate=resolve_indeterminate,
        allow_unconfirmed_can_tx=allow_unconfirmed_can_tx,
        ram_range=ram_range,
    )
