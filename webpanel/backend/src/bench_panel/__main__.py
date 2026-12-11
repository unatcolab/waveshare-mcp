"""CLI entrypoint (`bench-panel`) for the slim dark-mode Hardware Bench Web Panel."""

from __future__ import annotations

import logging
import socket
import sys
from collections.abc import Callable
from contextlib import suppress

import uvicorn
from uvicorn.main import STARTUP_FAILURE

from .app import create_app
from .config import parse_config


class _PanelServer(uvicorn.Server):
    def __init__(self, config: uvicorn.Config, begin_shutdown: Callable[[], None]) -> None:
        super().__init__(config)
        self._begin_shutdown = begin_shutdown

    async def shutdown(self, sockets: list[socket.socket] | None = None) -> None:
        # Uvicorn waits for active HTTP responses before calling lifespan.shutdown.
        self._begin_shutdown()
        await super().shutdown(sockets)


def _detect_lan_ip() -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            return str(s.getsockname()[0])
    except OSError:
        return None


def main(argv: list[str] | None = None) -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    config = parse_config(argv)
    spec = None if config.observe_only else config.resolve_mcp_command()
    analysis_spec = None if config.disable_analysis else config.resolve_analysis_command()

    lan_ip = _detect_lan_ip()
    print("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", file=sys.stderr)
    print("  Waveshare Hardware Bench — Slim Dark-Mode Web Panel", file=sys.stderr)
    print("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", file=sys.stderr)
    print(f"  Local URL : http://127.0.0.1:{config.port}", file=sys.stderr)
    if config.host in ("0.0.0.0", "::") and lan_ip:
        print(f"  LAN URL   : http://{lan_ip}:{config.port}", file=sys.stderr)
        print(f"  MCP Proxy : http://{lan_ip}:{config.port}/mcp", file=sys.stderr)
    print(f"  Workspace : {config.workspace}", file=sys.stderr)
    if config.observe_only:
        print("  Mode      : OBSERVER ONLY (--observe-only)", file=sys.stderr)
    elif spec:
        print(f"  MCP Cmd   : {spec.command!r}", file=sys.stderr)
    else:
        print("  Mode      : OBSERVER FALLBACK (pass --mcp-dir <checkout> to connect Bridge)", file=sys.stderr)
    if config.disable_analysis:
        print("  Analysis  : DISABLED (--disable-analysis)", file=sys.stderr)
    elif analysis_spec:
        print(f"  Analysis  : {analysis_spec.command!r}", file=sys.stderr)
    else:
        print("  Analysis  : UNAVAILABLE (bench-analysis-mcp not discovered)", file=sys.stderr)
    if config.auth_token:
        print("  Auth      : Token enabled (--auth-token)", file=sys.stderr)
    print("━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━", file=sys.stderr)

    app = create_app(config)
    server = _PanelServer(
        uvicorn.Config(app, host=config.host, port=config.port, log_level="info", workers=1),
        app.state.begin_shutdown,
    )
    with suppress(KeyboardInterrupt):
        server.run()
    if not server.started:
        raise SystemExit(STARTUP_FAILURE)


if __name__ == "__main__":
    main()
