#!/usr/bin/env python3
"""Entry point for mcp-gateway systemd service."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mcp_gateway.config import load_config
from mcp_gateway.server import GatewayServer


def main() -> int:
    cfg_path = sys.argv[1] if len(sys.argv) > 1 else None
    cfg = load_config(cfg_path)
    server = GatewayServer(cfg)
    asyncio.run(server.serve_forever())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
