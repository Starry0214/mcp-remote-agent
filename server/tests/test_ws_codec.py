#!/usr/bin/env python3
"""RFC 6455 handshake vector tests for the stdlib gateway codec."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "server" / "mcp-gateway"))

from mcp_gateway.ws_codec import WS_MAGIC, compute_accept_key


class WsCodecTests(unittest.TestCase):
    def test_rfc6455_guid(self) -> None:
        self.assertEqual(WS_MAGIC, "258EAFA5-E914-47DA-95CA-C5AB0DC85B11")

    def test_rfc6455_handshake_vector(self) -> None:
        self.assertEqual(
            compute_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        )


if __name__ == "__main__":
    unittest.main()
