#!/usr/bin/env python3
"""Unit tests for BridgeRouter disconnect grace period, session_gen guards, and multi-device focus."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "server" / "mcp-gateway"))

from mcp_gateway.config import GatewayConfig, load_config
from mcp_gateway.router import BridgeRouter, DeviceSession, GatewayError


class _FakeWs:
    def __init__(self) -> None:
        self.closed = False
        self.sent: list[dict] = []
        self.close_calls: list[tuple[int, str]] = []

    async def send_text(self, text: str) -> None:
        if self.closed:
            raise ConnectionError("ws closed")
        self.sent.append(json.loads(text))

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.closed = True
        self.close_calls.append((code, reason))


def _make_session(device_id: str, ws: _FakeWs) -> DeviceSession:
    return DeviceSession(
        device_id=device_id,
        device_name=device_id,
        token_prefix="mcp_dev_test",
        ws=ws,  # type: ignore[arg-type]
    )


class RouterGraceTests(unittest.IsolatedAsyncioTestCase):
    def test_config_disconnect_grace_default_and_clamping(self) -> None:
        cfg = GatewayConfig()
        self.assertEqual(cfg.disconnect_grace_sec, 8.0)
        self.assertEqual(GatewayConfig(disconnect_grace_sec=-5).disconnect_grace_sec, 0.0)
        self.assertEqual(GatewayConfig(disconnect_grace_sec=99).disconnect_grace_sec, 15.0)

        old = os.environ.get("MCP_GATEWAY_DISCONNECT_GRACE_SEC")
        try:
            os.environ["MCP_GATEWAY_DISCONNECT_GRACE_SEC"] = "6.5"
            loaded = load_config()
            self.assertEqual(loaded.disconnect_grace_sec, 6.5)
        finally:
            if old is None:
                os.environ.pop("MCP_GATEWAY_DISCONNECT_GRACE_SEC", None)
            else:
                os.environ["MCP_GATEWAY_DISCONNECT_GRACE_SEC"] = old

    async def test_blip_recovers_inflight_without_close_4000(self) -> None:
        router = BridgeRouter(max_concurrent=8, default_timeout_sec=5, disconnect_grace_sec=2.0)
        ws1 = _FakeWs()
        s1 = _make_session("dev-a", ws1)
        reg1 = await router.register_device(s1)
        self.assertFalse(reg1["grace_recovered"])
        self.assertEqual(reg1["session_gen"], 1)

        rpc_task = asyncio.create_task(
            router.forward_rpc("tools/call", {"name": "ping"}, "cli", "test", "workspace-auto", timeout_sec=3)
        )
        await asyncio.sleep(0.05)
        self.assertEqual(router.inflight_count, 1)
        req_id = ws1.sent[0]["bridge_req_id"]

        # Simulate brief disconnect
        unreg = await router.unregister_device("dev-a", ws1, close_code=1006, reason="blip")  # type: ignore[arg-type]
        self.assertTrue(unreg["entered_grace"])
        self.assertEqual(router.inflight_count, 1)
        self.assertFalse(router.has_online_device())

        # Reconnect within grace period
        ws2 = _FakeWs()
        s2 = _make_session("dev-a", ws2)
        reg2 = await router.register_device(s2)
        self.assertTrue(reg2["grace_recovered"])
        self.assertEqual(reg2["session_gen"], 2)
        # Old grace session must NOT receive close(4000)
        self.assertEqual(ws1.close_calls, [])

        # Deliver result on reconnected session
        ok = await router.handle_bridge_result(req_id, {"result": {"ok": True}}, from_device_id="dev-a")
        self.assertTrue(ok)
        res = await rpc_task
        self.assertEqual(res["result"]["ok"], True)
        self.assertEqual(router.grace_recovered_count, 1)

    async def test_grace_expiry_fails_inflight_with_32001(self) -> None:
        router = BridgeRouter(max_concurrent=8, default_timeout_sec=5, disconnect_grace_sec=0.15)
        ws1 = _FakeWs()
        await router.register_device(_make_session("dev-a", ws1))

        rpc_task = asyncio.create_task(
            router.forward_rpc("tools/call", {"name": "slow"}, "cli", "test", "workspace-auto", timeout_sec=3)
        )
        await asyncio.sleep(0.03)
        unreg = await router.unregister_device("dev-a", ws1, close_code=1006, reason="drop")  # type: ignore[arg-type]
        self.assertTrue(unreg["entered_grace"])

        with self.assertRaises(GatewayError) as ctx:
            await rpc_task
        self.assertEqual(ctx.exception.code, -32001)
        self.assertEqual(router.inflight_count, 0)

    async def test_rapid_reconnect_does_not_kill_new_session(self) -> None:
        router = BridgeRouter(max_concurrent=8, default_timeout_sec=5, disconnect_grace_sec=0.15)
        ws1 = _FakeWs()
        s1 = _make_session("dev-a", ws1)
        await router.register_device(s1)

        rpc_task = asyncio.create_task(
            router.forward_rpc("tools/call", {"name": "slow"}, "cli", "test", "workspace-auto", timeout_sec=3)
        )
        await asyncio.sleep(0.02)
        req_id = ws1.sent[0]["bridge_req_id"]

        await router.unregister_device("dev-a", ws1)  # type: ignore[arg-type]
        ws2 = _FakeWs()
        s2 = _make_session("dev-a", ws2)
        await router.register_device(s2)

        # Wait past original grace deadline to prove old cleanup task cannot kill s2
        await asyncio.sleep(0.22)
        self.assertTrue(router.has_online_device())
        self.assertIs(router.get_active_session("dev-a"), s2)
        self.assertFalse(ws2.closed)

        # Old stale socket unregister must be a no-op
        stale = await router.unregister_device("dev-a", ws1)  # type: ignore[arg-type]
        self.assertFalse(stale["removed"])
        self.assertFalse(stale["entered_grace"])
        self.assertIs(router.get_active_session("dev-a"), s2)

        await router.handle_bridge_result(req_id, {"result": "recovered"}, from_device_id="dev-a")
        self.assertEqual((await rpc_task)["result"], "recovered")

    async def test_multi_device_focus_guard_and_anti_drift(self) -> None:
        router = BridgeRouter(max_concurrent=8, default_timeout_sec=5, disconnect_grace_sec=1.0)
        ws_a = _FakeWs()
        ws_b1 = _FakeWs()
        await router.register_device(_make_session("dev-a", ws_a))
        self.assertEqual(router._active_device_id, "dev-a")

        # dev-b connects while dev-a is online -> must NOT steal focus
        await router.register_device(_make_session("dev-b", ws_b1))
        self.assertEqual(router._active_device_id, "dev-a")

        # Start RPC pinned to dev-a
        rpc_a = asyncio.create_task(
            router.forward_rpc("tools/call", {"name": "a"}, "cli", "test", "workspace-auto", device_id="dev-a", timeout_sec=3)
        )
        await asyncio.sleep(0.03)
        req_id_a = ws_a.sent[0]["bridge_req_id"]

        # dev-b sends result for dev-a's request -> rejected
        accepted = await router.handle_bridge_result(req_id_a, {"result": "spoof"}, from_device_id="dev-b")
        self.assertFalse(accepted)
        self.assertFalse(rpc_a.done())

        # dev-b reconnects -> still must NOT steal focus from online dev-a
        ws_b2 = _FakeWs()
        await router.register_device(_make_session("dev-b", ws_b2))
        self.assertEqual(router._active_device_id, "dev-a")
        self.assertEqual(ws_b1.close_calls[0][0], 4000)

        # dev-a delivers its own result -> succeeds
        self.assertTrue(await router.handle_bridge_result(req_id_a, {"result": "ok-a"}, from_device_id="dev-a"))
        self.assertEqual((await rpc_a)["result"], "ok-a")

    async def test_grace_zero_fails_immediately(self) -> None:
        router = BridgeRouter(max_concurrent=8, default_timeout_sec=5, disconnect_grace_sec=0.0)
        ws1 = _FakeWs()
        await router.register_device(_make_session("dev-a", ws1))

        rpc_task = asyncio.create_task(
            router.forward_rpc("tools/call", {"name": "fast-fail"}, "cli", "test", "workspace-auto", timeout_sec=3)
        )
        await asyncio.sleep(0.03)
        unreg = await router.unregister_device("dev-a", ws1)  # type: ignore[arg-type]
        self.assertFalse(unreg["entered_grace"])
        self.assertTrue(unreg["removed"])

        with self.assertRaises(GatewayError) as ctx:
            await rpc_task
        self.assertEqual(ctx.exception.code, -32001)


    async def test_disconnect_device_while_in_grace_cancels_task(self) -> None:
        router = BridgeRouter(max_concurrent=8, default_timeout_sec=5, disconnect_grace_sec=5.0)
        ws1 = _FakeWs()
        s1 = _make_session("dev-a", ws1)
        await router.register_device(s1)

        rpc_task = asyncio.create_task(
            router.forward_rpc("tools/call", {"name": "pending"}, "cli", "test", "workspace-auto", timeout_sec=5)
        )
        await asyncio.sleep(0.03)
        await router.unregister_device("dev-a", ws1, close_code=1006, reason="drop")  # type: ignore[arg-type]
        self.assertEqual(s1.state, "grace")
        grace_task = s1.grace_task
        self.assertIsNotNone(grace_task)

        ok = await router.disconnect_device("dev-a", code=4001, reason="Device revoked")
        self.assertTrue(ok)
        await asyncio.sleep(0.02)
        self.assertTrue(grace_task.cancelled() or grace_task.done())
        with self.assertRaises(GatewayError) as ctx:
            await rpc_task
        self.assertEqual(ctx.exception.code, -32003)

    async def test_online_takeover_fails_only_old_session_gen_inflight(self) -> None:
        router = BridgeRouter(max_concurrent=8, default_timeout_sec=5, disconnect_grace_sec=5.0)
        ws1 = _FakeWs()
        s1 = _make_session("dev-a", ws1)
        await router.register_device(s1)

        rpc_old = asyncio.create_task(
            router.forward_rpc("tools/call", {"name": "old"}, "cli", "test", "workspace-auto", timeout_sec=5)
        )
        await asyncio.sleep(0.02)

        # Register new session (gen 2) replacing online session (gen 1)
        ws2 = _FakeWs()
        s2 = _make_session("dev-a", ws2)
        reg2 = await router.register_device(s2)
        self.assertEqual(reg2["session_gen"], 2)

        # Old request fails with -32001 and old ws receives close(4000)
        with self.assertRaises(GatewayError) as ctx:
            await rpc_old
        self.assertEqual(ctx.exception.code, -32001)
        self.assertEqual(ws1.close_calls[0][0], 4000)

        # New session's inflight request is unaffected
        rpc_new = asyncio.create_task(
            router.forward_rpc("tools/call", {"name": "new"}, "cli", "test", "workspace-auto", timeout_sec=5)
        )
        await asyncio.sleep(0.02)
        req_id_new = ws2.sent[0]["bridge_req_id"]
        await router.handle_bridge_result(req_id_new, {"result": "ok-new"}, from_device_id="dev-a")
        self.assertEqual((await rpc_new)["result"], "ok-new")


if __name__ == "__main__":
    unittest.main(verbosity=2)
