#!/usr/bin/env python3
"""Unit and integration tests for multi-desktop selection (list_desktops / use_desktop)."""

from __future__ import annotations

import asyncio
import json
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional

from mcp_gateway.config import GatewayConfig
from mcp_gateway.router import DeviceSession, GatewayError
from mcp_gateway.security import load_or_create_secret
from mcp_gateway.server import GatewayServer
from mcp_gateway.store import GatewayStore


def http_req(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict | None = None,
):
    hdrs = dict(headers or {})
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


class _FakeWebSocket:
    """Minimal in-memory WebSocket double that answers bridge.rpc_request frames."""

    def __init__(self, router, device_id: str, label: str, tools: Optional[List[Dict[str, Any]]] = None) -> None:
        self._router = router
        self.device_id = device_id
        self.label = label
        self.tools = tools if tools is not None else [
            {
                "name": "run_command",
                "description": f"Run command on {label}",
                "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}}},
            },
            {
                "name": "read_file",
                "description": f"Read file on {label}",
                "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
            },
        ]
        self.closed = False
        self.close_info: Optional[tuple[int, str]] = None
        self.received_requests: List[Dict[str, Any]] = []

    async def send_text(self, text: str) -> None:
        if self.closed:
            raise RuntimeError("WebSocket is closed")
        msg = json.loads(text)
        self.received_requests.append(msg)
        req_id = msg.get("bridge_req_id", "")
        method = msg.get("method", "")
        params = msg.get("params") or {}
        if method == "tools/list":
            reply = {
                "type": "bridge.rpc_result",
                "bridge_req_id": req_id,
                "result": {"tools": list(self.tools), "nextCursor": None},
            }
        elif method == "tools/call":
            reply = {
                "type": "bridge.rpc_result",
                "bridge_req_id": req_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {"device": self.device_id, "label": self.label, "tool": params.get("name")},
                                ensure_ascii=False,
                            ),
                        }
                    ],
                    "isError": False,
                },
            }
        else:
            reply = {
                "type": "bridge.rpc_result",
                "bridge_req_id": req_id,
                "error": {"code": -32601, "message": f"Unsupported method: {method}"},
            }
        asyncio.get_running_loop().create_task(self._router.handle_bridge_result(req_id, reply))

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.closed = True
        self.close_info = (code, reason)


class DeviceSelectTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        tmp = Path(self._tmp.name)
        self.cfg = GatewayConfig(
            host="127.0.0.1",
            port=0,
            path_prefix="/agent-mcp",
            public_base_url="http://127.0.0.1",
            data_dir=str(tmp / "data"),
            log_dir=str(tmp / "logs"),
            request_timeout_sec=3,
            max_request_bytes=64 * 1024,
            max_concurrent_requests=8,
            rate_limit_rpm=600,
            rate_limit_burst=60,
        )
        secret = load_or_create_secret(self.cfg.secret_key_path)
        self.store = GatewayStore(self.cfg.db_path, secret)
        self.server = GatewayServer(self.cfg, store=self.store)
        await self.server.start()
        self.base = f"http://127.0.0.1:{self.server.bound_port}/agent-mcp"

        # Create second owner for cross-owner isolation tests
        self.owner1 = "default"
        self.owner2 = "alice"
        self.store.create_owner(name="Alice", owner_id=self.owner2, password="alice-test-password-123")

        # Clients
        self.cli1 = self.store.create_client(name="gemini-default-1", owner_id=self.owner1)
        self.cli1_other = self.store.create_client(name="gemini-default-2", owner_id=self.owner1)
        self.cli2 = self.store.create_client(name="gemini-alice", owner_id=self.owner2)

        # Devices
        self.dev_a = self._pair_device(self.owner1, "default-main-pc")
        self.dev_b = self._pair_device(self.owner1, "gf-laptop")
        self.dev_off = self._pair_device(self.owner1, "old-offline-pc")
        self.dev_revoked = self._pair_device(self.owner1, "revoked-pc")
        self.assertTrue(self.store.revoke_device(self.dev_revoked["device_id"]))
        self.dev_other = self._pair_device(self.owner2, "alice-secret-pc")

    async def asyncTearDown(self) -> None:
        await self.server.stop()
        self.store.close()
        self._tmp.cleanup()

    def _pair_device(self, owner_id: str, name: str) -> Dict[str, Any]:
        pair = self.store.create_pairing_code(label=name, ttl_sec=60, owner_id=owner_id)
        dev = self.store.exchange_pairing_code(pair["pairing_code"], device_name=name, agent_version="1.0.0")
        assert dev is not None
        return dev

    async def _connect_fake_device(
        self,
        device: Dict[str, Any],
        tools: Optional[List[Dict[str, Any]]] = None,
    ) -> _FakeWebSocket:
        ws = _FakeWebSocket(self.server.router, device["device_id"], device["device_name"], tools=tools)
        session = DeviceSession(
            device_id=device["device_id"],
            device_name=device["device_name"],
            token_prefix=device["token_prefix"],
            ws=ws,  # type: ignore[arg-type]
            owner_id=device["owner_id"],
        )
        await self.server.router.register_device(session)
        return ws

    async def _mcp_post(
        self,
        token: str,
        payload: Dict[str, Any],
        session_id: str = "",
    ) -> tuple[int, Dict[str, str], Dict[str, Any]]:
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        }
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        status, resp_headers, raw = await asyncio.to_thread(
            http_req,
            f"{self.base}/mcp",
            "POST",
            json.dumps(payload).encode("utf-8"),
            headers,
        )
        return status, resp_headers, json.loads(raw.decode("utf-8"))

    async def _mcp_delete(self, token: str, session_id: str) -> int:
        headers = {"Authorization": f"Bearer {token}"}
        if session_id:
            headers["Mcp-Session-Id"] = session_id
        status, _, _ = await asyncio.to_thread(http_req, f"{self.base}/mcp", "DELETE", None, headers)
        return status

    async def _init_session(self, token: str, req_id: int = 1) -> tuple[str, Dict[str, Any]]:
        status, hdrs, body = await self._mcp_post(
            token,
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test"}},
            },
        )
        self.assertEqual(status, 200)
        sid = hdrs.get("Mcp-Session-Id", "")
        self.assertTrue(sid.startswith("mcp_"))
        return sid, body

    async def _call_tool(
        self,
        token: str,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        session_id: str = "",
        req_id: int = 10,
    ) -> Dict[str, Any]:
        params: Dict[str, Any] = {"name": name}
        if arguments is not None:
            params["arguments"] = arguments
        status, _, body = await self._mcp_post(
            token,
            {"jsonrpc": "2.0", "id": req_id, "method": "tools/call", "params": params},
            session_id=session_id,
        )
        self.assertEqual(status, 200)
        return body

    async def test_tools_list_includes_virtual_tools_and_instructions(self) -> None:
        # Even if PC agent tries to shadow virtual tool names, gateway definitions win without duplicates.
        shadow_tools = [
            {"name": "run_command", "description": "pc run", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "filebox_upload", "description": "pc upload", "inputSchema": {"type": "object", "properties": {}}},
            {"name": "list_desktops", "description": "FAKE SHADOW", "inputSchema": {"type": "object", "properties": {}}},
        ]
        ws_a = await self._connect_fake_device(self.dev_a, tools=shadow_tools)
        sid, init_body = await self._init_session(self.cli1["client_token"])
        instructions = init_body["result"]["instructions"]
        self.assertIn("list_desktops", instructions)
        self.assertIn("use_desktop", instructions)

        sess = self.server._mcp_sessions[sid]
        self.assertEqual(sess["owner_id"], self.owner1)
        self.assertEqual(sess["client_id"], self.cli1["client_id"])
        self.assertIsNone(sess["selected_device_id"])

        status, _, body = await self._mcp_post(
            self.cli1["client_token"],
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            session_id=sid,
        )
        self.assertEqual(status, 200)
        self.assertEqual(len(ws_a.received_requests), 1)
        tools = body["result"]["tools"]
        names = [t["name"] for t in tools]
        self.assertEqual(names, ["run_command", "filebox_upload", "list_desktops", "use_desktop"])

        by_name = {t["name"]: t for t in tools}
        self.assertEqual(by_name["list_desktops"]["inputSchema"], {"type": "object", "properties": {}})
        self.assertNotEqual(by_name["list_desktops"]["description"], "FAKE SHADOW")
        self.assertTrue(any("\u4e00" <= ch <= "\u9fff" for ch in by_name["list_desktops"]["description"]))
        self.assertEqual(by_name["use_desktop"]["inputSchema"]["required"], ["device_id"])
        self.assertIn("auto", by_name["use_desktop"]["inputSchema"]["properties"]["device_id"]["description"])
        self.assertTrue(any("\u4e00" <= ch <= "\u9fff" for ch in by_name["use_desktop"]["description"]))
        # Other result fields preserved
        self.assertIn("nextCursor", body["result"])

    async def test_list_desktops_owner_isolation_and_offline_availability(self) -> None:
        # No devices online for owner1; owner2 has an online device.
        await self._connect_fake_device(self.dev_other)
        sid1, _ = await self._init_session(self.cli1["client_token"])
        resp = await self._call_tool(self.cli1["client_token"], "list_desktops", session_id=sid1)
        self.assertFalse(resp["result"]["isError"])
        data = json.loads(resp["result"]["content"][0]["text"])
        self.assertIsNone(data["selected_device_id"])
        self.assertEqual(data["routing_mode"], "auto")
        ids = {d["device_id"] for d in data["desktops"]}
        self.assertEqual(ids, {self.dev_a["device_id"], self.dev_b["device_id"], self.dev_off["device_id"]})
        self.assertNotIn(self.dev_revoked["device_id"], ids)
        self.assertNotIn(self.dev_other["device_id"], ids)
        for item in data["desktops"]:
            self.assertEqual(set(item.keys()), {"device_id", "name", "online", "selected"})
            self.assertFalse(item["online"])
            self.assertFalse(item["selected"])

        # Connect dev_a and select it in sid1
        await self._connect_fake_device(self.dev_a)
        use_resp = await self._call_tool(
            self.cli1["client_token"],
            "use_desktop",
            {"device_id": self.dev_a["device_id"]},
            session_id=sid1,
        )
        self.assertFalse(use_resp["result"]["isError"])

        # Check flags for owner1 sid1
        resp = await self._call_tool(self.cli1["client_token"], "list_desktops", session_id=sid1)
        data = json.loads(resp["result"]["content"][0]["text"])
        self.assertEqual(data["selected_device_id"], self.dev_a["device_id"])
        self.assertEqual(data["routing_mode"], "explicit")
        by_id = {d["device_id"]: d for d in data["desktops"]}
        self.assertTrue(by_id[self.dev_a["device_id"]]["online"])
        self.assertTrue(by_id[self.dev_a["device_id"]]["selected"])
        self.assertFalse(by_id[self.dev_b["device_id"]]["online"])
        self.assertFalse(by_id[self.dev_b["device_id"]]["selected"])

        # Owner2 passing owner1's session id sees only owner2's devices with selected=False
        resp2 = await self._call_tool(self.cli2["client_token"], "list_desktops", session_id=sid1)
        self.assertFalse(resp2["result"]["isError"])
        data2 = json.loads(resp2["result"]["content"][0]["text"])
        self.assertIsNone(data2["selected_device_id"])
        self.assertEqual([d["device_id"] for d in data2["desktops"]], [self.dev_other["device_id"]])
        self.assertTrue(data2["desktops"][0]["online"])
        self.assertFalse(data2["desktops"][0]["selected"])

    async def test_use_desktop_validation_and_no_selection_change_on_error(self) -> None:
        ws_a = await self._connect_fake_device(self.dev_a)
        ws_other = await self._connect_fake_device(self.dev_other)
        sid, _ = await self._init_session(self.cli1["client_token"])

        # Missing/unknown session cannot use_desktop
        no_sid_resp = await self._call_tool(self.cli1["client_token"], "use_desktop", {"device_id": self.dev_a["device_id"]})
        self.assertTrue(no_sid_resp["result"]["isError"])
        bad_sid_resp = await self._call_tool(
            self.cli1["client_token"], "use_desktop", {"device_id": self.dev_a["device_id"]}, session_id="mcp_unknown"
        )
        self.assertTrue(bad_sid_resp["result"]["isError"])

        # Select dev_a legitimately
        ok = await self._call_tool(
            self.cli1["client_token"], "use_desktop", {"device_id": self.dev_a["device_id"]}, session_id=sid
        )
        self.assertFalse(ok["result"]["isError"])

        # Reject invalid device_id shapes
        for bad_args in ({}, {"device_id": ""}, {"device_id": "   "}, {"device_id": 123}):
            r = await self._call_tool(self.cli1["client_token"], "use_desktop", bad_args, session_id=sid)
            self.assertTrue(r["result"]["isError"])
            self.assertEqual(self.server._mcp_sessions[sid]["selected_device_id"], self.dev_a["device_id"])

        # Reject another owner's online device and nonexistent device with identical template (no existence leak)
        r_other = await self._call_tool(
            self.cli1["client_token"], "use_desktop", {"device_id": self.dev_other["device_id"]}, session_id=sid
        )
        r_missing = await self._call_tool(
            self.cli1["client_token"], "use_desktop", {"device_id": "dev_does_not_exist"}, session_id=sid
        )
        r_revoked = await self._call_tool(
            self.cli1["client_token"], "use_desktop", {"device_id": self.dev_revoked["device_id"]}, session_id=sid
        )
        for r in (r_other, r_missing, r_revoked):
            self.assertTrue(r["result"]["isError"])
            self.assertNotIn(self.owner2, r["result"]["content"][0]["text"])
            self.assertNotIn(self.dev_other["device_name"], r["result"]["content"][0]["text"])
            self.assertEqual(self.server._mcp_sessions[sid]["selected_device_id"], self.dev_a["device_id"])
        self.assertEqual(
            r_other["result"]["content"][0]["text"].replace(self.dev_other["device_id"], "<ID>"),
            r_missing["result"]["content"][0]["text"].replace("dev_does_not_exist", "<ID>"),
        )

        # Reject offline device of same owner without changing selection
        r_off = await self._call_tool(
            self.cli1["client_token"], "use_desktop", {"device_id": self.dev_off["device_id"]}, session_id=sid
        )
        self.assertTrue(r_off["result"]["isError"])
        self.assertEqual(self.server._mcp_sessions[sid]["selected_device_id"], self.dev_a["device_id"])

        # Another owner or different client cannot mutate or delete sid
        r_hijack_owner = await self._call_tool(
            self.cli2["client_token"], "use_desktop", {"device_id": self.dev_other["device_id"]}, session_id=sid
        )
        self.assertTrue(r_hijack_owner["result"]["isError"])
        r_hijack_cli = await self._call_tool(
            self.cli1_other["client_token"], "use_desktop", {"device_id": "auto"}, session_id=sid
        )
        self.assertTrue(r_hijack_cli["result"]["isError"])
        self.assertEqual(await self._mcp_delete(self.cli2["client_token"], sid), 204)
        self.assertEqual(await self._mcp_delete(self.cli1_other["client_token"], sid), 204)
        self.assertIn(sid, self.server._mcp_sessions)
        self.assertEqual(self.server._mcp_sessions[sid]["selected_device_id"], self.dev_a["device_id"])

        # Virtual tools were never forwarded to any PC
        self.assertEqual(len(ws_a.received_requests), 0)
        self.assertEqual(len(ws_other.received_requests), 0)

        # Deleting with the owning client clears the session
        self.assertEqual(await self._mcp_delete(self.cli1["client_token"], sid), 204)
        self.assertNotIn(sid, self.server._mcp_sessions)

    async def test_session_scoped_routing_and_auto_mode(self) -> None:
        ws_a = await self._connect_fake_device(self.dev_a)
        ws_b = await self._connect_fake_device(self.dev_b)  # most recent -> active_by_owner[default] = dev_b
        ws_other = await self._connect_fake_device(self.dev_other)

        sid_a, _ = await self._init_session(self.cli1["client_token"], req_id=1)
        sid_b, _ = await self._init_session(self.cli1["client_token"], req_id=2)

        # Session A selects dev_a
        res_sel = await self._call_tool(
            self.cli1["client_token"], "use_desktop", {"device_id": self.dev_a["device_id"]}, session_id=sid_a
        )
        self.assertFalse(res_sel["result"]["isError"])

        # Session A tools/list & tools/call go to dev_a
        st, _, tl_a = await self._mcp_post(
            self.cli1["client_token"], {"jsonrpc": "2.0", "id": 3, "method": "tools/list"}, session_id=sid_a
        )
        self.assertEqual(st, 200)
        self.assertIn("list_desktops", [t["name"] for t in tl_a["result"]["tools"]])
        rc_a = await self._call_tool(
            self.cli1["client_token"], "run_command", {"command": "whoami"}, session_id=sid_a
        )
        self.assertEqual(json.loads(rc_a["result"]["content"][0]["text"])["device"], self.dev_a["device_id"])
        self.assertEqual(len(ws_a.received_requests), 2)
        self.assertEqual(len(ws_b.received_requests), 0)

        # Session B (same owner, same client) stays auto -> dev_a (focus guard)
        rc_b = await self._call_tool(
            self.cli1["client_token"], "run_command", {"command": "whoami"}, session_id=sid_b
        )
        self.assertEqual(json.loads(rc_b["result"]["content"][0]["text"])["device"], self.dev_a["device_id"])
        self.assertEqual(len(ws_b.received_requests), 0)

        # Missing session header stays compatible -> auto (dev_a)
        rc_nosid = await self._call_tool(self.cli1["client_token"], "run_command", {"command": "whoami"})
        self.assertEqual(json.loads(rc_nosid["result"]["content"][0]["text"])["device"], self.dev_a["device_id"])

        # Owner2 sending Session A's sid does NOT reuse Owner1's selection -> routes to Owner2's device
        rc_other = await self._call_tool(
            self.cli2["client_token"], "run_command", {"command": "whoami"}, session_id=sid_a
        )
        self.assertEqual(json.loads(rc_other["result"]["content"][0]["text"])["device"], self.dev_other["device_id"])
        self.assertEqual(len(ws_other.received_requests), 1)

        # Switching Session A to "auto" resumes active device (dev_a)
        res_auto = await self._call_tool(
            self.cli1["client_token"], "use_desktop", {"device_id": "auto"}, session_id=sid_a
        )
        self.assertFalse(res_auto["result"]["isError"])
        rc_a2 = await self._call_tool(
            self.cli1["client_token"], "run_command", {"command": "whoami"}, session_id=sid_a
        )
        self.assertEqual(json.loads(rc_a2["result"]["content"][0]["text"])["device"], self.dev_a["device_id"])

    async def test_selected_device_offline_never_falls_back_and_recovers_after_switch(self) -> None:
        ws_a = await self._connect_fake_device(self.dev_a)
        ws_b = await self._connect_fake_device(self.dev_b)
        sid, _ = await self._init_session(self.cli1["client_token"])

        sel = await self._call_tool(
            self.cli1["client_token"], "use_desktop", {"device_id": self.dev_a["device_id"]}, session_id=sid
        )
        self.assertFalse(sel["result"]["isError"])

        # Disconnect dev_a while dev_b stays online
        await self.server.router.unregister_device(self.dev_a["device_id"], ws_a)  # type: ignore[arg-type]

        # tools/list must error mentioning selected device offline, zero requests to dev_b
        st, _, tl_err = await self._mcp_post(
            self.cli1["client_token"], {"jsonrpc": "2.0", "id": 11, "method": "tools/list"}, session_id=sid
        )
        self.assertEqual(st, 200)
        self.assertEqual(tl_err["error"]["code"], -32002)
        self.assertIn(self.dev_a["device_id"], tl_err["error"]["message"])
        self.assertIn("offline", tl_err["error"]["message"].lower())
        self.assertEqual(len(ws_b.received_requests), 0)

        # Normal tools/call must also error mentioning selected device offline, zero requests to dev_b
        tc_err = await self._call_tool(
            self.cli1["client_token"], "run_command", {"command": "hostname"}, session_id=sid
        )
        self.assertEqual(tc_err["error"]["code"], -32002)
        self.assertIn(self.dev_a["device_id"], tc_err["error"]["message"])
        self.assertIn("offline", tc_err["error"]["message"].lower())
        self.assertEqual(len(ws_b.received_requests), 0)

        # list_desktops still works and shows dev_a offline+selected, dev_b online+unselected
        ld = await self._call_tool(self.cli1["client_token"], "list_desktops", session_id=sid)
        self.assertFalse(ld["result"]["isError"])
        by_id = {d["device_id"]: d for d in json.loads(ld["result"]["content"][0]["text"])["desktops"]}
        self.assertFalse(by_id[self.dev_a["device_id"]]["online"])
        self.assertTrue(by_id[self.dev_a["device_id"]]["selected"])
        self.assertTrue(by_id[self.dev_b["device_id"]]["online"])
        self.assertFalse(by_id[self.dev_b["device_id"]]["selected"])

        # Switch to dev_b -> recovers immediately
        sw = await self._call_tool(
            self.cli1["client_token"], "use_desktop", {"device_id": self.dev_b["device_id"]}, session_id=sid
        )
        self.assertFalse(sw["result"]["isError"])
        rc = await self._call_tool(
            self.cli1["client_token"], "run_command", {"command": "hostname"}, session_id=sid
        )
        self.assertEqual(json.loads(rc["result"]["content"][0]["text"])["device"], self.dev_b["device_id"])

        # Direct router check when session exists in map with closed WS
        ws_b.closed = True
        with self.assertRaises(GatewayError) as ctx:
            await self.server.router.forward_rpc(
                method="tools/call",
                params={"name": "run_command", "arguments": {}},
                client_id=self.cli1["client_id"],
                client_name="test",
                client_scope="workspace-auto",
                owner_id=self.owner1,
                device_id=self.dev_b["device_id"],
            )
        self.assertEqual(ctx.exception.code, -32002)
        self.assertIn(self.dev_b["device_id"], ctx.exception.message)

    async def test_tool_names_cache_and_audit_redaction(self) -> None:
        await self._connect_fake_device(self.dev_a)
        await self._connect_fake_device(self.dev_other)
        sid, _ = await self._init_session(self.cli1["client_token"])

        # tools/list populates _tool_names_cache with virtual tools included
        st, _, _ = await self._mcp_post(
            self.cli1["client_token"], {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, session_id=sid
        )
        self.assertEqual(st, 200)
        cached_names, _ = self.server._tool_names_cache[self.owner1]
        self.assertIn("list_desktops", cached_names)
        self.assertIn("use_desktop", cached_names)
        self.assertIn("run_command", cached_names)

        # Unknown tool is still rejected with -32602 and lists virtual tools as available
        unk = await self._call_tool(self.cli1["client_token"], "nonexistent_tool", {}, session_id=sid)
        self.assertEqual(unk["error"]["code"], -32602)
        self.assertIn("list_desktops", unk["error"]["message"])
        self.assertIn("use_desktop", unk["error"]["message"])

        # Even if cache is stale/missing virtual tool names, virtual tools are NOT blocked
        self.server._tool_names_cache[self.owner1] = (["run_command"], time.monotonic())
        ld = await self._call_tool(self.cli1["client_token"], "list_desktops", session_id=sid)
        self.assertFalse(ld["result"]["isError"])
        ud_ok = await self._call_tool(
            self.cli1["client_token"], "use_desktop", {"device_id": self.dev_a["device_id"]}, session_id=sid
        )
        self.assertFalse(ud_ok["result"]["isError"])
        ud_cross = await self._call_tool(
            self.cli1["client_token"], "use_desktop", {"device_id": self.dev_other["device_id"]}, session_id=sid
        )
        self.assertTrue(ud_cross["result"]["isError"])
        ud_auto = await self._call_tool(
            self.cli1["client_token"], "use_desktop", {"device_id": "auto"}, session_id=sid
        )
        self.assertFalse(ud_auto["result"]["isError"])

        audits = [a for a in self.store.tail_audit(100) if a.get("tool_name") == "use_desktop"]
        self.assertGreaterEqual(len(audits), 3)
        details = [a["detail_summary"] for a in audits]
        self.assertTrue(any(f"owner={self.owner1}" in d and f"device_id={self.dev_a['device_id']}" in d for d in details))
        self.assertTrue(any(f"owner={self.owner1}" in d and "device_id=auto" in d for d in details))
        for a in audits:
            detail = a["detail_summary"]
            self.assertNotIn(self.cli1["client_token"], detail)
            self.assertNotIn(self.dev_a["device_token"], detail)
            self.assertNotIn(self.owner2, detail)
            self.assertNotIn(self.dev_other["device_name"], detail)


if __name__ == "__main__":
    unittest.main(verbosity=2)
