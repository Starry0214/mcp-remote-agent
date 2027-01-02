#!/usr/bin/env python3
"""Comprehensive end-to-end tests for mcp-gateway and agent-core-py bridge."""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "server" / "mcp-gateway"))
sys.path.insert(0, str(ROOT / "windows" / "agent-core-py"))

from mcp_gateway.config import GatewayConfig
from mcp_gateway.security import load_or_create_secret
from mcp_gateway.server import GatewayServer
from mcp_gateway.store import GatewayStore
from mcp_agent_core.bridge_client import AgentBridgeClient
from mcp_agent_core.tools import ToolExecutor


def http_req(url: str, method: str = "GET", body: bytes | None = None, headers: dict | None = None):
    hdrs = dict(headers or {})
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


class GatewayE2ETests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        tmp = Path(self._tmp.name)
        self.workspace = tmp / "workspace"
        self.backups = tmp / "backups"
        self.workspace.mkdir()
        self.backups.mkdir()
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
        self.port = self.server.bound_port
        self.base = f"http://127.0.0.1:{self.port}/agent-mcp"
        self.ws_url = f"ws://127.0.0.1:{self.port}/agent-mcp/bridge/ws"

    async def asyncTearDown(self) -> None:
        await self.server.stop()
        self.store.close()
        self._tmp.cleanup()

    async def _pair_and_create_client(self):
        pair = self.store.create_pairing_code(label="test-pc", ttl_sec=60)
        status, _, data = await asyncio.to_thread(
            http_req,
            f"{self.base}/pair",
            "POST",
            json.dumps({"pairing_code": pair["pairing_code"], "device_name": "test-pc", "agent_version": "1.0.0"}).encode(),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 200)
        paired = json.loads(data.decode())
        client = self.store.create_client(name="gemini-test", scope="workspace-auto", ttl_days=7)
        return pair, paired, client

    async def _mcp_call(self, token: str, payload: dict, extra_headers: dict | None = None):
        hdrs = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        }
        if extra_headers:
            hdrs.update(extra_headers)
        return await asyncio.to_thread(
            http_req,
            f"{self.base}/mcp",
            "POST",
            json.dumps(payload).encode(),
            hdrs,
        )

    async def test_healthz_and_auth_guards(self) -> None:
        status, _, data = await asyncio.to_thread(http_req, f"{self.base}/healthz")
        self.assertEqual(status, 200)
        body = json.loads(data.decode())
        self.assertEqual(body["status"], "ok")
        self.assertFalse(body["device_online"])

        # Missing Bearer token -> 401
        status, _, _ = await asyncio.to_thread(
            http_req,
            f"{self.base}/mcp",
            "POST",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode(),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 401)

        # Invalid Bearer token -> 401
        status, _, _ = await self._mcp_call("mcp_cli_invalid_token_1234567890", {"jsonrpc": "2.0", "id": 1, "method": "ping"})
        self.assertEqual(status, 401)

        # Oversized request -> 413
        big = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping", "pad": "x" * (70 * 1024)}).encode()
        status, _, _ = await asyncio.to_thread(
            http_req,
            f"{self.base}/mcp",
            "POST",
            big,
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 413)

    async def test_pairing_one_time_and_offline_error(self) -> None:
        pair, paired, client = await self._pair_and_create_client()
        self.assertTrue(paired["device_token"].startswith("mcp_dev_"))

        # Re-using the same pairing code must fail with 403
        status, _, _ = await asyncio.to_thread(
            http_req,
            f"{self.base}/pair",
            "POST",
            json.dumps({"pairing_code": pair["pairing_code"], "device_name": "test-pc"}).encode(),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 403)

        # Expired pairing code must fail with 403
        expired_pair = self.store.create_pairing_code(label="expired-pc", ttl_sec=60)
        with self.store._lock:
            self.store._conn.execute(
                "UPDATE pairing_codes SET expires_at = 1 WHERE code_id = ?",
                (expired_pair["code_id"],),
            )
            self.store._conn.commit()
        status, _, _ = await asyncio.to_thread(
            http_req,
            f"{self.base}/pair",
            "POST",
            json.dumps({"pairing_code": expired_pair["pairing_code"], "device_name": "expired-pc"}).encode(),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 403)

        # Calling tools/list when device is offline -> -32002
        status, _, data = await self._mcp_call(
            client["client_token"],
            {"jsonrpc": "2.0", "id": 10, "method": "tools/list"},
        )
        self.assertEqual(status, 200)
        resp = json.loads(data.decode())
        self.assertEqual(resp["error"]["code"], -32002)

    async def test_full_e2e_protocol_sse_concurrency_and_revocation(self) -> None:
        _, paired, client = await self._pair_and_create_client()
        token = client["client_token"]

        executor = ToolExecutor(
            workspace_root=str(self.workspace),
            backup_dir=str(self.backups),
            permission_mode="workspace-auto",
            sync_wait_cap_seconds=5,
        )
        agent = AgentBridgeClient(self.ws_url, paired["device_token"], executor, heartbeat_interval_sec=10)
        agent_task = asyncio.create_task(agent.run_session_once())

        # Wait until online
        for _ in range(50):
            if self.server.router.has_online_device():
                break
            await asyncio.sleep(0.05)
        self.assertTrue(self.server.router.has_online_device())

        try:
            # initialize (2025-06-18)
            status, hdrs, data = await self._mcp_call(
                token,
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test"}},
                },
            )
            self.assertEqual(status, 200)
            init_resp = json.loads(data.decode())
            self.assertEqual(init_resp["result"]["protocolVersion"], "2025-06-18")
            sid = hdrs.get("Mcp-Session-Id", "")
            self.assertTrue(sid.startswith("mcp_"))

            # notifications/initialized -> 202
            status, _, _ = await self._mcp_call(
                token,
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"Mcp-Session-Id": sid},
            )
            self.assertEqual(status, 202)

            # ping via SSE Accept header
            status, hdrs, data = await self._mcp_call(
                token,
                {"jsonrpc": "2.0", "id": 2, "method": "ping"},
                {"Accept": "text/event-stream", "Mcp-Session-Id": sid},
            )
            self.assertEqual(status, 200)
            text = data.decode()
            self.assertIn("event: message", text)
            self.assertIn("data: ", text)

            # tools/list -> 15 tools (core + filebox + skills/job_wait/list_jobs)
            status, _, data = await self._mcp_call(token, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
            self.assertEqual(status, 200)
            tools = json.loads(data.decode())["result"]["tools"]
            names = {t["name"] for t in tools}
            self.assertEqual(
                names,
                {
                    "run_command",
                    "job_status",
                    "job_output",
                    "job_cancel",
                    "job_wait",
                    "list_jobs",
                    "list_dir",
                    "read_file",
                    "write_file",
                    "apply_patch",
                    "list_desktops",
                    "use_desktop",
                    "filebox_upload",
                    "filebox_download",
                    "list_skills",
                    "read_skill",
                    "import_skill",
                },
            )

            # write_file -> read_file -> apply_patch -> run_command
            _, _, data = await self._mcp_call(
                token,
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "write_file", "arguments": {"path": "hello.txt", "content": "line1\nline2\n"}},
                },
            )
            wr = json.loads(data.decode())["result"]
            self.assertFalse(wr["isError"])

            _, _, data = await self._mcp_call(
                token,
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {"name": "apply_patch", "arguments": {"path": "hello.txt", "edits": [{"old_text": "line2", "new_text": "line2-patched"}]}},
                },
            )
            self.assertFalse(json.loads(data.decode())["result"]["isError"])

            _, _, data = await self._mcp_call(
                token,
                {
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {"name": "read_file", "arguments": {"path": "hello.txt"}},
                },
            )
            rr = json.loads(data.decode())["result"]["structuredContent"]
            self.assertEqual(rr["content"], "line1\nline2-patched\n")

            # Concurrent request_id isolation
            async def _echo(idx: int):
                _, _, raw = await self._mcp_call(
                    token,
                    {
                        "jsonrpc": "2.0",
                        "id": f"req-{idx}",
                        "method": "tools/call",
                        "params": {"name": "run_command", "arguments": {"command": f"echo MARKER_{idx}"}},
                    },
                )
                return json.loads(raw.decode())

            results = await asyncio.gather(*[_echo(i) for i in range(4)])
            for i, res in enumerate(results):
                self.assertEqual(res["id"], f"req-{i}")
                self.assertIn(f"MARKER_{i}", res["result"]["structuredContent"]["stdout"])

            # Background job + status + output + cancel
            _, _, raw = await self._mcp_call(
                token,
                {
                    "jsonrpc": "2.0",
                    "id": 20,
                    "method": "tools/call",
                    "params": {"name": "run_command", "arguments": {"command": "echo start; sleep 10; echo end", "background": True}},
                },
            )
            job_id = json.loads(raw.decode())["result"]["structuredContent"]["job_id"]
            bg_stdout = ""
            bg_cursor = "0:0"
            deadline = asyncio.get_running_loop().time() + 3.0
            while asyncio.get_running_loop().time() < deadline:
                _, _, raw = await self._mcp_call(
                    token,
                    {"jsonrpc": "2.0", "id": 21, "method": "tools/call", "params": {"name": "job_output", "arguments": {"job_id": job_id, "cursor": bg_cursor}}},
                )
                chunk = json.loads(raw.decode())["result"]["structuredContent"]
                bg_stdout += chunk["stdout"]
                bg_cursor = chunk["next_cursor"]
                if "start" in bg_stdout:
                    break
                await asyncio.sleep(0.05)
            self.assertIn("start", bg_stdout)

            _, _, raw = await self._mcp_call(
                token,
                {"jsonrpc": "2.0", "id": 22, "method": "tools/call", "params": {"name": "job_cancel", "arguments": {"job_id": job_id}}},
            )
            self.assertEqual(json.loads(raw.decode())["result"]["structuredContent"]["status"], "cancelled")

            # Pause blocks new tool calls
            agent.set_paused(True)
            _, _, raw = await self._mcp_call(
                token,
                {"jsonrpc": "2.0", "id": 30, "method": "tools/call", "params": {"name": "list_dir", "arguments": {}}},
            )
            self.assertTrue(json.loads(raw.decode())["result"]["isError"])
            agent.set_paused(False)

            # Request timeout test (gateway timeout=3s, command sleeps 8s background=false with sync cap=5)
            _, _, raw = await self._mcp_call(
                token,
                {"jsonrpc": "2.0", "id": 31, "method": "tools/call", "params": {"name": "run_command", "arguments": {"command": "sleep 8", "timeout_seconds": 15}}},
            )
            self.assertEqual(json.loads(raw.decode())["error"]["code"], -32000)

            # Revoke client token -> 401
            self.assertTrue(self.store.revoke_client(client["client_id"]))
            status, _, _ = await self._mcp_call(token, {"jsonrpc": "2.0", "id": 40, "method": "ping"})
            self.assertEqual(status, 401)

            # Revoke device disconnects live WS
            self.assertTrue(self.store.revoke_device(paired["device_id"]))
            disconnected = await self.server.router.disconnect_device(paired["device_id"])
            self.assertTrue(disconnected)
            self.assertFalse(self.server.router.has_online_device())
        finally:
            agent.stop()
            executor.jobs.cancel_all()
            try:
                await asyncio.wait_for(agent_task, timeout=2.0)
            except Exception:
                pass


if __name__ == "__main__":
    unittest.main(verbosity=2)
