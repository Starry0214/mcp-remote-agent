#!/usr/bin/env python3
"""Unit tests for McpAgent core tools, security policy, job manager, and backoff."""

from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "windows" / "agent-core-py"))

import asyncio
from mcp_agent_core.bridge_client import (
    MAX_REPLAY_PAYLOAD_BYTES,
    OVERSIZED_REPLAY_ERROR_MESSAGE,
    AgentBridgeClient,
    await_background_task_quietly,
    compute_backoff_seconds,
    compute_watchdog_interval,
)
from mcp_agent_core.policy import (
    PERMISSION_CONFIRM_EVERY,
    PERMISSION_READONLY,
    check_high_risk_command,
    redact_sensitive,
    sanitize_subprocess_env,
)
from mcp_agent_core.tools import ToolExecutor


class AgentCoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name) / "ws"
        self.backups = Path(self._tmp.name) / "backups"
        self.outside = Path(self._tmp.name) / "outside.txt"
        self.outside.write_text("SECRET_OUTSIDE", encoding="utf-8")
        self.root.mkdir()
        self.backups.mkdir()
        self.audit_events = []
        self.exec = ToolExecutor(
            workspace_root=str(self.root),
            backup_dir=str(self.backups),
            permission_mode="workspace-auto",
            max_output_bytes=4096,
            audit_callback=self.audit_events.append,
        )

    def tearDown(self) -> None:
        self.exec.jobs.cancel_all()
        self._tmp.cleanup()

    def test_workspace_boundary_and_symlink_escape(self) -> None:
        for bad in ["../outside.txt", "..\\outside.txt", "/etc/passwd", "\\\\server\\share\\file", "C:\\Windows\\System32\\cmd.exe"]:
            res = self.exec.call_tool("read_file", {"path": bad})
            self.assertTrue(res["isError"], f"Should reject {bad}")

        # Symlink pointing outside workspace must be rejected
        link_path = self.root / "escape_link"
        os.symlink(str(self.outside), str(link_path))
        res = self.exec.call_tool("read_file", {"path": "escape_link"})
        self.assertTrue(res["isError"])

    def test_write_file_backup_and_apply_patch(self) -> None:
        # Create
        res = self.exec.call_tool("write_file", {"path": "demo.txt", "content": "alpha\nbeta\ngamma\n"})
        self.assertFalse(res["isError"])
        self.assertTrue(res["structuredContent"]["created"])

        # Overwrite creates backup
        res2 = self.exec.call_tool("write_file", {"path": "demo.txt", "content": "alpha\nBETA\ngamma\n"})
        self.assertFalse(res2["isError"])
        self.assertIsNotNone(res2["structuredContent"]["backup_path"])
        self.assertTrue(Path(res2["structuredContent"]["backup_path"]).is_file())

        # apply_patch: modify existing
        p_ok = self.exec.call_tool(
            "apply_patch",
            {"path": "demo.txt", "edits": [{"old_text": "BETA", "new_text": "delta"}]},
        )
        self.assertFalse(p_ok["isError"])
        self.assertIn("delta", (self.root / "demo.txt").read_text(encoding="utf-8"))

        # apply_patch: create new file
        p_new = self.exec.call_tool(
            "apply_patch",
            {"path": "created.txt", "edits": [{"old_text": "", "new_text": "hello new\n"}]},
        )
        self.assertFalse(p_new["isError"])
        self.assertTrue(p_new["structuredContent"]["created"])

        # apply_patch: fail when old_text not found
        p_fail = self.exec.call_tool(
            "apply_patch",
            {"path": "demo.txt", "edits": [{"old_text": "DOES_NOT_EXIST", "new_text": "x"}]},
        )
        self.assertTrue(p_fail["isError"])

    def test_run_command_timeout_truncation_and_cancel_idempotent(self) -> None:
        # Timeout
        res_to = self.exec.call_tool("run_command", {"command": "sleep 5", "timeout_seconds": 1})
        self.assertFalse(res_to["isError"])
        st = res_to["structuredContent"]
        self.assertEqual(st["status"], "timeout")
        self.assertTrue(st["timed_out"])

        # Truncation marker (max_output_bytes=4096)
        res_tr = self.exec.call_tool(
            "run_command",
            {"command": "python3 -c \"print('A' * 10000)\""},
        )
        self.assertTrue(res_tr["structuredContent"]["truncated"])

        # Background + incremental cursor + idempotent cancel
        bg = self.exec.call_tool(
            "run_command",
            {"command": "echo part1; sleep 0.3; echo part2; sleep 10", "background": True},
        )
        job_id = bg["structuredContent"]["job_id"]
        deadline = time.monotonic() + 3.0
        o1 = {"stdout": "", "next_cursor": "0:0"}
        while time.monotonic() < deadline:
            chunk = self.exec.call_tool("job_output", {"job_id": job_id, "cursor": o1["next_cursor"]})["structuredContent"]
            o1["stdout"] += chunk["stdout"]
            o1["next_cursor"] = chunk["next_cursor"]
            if "part1" in o1["stdout"]:
                break
            time.sleep(0.05)
        self.assertIn("part1", o1["stdout"])
        combined = o1["stdout"]
        deadline = time.monotonic() + 3.0
        o2 = {"stdout": "", "next_cursor": o1["next_cursor"]}
        while "part2" not in combined and time.monotonic() < deadline:
            chunk = self.exec.call_tool("job_output", {"job_id": job_id, "cursor": o2["next_cursor"]})["structuredContent"]
            o2["stdout"] += chunk["stdout"]
            combined += chunk["stdout"]
            o2["next_cursor"] = chunk["next_cursor"]
            if "part2" in combined:
                break
            time.sleep(0.05)
        self.assertIn("part2", combined)

        c1 = self.exec.call_tool("job_cancel", {"job_id": job_id})["structuredContent"]
        c2 = self.exec.call_tool("job_cancel", {"job_id": job_id})["structuredContent"]
        self.assertEqual(c1["status"], "cancelled")
        self.assertFalse(c1["already_finished"])
        self.assertTrue(c2["already_finished"])

    def test_permission_modes_high_risk_and_redaction(self) -> None:
        self.assertIsNotNone(check_high_risk_command("powershell -EncodedCommand ZQBjAGgAbwA="))
        self.assertIsNotNone(check_high_risk_command("format C: /q"))
        self.assertIsNotNone(check_high_risk_command("reg add HKLM\\Software\\Test"))

        blocked = self.exec.call_tool("run_command", {"command": "shutdown /r /t 0"})
        self.assertTrue(blocked["isError"])

        # Readonly mode blocks write_file & run_command
        ro = ToolExecutor(str(self.root), str(self.backups), permission_mode=PERMISSION_READONLY)
        self.assertTrue(ro.call_tool("write_file", {"path": "x.txt", "content": "hi"})["isError"])
        self.assertTrue(ro.call_tool("run_command", {"command": "echo hi"})["isError"])
        self.assertFalse(ro.call_tool("list_dir", {})["isError"])

        # Confirm-every denies without callback
        ce = ToolExecutor(str(self.root), str(self.backups), permission_mode=PERMISSION_CONFIRM_EVERY)
        self.assertTrue(ce.call_tool("write_file", {"path": "x.txt", "content": "hi"})["isError"])

        # Env sanitization strips tokens/secrets
        env = sanitize_subprocess_env({"PATH": "/bin", "MCP_DEVICE_TOKEN": "secret123", "HOME": "/tmp"})
        self.assertIn("PATH", env)
        self.assertNotIn("MCP_DEVICE_TOKEN", env)

        # Redaction masks secrets
        red = redact_sensitive("Authorization: Bearer mcp_cli_abcdef1234567890")
        self.assertNotIn("mcp_cli_abcdef1234567890", red)

    def test_backoff_and_pause(self) -> None:
        d0 = compute_backoff_seconds(0, base=1.0, cap=60.0)
        d5 = compute_backoff_seconds(5, base=1.0, cap=60.0)
        self.assertGreaterEqual(d0, 0.5)
        self.assertGreater(d5, d0)

        self.exec.paused = True
        self.assertTrue(self.exec.call_tool("list_dir", {})["isError"])
        self.exec.paused = False
        self.assertFalse(self.exec.call_tool("list_dir", {})["isError"])

    def test_watchdog_interval_and_half_open_timeout(self) -> None:
        self.assertEqual(compute_watchdog_interval(5), 5.0)
        self.assertEqual(compute_watchdog_interval(20), 10.0)
        self.assertEqual(compute_watchdog_interval(60), 10.0)

        class _FakeWs:
            def __init__(self) -> None:
                self.closed = False
                self.close_calls = 0

            async def close(self, code: int = 1000, reason: str = "") -> None:
                self.closed = True
                self.close_calls += 1

        async def _run() -> None:
            client = AgentBridgeClient(
                ws_url="ws://127.0.0.1:1/agent-mcp/bridge/ws",
                device_token="tok",
                executor=self.exec,
                heartbeat_interval_sec=0.05,
                heartbeat_timeout_sec=0.12,
                send_timeout_sec=0.2,
            )
            client.mark_activity(is_pong=True)
            self.assertFalse(client.is_heartbeat_timed_out())

            ws = _FakeWs()
            session_stop = asyncio.Event()
            reasons: list[str] = []

            def on_abort(reason: str) -> None:
                reasons.append(reason)
                session_stop.set()

            await client._watchdog_loop(ws, session_stop, on_abort)  # type: ignore[arg-type]
            self.assertTrue(session_stop.is_set())
            self.assertEqual(ws.close_calls, 1)
            self.assertTrue(reasons and "timeout" in reasons[0])

        asyncio.run(_run())

    def test_heartbeat_cancellation_and_send_failure(self) -> None:
        class _FakeWs:
            def __init__(self) -> None:
                self.closed = False
                self.close_calls = 0

            async def send_text(self, text: str) -> None:
                raise OSError("broken pipe")

            async def close(self, code: int = 1000, reason: str = "") -> None:
                self.closed = True
                self.close_calls += 1

        async def _run() -> None:
            client = AgentBridgeClient(
                ws_url="ws://127.0.0.1:1/agent-mcp/bridge/ws",
                device_token="tok",
                executor=self.exec,
                heartbeat_interval_sec=0.05,
                heartbeat_timeout_sec=1.0,
                send_timeout_sec=0.2,
            )
            ws_ok = _FakeWs()
            stop_ok = asyncio.Event()
            task = asyncio.create_task(client._heartbeat_loop(ws_ok, stop_ok, lambda _: None))  # type: ignore[arg-type]
            await asyncio.sleep(0.02)
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            self.assertEqual(client.metrics.reconnect_count, 0)

            ws_fail = _FakeWs()
            stop_fail = asyncio.Event()
            reasons: list[str] = []
            await client._heartbeat_loop(
                ws_fail,  # type: ignore[arg-type]
                stop_fail,
                lambda r: (reasons.append(r), stop_fail.set()),
            )
            self.assertTrue(stop_fail.is_set())
            self.assertEqual(ws_fail.close_calls, 1)
            self.assertTrue(reasons and "broken pipe" in reasons[0])

        asyncio.run(_run())

    def test_pong_timeout_independent_of_rx_and_send_timeout_and_fatal_propagation(self) -> None:
        class _HangWs:
            def __init__(self) -> None:
                self.closed = False
                self.close_calls = 0

            async def send_text(self, text: str) -> None:
                await asyncio.sleep(5.0)

            async def close(self, code: int = 1000, reason: str = "") -> None:
                self.closed = True
                self.close_calls += 1

        async def _run() -> None:
            client = AgentBridgeClient(
                ws_url="ws://127.0.0.1:1/agent-mcp/bridge/ws",
                device_token="tok",
                executor=self.exec,
                heartbeat_interval_sec=0.05,
                heartbeat_timeout_sec=0.2,
                send_timeout_sec=0.08,
            )
            # 1. Independent pong timeout even when business rx frames arrive.
            client.mark_activity(is_pong=True, now=100.0)
            client.mark_activity(is_pong=False, now=100.25)
            reason = client.get_heartbeat_timeout_reason(now=100.26)
            self.assertIsNotNone(reason)
            self.assertIn("pong timeout", str(reason))

            # 2. Hung send triggers send_timeout_sec abort and closes ws.
            ws_hang = _HangWs()
            stop_hang = asyncio.Event()
            reasons: list[str] = []
            await client._heartbeat_loop(
                ws_hang,  # type: ignore[arg-type]
                stop_hang,
                lambda r: (reasons.append(r), stop_hang.set()),
            )
            self.assertTrue(stop_hang.is_set())
            self.assertEqual(ws_hang.close_calls, 1)
            self.assertTrue(reasons and "send timeout" in reasons[0])

            # 3. await_background_task_quietly must NOT swallow fatal exceptions.
            async def _boom() -> None:
                raise RuntimeError("fatal bg error")

            bg = asyncio.create_task(_boom())
            with self.assertRaisesRegex(RuntimeError, "fatal bg error"):
                await await_background_task_quietly(bg)

        asyncio.run(_run())

    def test_idempotency_replay_queue_and_oversized_degradation(self) -> None:
        async def _run() -> None:
            client = AgentBridgeClient(
                ws_url="ws://127.0.0.1:1/agent-mcp/bridge/ws",
                device_token="tok",
                executor=self.exec,
                idempotency_capacity=256,
                idempotency_ttl_sec=120.0,
                replay_ttl_sec=0.5,
            )

            # 1. InProgress coalescing + Completed cache hit with idempotency_key
            exec_count = 0
            gate: asyncio.Future[str] = asyncio.get_running_loop().create_future()

            async def _work() -> str:
                nonlocal exec_count
                exec_count += 1
                return await gate

            t1 = asyncio.create_task(client.execute_with_idempotency("req-1", "idem-1", _work))
            t2 = asyncio.create_task(client.execute_with_idempotency("req-2", "idem-1", _work))
            await asyncio.sleep(0.02)
            gate.set_result('{"type":"bridge.rpc_result","bridge_req_id":"req-1","result":{"ok":true}}')
            r1, r2 = await asyncio.gather(t1, t2)
            self.assertEqual(exec_count, 1)
            self.assertIn('"req-1"', r1)
            self.assertIn('"req-2"', r2)

            r3 = await client.execute_with_idempotency("req-3", "idem-1", _work)
            self.assertEqual(exec_count, 1)
            self.assertIn('"req-3"', r3)
            self.assertEqual(client.idempotency_hit_count, 2)

            # 2. >1 MiB oversized result keeps Completed marker & degrades replay to -32000 error frame
            big_exec = 0
            big_json = '{"type":"bridge.rpc_result","bridge_req_id":"big-1","result":{"data":"' + ("Z" * (MAX_REPLAY_PAYLOAD_BYTES + 64)) + '"}}'

            async def _big_work() -> str:
                nonlocal big_exec
                big_exec += 1
                return big_json

            b1 = await client.execute_with_idempotency("big-1", "idem-big", _big_work)
            self.assertEqual(big_exec, 1)
            self.assertGreater(len(b1.encode("utf-8")), MAX_REPLAY_PAYLOAD_BYTES)

            b2 = await client.execute_with_idempotency("big-2", "idem-big", _big_work)
            self.assertEqual(big_exec, 1)
            self.assertIn(OVERSIZED_REPLAY_ERROR_MESSAGE, b2)
            self.assertIn("-32000", b2)

            # 3. Replay queue drops expired, replays live & degrades oversized
            client.enqueue_replay_result("old", '{"type":"bridge.rpc_result","bridge_req_id":"old","result":1}', now=10.0)
            client.enqueue_replay_result("live", '{"type":"bridge.rpc_result","bridge_req_id":"live","result":2}', now=10.8)
            client.enqueue_replay_result("big-1", big_json, now=10.8)

            sent: list[str] = []

            async def _send(raw: str) -> None:
                sent.append(raw)

            flushed = await client.flush_replay_queue(_send, now=10.9)
            self.assertEqual(flushed, 2)
            self.assertEqual(len(sent), 2)
            self.assertIn('"live"', sent[0])
            self.assertIn(OVERSIZED_REPLAY_ERROR_MESSAGE, sent[1])
            self.assertEqual(client.replay_queue_size, 0)

        asyncio.run(_run())

    def test_idempotency_cancellation_lru_inprogress_protection_and_replay_cap(self) -> None:
        async def _run() -> None:
            client = AgentBridgeClient(
                ws_url="ws://127.0.0.1:1/agent-mcp/bridge/ws",
                device_token="tok",
                executor=self.exec,
                idempotency_capacity=2,
                idempotency_ttl_sec=120.0,
                replay_ttl_sec=60.0,
            )

            # 1. CancelledError cleans cache entry and unblocks subsequent retry.
            started = asyncio.Event()
            never: asyncio.Future[str] = asyncio.get_running_loop().create_future()

            async def _hang() -> str:
                started.set()
                return await never

            t_cancel = asyncio.create_task(client.execute_with_idempotency("c-1", "k-cancel", _hang))
            await started.wait()
            t_waiter = asyncio.create_task(client.execute_with_idempotency("c-2", "k-cancel", _hang))
            await asyncio.sleep(0.02)
            t_cancel.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await t_cancel
            with self.assertRaises(asyncio.CancelledError):
                await t_waiter
            self.assertNotIn("k-cancel", client._idempotency_cache)

            # Retry after cancellation executes cleanly instead of hanging.
            retry_res = await client.execute_with_idempotency(
                "c-3",
                "k-cancel",
                lambda: asyncio.sleep(0, result='{"type":"bridge.rpc_result","bridge_req_id":"c-3","result":"ok"}'),
            )
            self.assertIn('"ok"', retry_res)

            # 2. LRU eviction protects InProgress entries and evicts Completed first.
            gate: asyncio.Future[str] = asyncio.get_running_loop().create_future()
            inprog = asyncio.create_task(client.execute_with_idempotency("ip-1", "k-ip", lambda: gate))
            await client.execute_with_idempotency(
                "d-1", "k-d1", lambda: asyncio.sleep(0, result='{"type":"bridge.rpc_result","bridge_req_id":"d-1","result":1}')
            )
            await client.execute_with_idempotency(
                "d-2", "k-d2", lambda: asyncio.sleep(0, result='{"type":"bridge.rpc_result","bridge_req_id":"d-2","result":2}')
            )
            self.assertIn("k-ip", client._idempotency_cache)
            re_exec = 0

            async def _should_not_run() -> str:
                nonlocal re_exec
                re_exec += 1
                return "{}"

            dup = asyncio.create_task(client.execute_with_idempotency("ip-dup", "k-ip", _should_not_run))
            gate.set_result('{"type":"bridge.rpc_result","bridge_req_id":"ip-1","result":99}')
            await asyncio.gather(inprog, dup)
            self.assertEqual(re_exec, 0)

            # 3. Replay queue respects instance idempotency_capacity (2).
            client.enqueue_replay_result("q1", '{"type":"bridge.rpc_result","bridge_req_id":"q1","result":1}')
            client.enqueue_replay_result("q2", '{"type":"bridge.rpc_result","bridge_req_id":"q2","result":2}')
            client.enqueue_replay_result("q3", '{"type":"bridge.rpc_result","bridge_req_id":"q3","result":3}')
            self.assertEqual(client.replay_queue_size, 2)

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main(verbosity=2)
