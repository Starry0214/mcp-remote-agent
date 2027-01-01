#!/usr/bin/env python3
"""Unit tests for bounded read-only transient retry in gemini-web-bridge/mcp_bridge_client.py."""

from __future__ import annotations

import io
import json
import sys
import unittest
import urllib.error
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "gemini-web-bridge"))

import mcp_bridge_client as bridge


class _FakeResp:
    def __init__(self, status: int, body: dict, headers: dict[str, str] | None = None) -> None:
        self.status = status
        self._raw = json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.headers = headers or {"Content-Type": "application/json", "Mcp-Session-Id": "mcp_test"}

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> "_FakeResp":
        return self

    def __exit__(self, *args) -> None:
        return None


def _http_err(status: int, body: dict) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        url="https://example.invalid/mcp",
        code=status,
        msg=f"HTTP {status}",
        hdrs={},  # type: ignore[arg-type]
        fp=io.BytesIO(json.dumps(body).encode("utf-8")),
    )


class BridgeClientRetryTests(unittest.TestCase):
    def test_whitelist_classification(self) -> None:
        for method in ("initialize", "ping", "tools/list"):
            self.assertTrue(bridge.is_retryable_request({"method": method}))
        for tool in ("list_dir", "read_file", "job_status", "job_output", "job_wait", "list_jobs", "list_skills", "read_skill"):
            self.assertTrue(bridge.is_retryable_request({"method": "tools/call", "params": {"name": tool}}))

        # Write / side-effect / unknown operations must NEVER be retried.
        for tool in ("run_command", "write_file", "agent_write_file", "apply_patch", "job_cancel", "import_skill", "filebox_upload", "filebox_download", "unknown_tool"):
            self.assertFalse(bridge.is_retryable_request({"method": "tools/call", "params": {"name": tool}}))
        self.assertFalse(bridge.is_retryable_request({"method": "notifications/initialized"}))

    def test_readonly_retries_transient_502_503_504_and_succeeds(self) -> None:
        seq = [
            _http_err(502, {"error": {"code": -32001, "message": "bad gateway"}}),
            _http_err(503, {"error": {"code": -32001, "message": "unavailable"}}),
            _FakeResp(200, {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}),
        ]
        calls = 0
        sleeps: list[float] = []

        def _opener(req, timeout=65):
            nonlocal calls
            item = seq[calls]
            calls += 1
            if isinstance(item, Exception):
                raise item
            return item

        with self.assertLogs("mcp_bridge_client", level="WARNING") as logs:
            status, body, sid = bridge.post_jsonrpc(
                "https://example.invalid/mcp",
                "mcp_cli_secret",
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "a.txt"}}},
                max_retries=2,
                base_backoff_sec=0.5,
                max_backoff_sec=2.0,
                sleep_fn=sleeps.append,
                opener=_opener,
            )

        self.assertEqual(status, 200)
        self.assertTrue(body["result"]["ok"])
        self.assertEqual(sid, "mcp_test")
        self.assertEqual(calls, 3)
        self.assertEqual(sleeps, [0.5, 1.0])
        # Never leak token in logs
        joined = "\n".join(logs.output)
        self.assertIn("status=502", joined)
        self.assertIn("status=503", joined)
        self.assertNotIn("mcp_cli_secret", joined)

    def test_readonly_exhausted_retries_returns_last_error(self) -> None:
        calls = 0
        sleeps: list[float] = []

        def _opener(req, timeout=65):
            nonlocal calls
            calls += 1
            raise _http_err(504, {"error": {"code": -32000, "message": "gateway timeout"}})

        status, body, _ = bridge.post_jsonrpc(
            "https://example.invalid/mcp",
            "tok",
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            max_retries=2,
            base_backoff_sec=0.5,
            max_backoff_sec=0.8,
            sleep_fn=sleeps.append,
            opener=_opener,
        )

        self.assertEqual(status, 504)
        self.assertEqual(body["error"]["message"], "gateway timeout")
        self.assertEqual(calls, 3)
        # Second delay capped by max_backoff_sec
        self.assertEqual(sleeps, [0.5, 0.8])

    def test_write_tool_and_4xx_never_retry(self) -> None:
        calls = 0
        sleeps: list[float] = []

        def _opener_503(req, timeout=65):
            nonlocal calls
            calls += 1
            raise _http_err(503, {"error": {"code": -32001, "message": "temp down"}})

        status, _, _ = bridge.post_jsonrpc(
            "https://example.invalid/mcp",
            "tok",
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "write_file", "arguments": {"path": "x"}}},
            max_retries=2,
            sleep_fn=sleeps.append,
            opener=_opener_503,
        )
        self.assertEqual(status, 503)
        self.assertEqual(calls, 1)
        self.assertEqual(sleeps, [])

        # Even read-only must NOT retry deterministic 4xx errors (401/403/400/429)
        for code in (400, 401, 403, 404, 429):
            calls = 0
            sleeps.clear()

            def _opener_4xx(req, timeout=65, _c=code):
                nonlocal calls
                calls += 1
                raise _http_err(_c, {"error": {"code": -32000, "message": f"err {_c}"}})

            st, _, _ = bridge.post_jsonrpc(
                "https://example.invalid/mcp",
                "tok",
                {"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
                max_retries=2,
                sleep_fn=sleeps.append,
                opener=_opener_4xx,
            )
            self.assertEqual(st, code)
            self.assertEqual(calls, 1)
            self.assertEqual(sleeps, [])

    def test_readonly_retries_urlerror_and_timeout(self) -> None:
        calls = 0
        sleeps: list[float] = []

        def _opener(req, timeout=65):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise TimeoutError("timed out")
            return _FakeResp(200, {"jsonrpc": "2.0", "id": 5, "result": {}})

        status, _, _ = bridge.post_jsonrpc(
            "https://example.invalid/mcp",
            "tok",
            {"jsonrpc": "2.0", "id": 5, "method": "ping"},
            max_retries=2,
            base_backoff_sec=0.25,
            sleep_fn=sleeps.append,
            opener=_opener,
        )
        self.assertEqual(status, 200)
        self.assertEqual(calls, 2)
        self.assertEqual(sleeps, [0.25])


if __name__ == "__main__":
    unittest.main(verbosity=2)
