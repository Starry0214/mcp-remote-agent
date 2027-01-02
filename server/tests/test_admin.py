#!/usr/bin/env python3
"""Security and functional tests for the public-ready Claude-style /admin console."""

from __future__ import annotations

import asyncio
import json
import re
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional

from mcp_gateway.admin import _totp_code, verify_totp
from mcp_gateway.config import GatewayConfig
from mcp_gateway.router import DeviceSession
from mcp_gateway.security import load_or_create_secret
from mcp_gateway.server import GatewayServer
from mcp_gateway.store import GatewayStore

ADMIN_PASSWORD = "super-secret-admin-pass-2026!"
OWNER_PASSWORD = "owner-oauth-approval-pass-2026!"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def http_req(
    url: str,
    method: str = "GET",
    body: bytes | None = None,
    headers: dict | None = None,
):
    hdrs = dict(headers or {})
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with _opener.open(req, timeout=10) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


class _DummyWS:
    def __init__(self) -> None:
        self.closed = False
        self.close_reason = ""

    async def send_text(self, text: str) -> None:
        if self.closed:
            raise RuntimeError("closed")

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.closed = True
        self.close_reason = reason


def _extract_header(headers: Dict[str, str], name: str) -> str:
    lower = name.lower()
    for k, v in headers.items():
        if k.lower() == lower:
            return v
    return ""


class AdminConsoleTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        tmp = Path(self._tmp.name)
        self.data_dir = tmp / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.oauth_pw_file = self.data_dir / "oauth-approval-password.txt"
        self.oauth_pw_file.write_text(OWNER_PASSWORD, encoding="utf-8")
        self.admin_pw_file = self.data_dir / "admin-password.txt"
        self.admin_pw_file.write_text(ADMIN_PASSWORD, encoding="utf-8")
        self.cfg = GatewayConfig(
            host="127.0.0.1",
            port=0,
            path_prefix="/agent-mcp",
            public_base_url="http://127.0.0.1",
            data_dir=str(self.data_dir),
            log_dir=str(tmp / "logs"),
            request_timeout_sec=3,
            max_request_bytes=64 * 1024,
            max_concurrent_requests=8,
            rate_limit_rpm=600,
            rate_limit_burst=60,
        )
        secret = load_or_create_secret(self.cfg.secret_key_path)
        self.store = GatewayStore(self.cfg.db_path, secret, default_owner_password_file=str(self.oauth_pw_file))
        self.server = GatewayServer(self.cfg, store=self.store)
        await self.server.start()
        self.base = f"http://127.0.0.1:{self.server.bound_port}/agent-mcp"

    async def asyncTearDown(self) -> None:
        await self.server.stop()
        self.store.close()
        self._tmp.cleanup()

    async def _req(
        self,
        path: str,
        method: str = "GET",
        body: bytes | None = None,
        headers: Optional[Dict[str, str]] = None,
    ):
        return await asyncio.to_thread(http_req, f"{self.base}{path}", method, body, headers)

    async def _login(self, password: str = ADMIN_PASSWORD, extra_headers: Optional[Dict[str, str]] = None):
        hdrs = {"Content-Type": "application/x-www-form-urlencoded"}
        if extra_headers:
            hdrs.update(extra_headers)
        form = urllib.parse.urlencode({"password": password}).encode("utf-8")
        return await self._req("/admin/login", "POST", form, hdrs)

    async def _login_and_get_session(self) -> tuple[str, str]:
        status, hdrs, _ = await self._login()
        self.assertEqual(status, 302)
        set_cookie = _extract_header(hdrs, "Set-Cookie")
        self.assertIn("HttpOnly", set_cookie)
        self.assertIn("SameSite=Lax", set_cookie)
        self.assertIn("Path=/agent-mcp/admin", set_cookie)
        cookie_pair = set_cookie.split(";", 1)[0].strip()
        status, hdrs, body = await self._req("/admin", "GET", headers={"Cookie": cookie_pair})
        self.assertEqual(status, 200)
        html = body.decode("utf-8")
        m = re.search(r'<meta name="csrf-token" content="([^"]+)">', html)
        self.assertIsNotNone(m)
        csrf = m.group(1)
        return cookie_pair, csrf

    async def _api_post(self, path: str, cookie: str, csrf: str, payload: Dict[str, Any]):
        return await self._req(
            path,
            "POST",
            json.dumps(payload).encode("utf-8"),
            {
                "Content-Type": "application/json",
                "Cookie": cookie,
                "X-CSRF-Token": csrf,
            },
        )

    async def test_fail_closed_when_password_file_missing_or_empty(self) -> None:
        self.admin_pw_file.unlink()
        for path, method in (
            ("/admin", "GET"),
            ("/admin/login", "POST"),
            ("/admin/api/overview", "GET"),
        ):
            status, _, _ = await self._req(path, method)
            self.assertEqual(status, 404, f"Expected 404 for {method} {path}")

        self.admin_pw_file.write_text("   \n", encoding="utf-8")
        status, _, _ = await self._req("/admin", "GET")
        self.assertEqual(status, 404)

    async def test_login_security_headers_csp_secure_cookie_and_rate_limit(self) -> None:
        # Unauthenticated console returns login HTML with strict nonce CSP
        status, hdrs, body = await self._req("/admin", "GET")
        self.assertEqual(status, 200)
        csp = _extract_header(hdrs, "Content-Security-Policy")
        self.assertNotIn("unsafe-inline", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("form-action 'self'", csp)
        self.assertEqual(_extract_header(hdrs, "X-Frame-Options"), "DENY")
        self.assertEqual(_extract_header(hdrs, "Referrer-Policy"), "same-origin")
        m_nonce = re.search(r"style-src 'nonce-([^']+)'", csp)
        self.assertIsNotNone(m_nonce)
        self.assertIn(f'nonce="{m_nonce.group(1)}"', body.decode("utf-8"))

        # Unauthenticated API returns 401
        status, _, _ = await self._req("/admin/api/overview", "GET")
        self.assertEqual(status, 401)

        # Admin password cannot authenticate /mcp
        status, _, _ = await self._req(
            "/mcp",
            "POST",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode("utf-8"),
            {"Content-Type": "application/json", "Authorization": f"Bearer {ADMIN_PASSWORD}"},
        )
        self.assertEqual(status, 401)

        # Cross-origin login POST rejected with 403
        status, _, _ = await self._login(extra_headers={"Origin": "https://evil.example"})
        self.assertEqual(status, 403)

        # Owner OAuth approval password is rejected (independent password requirement)
        status, _, _ = await self._login(OWNER_PASSWORD)
        self.assertEqual(status, 401)

        # HTTPS proxy header enforces Secure cookie flag
        status, hdrs, _ = await self._login(extra_headers={"X-Forwarded-Proto": "https"})
        self.assertEqual(status, 302)
        self.assertIn("Secure", _extract_header(hdrs, "Set-Cookie"))

        # Public HTTPS base URL enforces Secure even without X-Forwarded-Proto
        old_base = self.cfg.public_base_url
        try:
            self.cfg.public_base_url = "https://your-gateway.example.com"
            status, hdrs, _ = await self._login()
            self.assertEqual(status, 302)
            self.assertIn("Secure", _extract_header(hdrs, "Set-Cookie"))
        finally:
            self.cfg.public_base_url = old_base

        # Check rendered console HTML has no innerHTML, no inline style=, and valid matching CSP nonce
        cookie_pair = _extract_header(hdrs, "Set-Cookie").split(";", 1)[0].strip()
        status, hdrs, body = await self._req("/admin", "GET", headers={"Cookie": cookie_pair})
        self.assertEqual(status, 200)
        html = body.decode("utf-8")
        csp2 = _extract_header(hdrs, "Content-Security-Policy")
        self.assertNotIn("unsafe-inline", csp2)
        self.assertNotIn("innerHTML", html)
        self.assertNotIn("style=", html)
        m2 = re.search(r"script-src 'nonce-([^']+)'", csp2)
        self.assertIsNotNone(m2)
        self.assertIn(f'<script nonce="{m2.group(1)}">', html)

        # Rate limiter triggers 429 after burst (4 attempts used above -> next 2 hit 429)
        got_429 = False
        for _ in range(4):
            st, _, _ = await self._login("wrong-pass")
            if st == 429:
                got_429 = True
                break
        self.assertTrue(got_429, "Expected login rate limiter to return 429")

    async def test_origin_normalization_and_null_sec_fetch_site(self) -> None:
        # Origin: null without Sec-Fetch-Site: same-origin is rejected and audited
        status, _, _ = await self._login(extra_headers={"Origin": "null"})
        self.assertEqual(status, 403)
        status, _, _ = await self._login(extra_headers={"Origin": "null", "Sec-Fetch-Site": "cross-site"})
        self.assertEqual(status, 403)
        # Same-origin browser form post with Origin: null is allowed
        status, _, _ = await self._login(extra_headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"})
        self.assertEqual(status, 302)
        # Default port :443 normalization is allowed
        old_base_port = self.cfg.public_base_url
        try:
            self.cfg.public_base_url = "https://your-gateway.example.com"
            status, _, _ = await self._login(extra_headers={"Origin": "https://your-gateway.example.com:443"})
            self.assertEqual(status, 302)
        finally:
            self.cfg.public_base_url = old_base_port
        audits = [a for a in self.store.tail_audit(50) if a.get("status") == "origin_rejected"]
        self.assertGreaterEqual(len(audits), 2)

    async def test_csrf_origin_rotation_and_logout(self) -> None:
        cookie, csrf = await self._login_and_get_session()

        # Missing CSRF rejected
        st, _, _ = await self._req(
            "/admin/api/pairing-codes/create",
            "POST",
            json.dumps({"owner_id": "default", "label": "pc"}).encode("utf-8"),
            {"Content-Type": "application/json", "Cookie": cookie},
        )
        self.assertEqual(st, 403)

        # Wrong CSRF rejected
        st, _, _ = await self._api_post("/admin/api/pairing-codes/create", cookie, "bad-csrf", {"owner_id": "default"})
        self.assertEqual(st, 403)

        # Wrong Origin rejected even with valid CSRF
        st, _, _ = await self._req(
            "/admin/api/pairing-codes/create",
            "POST",
            json.dumps({"owner_id": "default"}).encode("utf-8"),
            {
                "Content-Type": "application/json",
                "Cookie": cookie,
                "X-CSRF-Token": csrf,
                "Origin": "https://attacker.example",
            },
        )
        self.assertEqual(st, 403)

        # Logout requires CSRF
        st, _, _ = await self._req(
            "/admin/logout",
            "POST",
            b"",
            {"Cookie": cookie, "Accept": "application/json"},
        )
        self.assertEqual(st, 403)

        # Rotating admin-password.txt immediately invalidates live sessions
        self.admin_pw_file.write_text("rotated-admin-pass-2026!", encoding="utf-8")
        st, _, _ = await self._req("/admin/api/overview", "GET", headers={"Cookie": cookie})
        self.assertEqual(st, 401)

        # Login with new password, then logout cleanly with CSRF
        st, hdrs, _ = await self._login("rotated-admin-pass-2026!")
        self.assertEqual(st, 302)
        new_cookie = _extract_header(hdrs, "Set-Cookie").split(";", 1)[0].strip()
        _, _, page = await self._req("/admin", "GET", headers={"Cookie": new_cookie})
        new_csrf = re.search(r'<meta name="csrf-token" content="([^"]+)">', page.decode("utf-8")).group(1)

        st, hdrs, _ = await self._req(
            "/admin/logout",
            "POST",
            b"",
            {"Cookie": new_cookie, "X-CSRF-Token": new_csrf, "Accept": "application/json"},
        )
        self.assertEqual(st, 200)
        self.assertIn("Max-Age=0", _extract_header(hdrs, "Set-Cookie"))
        st, _, _ = await self._req("/admin/api/overview", "GET", headers={"Cookie": new_cookie})
        self.assertEqual(st, 401)

    async def test_totp_2fa_rfc6238_replay_and_binding_invalidation(self) -> None:
        # RFC 6238 SHA-1 test vector for ASCII secret "12345678901234567890"
        rfc_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        self.assertEqual(_totp_code(rfc_secret, 59 // 30, digits=6), "287082")
        self.assertEqual(verify_totp(rfc_secret, "287082", now=59.0), 1)
        self.assertIsNone(verify_totp(rfc_secret, "000000", now=59.0))

        # Before enabling TOTP, create a password-only session
        pw_only_cookie, _ = await self._login_and_get_session()

        # Enable TOTP by writing admin-totp.secret -> old password-only session is immediately invalidated
        totp_file = self.data_dir / "admin-totp.secret"
        totp_file.write_text(rfc_secret + "\n", encoding="utf-8")
        st, _, _ = await self._req("/admin/api/overview", "GET", headers={"Cookie": pw_only_cookie})
        self.assertEqual(st, 401)

        # Login page now renders the TOTP field
        st, _, b = await self._req("/admin", "GET")
        self.assertEqual(st, 200)
        self.assertIn('name="totp"', b.decode("utf-8"))

        # Missing or wrong TOTP fails with 401 and generic error message (no factor oracle)
        form_no_totp = urllib.parse.urlencode({"password": ADMIN_PASSWORD}).encode("utf-8")
        st, _, b_miss = await self._req(
            "/admin/login", "POST", form_no_totp, {"Content-Type": "application/x-www-form-urlencoded"}
        )
        self.assertEqual(st, 401)
        self.assertIn("管理员口令或动态码不正确", b_miss.decode("utf-8"))

        form_bad_totp = urllib.parse.urlencode({"password": ADMIN_PASSWORD, "totp": "000000"}).encode("utf-8")
        st, _, b_bad = await self._req(
            "/admin/login", "POST", form_bad_totp, {"Content-Type": "application/x-www-form-urlencoded"}
        )
        self.assertEqual(st, 401)
        err_miss = re.search(r'<div class="err-box">([^<]+)</div>', b_miss.decode("utf-8")).group(1)
        err_bad = re.search(r'<div class="err-box">([^<]+)</div>', b_bad.decode("utf-8")).group(1)
        self.assertEqual(err_miss, err_bad)

        # Valid password + valid TOTP succeeds
        import time as _t
        step = int(_t.time() // 30)
        code = _totp_code(rfc_secret, step, digits=6)
        form_ok = urllib.parse.urlencode({"password": ADMIN_PASSWORD, "totp": code}).encode("utf-8")
        st, hdrs, _ = await self._req(
            "/admin/login", "POST", form_ok, {"Content-Type": "application/x-www-form-urlencoded"}
        )
        self.assertEqual(st, 302)
        tfa_cookie = _extract_header(hdrs, "Set-Cookie").split(";", 1)[0].strip()

        # Replaying the exact same TOTP code in the same window is rejected
        st, _, _ = await self._req(
            "/admin/login", "POST", form_ok, {"Content-Type": "application/x-www-form-urlencoded"}
        )
        self.assertEqual(st, 401)

        # Console HTML shows 2FA pill and overview reports totp_enabled=True without leaking secret
        st, _, console_body = await self._req("/admin", "GET", headers={"Cookie": tfa_cookie})
        self.assertEqual(st, 200)
        self.assertIn("2FA 已启用", console_body.decode("utf-8"))
        st, _, ov_raw = await self._req("/admin/api/overview", "GET", headers={"Cookie": tfa_cookie})
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(ov_raw.decode("utf-8"))["service"]["totp_enabled"])
        self.assertNotIn(rfc_secret, ov_raw.decode("utf-8"))

        # Corrupt secret file fails closed and invalidates existing session
        totp_file.write_text("NOT_VALID_BASE32!!!111", encoding="utf-8")
        st, _, _ = await self._req("/admin/api/overview", "GET", headers={"Cookie": tfa_cookie})
        self.assertEqual(st, 401)
        self.server.admin._ip_login_limiter._buckets.clear()
        st, _, _ = await self._req(
            "/admin/login", "POST", form_ok, {"Content-Type": "application/x-www-form-urlencoded"}
        )
        self.assertEqual(st, 401)

        # Audit log never contains TOTP secret or code
        audit_text = json.dumps(self.store.tail_audit(200), ensure_ascii=False)
        self.assertNotIn(rfc_secret, audit_text)
        self.assertNotIn(code, audit_text)

    async def test_admin_operations_devices_sessions_owners_clients_and_audit(self) -> None:
        cookie, csrf = await self._login_and_get_session()

        # Create owner + pairing code + client via admin API
        st, _, raw = await self._api_post("/admin/api/owners/create", cookie, csrf, {"name": "Alice", "owner_id": "alice"})
        self.assertEqual(st, 200)
        alice = json.loads(raw.decode("utf-8"))
        self.assertEqual(alice["owner_id"], "alice")
        self.assertTrue(alice["password"])

        st, _, raw = await self._api_post(
            "/admin/api/pairing-codes/create",
            cookie,
            csrf,
            {"owner_id": "default", "label": "default-pc", "ttl_sec": 600},
        )
        self.assertEqual(st, 200)
        pair_default = json.loads(raw.decode("utf-8"))
        self.assertIn("pairing_code", pair_default)

        st, _, raw = await self._api_post(
            "/admin/api/pairing-codes/create",
            cookie,
            csrf,
            {"owner_id": "alice", "label": "alice-pc", "ttl_sec": 600},
        )
        self.assertEqual(st, 200)
        pair_alice = json.loads(raw.decode("utf-8"))

        dev_default = self.store.exchange_pairing_code(pair_default["pairing_code"], "default-pc", "1.0.0")
        dev_alice = self.store.exchange_pairing_code(pair_alice["pairing_code"], "alice-pc", "1.0.0")
        assert dev_default is not None and dev_alice is not None

        ws_default = _DummyWS()
        ws_alice = _DummyWS()
        await self.server.router.register_device(
            DeviceSession(
                device_id=dev_default["device_id"],
                device_name="default-pc",
                token_prefix=dev_default["token_prefix"],
                ws=ws_default,  # type: ignore[arg-type]
                owner_id="default",
                paused=True,
                active_jobs=2,
            )
        )
        await self.server.router.register_device(
            DeviceSession(
                device_id=dev_alice["device_id"],
                device_name="alice-pc",
                token_prefix=dev_alice["token_prefix"],
                ws=ws_alice,  # type: ignore[arg-type]
                owner_id="alice",
            )
        )

        st, _, raw = await self._api_post(
            "/admin/api/clients/create",
            cookie,
            csrf,
            {"owner_id": "default", "name": "test-cli", "days": 30},
        )
        self.assertEqual(st, 200)
        cli = json.loads(raw.decode("utf-8"))
        self.assertTrue(cli["client_token"].startswith("mcp_cli_"))

        # Inject two MCP sessions
        raw_sid_1 = "mcp_11112222333344445555666677778888"
        raw_sid_2 = "mcp_aaaabbbbccccddddeeeeffff00001111"
        self.server._mcp_sessions[raw_sid_1] = {
            "client_id": cli["client_id"],
            "owner_id": "default",
            "protocol_version": "2025-06-18",
            "created_at": 1700000000.0,
            "selected_device_id": dev_default["device_id"],
        }
        self.server._mcp_sessions[raw_sid_2] = {
            "client_id": "oauth:alice_client",
            "owner_id": "alice",
            "protocol_version": "2025-06-18",
            "created_at": 1700000001.0,
            "selected_device_id": None,
        }

        # Overview exposes live status, masked session id (NOT raw sid), and no secret hashes/tokens
        st, _, raw = await self._req("/admin/api/overview", "GET", headers={"Cookie": cookie})
        self.assertEqual(st, 200)
        ov_text = raw.decode("utf-8")
        self.assertNotIn(raw_sid_1, ov_text)
        self.assertNotIn(cli["client_token"], ov_text)
        self.assertNotIn(alice["password"], ov_text)
        self.assertNotIn(pair_default["pairing_code"], ov_text)
        self.assertNotIn(ADMIN_PASSWORD, ov_text)

        ov = json.loads(ov_text)
        self.assertEqual(ov["stats"]["online_devices"], 2)
        self.assertEqual(ov["stats"]["active_mcp_sessions"], 2)
        default_sess = [s for s in ov["mcp_sessions"] if s["owner_id"] == "default"][0]
        self.assertEqual(default_sess["routing_mode"], "explicit")
        self.assertEqual(default_sess["selected_device_id"], dev_default["device_id"])
        self.assertTrue(default_sess["selected_device_online"])

        # Reset default MCP session to auto
        st, _, _ = await self._api_post("/admin/api/sessions/reset", cookie, csrf, {"session_ref": default_sess["session_ref"]})
        self.assertEqual(st, 200)
        self.assertIsNone(self.server._mcp_sessions[raw_sid_1]["selected_device_id"])

        # Disconnect default device without revoking
        st, _, raw = await self._api_post("/admin/api/devices/disconnect", cookie, csrf, {"device_id": dev_default["device_id"]})
        self.assertEqual(st, 200)
        self.assertTrue(json.loads(raw.decode("utf-8"))["disconnected"])
        self.assertTrue(ws_default.closed)
        self.assertIsNone([d for d in self.store.list_devices() if d["device_id"] == dev_default["device_id"]][0]["revoked_at"])

        # Re-register and revoke default device -> marks revoked AND closes live WS
        ws_default_2 = _DummyWS()
        await self.server.router.register_device(
            DeviceSession(
                device_id=dev_default["device_id"],
                device_name="default-pc",
                token_prefix=dev_default["token_prefix"],
                ws=ws_default_2,  # type: ignore[arg-type]
                owner_id="default",
            )
        )
        st, _, _ = await self._api_post("/admin/api/devices/revoke", cookie, csrf, {"device_id": dev_default["device_id"]})
        self.assertEqual(st, 200)
        self.assertTrue(ws_default_2.closed)
        self.assertIsNotNone([d for d in self.store.list_devices() if d["device_id"] == dev_default["device_id"]][0]["revoked_at"])

        # Revoke client drops its MCP session
        st, _, raw = await self._api_post("/admin/api/clients/revoke", cookie, csrf, {"client_id": cli["client_id"]})
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(raw.decode("utf-8"))["dropped_sessions"], 1)
        self.assertNotIn(raw_sid_1, self.server._mcp_sessions)

        # Rotate owner password
        st, _, raw = await self._api_post("/admin/api/owners/rotate-password", cookie, csrf, {"owner_id": "alice"})
        self.assertEqual(st, 200)
        rotated = json.loads(raw.decode("utf-8"))
        self.assertNotEqual(rotated["password"], alice["password"])

        # Revoke owner disconnects devices AND drops sessions
        st, _, raw = await self._api_post("/admin/api/owners/revoke", cookie, csrf, {"owner_id": "alice"})
        self.assertEqual(st, 200)
        rev_res = json.loads(raw.decode("utf-8"))
        self.assertEqual(rev_res["disconnected_devices"], 1)
        self.assertEqual(rev_res["dropped_sessions"], 1)
        self.assertTrue(ws_alice.closed)
        self.assertNotIn(raw_sid_2, self.server._mcp_sessions)

        # Audit log never contains raw secrets
        audit_text = json.dumps(self.store.tail_audit(200), ensure_ascii=False)
        for secret_val in (
            ADMIN_PASSWORD,
            OWNER_PASSWORD,
            alice["password"],
            rotated["password"],
            pair_default["pairing_code"],
            pair_alice["pairing_code"],
            cli["client_token"],
        ):
            self.assertNotIn(secret_val, audit_text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
