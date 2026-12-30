#!/usr/bin/env python3
"""OAuth 2.1 flow tests for mcp-gateway (Gemini custom MCP connector shape)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import re
import secrets
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "server" / "mcp-gateway"))

from mcp_gateway.config import GatewayConfig
from mcp_gateway.oauth import AuthorizeError, OAuthService
from mcp_gateway.security import load_or_create_secret
from mcp_gateway.server import GatewayServer
from mcp_gateway.store import GatewayStore

PASSWORD = "test-oauth-approval-password-2026"
REDIRECT_URI = "https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test-your-gateway.example.com"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def http_req(url: str, method: str = "GET", body: bytes | None = None, headers: dict | None = None):
    hdrs = dict(headers or {})
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    try:
        with _opener.open(req, timeout=10) as resp:
            return resp.status, resp.headers, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.headers, err.read()


def pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).rstrip(b"=").decode("ascii")
    return verifier, challenge


class OAuthGatewayTests(unittest.IsolatedAsyncioTestCase):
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
        Path(self.cfg.data_dir, "oauth-approval-password.txt").write_text(PASSWORD, encoding="utf-8")
        self.server = GatewayServer(self.cfg, store=self.store)
        await self.server.start()
        self.base = f"http://127.0.0.1:{self.server.bound_port}/agent-mcp"

    async def asyncTearDown(self) -> None:
        await self.server.stop()
        self.store.close()
        self._tmp.cleanup()

    async def _req(self, path: str, method: str = "GET", body: bytes | None = None, headers: dict | None = None):
        return await asyncio.to_thread(http_req, f"{self.base}{path}", method, body, headers)

    async def _register(self, method: str = "client_secret_basic") -> dict:
        meta = {
            "client_name": "Gemini",
            "redirect_uris": [REDIRECT_URI],
            "token_endpoint_auth_method": method,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": "mcp offline_access",
        }
        status, headers, body = await self._req(
            "/oauth/register", "POST", json.dumps(meta).encode("utf-8"), {"Content-Type": "application/json"}
        )
        self.assertEqual(status, 201, body.decode("utf-8", "replace"))
        return json.loads(body.decode("utf-8"))

    async def _authorize_and_exchange(self) -> dict:
        client = await self._register()
        verifier, challenge = pkce_pair()
        query = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": client["client_id"],
            "redirect_uri": REDIRECT_URI,
            "state": "state-123",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "scope": "mcp offline_access",
        })
        status, headers, body = await self._req(f"/oauth/authorize?{query}")
        self.assertEqual(status, 200, body.decode("utf-8", "replace"))
        html = body.decode("utf-8")
        m = re.search(r'name="request_id" value="([^"]+)"', html)
        self.assertIsNotNone(m, html[:800])
        request_id = m.group(1)

        bad_form = urllib.parse.urlencode({
            "request_id": request_id, "decision": "approve", "password": "wrong-password",
        }).encode("utf-8")
        status, headers, body = await self._req(
            "/oauth/authorize", "POST", bad_form,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(status, 200)
        self.assertIn("授权口令不正确", body.decode("utf-8"))

        form = urllib.parse.urlencode({
            "request_id": request_id, "decision": "approve", "password": PASSWORD,
        }).encode("utf-8")
        status, headers, body = await self._req(
            "/oauth/authorize", "POST", form,
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(status, 302, body.decode("utf-8", "replace"))
        location = headers.get("Location")
        self.assertTrue(location.startswith(REDIRECT_URI + "?"), location)
        params = urllib.parse.parse_qs(urllib.parse.urlsplit(location).query)
        self.assertEqual(params.get("state"), ["state-123"])
        code = params["code"][0]

        basic = base64.b64encode(f'{client["client_id"]}:{client["client_secret"]}'.encode()).decode()
        token_form = urllib.parse.urlencode({
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": REDIRECT_URI,
            "code_verifier": verifier,
        }).encode("utf-8")
        status, headers, body = await self._req(
            "/oauth/token", "POST", token_form,
            {"Content-Type": "application/x-www-form-urlencoded", "Authorization": "Basic " + basic},
        )
        self.assertEqual(status, 200, body.decode("utf-8", "replace"))
        tokens = json.loads(body.decode("utf-8"))
        self.assertEqual(tokens["token_type"], "Bearer")
        self.assertEqual(tokens["scope"], "mcp")
        self.assertTrue(tokens["access_token"].startswith("mcp_oat_"))
        self.assertTrue(tokens["refresh_token"].startswith("mcp_ort_"))
        return {"client": client, "basic": basic, "tokens": tokens, "code": code, "redirect_uri": REDIRECT_URI}

    async def test_discovery_and_gemini_oauth_flow(self) -> None:
        # ---- discovery metadata ----
        status, headers, body = await self._req("/.well-known/oauth-protected-resource")
        self.assertEqual(status, 200)
        prm = json.loads(body.decode("utf-8"))
        self.assertEqual(prm["resource"], "http://127.0.0.1/agent-mcp/mcp")
        self.assertEqual(prm["authorization_servers"], ["http://127.0.0.1/agent-mcp"])
        self.assertEqual(prm["scopes_supported"], ["mcp"])
        self.assertEqual(prm["bearer_methods_supported"], ["header"])

        status, headers, body = await self._req("/.well-known/oauth-authorization-server")
        self.assertEqual(status, 200)
        meta = json.loads(body.decode("utf-8"))
        self.assertEqual(meta["issuer"], "http://127.0.0.1/agent-mcp")
        self.assertTrue(meta["authorization_endpoint"].endswith("/agent-mcp/oauth/authorize"))
        self.assertTrue(meta["token_endpoint"].endswith("/agent-mcp/oauth/token"))
        self.assertTrue(meta["registration_endpoint"].endswith("/agent-mcp/oauth/register"))
        self.assertEqual(meta["code_challenge_methods_supported"], ["S256"])
        self.assertIn("client_secret_basic", meta["token_endpoint_auth_methods_supported"])

        # ---- unauthorized MCP request advertises resource metadata ----
        status, headers, body = await self._req(
            "/mcp", "POST",
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}).encode(),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 401)
        www = headers.get("WWW-Authenticate") or ""
        self.assertIn("resource_metadata=", www)
        self.assertIn("/.well-known/oauth-protected-resource/agent-mcp/mcp", www)
        self.assertIn('scope="mcp"', www)

        # ---- DCR: unsupported auth method is rejected; none/basic accepted ----
        status, _, body = await self._req(
            "/oauth/register", "POST",
            json.dumps({"redirect_uris": [REDIRECT_URI], "token_endpoint_auth_method": "private_key_jwt"}).encode(),
            {"Content-Type": "application/json"},
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body.decode())["error"], "invalid_client_metadata")
        public_client = await self._register("none")
        self.assertNotIn("client_secret", public_client)
        self.assertEqual(public_client["token_endpoint_auth_method"], "none")

        # ---- full Gemini-style auth code + PKCE flow ----
        flow = await self._authorize_and_exchange()
        tokens = flow["tokens"]
        client = flow["client"]
        self.assertTrue(client["client_secret"].startswith("mcp_ocs_"))

        # ---- authenticated MCP initialize + Gemini empty probe ----
        init_payload = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                        "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                                   "clientInfo": {"name": "gemini-test", "version": "1.0"}}}
        status, headers, body = await self._req(
            "/mcp", "POST", json.dumps(init_payload).encode(),
            {"Content-Type": "application/json", "Authorization": "Bearer " + tokens["access_token"]},
        )
        self.assertEqual(status, 200, body.decode("utf-8", "replace"))
        result = json.loads(body.decode("utf-8"))
        self.assertEqual(result["result"]["serverInfo"]["name"], "mcp-remote-agent")
        self.assertIsNotNone(headers.get("Mcp-Session-Id"))

        status, _, _ = await self._req(
            "/mcp", "POST", b"", {"Authorization": "Bearer " + tokens["access_token"]},
        )
        self.assertEqual(status, 202)

        status, headers, _ = await self._req(
            "/mcp", "POST", json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}).encode(),
            {"Content-Type": "application/json", "Authorization": "Bearer mcp_oat_invalid_token_1234567890"},
        )
        self.assertEqual(status, 401)
        self.assertIn('error="invalid_token"', headers.get("WWW-Authenticate") or "")

        # ---- authorization code is single-use ----
        replay_form = urllib.parse.urlencode({
            "grant_type": "authorization_code", "code": flow["code"],
            "redirect_uri": flow["redirect_uri"], "code_verifier": "irrelevant",
        }).encode()
        status, _, body = await self._req(
            "/oauth/token", "POST", replay_form,
            {"Content-Type": "application/x-www-form-urlencoded", "Authorization": "Basic " + flow["basic"]},
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body.decode())["error"], "invalid_grant")

        # ---- refresh-token rotation ----
        refresh_form = urllib.parse.urlencode({
            "grant_type": "refresh_token", "refresh_token": tokens["refresh_token"],
        }).encode()
        status, _, body = await self._req(
            "/oauth/token", "POST", refresh_form,
            {"Content-Type": "application/x-www-form-urlencoded", "Authorization": "Basic " + flow["basic"]},
        )
        self.assertEqual(status, 200, body.decode("utf-8", "replace"))
        new_tokens = json.loads(body.decode("utf-8"))
        self.assertNotEqual(new_tokens["access_token"], tokens["access_token"])
        status, _, body = await self._req(
            "/oauth/token", "POST", refresh_form,
            {"Content-Type": "application/x-www-form-urlencoded", "Authorization": "Basic " + flow["basic"]},
        )
        self.assertEqual(status, 400)
        self.assertEqual(json.loads(body.decode())["error"], "invalid_grant")

        # ---- old access token still valid until revoked; revoke new token ----
        status, _, _ = await self._req(
            "/oauth/revoke", "POST",
            urllib.parse.urlencode({"token": new_tokens["access_token"]}).encode(),
            {"Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(status, 200)
        status, headers, _ = await self._req(
            "/mcp", "POST", json.dumps({"jsonrpc": "2.0", "id": 3, "method": "ping"}).encode(),
            {"Content-Type": "application/json", "Authorization": "Bearer " + new_tokens["access_token"]},
        )
        self.assertEqual(status, 401)
        status, _, body = await self._req(
            "/mcp", "POST", json.dumps({"jsonrpc": "2.0", "id": 4, "method": "ping"}).encode(),
            {"Content-Type": "application/json", "Authorization": "Bearer " + tokens["access_token"]},
        )
        self.assertEqual(status, 200, body.decode("utf-8", "replace"))

        # ---- wrong client secret rejected ----
        wrong_basic = base64.b64encode((client["client_id"] + ":wrong-secret").encode()).decode()
        status, headers, body = await self._req(
            "/oauth/token", "POST",
            urllib.parse.urlencode({"grant_type": "refresh_token", "refresh_token": new_tokens["refresh_token"]}).encode(),
            {"Content-Type": "application/x-www-form-urlencoded", "Authorization": "Basic " + wrong_basic},
        )
        self.assertEqual(status, 401)
        self.assertEqual(json.loads(body.decode())["error"], "invalid_client")

    async def test_oauth_state_persists_across_gateway_restart(self) -> None:
        flow = await self._authorize_and_exchange()
        access = flow["tokens"]["access_token"]
        await self.server.stop()
        self.server = GatewayServer(self.cfg, store=self.store)
        await self.server.start()
        self.base = f"http://127.0.0.1:{self.server.bound_port}/agent-mcp"
        status, _, body = await self._req(
            "/mcp", "POST", json.dumps({"jsonrpc": "2.0", "id": 9, "method": "ping"}).encode(),
            {"Content-Type": "application/json", "Authorization": "Bearer " + access},
        )
        self.assertEqual(status, 200, body.decode("utf-8", "replace"))


    async def test_extra_public_base_by_host(self) -> None:
        env_key = "MCP_GATEWAY_OAUTH_EXTRA_BASES"
        old = os.environ.get(env_key)
        os.environ[env_key] = "https://your-filebox.example.com/agent-mcp"
        svc = None
        try:
            svc = OAuthService(
                self.cfg.db_path, load_or_create_secret(self.cfg.secret_key_path),
                "http://127.0.0.1", "/agent-mcp",
                str(Path(self.cfg.data_dir) / "oauth-approval-password.txt"),
            )
            base = svc.base_for_host("your-filebox.example.com")
            self.assertEqual(base, "https://your-filebox.example.com/agent-mcp")
            self.assertEqual(svc.base_for_host("unknown.example"), svc.public_base)
            prm = svc.protected_resource_metadata(base)
            self.assertEqual(prm["resource"], "https://your-filebox.example.com/agent-mcp/mcp")
            self.assertEqual(prm["authorization_servers"], ["https://your-filebox.example.com/agent-mcp"])
            meta = svc.as_metadata(base)
            self.assertEqual(meta["issuer"], "https://your-filebox.example.com/agent-mcp")
            self.assertEqual(meta["registration_endpoint"], "https://your-filebox.example.com/agent-mcp/oauth/register")
            self.assertEqual(svc.resource_metadata_url_for(base), "https://your-filebox.example.com/.well-known/oauth-protected-resource/agent-mcp/mcp")
            reg = svc.register_client({"client_name": "alt-host", "redirect_uris": [REDIRECT_URI], "token_endpoint_auth_method": "none"})
            params = {"client_id": reg["client_id"], "redirect_uri": REDIRECT_URI, "response_type": "code",
                      "code_challenge": "a" * 43, "code_challenge_method": "S256",
                      "resource": "https://your-filebox.example.com/agent-mcp/mcp"}
            rec = svc.prepare_authorize(params, base)
            self.assertEqual(rec["resource"], "https://your-filebox.example.com/agent-mcp/mcp")
            bad = dict(params, resource="https://your-gateway.example.com/agent-mcp/mcp")
            with self.assertRaises(AuthorizeError):
                svc.prepare_authorize(bad, base)
        finally:
            if svc is not None:
                svc.close()
            if old is None:
                os.environ.pop(env_key, None)
            else:
                os.environ[env_key] = old


if __name__ == "__main__":
    unittest.main()
