"""Pure-stdlib asyncio HTTP/1.1 + WebSocket server for mcp-gateway."""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import os
import signal
import time
import uuid
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlsplit

from . import (
    APP_NAME,
    DEFAULT_PROTOCOL_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
    __version__,
)
from .admin import AdminService
from .config import GatewayConfig
from .oauth import AuthorizeError, OAuthError, OAuthService, append_query, html_escape
from .router import BridgeRouter, DeviceSession, GatewayError, RateLimiter
from .security import load_or_create_secret, redact_text
from .store import AuthPrincipal, GatewayStore
from .ws_codec import (
    WebSocketClosed,
    WebSocketConnection,
    WebSocketProtocolError,
    compute_accept_key,
)


def _setup_logging(cfg: GatewayConfig) -> logging.Logger:
    logger = logging.getLogger("mcp_gateway")
    logger.setLevel(getattr(logging, cfg.log_level, logging.INFO))
    for h in list(logger.handlers):
        h.close()
    logger.handlers.clear()
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    sh = logging.StreamHandler()
    sh.setFormatter(fmt)
    logger.addHandler(sh)
    try:
        Path(cfg.log_dir).mkdir(parents=True, exist_ok=True)
        fh = RotatingFileHandler(
            str(Path(cfg.log_dir) / "gateway.log"),
            maxBytes=cfg.audit_log_max_bytes,
            backupCount=cfg.audit_log_backups,
            encoding="utf-8",
        )
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    except OSError:
        pass
    return logger


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": redact_text(message)}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _jsonrpc_result(req_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _tool_text_result(text: str, is_error: bool = False) -> Dict[str, Any]:
    return {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }


_VIRTUAL_TOOLS: List[Dict[str, Any]] = [
    {
        "name": "list_desktops",
        "description": "列出当前账号下已配对且未吊销的 Windows 桌面端设备，返回 device_id、名称、在线状态及当前会话是否已选中。即使没有在线桌面端也可调用。",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
    {
        "name": "use_desktop",
        "description": "将当前 MCP 会话的目标桌面端切换到指定在线设备的 device_id；传入 auto 可恢复按最近连接自动选择。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "device_id": {
                    "type": "string",
                    "description": "目标桌面端 device_id；传 auto 恢复自动选择",
                }
            },
            "required": ["device_id"],
        },
    },
]
_VIRTUAL_TOOL_NAMES = {tool["name"] for tool in _VIRTUAL_TOOLS}


def _merge_virtual_tools(tools: List[Any]) -> List[Any]:
    merged: List[Any] = [
        item for item in tools
        if not (isinstance(item, dict) and item.get("name") in _VIRTUAL_TOOL_NAMES)
    ]
    merged.extend(copy.deepcopy(_VIRTUAL_TOOLS))
    return merged


def _http_status_text(code: int) -> str:
    return {
        200: "OK",
        201: "Created",
        202: "Accepted",
        302: "Found",
        204: "No Content",
        400: "Bad Request",
        401: "Unauthorized",
        403: "Forbidden",
        404: "Not Found",
        405: "Method Not Allowed",
        413: "Payload Too Large",
        415: "Unsupported Media Type",
        429: "Too Many Requests",
        500: "Internal Server Error",
        502: "Bad Gateway",
        503: "Service Unavailable",
        504: "Gateway Timeout",
    }.get(code, "OK")


class GatewayServer:
    def __init__(self, cfg: GatewayConfig, store: Optional[GatewayStore] = None) -> None:
        self.cfg = cfg
        self.logger = _setup_logging(cfg)
        secret_key = load_or_create_secret(cfg.secret_key_path)
        password_file = os.environ.get("MCP_GATEWAY_OAUTH_PASSWORD_FILE", "").strip()
        if not password_file:
            password_file = str(Path(cfg.data_dir) / "oauth-approval-password.txt")
        if store is not None:
            self.store = store
        else:
            self.store = GatewayStore(
                cfg.db_path,
                secret_key,
                default_owner_password_file=password_file,
            )
        self.oauth = OAuthService(
            db_path=cfg.db_path,
            secret_key=secret_key,
            public_base_url=cfg.public_base_url,
            path_prefix=cfg.path_prefix,
            password_file=password_file,
        )
        self.router = BridgeRouter(
            max_concurrent=cfg.max_concurrent_requests,
            default_timeout_sec=cfg.request_timeout_sec,
            disconnect_grace_sec=cfg.disconnect_grace_sec,
        )
        self.mcp_limiter = RateLimiter(cfg.rate_limit_rpm, cfg.rate_limit_burst)
        self.pair_limiter = RateLimiter(cfg.pair_rate_limit_rpm, max(3, cfg.pair_rate_limit_rpm))
        self.oauth_register_limiter = RateLimiter(30, 10)
        self._server: Optional[asyncio.AbstractServer] = None
        self._revoked_sessions: set[str] = set()
        self._mcp_sessions: Dict[str, Dict[str, Any]] = {}
        self._tool_names_cache: Dict[str, Tuple[List[str], float]] = {}
        admin_password_file = os.environ.get("MCP_GATEWAY_ADMIN_PASSWORD_FILE", "").strip()
        if not admin_password_file:
            admin_password_file = str(Path(cfg.data_dir) / "admin-password.txt")
        admin_totp_file = os.environ.get("MCP_GATEWAY_ADMIN_TOTP_FILE", "").strip()
        if not admin_totp_file:
            admin_totp_file = str(Path(cfg.data_dir) / "admin-totp.secret")
        self.admin = AdminService(
            cfg=cfg,
            store=self.store,
            router=self.router,
            mcp_sessions=self._mcp_sessions,
            secret_key=secret_key,
            password_file=admin_password_file,
            totp_secret_file=admin_totp_file,
        )
        self._bound_port: int = cfg.port

    @property
    def bound_port(self) -> int:
        return self._bound_port

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client,
            host=self.cfg.host,
            port=self.cfg.port,
            limit=2 * 1024 * 1024,
        )
        sockets = self._server.sockets or []
        if sockets:
            self._bound_port = sockets[0].getsockname()[1]
        self.logger.info(
            "Started %s v%s on %s:%d (prefix=%s)",
            APP_NAME,
            __version__,
            self.cfg.host,
            self._bound_port,
            self.cfg.path_prefix or "/",
        )

    async def stop(self) -> None:
        # Close active device sessions gracefully
        for dev_id in list(self.router._sessions.keys()):
            await self.router.disconnect_device(dev_id, 1001, "Gateway shutting down")
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        try:
            self.oauth.close()
        except Exception:
            pass
        self.logger.info("Stopped %s", APP_NAME)
        # Release log file handles (important on Windows for temp-dir cleanup and clean restarts).
        for handler in list(self.logger.handlers):
            try:
                handler.flush()
                handler.close()
            except Exception:
                pass
            self.logger.removeHandler(handler)

    async def serve_forever(self) -> None:
        await self.start()
        stop_event = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except NotImplementedError:
                pass
        try:
            await stop_event.wait()
        finally:
            await self.stop()

    async def _send_http(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        body: bytes = b"",
        content_type: str = "application/json; charset=utf-8",
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        headers = {
            "Content-Type": content_type,
            "Content-Length": str(len(body)),
            "Connection": "close",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        }
        if extra_headers:
            headers.update(extra_headers)
        lines = [f"HTTP/1.1 {status} {_http_status_text(status)}"]
        for k, v in headers.items():
            lines.append(f"{k}: {v}")
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        writer.write(head + body)
        await writer.drain()

    async def _send_json(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        payload: Any,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        await self._send_http(writer, status, body, "application/json; charset=utf-8", extra_headers)

    async def _send_sse(
        self,
        writer: asyncio.StreamWriter,
        payload: Any,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        data = json.dumps(payload, ensure_ascii=False)
        body = f"event: message\ndata: {data}\n\n".encode("utf-8")
        await self._send_http(writer, 200, body, "text/event-stream; charset=utf-8", extra_headers)

    async def _send_redirect(self, writer: asyncio.StreamWriter, location: str) -> None:
        await self._send_http(
            writer, 302, b"", "text/plain; charset=utf-8", {"Location": location}
        )

    async def _send_html(self, writer: asyncio.StreamWriter, status: int, text: str) -> None:
        headers = {
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        }
        await self._send_http(writer, status, text.encode("utf-8"), "text/html; charset=utf-8", headers)

    async def _read_http_request(
        self, reader: asyncio.StreamReader
    ) -> Optional[Tuple[str, str, Dict[str, str], bytes, str]]:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=15.0)
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionResetError):
            return None
        except asyncio.LimitOverrunError:
            return ("", "", {}, b"", "HEADER_TOO_LARGE")

        text = raw_head.decode("latin-1")
        lines = text.split("\r\n")
        if not lines or not lines[0]:
            return None
        parts = lines[0].split(" ")
        if len(parts) < 2:
            return None
        method, raw_target = parts[0].upper(), parts[1]
        headers: Dict[str, str] = {}
        for line in lines[1:]:
            if not line or ":" not in line:
                continue
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

        content_length = 0
        if "content-length" in headers:
            try:
                content_length = int(headers["content-length"])
            except ValueError:
                return (method, raw_target, headers, b"", "BAD_CONTENT_LENGTH")
        if content_length < 0 or content_length > self.cfg.max_request_bytes:
            return (method, raw_target, headers, b"", "PAYLOAD_TOO_LARGE")

        body = b""
        if content_length > 0:
            try:
                body = await asyncio.wait_for(reader.readexactly(content_length), timeout=30.0)
            except (asyncio.IncompleteReadError, asyncio.TimeoutError):
                return None
        return (method, raw_target, headers, body, "")

    def _strip_prefix(self, path: str) -> str:
        prefix = self.cfg.path_prefix
        if not prefix:
            return path
        if path == prefix:
            return "/"
        if path.startswith(prefix + "/"):
            return path[len(prefix):]
        return path

    def _extract_bearer(self, headers: Dict[str, str]) -> str:
        auth = headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return ""

    def _client_ip(self, headers: Dict[str, str], writer: asyncio.StreamWriter) -> str:
        xff = headers.get("x-forwarded-for", "")
        if xff:
            return xff.split(",")[0].strip()
        xri = headers.get("x-real-ip", "")
        if xri:
            return xri.strip()
        peer = writer.get_extra_info("peername")
        return str(peer[0]) if peer else "unknown"

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            req = await self._read_http_request(reader)
            if req is None:
                return
            method, raw_target, headers, body, err = req
            if err == "PAYLOAD_TOO_LARGE":
                await self._send_json(
                    writer,
                    413,
                    _jsonrpc_error(None, -32600, f"Request body exceeds limit ({self.cfg.max_request_bytes} bytes)"),
                )
                return
            if err:
                await self._send_json(writer, 400, {"error": err})
                return

            parsed = urlsplit(raw_target)
            subpath = self._strip_prefix(parsed.path)

            if subpath == "/healthz" and method == "GET":
                await self._handle_healthz(writer)
                return

            if "/.well-known/oauth-protected-resource" in subpath:
                if method in ("GET", "HEAD"):
                    base = self.oauth.base_for_host(headers.get("host") or headers.get("x-forwarded-host") or "")
                    await self._send_json(writer, 200, self.oauth.protected_resource_metadata(base))
                elif method == "OPTIONS":
                    await self._send_http(writer, 204, b"", "text/plain; charset=utf-8", {"Allow": "GET, HEAD, OPTIONS"})
                else:
                    await self._send_json(writer, 405, {"error": "Method not allowed"}, extra_headers={"Allow": "GET, HEAD, OPTIONS"})
                return

            if ("/.well-known/oauth-authorization-server" in subpath
                    or "/.well-known/openid-configuration" in subpath):
                if method in ("GET", "HEAD"):
                    base = self.oauth.base_for_host(headers.get("host") or headers.get("x-forwarded-host") or "")
                    await self._send_json(writer, 200, self.oauth.as_metadata(base))
                elif method == "OPTIONS":
                    await self._send_http(writer, 204, b"", "text/plain; charset=utf-8", {"Allow": "GET, HEAD, OPTIONS"})
                else:
                    await self._send_json(writer, 405, {"error": "Method not allowed"}, extra_headers={"Allow": "GET, HEAD, OPTIONS"})
                return

            if subpath == "/oauth" or subpath.startswith("/oauth/"):
                await self._handle_oauth(writer, raw_target, subpath, method, headers, body)
                return

            if subpath == "/admin" or subpath.startswith("/admin/"):
                await self._handle_admin(writer, raw_target, subpath, method, headers, body)
                return

            if subpath == "/pair" and method == "POST":
                await self._handle_pair(writer, headers, body)
                return

            if subpath == "/bridge/ws" and method == "GET":
                await self._handle_bridge_ws(reader, writer, headers)
                return

            if subpath == "/mcp":
                if method == "POST":
                    await self._handle_mcp_post(writer, headers, body)
                    return
                if method == "DELETE":
                    await self._handle_mcp_delete(writer, headers)
                    return
                if method == "OPTIONS":
                    await self._send_http(writer, 204, b"", "text/plain; charset=utf-8", {"Allow": "POST, DELETE, OPTIONS"})
                    return
                if method in ("GET", "HEAD"):
                    payload = b"" if method == "HEAD" else json.dumps(
                        {"error": "Use POST for MCP Streamable HTTP JSON-RPC requests"}
                    ).encode("utf-8")
                    await self._send_http(
                        writer, 405, payload, "application/json; charset=utf-8", {"Allow": "POST, DELETE, OPTIONS"}
                    )
                    return
                await self._send_json(writer, 405, {"error": "Method not allowed"}, extra_headers={"Allow": "POST, DELETE, OPTIONS"})
                return

            await self._send_json(writer, 404, {"error": "Not found"})
        except Exception as exc:
            self.logger.exception("Unhandled connection error: %s", redact_text(str(exc)))
            try:
                await self._send_json(writer, 500, {"error": "Internal server error"})
            except Exception:
                pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_healthz(self, writer: asyncio.StreamWriter) -> None:
        snap = self.router.status_snapshot()
        await self._send_json(
            writer,
            200,
            {
                "status": "ok",
                "service": APP_NAME,
                "version": __version__,
                "protocol_versions": SUPPORTED_PROTOCOL_VERSIONS,
                "device_online": snap["device_online"],
                "device_paused": snap["active_device_paused"],
                "active_sessions": snap["active_sessions"],
                "inflight_requests": snap["inflight_requests"],
                "uptime_sec": snap["uptime_sec"],
            },
        )

    def _oauth_unauthorized_header(self, invalid_token: bool = False, base: Optional[str] = None) -> str:
        parts = [
            'realm="mcp-gateway"',
            f'resource_metadata="{self.oauth.resource_metadata_url_for(base)}"',
            f'scope="{self.oauth.scope}"',
        ]
        if invalid_token:
            parts.append('error="invalid_token"')
            parts.append('error_description="The access token is invalid or expired"')
        return "Bearer " + ", ".join(parts)

    async def _handle_admin(
        self,
        writer: asyncio.StreamWriter,
        raw_target: str,
        subpath: str,
        method: str,
        headers: Dict[str, str],
        body: bytes,
    ) -> None:
        resp = await self.admin.handle(
            raw_target=raw_target,
            subpath=subpath,
            method=method,
            headers=headers,
            body=body,
            client_ip=self._client_ip(headers, writer),
        )
        await self._send_http(writer, resp.status, resp.body, resp.content_type, resp.headers)

    async def _handle_oauth(
        self,
        writer: asyncio.StreamWriter,
        raw_target: str,
        subpath: str,
        method: str,
        headers: Dict[str, str],
        body: bytes,
    ) -> None:
        if method == "OPTIONS":
            await self._send_http(writer, 204, b"", "text/plain; charset=utf-8", {"Allow": "GET, POST, OPTIONS"})
            return
        base = self.oauth.base_for_host(headers.get("host") or headers.get("x-forwarded-host") or "")
        if subpath == "/oauth/authorize":
            if method in ("GET", "HEAD"):
                await self._handle_oauth_authorize_get(writer, raw_target, base)
            elif method == "POST":
                await self._handle_oauth_authorize_post(writer, headers, body)
            else:
                await self._send_json(writer, 405, {"error": "Method not allowed"}, extra_headers={"Allow": "GET, POST, OPTIONS"})
            return
        if subpath == "/oauth/register":
            if method == "POST":
                await self._handle_oauth_register_post(writer, headers, body)
            else:
                await self._send_json(writer, 405, {"error": "Method not allowed"}, extra_headers={"Allow": "POST, OPTIONS"})
            return
        if subpath == "/oauth/token":
            if method == "POST":
                await self._handle_oauth_token_post(writer, headers, body)
            else:
                await self._send_json(writer, 405, {"error": "Method not allowed"}, extra_headers={"Allow": "POST, OPTIONS"})
            return
        if subpath == "/oauth/revoke":
            if method == "POST":
                await self._handle_oauth_revoke_post(writer, headers, body)
            else:
                await self._send_json(writer, 405, {"error": "Method not allowed"}, extra_headers={"Allow": "POST, OPTIONS"})
            return
        await self._send_json(writer, 404, {"error": "not_found"})

    def _oauth_error_html(self, title: str, message: str) -> str:
        return (
            '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>' + html_escape(title) + '</title></head>'
            '<body style="font-family:\'Segoe UI\',\'Microsoft YaHei\',sans-serif;background:#f7f5ef;color:#1f2329">'
            '<div style="max-width:520px;margin:60px auto;background:#fffdf9;border:1px solid #e5e0d5;border-radius:14px;padding:24px">'
            '<h1 style="font-size:19px">' + html_escape(title) + '</h1>'
            '<p style="line-height:1.7;font-size:14px">' + html_escape(message) + '</p>'
            '</div></body></html>'
        )

    def _oauth_consent_html(self, rec: Dict[str, Any], error_message: Optional[str] = None) -> str:
        error_html = ""
        if error_message:
            error_html = '<div class="err">' + html_escape(error_message) + '</div>'
        template = """<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>授权 McpAgent 访问</title>
<style>
body{margin:0;background:#f7f5ef;color:#1f2329;font-family:'Segoe UI','Microsoft YaHei',sans-serif}
.wrap{max-width:540px;margin:40px auto;padding:0 16px}
.card{background:#fffdf9;border:1px solid #e5e0d5;border-radius:14px;padding:26px 26px 22px;box-shadow:0 4px 16px rgba(0,0,0,.05)}
h1{font-size:20px;margin:0 0 6px} p{line-height:1.65;font-size:14px;color:#4b5563}
.kv{background:#f0eee6;border-radius:10px;padding:12px 14px;margin:14px 0;font-size:13px;word-break:break-all}
.err{background:#fff1f0;border:1px solid #ffa39e;color:#a8071a;border-radius:8px;padding:10px 12px;margin:12px 0;font-size:13px}
label{display:block;font-size:13px;margin:14px 0 6px;color:#374151}
input[type=password]{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #cfd5dd;border-radius:8px;font-size:15px}
input[type=password]:focus{outline:2px solid #d9775755;border-color:#d97757}
.btns{display:flex;gap:10px;margin-top:18px}
button{flex:1;border-radius:9px;padding:10px 14px;font-size:14px;cursor:pointer;border:1px solid #d0d7de;background:#fff}
button.approve{background:#d97757;border-color:#d97757;color:#fff;font-weight:600}
.note{font-size:12px;color:#6b7280;margin-top:14px}
</style></head><body><div class="wrap"><div class="card">
<h1>授权 McpAgent 访问</h1>
__ERROR__
<p>应用 <b>__CLIENT__</b> 请求连接你的 McpAgent 远程 MCP 服务。</p>
<div class="kv"><b>回调地址：</b>__REDIRECT__<br><b>权限范围：</b>__SCOPE__<br><b>资源：</b>__RESOURCE__</div>
<p>授权后，该应用可在你的 Windows 工作区内执行命令、读写文件。请核对上方应用与回调地址，仅在你本人刚于 Gemini 中发起连接时批准。</p>
<form method="post" action="authorize" autocomplete="off">
<input type="hidden" name="request_id" value="__REQUEST_ID__">
<label for="pw">McpAgent 授权口令（对应你的 owner 审批口令）</label>
<input id="pw" name="password" type="password" autofocus>
<div class="btns">
<button class="approve" type="submit" name="decision" value="approve">批准授权</button>
<button type="submit" name="decision" value="deny" formnovalidate>取消</button>
</div>
</form>
<div class="note">授权由本机 McpAgent 网关直接处理，不向 Google 或第三方发送口令。</div>
</div></div></body></html>"""
        return (template
                .replace("__ERROR__", error_html)
                .replace("__CLIENT__", html_escape(rec.get("client_name") or rec.get("client_id")))
                .replace("__REDIRECT__", html_escape(rec.get("redirect_uri")))
                .replace("__SCOPE__", html_escape(rec.get("scope")))
                .replace("__RESOURCE__", html_escape(rec.get("resource")))
                .replace("__REQUEST_ID__", html_escape(rec.get("request_id"))))

    async def _handle_oauth_authorize_get(self, writer: asyncio.StreamWriter, raw_target: str, base: Optional[str] = None) -> None:
        qs = parse_qs(urlsplit(raw_target).query, keep_blank_values=True)
        params = {k: (v[0] if v else "") for k, v in qs.items()}
        try:
            rec = self.oauth.prepare_authorize(params, base)
        except AuthorizeError as ex:
            if ex.redirect_uri:
                extra: Dict[str, Any] = {"error": ex.error, "error_description": ex.description}
                if ex.state is not None:
                    extra["state"] = ex.state
                await self._send_redirect(writer, append_query(ex.redirect_uri, extra))
            else:
                await self._send_html(writer, 400, self._oauth_error_html("McpAgent 授权请求无效", ex.description))
            return
        await self._send_html(writer, 200, self._oauth_consent_html(rec))

    async def _handle_oauth_authorize_post(self, writer: asyncio.StreamWriter, headers: Dict[str, str], body: bytes) -> None:
        ctype = (headers.get("content-type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/x-www-form-urlencoded":
            await self._send_html(writer, 415, self._oauth_error_html("请求格式错误", "需要 application/x-www-form-urlencoded 表单提交"))
            return
        if len(body) > 64 * 1024:
            await self._send_html(writer, 413, self._oauth_error_html("请求过大", "表单超过限制"))
            return
        qs = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
        form = {k: (v[0] if v else "") for k, v in qs.items()}
        try:
            status, rec = self.oauth.decide_pending(
                form.get("request_id") or "", form.get("password") or "", form.get("decision") or ""
            )
        except AuthorizeError as ex:
            await self._send_html(writer, 400, self._oauth_error_html("McpAgent 授权失败", ex.description))
            return
        if status == "bad_password":
            await self._send_html(writer, 200, self._oauth_consent_html(rec, error_message="授权口令不正确，请重新输入。"))
            return
        if status == "deny":
            extra: Dict[str, Any] = {"error": "access_denied", "error_description": "The user denied the authorization request"}
            if rec.get("state") is not None:
                extra["state"] = rec["state"]
            await self._send_redirect(writer, append_query(rec["redirect_uri"], extra))
            return
        extra = {"code": rec["code"]}
        if rec.get("state") is not None:
            extra["state"] = rec["state"]
        await self._send_redirect(writer, append_query(rec["redirect_uri"], extra))

    async def _handle_oauth_register_post(self, writer: asyncio.StreamWriter, headers: Dict[str, str], body: bytes) -> None:
        if not self.oauth_register_limiter.allow(self._client_ip(headers, writer)):
            await self._send_json(writer, 429, {"error": "temporarily_unavailable", "error_description": "Too many registration attempts"})
            return
        ctype = (headers.get("content-type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/json":
            await self._send_json(writer, 415, {"error": "invalid_client_metadata", "error_description": "Content-Type must be application/json"})
            return
        if len(body) > 256 * 1024:
            await self._send_json(writer, 413, {"error": "invalid_client_metadata", "error_description": "request too large"})
            return
        try:
            meta = json.loads(body.decode("utf-8"))
        except Exception as ex:
            await self._send_json(writer, 400, {"error": "invalid_client_metadata", "error_description": "invalid JSON: %s" % ex})
            return
        try:
            resp = self.oauth.register_client(meta)
        except OAuthError as ex:
            await self._send_json(writer, ex.status, {"error": ex.error, "error_description": ex.description})
            return
        self.logger.info(
            "OAuth client registered id=%s name=%r method=%s redirects=%d",
            resp.get("client_id"), resp.get("client_name", ""),
            resp.get("token_endpoint_auth_method"), len(resp.get("redirect_uris") or []),
        )
        await self._send_json(writer, 201, resp)

    async def _handle_oauth_token_post(self, writer: asyncio.StreamWriter, headers: Dict[str, str], body: bytes) -> None:
        ctype = (headers.get("content-type") or "").split(";", 1)[0].strip().lower()
        if ctype != "application/x-www-form-urlencoded":
            await self._send_json(writer, 400, {"error": "invalid_request", "error_description": "Content-Type must be application/x-www-form-urlencoded"})
            return
        if len(body) > 64 * 1024:
            await self._send_json(writer, 413, {"error": "invalid_request", "error_description": "request too large"})
            return
        qs = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
        form = {k: (v[0] if v else "") for k, v in qs.items()}
        try:
            resp = self.oauth.token_request(form, headers)
        except OAuthError as ex:
            extra = {"WWW-Authenticate": 'Basic realm="mcp-gateway"'} if ex.error == "invalid_client" else None
            await self._send_json(writer, ex.status, {"error": ex.error, "error_description": ex.description}, extra_headers=extra)
            return
        self.logger.info(
            "OAuth token issued grant_type=%s client_id=%s",
            form.get("grant_type"), form.get("client_id") or "(basic)",
        )
        await self._send_json(writer, 200, resp, extra_headers={"Pragma": "no-cache"})

    async def _handle_oauth_revoke_post(self, writer: asyncio.StreamWriter, headers: Dict[str, str], body: bytes) -> None:
        if len(body) > 64 * 1024:
            await self._send_json(writer, 413, {"error": "invalid_request", "error_description": "request too large"})
            return
        qs = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
        form = {k: (v[0] if v else "") for k, v in qs.items()}
        self.oauth.revoke(form.get("token") or "")
        await self._send_http(writer, 200, b"", "text/plain; charset=utf-8", {"Pragma": "no-cache"})

    async def _handle_pair(
        self, writer: asyncio.StreamWriter, headers: Dict[str, str], body: bytes
    ) -> None:
        ip = self._client_ip(headers, writer)
        if not self.pair_limiter.allow(ip):
            await self._send_json(writer, 429, {"error": "Too many pairing attempts"})
            return
        try:
            data = json.loads(body.decode("utf-8"))
        except Exception:
            await self._send_json(writer, 400, {"error": "Invalid JSON body"})
            return

        if not isinstance(data, dict):
            await self._send_json(writer, 400, {"error": "Expected JSON object"})
            return
        code = str(data.get("pairing_code", "")).strip()
        device_name = str(data.get("device_name", "windows-pc")).strip()[:128]
        agent_version = str(data.get("agent_version", "")).strip()[:64]
        protocol_version = str(data.get("protocol_version", DEFAULT_PROTOCOL_VERSION)).strip()[:32]
        if not code:
            await self._send_json(writer, 400, {"error": "Missing pairing_code"})
            return

        res = self.store.exchange_pairing_code(
            pairing_code=code,
            device_name=device_name,
            agent_version=agent_version,
            protocol_version=protocol_version,
            token_ttl_days=self.cfg.device_token_ttl_days,
        )
        if res is None:
            await self._send_json(writer, 403, {"error": "Invalid, expired, or already-used pairing code"})
            return

        res["ws_url"] = self.cfg.public_ws_url
        res["mcp_url"] = self.cfg.public_mcp_url
        res["heartbeat_interval_sec"] = self.cfg.heartbeat_interval_sec
        res["protocol_versions"] = SUPPORTED_PROTOCOL_VERSIONS
        await self._send_json(writer, 200, res)

    async def _handle_bridge_ws(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        headers: Dict[str, str],
    ) -> None:
        if headers.get("upgrade", "").lower() != "websocket":
            await self._send_json(writer, 400, {"error": "Expected WebSocket Upgrade"})
            return
        ws_key = headers.get("sec-websocket-key", "")
        if not ws_key:
            await self._send_json(writer, 400, {"error": "Missing Sec-WebSocket-Key"})
            return

        token = self._extract_bearer(headers)
        principal = self.store.authenticate_device(token)
        if principal is None:
            self.store.record_audit(
                level="WARN",
                category="auth",
                method="WS /bridge/ws",
                status="unauthorized",
                detail_summary=f"Rejected bridge WS auth from {self._client_ip(headers, writer)}",
            )
            await self._send_json(writer, 401, {"error": "Invalid, expired, or revoked device token"})
            return

        accept = compute_accept_key(ws_key)
        response = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n"
            "\r\n"
        ).encode("latin-1")
        writer.write(response)
        await writer.drain()

        ws = WebSocketConnection(reader, writer, is_client=False, max_frame_bytes=self.cfg.max_ws_frame_bytes)
        session = DeviceSession(
            device_id=principal.principal_id,
            device_name=principal.name,
            token_prefix=principal.token_prefix,
            ws=ws,
            protocol_version=DEFAULT_PROTOCOL_VERSION,
            owner_id=principal.owner_id,
        )
        await self.router.register_device(session)
        self.store.record_audit(
            level="INFO",
            category="bridge",
            actor_type="device",
            actor_id=session.device_id,
            status="connected",
            detail_summary=f"Device connected owner={session.owner_id} ({session.token_prefix})",
        )

        # Send initial welcome frame
        await ws.send_text(
            json.dumps(
                {
                    "type": "bridge.welcome",
                    "gateway_version": __version__,
                    "device_id": session.device_id,
                    "heartbeat_interval_sec": self.cfg.heartbeat_interval_sec,
                    "protocol_versions": SUPPORTED_PROTOCOL_VERSIONS,
                    "server_time_ms": int(time.time() * 1000),
                },
                ensure_ascii=False,
            )
        )

        try:
            while not ws.closed:
                try:
                    raw = await asyncio.wait_for(ws.recv_text(), timeout=float(self.cfg.heartbeat_timeout_sec))
                except asyncio.TimeoutError:
                    self.logger.warning("Device %s heartbeat timeout", session.device_id)
                    await ws.close(4002, "Heartbeat timeout")
                    break
                if raw is None:
                    break
                self.router.bytes_in += len(raw.encode("utf-8"))
                try:
                    msg = json.loads(raw)
                except Exception:
                    continue
                if not isinstance(msg, dict):
                    continue
                msg_type = msg.get("type", "")
                if msg_type == "bridge.ping":
                    session.last_heartbeat_at = time.time()
                    await ws.send_text(
                        json.dumps(
                            {
                                "type": "bridge.pong",
                                "client_ts_ms": msg.get("client_ts_ms"),
                                "server_ts_ms": int(time.time() * 1000),
                            }
                        )
                    )
                elif msg_type == "bridge.hello":
                    session.agent_version = str(msg.get("agent_version", ""))[:64]
                    session.protocol_version = str(msg.get("protocol_version", DEFAULT_PROTOCOL_VERSION))[:32]
                    session.paused = bool(msg.get("paused", False))
                    self.store.update_device_seen(
                        session.device_id,
                        agent_version=session.agent_version,
                        protocol_version=session.protocol_version,
                    )
                elif msg_type == "bridge.status":
                    session.last_heartbeat_at = time.time()
                    session.paused = bool(msg.get("paused", session.paused))
                    session.active_jobs = int(msg.get("active_jobs", session.active_jobs))
                    session.queued_jobs = int(msg.get("queued_jobs", session.queued_jobs))
                elif msg_type == "bridge.rpc_result":
                    bridge_req_id = str(msg.get("bridge_req_id", ""))
                    if bridge_req_id:
                        await self.router.handle_bridge_result(bridge_req_id, msg)
        except (WebSocketClosed, WebSocketProtocolError, ConnectionResetError, OSError) as exc:
            self.logger.info("Bridge WS closed for %s: %s", session.device_id, redact_text(str(exc)))
        finally:
            await self.router.unregister_device(session.device_id, ws)
            self.store.record_audit(
                level="INFO",
                category="bridge",
                actor_type="device",
                actor_id=session.device_id,
                status="disconnected",
                detail_summary=f"Device disconnected ({session.token_prefix})",
            )

    async def _handle_mcp_delete(self, writer: asyncio.StreamWriter, headers: Dict[str, str]) -> None:
        token = self._extract_bearer(headers)
        base = self.oauth.base_for_host(headers.get("host") or headers.get("x-forwarded-host") or "")
        principal = self.store.authenticate_client(token) if token else None
        if principal is None and token:
            principal = self.oauth.authenticate(token)
        if principal is None:
            await self._send_json(
                writer, 401, {"error": "Unauthorized"},
                extra_headers={"WWW-Authenticate": self._oauth_unauthorized_header(bool(token), base)},
            )
            return
        sid = headers.get("mcp-session-id", "").strip()
        if sid and self._get_valid_mcp_session(sid, principal) is not None:
            self._mcp_sessions.pop(sid, None)
        await self._send_http(writer, 204, b"")

    def _get_valid_mcp_session(self, session_id: str, principal: AuthPrincipal) -> Optional[Dict[str, Any]]:
        if not session_id:
            return None
        sess = self._mcp_sessions.get(session_id)
        if sess is None:
            return None
        if sess.get("client_id") != principal.principal_id:
            return None
        if sess.get("owner_id") != principal.owner_id:
            return None
        return sess

    def _handle_list_desktops(
        self,
        req_id: Any,
        principal: AuthPrincipal,
        mcp_session: Optional[Dict[str, Any]],
        start: float,
    ) -> Dict[str, Any]:
        owner_id = principal.owner_id
        if not owner_id:
            msg = "无法列出桌面端：当前凭据缺少 owner 作用域。"
            self.store.record_audit(
                level="WARN",
                category="mcp",
                request_id=str(req_id),
                actor_type="client",
                actor_id=principal.principal_id,
                method="tools/call",
                tool_name="list_desktops",
                duration_ms=int((time.monotonic() - start) * 1000),
                status="error",
                detail_summary="missing owner scope",
            )
            return _tool_text_result(msg, is_error=True)

        selected_device_id: Optional[str] = None
        if mcp_session is not None:
            raw_sel = mcp_session.get("selected_device_id")
            if isinstance(raw_sel, str) and raw_sel:
                selected_device_id = raw_sel

        desktops: List[Dict[str, Any]] = []
        for dev in self.store.list_devices():
            if dev.get("owner_id") != owner_id or dev.get("revoked_at") is not None:
                continue
            dev_id = str(dev.get("device_id", ""))
            desktops.append(
                {
                    "device_id": dev_id,
                    "name": str(dev.get("name", "")),
                    "online": self.router.is_device_online(dev_id, owner_id),
                    "selected": selected_device_id is not None and dev_id == selected_device_id,
                }
            )

        payload = {
            "selected_device_id": selected_device_id,
            "routing_mode": "explicit" if selected_device_id else "auto",
            "desktops": desktops,
        }
        self.store.record_audit(
            level="INFO",
            category="mcp",
            request_id=str(req_id),
            actor_type="client",
            actor_id=principal.principal_id,
            method="tools/call",
            tool_name="list_desktops",
            duration_ms=int((time.monotonic() - start) * 1000),
            status="ok",
            detail_summary=f"owner={owner_id} count={len(desktops)} selected={selected_device_id or 'auto'}",
        )
        return _tool_text_result(json.dumps(payload, ensure_ascii=False, indent=2), is_error=False)

    def _handle_use_desktop(
        self,
        req_id: Any,
        principal: AuthPrincipal,
        mcp_session: Optional[Dict[str, Any]],
        arguments: Dict[str, Any],
        start: float,
    ) -> Dict[str, Any]:
        owner_id = principal.owner_id
        if not owner_id:
            msg = "无法切换桌面端：当前凭据缺少 owner 作用域。"
            self.store.record_audit(
                level="WARN",
                category="mcp",
                request_id=str(req_id),
                actor_type="client",
                actor_id=principal.principal_id,
                method="tools/call",
                tool_name="use_desktop",
                duration_ms=int((time.monotonic() - start) * 1000),
                status="error",
                detail_summary="missing owner scope",
            )
            return _tool_text_result(msg, is_error=True)

        if mcp_session is None:
            msg = "当前 MCP 会话无效或缺失，无法保存桌面端选择；请重新 initialize 或刷新 MCP 连接后重试。"
            self.store.record_audit(
                level="WARN",
                category="mcp",
                request_id=str(req_id),
                actor_type="client",
                actor_id=principal.principal_id,
                method="tools/call",
                tool_name="use_desktop",
                duration_ms=int((time.monotonic() - start) * 1000),
                status="error",
                detail_summary=f"owner={owner_id} reason=invalid_session",
            )
            return _tool_text_result(msg, is_error=True)

        raw_target = arguments.get("device_id")
        if not isinstance(raw_target, str) or not raw_target.strip():
            msg = "参数 device_id 必须为非空字符串（传入桌面端 device_id 或 auto），未更改当前选择。"
            self.store.record_audit(
                level="WARN",
                category="mcp",
                request_id=str(req_id),
                actor_type="client",
                actor_id=principal.principal_id,
                method="tools/call",
                tool_name="use_desktop",
                duration_ms=int((time.monotonic() - start) * 1000),
                status="error",
                detail_summary=f"owner={owner_id} reason=invalid_device_id",
            )
            return _tool_text_result(msg, is_error=True)

        target = raw_target.strip()
        if target == "auto":
            mcp_session["selected_device_id"] = None
            self.store.record_audit(
                level="INFO",
                category="mcp",
                request_id=str(req_id),
                actor_type="client",
                actor_id=principal.principal_id,
                method="tools/call",
                tool_name="use_desktop",
                duration_ms=int((time.monotonic() - start) * 1000),
                status="ok",
                detail_summary=f"owner={owner_id} device_id=auto",
            )
            return _tool_text_result(
                json.dumps(
                    {
                        "selected_device_id": None,
                        "routing_mode": "auto",
                        "message": "已恢复自动选择在线桌面端。",
                    },
                    ensure_ascii=False,
                ),
                is_error=False,
            )

        matched: Optional[Dict[str, Any]] = None
        for dev in self.store.list_devices():
            if (
                dev.get("device_id") == target
                and dev.get("owner_id") == owner_id
                and dev.get("revoked_at") is None
            ):
                matched = dev
                break

        if matched is None:
            self.store.record_audit(
                level="WARN",
                category="mcp",
                request_id=str(req_id),
                actor_type="client",
                actor_id=principal.principal_id,
                method="tools/call",
                tool_name="use_desktop",
                duration_ms=int((time.monotonic() - start) * 1000),
                status="error",
                detail_summary=f"owner={owner_id} device_id={target[:64]} reason=not_found_or_forbidden",
            )
            return _tool_text_result(
                f"桌面端设备 '{target}' 不存在、已吊销或不属于当前账号，未更改当前选择。",
                is_error=True,
            )

        device_name = str(matched.get("name", ""))
        if not self.router.is_device_online(target, owner_id):
            self.store.record_audit(
                level="WARN",
                category="mcp",
                request_id=str(req_id),
                actor_type="client",
                actor_id=principal.principal_id,
                method="tools/call",
                tool_name="use_desktop",
                duration_ms=int((time.monotonic() - start) * 1000),
                status="error",
                detail_summary=f"owner={owner_id} device_id={target[:64]} reason=offline",
            )
            return _tool_text_result(
                f"桌面端设备 '{target}'（{device_name}）当前离线，未更改当前选择。",
                is_error=True,
            )

        mcp_session["selected_device_id"] = target
        self.store.record_audit(
            level="INFO",
            category="mcp",
            request_id=str(req_id),
            actor_type="client",
            actor_id=principal.principal_id,
            method="tools/call",
            tool_name="use_desktop",
            duration_ms=int((time.monotonic() - start) * 1000),
            status="ok",
            detail_summary=f"owner={owner_id} device_id={target[:64]}",
        )
        return _tool_text_result(
            json.dumps(
                {
                    "selected_device_id": target,
                    "name": device_name,
                    "routing_mode": "explicit",
                    "message": f"已将当前会话的目标桌面端切换为 {device_name} ({target})。",
                },
                ensure_ascii=False,
            ),
            is_error=False,
        )

    async def _handle_mcp_post(
        self, writer: asyncio.StreamWriter, headers: Dict[str, str], body: bytes
    ) -> None:
        token = self._extract_bearer(headers)
        base = self.oauth.base_for_host(headers.get("host") or headers.get("x-forwarded-host") or "")
        if not token:
            await self._send_json(
                writer,
                401,
                _jsonrpc_error(None, -32010, "Missing Authorization: Bearer token"),
                extra_headers={"WWW-Authenticate": self._oauth_unauthorized_header(False, base)},
            )
            return

        principal = self.store.authenticate_client(token)
        if principal is None:
            principal = self.oauth.authenticate(token)
        if principal is None:
            self.store.record_audit(
                level="WARN",
                category="auth",
                method="POST /mcp",
                status="unauthorized",
                detail_summary=f"Rejected MCP Bearer auth from {self._client_ip(headers, writer)}",
            )
            await self._send_json(
                writer,
                401,
                _jsonrpc_error(None, -32011, "Invalid, expired, or revoked client token"),
                extra_headers={"WWW-Authenticate": self._oauth_unauthorized_header(True, base)},
            )
            return

        if not self.mcp_limiter.allow(principal.principal_id):
            await self._send_json(
                writer,
                429,
                _jsonrpc_error(None, -32004, "Rate limit exceeded"),
            )
            return

        # Gemini's MCP client sends an authenticated empty POST probe.
        if not body.strip():
            await self._send_http(writer, 202, b"")
            return

        try:
            payload = json.loads(body.decode("utf-8"))
        except Exception:
            await self._send_json(writer, 400, _jsonrpc_error(None, -32700, "Parse error: invalid JSON"))
            return

        accept_sse = "text/event-stream" in headers.get("accept", "").lower() and "application/json" not in headers.get("accept", "").lower()
        session_id = headers.get("mcp-session-id", "").strip()
        extra_headers: Dict[str, str] = {}

        if isinstance(payload, list):
            if not payload:
                await self._send_json(writer, 400, _jsonrpc_error(None, -32600, "Empty batch request"))
                return
            responses: List[Dict[str, Any]] = []
            for item in payload:
                resp, sid = await self._process_jsonrpc_message(item, principal, session_id)
                if sid:
                    session_id = sid
                    extra_headers["Mcp-Session-Id"] = sid
                if resp is not None:
                    responses.append(resp)
            if not responses:
                await self._send_http(writer, 202, b"", extra_headers=extra_headers)
                return
            if accept_sse:
                await self._send_sse(writer, responses, extra_headers=extra_headers)
            else:
                await self._send_json(writer, 200, responses, extra_headers=extra_headers)
            return

        if not isinstance(payload, dict):
            await self._send_json(writer, 400, _jsonrpc_error(None, -32600, "Invalid JSON-RPC request"))
            return

        resp, sid = await self._process_jsonrpc_message(payload, principal, session_id)
        if sid:
            extra_headers["Mcp-Session-Id"] = sid
        if resp is None:
            await self._send_http(writer, 202, b"", extra_headers=extra_headers)
            return

        http_status = 200
        if "error" in resp and isinstance(resp["error"], dict):
            code = resp["error"].get("code", 0)
            if code == -32004:
                http_status = 429
        if accept_sse and http_status == 200:
            await self._send_sse(writer, resp, extra_headers=extra_headers)
        else:
            await self._send_json(writer, http_status, resp, extra_headers=extra_headers)

    async def _process_jsonrpc_message(
        self,
        msg: Any,
        principal: AuthPrincipal,
        session_id: str,
    ) -> Tuple[Optional[Dict[str, Any]], str]:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0" or "method" not in msg:
            req_id = msg.get("id") if isinstance(msg, dict) else None
            return _jsonrpc_error(req_id, -32600, "Invalid JSON-RPC 2.0 request"), ""

        method = str(msg.get("method", ""))
        params = msg.get("params")
        has_id = "id" in msg
        req_id = msg.get("id")
        start = time.monotonic()

        # Notifications have no id and return 202 Accepted
        if not has_id or method.startswith("notifications/"):
            return None, session_id

        if method == "initialize":
            req_proto = ""
            client_info_name = ""
            client_info_version = ""
            if isinstance(params, dict):
                req_proto = str(params.get("protocolVersion", ""))
                _ci = params.get("clientInfo")
                if isinstance(_ci, dict):
                    client_info_name = str(_ci.get("name", ""))[:48]
                    client_info_version = str(_ci.get("version", ""))[:24]
            chosen_proto = req_proto if req_proto in SUPPORTED_PROTOCOL_VERSIONS else DEFAULT_PROTOCOL_VERSION
            new_sid = f"mcp_{uuid.uuid4().hex}"
            self._mcp_sessions[new_sid] = {
                "client_id": principal.principal_id,
                "owner_id": principal.owner_id,
                "protocol_version": chosen_proto,
                "created_at": time.time(),
                "selected_device_id": None,
            }
            self.store.record_audit(
                level="INFO",
                category="mcp",
                request_id=str(req_id),
                actor_type="client",
                actor_id=principal.principal_id,
                method="initialize",
                duration_ms=int((time.monotonic() - start) * 1000),
                status="ok",
                detail_summary=(f"Initialized session protocol={chosen_proto}" + (f" client={client_info_name}/{client_info_version}" if client_info_name else "")),
            )
            return (
                _jsonrpc_result(
                    req_id,
                    {
                        "protocolVersion": chosen_proto,
                        "capabilities": {
                            "tools": {"listChanged": False},
                        },
                        "serverInfo": {
                            "name": "mcp-remote-agent",
                            "version": __version__,
                        },
                        "instructions": (
                            "Windows 本机 run_command 默认使用 PowerShell；"
                            "shell:\"bash\" 使用内嵌或系统 Git Bash（UTF-8）；"
                            "远程 Linux 可通过 ssh 调用并保持 LC_ALL=C.UTF-8；"
                            "复杂逻辑请先用 write_file 写入工作区脚本文件再执行，避免多层内联引号；"
                            "可用 list_desktops 查看桌面端，用 use_desktop 切换当前会话目标设备。"
                        ),
                    },
                ),
                new_sid,
            )

        if method == "ping":
            return _jsonrpc_result(req_id, {}), session_id

        if method not in ("tools/list", "tools/call"):
            return _jsonrpc_error(req_id, -32601, f"Method not found: {method}"), session_id

        mcp_session = self._get_valid_mcp_session(session_id, principal)
        selected_device_id: Optional[str] = None
        if mcp_session is not None:
            raw_sel = mcp_session.get("selected_device_id")
            if isinstance(raw_sel, str) and raw_sel:
                selected_device_id = raw_sel

        tool_name = ""
        if method == "tools/call":
            if not isinstance(params, dict) or not isinstance(params.get("name"), str) or not params["name"].strip():
                return _jsonrpc_error(req_id, -32602, "Invalid params: tools/call requires non-empty 'name'"), session_id
            tool_name = params["name"].strip()
            if "arguments" in params and params["arguments"] is not None and not isinstance(params["arguments"], dict):
                return _jsonrpc_error(req_id, -32602, "Invalid params: 'arguments' must be an object"), session_id
            if tool_name in _VIRTUAL_TOOL_NAMES:
                args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
                if tool_name == "list_desktops":
                    tool_res = self._handle_list_desktops(req_id, principal, mcp_session, start)
                else:
                    tool_res = self._handle_use_desktop(req_id, principal, mcp_session, args, start)
                return _jsonrpc_result(req_id, tool_res), session_id
            # 若近期见过 tools/list，拒绝明显不存在的工具名并给出可用清单（便于排查客户端陈旧清单）
            _cache_key = principal.owner_id or principal.principal_id
            _cached = self._tool_names_cache.get(_cache_key)
            if _cached is not None:
                _names, _cached_at = _cached
                if time.monotonic() - _cached_at <= 120.0 and tool_name not in _names:
                    _msg = (
                        f"Unknown tool '{tool_name}'. Available: {', '.join(_names)}. "
                        "若客户端工具清单陈旧，请重新连接 MCP 或刷新 tools/list 后重试。"
                    )
                    self.store.record_audit(
                        level="WARN",
                        category="mcp",
                        request_id=str(req_id),
                        actor_type="client",
                        actor_id=principal.principal_id,
                        method=method,
                        tool_name=tool_name,
                        duration_ms=int((time.monotonic() - start) * 1000),
                        status="error",
                        error_code="-32602",
                        detail_summary=_msg,
                    )
                    return _jsonrpc_error(req_id, -32602, _msg), session_id

        try:
            reply = await self.router.forward_rpc(
                method=method,
                params=params if isinstance(params, dict) else {},
                client_id=principal.principal_id,
                client_name=principal.name,
                client_scope=principal.scope,
                owner_id=principal.owner_id,
                timeout_sec=self.cfg.request_timeout_sec,
                device_id=selected_device_id,
            )
            dur = int((time.monotonic() - start) * 1000)
            if "error" in reply and reply["error"] is not None:
                err_obj = reply["error"]
                self.store.record_audit(
                    level="WARN",
                    category="mcp",
                    request_id=str(req_id),
                    actor_type="client",
                    actor_id=principal.principal_id,
                    method=method,
                    tool_name=tool_name,
                    duration_ms=dur,
                    status="error",
                    error_code=str(err_obj.get("code", "")),
                    detail_summary=str(err_obj.get("message", "")),
                )
                return _jsonrpc_error(
                    req_id,
                    int(err_obj.get("code", -32000)),
                    str(err_obj.get("message", "Agent error")),
                    err_obj.get("data"),
                ), session_id

            _result = reply.get("result", {}) if isinstance(reply, dict) else {}
            _detail = f"{method} {tool_name}".strip()
            if selected_device_id:
                _detail = f"{_detail} device={selected_device_id}"
            if method == "tools/list":
                _tools = _result.get("tools") if isinstance(_result, dict) else None
                if isinstance(_tools, list):
                    _merged = _merge_virtual_tools(_tools)
                    _result = dict(_result)
                    _result["tools"] = _merged
                    _names = [str(_t.get("name", "")) for _t in _merged if isinstance(_t, dict) and _t.get("name")]
                    _cache_key = principal.owner_id or principal.principal_id
                    self._tool_names_cache[_cache_key] = (_names, time.monotonic())
                    _detail = f"tools/list count={len(_names)} names={','.join(_names)}"
                    if selected_device_id:
                        _detail = f"{_detail} device={selected_device_id}"
            self.store.record_audit(
                level="INFO",
                category="mcp",
                request_id=str(req_id),
                actor_type="client",
                actor_id=principal.principal_id,
                method=method,
                tool_name=tool_name,
                duration_ms=dur,
                status="ok",
                detail_summary=_detail,
            )
            return _jsonrpc_result(req_id, _result), session_id
        except GatewayError as exc:
            dur = int((time.monotonic() - start) * 1000)
            self.store.record_audit(
                level="WARN",
                category="mcp",
                request_id=str(req_id),
                actor_type="client",
                actor_id=principal.principal_id,
                method=method,
                tool_name=tool_name,
                duration_ms=dur,
                status="gateway_error",
                error_code=str(exc.code),
                detail_summary=exc.message,
            )
            return _jsonrpc_error(req_id, exc.code, exc.message), session_id
