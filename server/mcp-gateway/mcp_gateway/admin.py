"""Public-ready Claude-style Admin Console for mcp-gateway.

Security model:
- Fail-closed: if MCP_GATEWAY_ADMIN_PASSWORD_FILE (default: <data_dir>/admin-password.txt)
  is missing, unreadable, or empty, all /admin endpoints return 404 Not Found.
- Independent administrator password (never reuses owner OAuth approval passwords).
- Cookie sessions store only HMAC-SHA256 session-id hashes in memory, bound to the
  current admin password hash so rotating admin-password.txt invalidates live sessions.
- Cookie flags: HttpOnly, SameSite=Lax, Path=<prefix>/admin, Secure on HTTPS.
- Per-session CSRF token required on all authenticated mutating POST endpoints.
- Strict Origin verification (when Origin header is present) + login rate limiting.
- Strict nonce-based CSP (no 'unsafe-inline' for scripts or styles) and DOM-safe JS.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import struct
import time
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlsplit

from . import APP_NAME, SUPPORTED_PROTOCOL_VERSIONS, __version__
from .config import GatewayConfig
from .oauth import html_escape
from .router import BridgeRouter, RateLimiter
from .security import hash_secret, verify_secret
from .store import GatewayStore

SESSION_COOKIE_NAME = "mcpgw_admin_sid"
SESSION_TTL_SEC = 12 * 3600
MAX_ADMIN_SESSIONS = 64
MAX_LOGIN_BODY_BYTES = 16 * 1024
MAX_API_BODY_BYTES = 64 * 1024


@dataclass
class AdminResponse:
    status: int
    body: bytes
    content_type: str = "application/json; charset=utf-8"
    headers: Dict[str, str] = field(default_factory=dict)


def _json_response(status: int, payload: Any, headers: Optional[Dict[str, str]] = None) -> AdminResponse:
    hdrs = {"Cache-Control": "no-store"}
    if headers:
        hdrs.update(headers)
    return AdminResponse(
        status=status,
        body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
        content_type="application/json; charset=utf-8",
        headers=hdrs,
    )


def _html_response(status: int, html: str, nonce: str, headers: Optional[Dict[str, str]] = None) -> AdminResponse:
    hdrs = {
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "same-origin",
        "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
        "Content-Security-Policy": (
            f"default-src 'none'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'; "
            "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        ),
        "Cache-Control": "no-store",
    }
    if headers:
        hdrs.update(headers)
    return AdminResponse(
        status=status,
        body=html.encode("utf-8"),
        content_type="text/html; charset=utf-8",
        headers=hdrs,
    )


def _redirect_response(location: str, headers: Optional[Dict[str, str]] = None) -> AdminResponse:
    hdrs = {"Location": location, "Cache-Control": "no-store"}
    if headers:
        hdrs.update(headers)
    return AdminResponse(
        status=302,
        body=b"",
        content_type="text/plain; charset=utf-8",
        headers=hdrs,
    )


def _session_ref(sid: str) -> str:
    return hashlib.sha256(sid.encode("utf-8")).hexdigest()[:16]


def _mask_session_id(sid: str) -> str:
    if len(sid) <= 14:
        return sid[:4] + "..."
    return f"{sid[:10]}...{sid[-4:]}"


def _normalize_totp_secret(raw: str) -> str:
    return re.sub(r"[^A-Za-z2-7]", "", (raw or "")).upper()


def _totp_code(secret_b32: str, counter: int, digits: int = 6) -> str:
    norm = _normalize_totp_secret(secret_b32)
    if not norm:
        return ""
    pad = (-len(norm)) % 8
    key = base64.b32decode(norm + ("=" * pad), casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return f"{code_int:0{digits}d}"


def verify_totp(secret_b32: str, code: str, now: Optional[float] = None, window: int = 1) -> Optional[int]:
    """Verify a 6-digit RFC 6238 TOTP code. Returns matched 30s time-step or None."""
    clean = re.sub(r"\s+", "", (code or ""))
    if len(clean) != 6 or not clean.isdigit():
        return None
    norm = _normalize_totp_secret(secret_b32)
    if not norm:
        return None
    try:
        # Validate Base32 early so corrupt secret files fail closed.
        pad = (-len(norm)) % 8
        base64.b32decode(norm + ("=" * pad), casefold=True)
    except Exception:
        return None
    cur_step = int((time.time() if now is None else now) // 30)
    matched: Optional[int] = None
    for delta in range(-window, window + 1):
        step = cur_step + delta
        if step < 0:
            continue
        expected = _totp_code(norm, step, digits=6)
        if hmac.compare_digest(clean, expected) and matched is None:
            matched = step
    return matched


_SHARED_CSS = """
:root{
  --bg:#f7f5ef;
  --surface:#fffdf9;
  --surface-muted:#f0eee6;
  --surface-hover:#f5f2ea;
  --border:#e5e0d5;
  --border-strong:#d4cec0;
  --text:#1f2329;
  --text-2:#4b5563;
  --text-3:#6b7280;
  --accent:#d97757;
  --accent-hover:#c56648;
  --accent-soft:#fdf1ec;
  --ok-bg:#edf7f1;
  --ok-border:#b7e0c5;
  --ok-text:#1e6b3a;
  --warn-bg:#fff7eb;
  --warn-border:#f2d199;
  --warn-text:#9a5b13;
  --err-bg:#fff1f0;
  --err-border:#ffa39e;
  --err-text:#a8071a;
  --neutral-bg:#f2f0ea;
  --neutral-border:#dfd9cc;
  --neutral-text:#57534e;
  --shadow:0 4px 18px rgba(31,35,41,.05);
  --radius:14px;
  --radius-sm:9px;
  --mono:'Cascadia Code','SFMono-Regular',Consolas,'Liberation Mono',monospace;
  --sans:'Segoe UI','PingFang SC','Microsoft YaHei',system-ui,-apple-system,sans-serif;
}
*{box-sizing:border-box}
body{
  margin:0;
  background:var(--bg);
  color:var(--text);
  font-family:var(--sans);
  font-size:14px;
  line-height:1.5;
  -webkit-font-smoothing:antialiased;
}
.mono{font-family:var(--mono);font-size:12.5px}
.muted{color:var(--text-3)}
.sub{color:var(--text-2);font-size:13px}
.hidden{display:none!important}
.brand-dot{
  width:11px;height:11px;border-radius:50%;
  background:var(--accent);
  box-shadow:0 0 0 4px var(--accent-soft);
  display:inline-block;flex-shrink:0;
}
.btn{
  appearance:none;border:1px solid var(--border-strong);background:var(--surface);
  color:var(--text);border-radius:var(--radius-sm);padding:7px 13px;font-size:13px;
  font-weight:500;font-family:var(--sans);cursor:pointer;transition:background .12s,border-color .12s;
  white-space:nowrap;
}
.btn:hover{background:var(--surface-hover)}
.btn:disabled{opacity:.55;cursor:not-allowed}
.btn-primary{background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600}
.btn-primary:hover{background:var(--accent-hover);border-color:var(--accent-hover)}
.btn-danger{color:var(--err-text);border-color:var(--err-border);background:#fff}
.btn-danger:hover{background:var(--err-bg)}
.btn-sm{padding:4px 9px;font-size:12px;border-radius:7px}
.btn-ghost{background:transparent;border-color:transparent;color:var(--text-2)}
.btn-ghost:hover{background:var(--surface-muted);color:var(--text)}
.input,.select{
  width:100%;border:1px solid var(--border-strong);background:#fff;color:var(--text);
  border-radius:var(--radius-sm);padding:9px 12px;font-size:14px;font-family:var(--sans);
}
.input:focus,.select:focus{outline:2px solid rgba(217,119,87,.28);border-color:var(--accent)}
.select-inline{width:auto;padding:6px 10px;font-size:13px}
.err-box{
  background:var(--err-bg);border:1px solid var(--err-border);color:var(--err-text);
  border-radius:var(--radius-sm);padding:10px 12px;font-size:13px;margin:12px 0;
}
.login-wrap{max-width:440px;margin:72px auto;padding:0 18px}
.card{
  background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);
  box-shadow:var(--shadow);
}
.login-card{padding:28px 26px 24px}
.login-head{display:flex;align-items:center;gap:10px;margin-bottom:8px}
.login-head h1{font-size:20px;margin:0;letter-spacing:-.01em}
.login-label{display:block;font-size:13px;color:var(--text-2);margin:16px 0 6px}
.login-actions{margin-top:18px}
.login-actions .btn{width:100%;padding:10px 14px;font-size:14px}
.login-foot{margin-top:16px;font-size:12px;color:var(--text-3);line-height:1.6}
.topbar{
  position:sticky;top:0;z-index:20;
  background:rgba(247,245,239,.92);backdrop-filter:blur(8px);
  border-bottom:1px solid var(--border);
}
.topbar-inner{
  max-width:1160px;margin:0 auto;padding:12px 20px;
  display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap;
}
.brand{display:flex;align-items:center;gap:10px;font-weight:600;font-size:16px;letter-spacing:-.01em}
.pill{
  display:inline-flex;align-items:center;gap:5px;padding:2px 8px;border-radius:999px;
  font-size:11.5px;font-weight:500;border:1px solid var(--neutral-border);
  background:var(--neutral-bg);color:var(--neutral-text);white-space:nowrap;
}
.pill-ok{background:var(--ok-bg);border-color:var(--ok-border);color:var(--ok-text)}
.pill-warn{background:var(--warn-bg);border-color:var(--warn-border);color:var(--warn-text)}
.pill-err{background:var(--err-bg);border-color:var(--err-border);color:var(--err-text)}
.pill-accent{background:var(--accent-soft);border-color:#efc2b1;color:#a54d30}
.top-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.page{max-width:1160px;margin:0 auto;padding:20px 20px 44px}
.kpi-grid{
  display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px;margin-bottom:18px;
}
@media(max-width:960px){.kpi-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}
.kpi{padding:14px 16px}
.kpi-label{font-size:12px;color:var(--text-3);margin-bottom:4px}
.kpi-value{font-size:22px;font-weight:600;letter-spacing:-.02em;line-height:1.25}
.kpi-sub{font-size:12px;color:var(--text-3);margin-top:3px}
.tabs-bar{
  display:flex;align-items:center;justify-content:space-between;gap:12px;
  margin-bottom:14px;flex-wrap:wrap;
}
.tabs{
  display:inline-flex;background:var(--surface-muted);border:1px solid var(--border);
  border-radius:11px;padding:3px;gap:2px;flex-wrap:wrap;
}
.tab{
  appearance:none;border:0;background:transparent;color:var(--text-2);
  font-family:var(--sans);font-size:13px;font-weight:500;padding:6px 14px;
  border-radius:8px;cursor:pointer;
}
.tab.active{background:var(--surface);color:var(--text);box-shadow:0 1px 3px rgba(0,0,0,.07)}
.panel{padding:18px 18px 14px;margin-bottom:16px}
.panel-head{
  display:flex;align-items:center;justify-content:space-between;gap:12px;
  margin-bottom:14px;flex-wrap:wrap;
}
.panel-title{font-size:15px;font-weight:600;margin:0}
.panel-tools{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.table-wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;font-size:13px}
th{
  text-align:left;font-weight:600;font-size:12px;color:var(--text-3);
  background:var(--surface-muted);padding:9px 10px;border-bottom:1px solid var(--border);
  white-space:nowrap;
}
th:first-child{border-radius:8px 0 0 8px}
th:last-child{border-radius:0 8px 8px 0}
td{
  padding:10px 10px;border-bottom:1px solid var(--border);vertical-align:middle;
}
tr:last-child td{border-bottom:0}
.cell-title{font-weight:600;color:var(--text)}
.cell-sub{font-size:12px;color:var(--text-3);margin-top:2px}
.row-actions{display:flex;gap:6px;flex-wrap:nowrap}
.empty{padding:28px 12px;text-align:center;color:var(--text-3);font-size:13px}
.detail-clip{max-width:420px;word-break:break-word}
.endpoint-strip{
  margin-top:14px;padding:12px 16px;background:var(--surface-muted);
  border:1px solid var(--border);border-radius:var(--radius-sm);
  display:flex;gap:20px;flex-wrap:wrap;font-size:12.5px;color:var(--text-2);
}
.modal-backdrop{
  position:fixed;inset:0;background:rgba(31,35,41,.36);backdrop-filter:blur(2px);
  display:flex;align-items:center;justify-content:center;padding:18px;z-index:50;
}
.modal{width:100%;max-width:480px;padding:22px 22px 18px}
.modal h2{font-size:17px;margin:0 0 6px}
.modal p{margin:0 0 12px;color:var(--text-2);font-size:13px;line-height:1.6}
.field{margin-top:12px}
.field label{display:block;font-size:12.5px;color:var(--text-2);margin-bottom:5px;font-weight:500}
.modal-foot{display:flex;justify-content:flex-end;gap:8px;margin-top:18px}
.secret-head{display:flex;justify-content:space-between;align-items:center}
.secret-label{margin:0}
.secret-box{
  background:var(--surface-muted);border:1px solid var(--border-strong);
  border-radius:var(--radius-sm);padding:12px;margin-top:10px;
  font-family:var(--mono);font-size:13px;word-break:break-all;color:var(--text);
}
.warn-note{
  background:var(--warn-bg);border:1px solid var(--warn-border);color:var(--warn-text);
  border-radius:var(--radius-sm);padding:8px 11px;font-size:12.5px;margin-top:10px;
}
.toast{
  position:fixed;bottom:20px;right:20px;z-index:60;
  background:var(--text);color:#fff;padding:10px 14px;border-radius:10px;
  font-size:13px;box-shadow:0 8px 24px rgba(0,0,0,.18);
}
.check-label{display:inline-flex;align-items:center;gap:6px;font-size:12.5px;color:var(--text-2);cursor:pointer}
.status-row{display:flex;align-items:center;gap:6px;flex-wrap:wrap}
.banner-err{margin-bottom:14px}
"""

_APP_JS = r"""
(function(){
  'use strict';

  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const baseMeta = document.querySelector('meta[name="admin-base"]');
  const CSRF = csrfMeta ? csrfMeta.content : '';
  const BASE = baseMeta ? baseMeta.content : '/admin';

  let state = null;
  let activeTab = 'devices';
  let ownerFilter = '';
  let auditQuery = '';
  let auditLevel = '';
  let autoTimer = null;
  let modalOnConfirm = null;

  function el(tag, attrs, children){
    const node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function(k){
        const v = attrs[k];
        if (v === null || v === undefined || v === false) return;
        if (k === 'className') node.className = v;
        else if (k === 'textContent') node.textContent = v;
        else if (k === 'onClick') node.addEventListener('click', v);
        else if (k === 'onChange') node.addEventListener('change', v);
        else if (k === 'onInput') node.addEventListener('input', v);
        else if (k === 'value') node.value = v;
        else if (k === 'checked') node.checked = Boolean(v);
        else if (k === 'selected') node.selected = Boolean(v);
        else node.setAttribute(k, String(v));
      });
    }
    if (children) {
      (Array.isArray(children) ? children : [children]).forEach(function(c){
        if (c === null || c === undefined || c === false) return;
        if (typeof c === 'string' || typeof c === 'number') node.appendChild(document.createTextNode(String(c)));
        else node.appendChild(c);
      });
    }
    return node;
  }

  function clear(node){
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  let toastTimer = null;
  function toast(msg){
    const box = document.getElementById('toast');
    box.textContent = msg;
    box.classList.remove('hidden');
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(function(){ box.classList.add('hidden'); }, 2800);
  }

  function showErrorBanner(msg){
    const b = document.getElementById('error-banner');
    if (!msg) { b.classList.add('hidden'); b.textContent = ''; return; }
    b.textContent = msg;
    b.classList.remove('hidden');
  }

  function fmtTs(ts){
    if (!ts) return '-';
    const d = new Date(ts * 1000);
    return d.toLocaleString('zh-CN', {hour12:false});
  }

  function fmtUptime(sec){
    sec = Math.max(0, Number(sec || 0));
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return d + '天 ' + h + '时';
    if (h > 0) return h + '时 ' + m + '分';
    return m + '分 ' + (sec % 60) + '秒';
  }

  function fmtBytes(n){
    n = Number(n || 0);
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1048576).toFixed(2) + ' MB';
  }

  async function apiGet(path){
    const res = await fetch(BASE + path, {
      method: 'GET',
      credentials: 'same-origin',
      headers: {'Accept': 'application/json'}
    });
    if (res.status === 401) { window.location.reload(); return null; }
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
    return data;
  }

  async function apiPost(path, payload){
    const res = await fetch(BASE + path, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {
        'Content-Type': 'application/json',
        'Accept': 'application/json',
        'X-CSRF-Token': CSRF
      },
      body: JSON.stringify(payload || {})
    });
    if (res.status === 401) { window.location.reload(); return null; }
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
    return data;
  }

  function closeModal(){
    document.getElementById('modal-backdrop').classList.add('hidden');
    clear(document.getElementById('modal-body'));
    modalOnConfirm = null;
  }

  function openModal(title, desc, bodyNodes, confirmLabel, danger, onConfirm){
    document.getElementById('modal-title').textContent = title;
    const descEl = document.getElementById('modal-desc');
    descEl.textContent = desc || '';
    descEl.classList.toggle('hidden', !desc);
    const body = document.getElementById('modal-body');
    clear(body);
    (bodyNodes || []).forEach(function(n){ body.appendChild(n); });
    const btn = document.getElementById('modal-confirm');
    btn.textContent = confirmLabel || '确认';
    btn.className = 'btn ' + (danger ? 'btn-danger' : 'btn-primary');
    btn.classList.toggle('hidden', !onConfirm);
    document.getElementById('modal-cancel').textContent = onConfirm ? '取消' : '关闭';
    modalOnConfirm = onConfirm || null;
    document.getElementById('modal-backdrop').classList.remove('hidden');
  }

  function showSecretModal(title, desc, rows){
    const nodes = [];
    rows.forEach(function(r){
      const copyBtn = el('button', {
        type: 'button',
        className: 'btn btn-sm',
        textContent: '复制',
        onClick: async function(){
          try {
            await navigator.clipboard.writeText(r.value);
            toast('已复制 ' + r.label);
          } catch (e) {
            toast('复制失败，请手动选中复制');
          }
        }
      });
      nodes.push(el('div', {className: 'field'}, [
        el('div', {className: 'secret-head'}, [
          el('label', {className: 'secret-label', textContent: r.label}),
          copyBtn
        ]),
        el('div', {className: 'secret-box', textContent: r.value})
      ]));
    });
    nodes.push(el('div', {className: 'warn-note', textContent: '此敏感值仅展示这一次，服务端数据库只保存 HMAC-SHA256 哈希。'}));
    openModal(title, desc, nodes, '', false, null);
  }

  function confirmAction(title, desc, confirmLabel, actionFn){
    openModal(title, desc, [], confirmLabel, true, async function(){
      await actionFn();
      closeModal();
      await loadOverview();
    });
  }

  function openCreatePairModal(){
    const owners = (state && state.owners ? state.owners : []).filter(function(o){ return !o.revoked_at; });
    if (!owners.length) { toast('请先创建一个有效的 Owner'); return; }
    const ownerSel = el('select', {className: 'select'}, owners.map(function(o){
      return el('option', {value: o.owner_id, textContent: o.owner_id + ' (' + o.name + ')'});
    }));
    if (ownerFilter) ownerSel.value = ownerFilter;
    const labelInput = el('input', {className: 'input', type: 'text', placeholder: '例如：my-win11 或 gf-laptop', value: 'windows-pc'});
    const ttlSel = el('select', {className: 'select'}, [
      el('option', {value: '300', textContent: '5 分钟'}),
      el('option', {value: '600', selected: true, textContent: '10 分钟（推荐）'}),
      el('option', {value: '1800', textContent: '30 分钟'})
    ]);
    openModal('生成一次性配对码', '在目标 Windows McpAgent 客户端填入配对码即可绑定到对应 Owner。', [
      el('div', {className: 'field'}, [el('label', {textContent: '目标 Owner'}), ownerSel]),
      el('div', {className: 'field'}, [el('label', {textContent: '设备标签'}), labelInput]),
      el('div', {className: 'field'}, [el('label', {textContent: '有效期'}), ttlSel])
    ], '立即生成', false, async function(){
      const res = await apiPost('/api/pairing-codes/create', {
        owner_id: ownerSel.value,
        label: labelInput.value.trim() || 'windows-pc',
        ttl_sec: Number(ttlSel.value)
      });
      if (!res) return;
      await loadOverview();
      showSecretModal('配对码已生成', '有效期至 ' + fmtTs(res.expires_at) + '（Owner: ' + res.owner_id + '）', [
        {label: '一次性配对码', value: res.pairing_code},
        {label: '配对地址', value: res.public_pair_url}
      ]);
    });
  }

  function openCreateOwnerModal(){
    const nameInput = el('input', {className: 'input', type: 'text', placeholder: '例如：Alice'});
    const idInput = el('input', {className: 'input mono', type: 'text', placeholder: '留空自动生成（仅小写字母/数字/._-）'});
    openModal('创建 Owner', '每个 Owner 拥有独立的设备、客户端与 OAuth 审批口令。', [
      el('div', {className: 'field'}, [el('label', {textContent: '显示名称'}), nameInput]),
      el('div', {className: 'field'}, [el('label', {textContent: 'Owner ID（可选）'}), idInput])
    ], '创建', false, async function(){
      const name = nameInput.value.trim();
      if (!name) throw new Error('请输入显示名称');
      const res = await apiPost('/api/owners/create', {
        name: name,
        owner_id: idInput.value.trim() || null
      });
      if (!res) return;
      await loadOverview();
      showSecretModal('Owner 已创建', 'Owner ID：' + res.owner_id, [
        {label: 'OAuth 审批口令', value: res.password}
      ]);
    });
  }

  function openCreateClientModal(){
    const owners = (state && state.owners ? state.owners : []).filter(function(o){ return !o.revoked_at; });
    if (!owners.length) { toast('请先创建一个有效的 Owner'); return; }
    const ownerSel = el('select', {className: 'select'}, owners.map(function(o){
      return el('option', {value: o.owner_id, textContent: o.owner_id + ' (' + o.name + ')'});
    }));
    const nameInput = el('input', {className: 'input', type: 'text', value: 'gemini-web'});
    const daysInput = el('input', {className: 'input', type: 'number', value: '90', min: '1', max: '365'});
    openModal('创建 MCP Client Token', '用于静态 Bearer Token 接入（如非 OAuth 客户端）。', [
      el('div', {className: 'field'}, [el('label', {textContent: '所属 Owner'}), ownerSel]),
      el('div', {className: 'field'}, [el('label', {textContent: '客户端名称'}), nameInput]),
      el('div', {className: 'field'}, [el('label', {textContent: '有效天数'}), daysInput])
    ], '创建', false, async function(){
      const res = await apiPost('/api/clients/create', {
        owner_id: ownerSel.value,
        name: nameInput.value.trim() || 'mcp-client',
        days: Number(daysInput.value || 90)
      });
      if (!res) return;
      await loadOverview();
      showSecretModal('Client Token 已创建', '有效期至 ' + fmtTs(res.expires_at), [
        {label: 'Client ID', value: res.client_id},
        {label: 'Bearer Token', value: res.client_token},
        {label: 'MCP 地址', value: res.public_mcp_url}
      ]);
    });
  }

  function renderKpis(){
    const s = state.stats;
    const grid = document.getElementById('kpi-grid');
    clear(grid);
    const items = [
      {label: '在线桌面端', value: s.online_devices + ' / ' + s.total_active_devices, sub: '共 ' + s.total_owners + ' 个有效 Owner'},
      {label: '活跃 MCP 会话', value: String(s.active_mcp_sessions), sub: '支持会话级设备切换'},
      {label: '在途请求', value: String(s.inflight_requests), sub: '实时并发'},
      {label: '累计请求', value: String(s.total_requests), sub: '成功 ' + s.total_succeeded + ' · 失败 ' + s.total_failed},
      {label: '运行时长', value: fmtUptime(state.service.uptime_sec), sub: '流量 ' + fmtBytes(s.bytes_in) + ' / ' + fmtBytes(s.bytes_out)}
    ];
    items.forEach(function(it){
      grid.appendChild(el('div', {className: 'card kpi'}, [
        el('div', {className: 'kpi-label', textContent: it.label}),
        el('div', {className: 'kpi-value', textContent: it.value}),
        el('div', {className: 'kpi-sub', textContent: it.sub})
      ]));
    });
    document.getElementById('version-pill').textContent = 'v' + state.service.version;
  }

  function renderOwnerSelect(){
    const sel = document.getElementById('owner-filter');
    clear(sel);
    sel.appendChild(el('option', {value: '', textContent: '全部 Owner'}));
    state.owners.forEach(function(o){
      sel.appendChild(el('option', {value: o.owner_id, selected: o.owner_id === ownerFilter, textContent: o.owner_id + ' (' + o.name + ')'}));
    });
  }

  function renderDevices(){
    const tbody = document.getElementById('devices-tbody');
    clear(tbody);
    const rows = state.devices.filter(function(d){ return !ownerFilter || d.owner_id === ownerFilter; });
    if (!rows.length) {
      tbody.appendChild(el('tr', {}, [el('td', {colSpan: 6, className: 'empty', textContent: '暂无匹配的桌面端设备'})]));
      return;
    }
    rows.forEach(function(d){
      const badges = [];
      if (d.revoked_at) badges.push(el('span', {className: 'pill pill-err', textContent: '已吊销'}));
      else if (d.online) badges.push(el('span', {className: 'pill pill-ok', textContent: '在线'}));
      else badges.push(el('span', {className: 'pill', textContent: '离线'}));
      if (d.online && d.paused) badges.push(el('span', {className: 'pill pill-warn', textContent: '已暂停'}));

      const acts = [];
      if (!d.revoked_at && d.online) {
        acts.push(el('button', {
          type: 'button', className: 'btn btn-sm', textContent: '断开',
          onClick: function(){
            confirmAction('断开设备连接', '仅断开当前 WebSocket 连接（设备会按重连策略恢复）：' + d.name + ' (' + d.device_id + ')', '断开连接', async function(){
              await apiPost('/api/devices/disconnect', {device_id: d.device_id});
              toast('已断开 ' + d.name);
            });
          }
        }));
      }
      if (!d.revoked_at) {
        acts.push(el('button', {
          type: 'button', className: 'btn btn-sm btn-danger', textContent: '吊销',
          onClick: function(){
            confirmAction('吊销设备', '将永久吊销并立即踢出在线连接：' + d.name + ' (' + d.device_id + ')', '确认吊销', async function(){
              await apiPost('/api/devices/revoke', {device_id: d.device_id});
              toast('已吊销 ' + d.name);
            });
          }
        }));
      }

      tbody.appendChild(el('tr', {}, [
        el('td', {}, [
          el('div', {className: 'cell-title', textContent: d.name}),
          el('div', {className: 'cell-sub mono', textContent: d.device_id})
        ]),
        el('td', {className: 'mono', textContent: d.owner_id}),
        el('td', {}, [el('div', {className: 'status-row'}, badges)]),
        el('td', {}, [
          el('div', {className: 'mono', textContent: d.agent_version || '-'}),
          el('div', {className: 'cell-sub', textContent: d.online ? ('任务 ' + d.active_jobs + ' / 队列 ' + d.queued_jobs) : (d.token_prefix || '')})
        ]),
        el('td', {className: 'sub', textContent: fmtTs(d.online && d.last_heartbeat_at ? Math.floor(d.last_heartbeat_at) : d.last_seen_at)}),
        el('td', {}, [el('div', {className: 'row-actions'}, acts)])
      ]));
    });
  }

  function renderSessions(){
    const tbody = document.getElementById('sessions-tbody');
    clear(tbody);
    const rows = state.mcp_sessions;
    if (!rows.length) {
      tbody.appendChild(el('tr', {}, [el('td', {colSpan: 6, className: 'empty', textContent: '当前没有活跃 MCP 会话（客户端 initialize 后会出现在这里）'})]));
      return;
    }
    rows.forEach(function(s){
      let targetNode;
      if (s.routing_mode === 'explicit' && s.selected_device_id) {
        const label = s.selected_device_name ? (s.selected_device_name + ' · ' + s.selected_device_id) : s.selected_device_id;
        targetNode = el('span', {className: 'pill pill-accent mono', textContent: '锁定: ' + label});
        if (!s.selected_device_online) {
          targetNode = el('div', {className: 'status-row'}, [
            targetNode,
            el('span', {className: 'pill pill-err', textContent: '离线'})
          ]);
        }
      } else {
        targetNode = el('span', {className: 'pill', textContent: '自动 (auto)'});
      }

      const acts = [];
      if (s.routing_mode === 'explicit') {
        acts.push(el('button', {
          type: 'button', className: 'btn btn-sm', textContent: '重置自动',
          onClick: async function(){
            try {
              await apiPost('/api/sessions/reset', {session_ref: s.session_ref});
              toast('会话已恢复为 auto');
              await loadOverview();
            } catch (e) { showErrorBanner(e.message); }
          }
        }));
      }
      acts.push(el('button', {
        type: 'button', className: 'btn btn-sm btn-danger', textContent: '注销',
        onClick: function(){
          confirmAction('注销 MCP 会话', '删除该会话的内存状态与设备选择（客户端下次需重新 initialize）：' + s.session_masked, '注销会话', async function(){
            await apiPost('/api/sessions/delete', {session_ref: s.session_ref});
            toast('会话已注销');
          });
        }
      }));

      tbody.appendChild(el('tr', {}, [
        el('td', {className: 'mono', textContent: s.session_masked}),
        el('td', {}, [
          el('div', {className: 'mono', textContent: s.owner_id || '-'}),
          el('div', {className: 'cell-sub mono', textContent: s.client_id || '-'})
        ]),
        el('td', {}, [targetNode]),
        el('td', {className: 'mono', textContent: s.protocol_version || '-'}),
        el('td', {className: 'sub', textContent: fmtTs(Math.floor(s.created_at || 0))}),
        el('td', {}, [el('div', {className: 'row-actions'}, acts)])
      ]));
    });
  }

  function renderOwnersAndClients(){
    const otb = document.getElementById('owners-tbody');
    clear(otb);
    if (!state.owners.length) {
      otb.appendChild(el('tr', {}, [el('td', {colSpan: 5, className: 'empty', textContent: '暂无 Owner'})]));
    } else {
      state.owners.forEach(function(o){
        const acts = [];
        if (!o.revoked_at) {
          acts.push(el('button', {
            type: 'button', className: 'btn btn-sm', textContent: '轮换口令',
            onClick: function(){
              openModal(
                '轮换审批口令',
                '为 Owner "' + o.owner_id + '" 生成新的 OAuth 审批口令，旧口令立即失效。',
                [],
                '生成新口令',
                true,
                async function(){
                  const res = await apiPost('/api/owners/rotate-password', {owner_id: o.owner_id});
                  if (!res) return;
                  await loadOverview();
                  showSecretModal('新审批口令已生成', 'Owner ID：' + res.owner_id, [{label: '新 OAuth 审批口令', value: res.password}]);
                }
              );
            }
          }));
          acts.push(el('button', {
            type: 'button', className: 'btn btn-sm btn-danger', textContent: '吊销',
            onClick: function(){
              confirmAction('吊销 Owner', '将阻断 "' + o.owner_id + '" 的所有设备、客户端、OAuth 审批并立即踢出在线连接。', '确认吊销', async function(){
                await apiPost('/api/owners/revoke', {owner_id: o.owner_id});
                toast('已吊销 Owner ' + o.owner_id);
              });
            }
          }));
        }
        otb.appendChild(el('tr', {}, [
          el('td', {}, [
            el('div', {className: 'cell-title', textContent: o.name}),
            el('div', {className: 'cell-sub mono', textContent: o.owner_id})
          ]),
          el('td', {}, [
            o.revoked_at
              ? el('span', {className: 'pill pill-err', textContent: '已吊销'})
              : el('span', {className: 'pill pill-ok', textContent: '正常'})
          ]),
          el('td', {textContent: '设备 ' + o.online_devices + '/' + o.active_devices + ' · 客户端 ' + o.active_clients}),
          el('td', {className: 'sub', textContent: fmtTs(o.created_at)}),
          el('td', {}, [el('div', {className: 'row-actions'}, acts)])
        ]));
      });
    }

    const ctb = document.getElementById('clients-tbody');
    clear(ctb);
    if (!state.clients.length) {
      ctb.appendChild(el('tr', {}, [el('td', {colSpan: 5, className: 'empty', textContent: '暂无静态 Client Token（OAuth 连接器不在此表）'})]));
    } else {
      state.clients.forEach(function(c){
        const acts = [];
        if (!c.revoked_at) {
          acts.push(el('button', {
            type: 'button', className: 'btn btn-sm btn-danger', textContent: '吊销',
            onClick: function(){
              confirmAction('吊销客户端', '立即吊销该 Client Token 并清除其活跃 MCP 会话：' + c.name + ' (' + c.client_id + ')', '确认吊销', async function(){
                await apiPost('/api/clients/revoke', {client_id: c.client_id});
                toast('已吊销客户端 ' + c.name);
              });
            }
          }));
        }
        ctb.appendChild(el('tr', {}, [
          el('td', {}, [
            el('div', {className: 'cell-title', textContent: c.name}),
            el('div', {className: 'cell-sub mono', textContent: c.client_id})
          ]),
          el('td', {className: 'mono', textContent: c.owner_id}),
          el('td', {}, [
            c.revoked_at
              ? el('span', {className: 'pill pill-err', textContent: '已吊销'})
              : el('span', {className: 'pill pill-ok', textContent: '有效'})
          ]),
          el('td', {className: 'mono', textContent: c.token_prefix}),
          el('td', {}, [el('div', {className: 'row-actions'}, acts)])
        ]));
      });
    }
  }

  function renderAudit(rows){
    const tbody = document.getElementById('audit-tbody');
    clear(tbody);
    const q = auditQuery.trim().toLowerCase();
    const filtered = (rows || []).filter(function(r){
      if (auditLevel && r.level !== auditLevel) return false;
      if (!q) return true;
      const hay = [r.category, r.actor_id, r.method, r.tool_name, r.status, r.detail_summary].join(' ').toLowerCase();
      return hay.indexOf(q) >= 0;
    });
    if (!filtered.length) {
      tbody.appendChild(el('tr', {}, [el('td', {colSpan: 6, className: 'empty', textContent: '暂无匹配审计记录'})]));
      return;
    }
    filtered.forEach(function(r){
      const lvlClass = r.level === 'WARN' ? 'pill pill-warn' : (r.level === 'ERROR' ? 'pill pill-err' : 'pill');
      tbody.appendChild(el('tr', {}, [
        el('td', {className: 'sub mono', textContent: fmtTs(r.ts)}),
        el('td', {}, [el('span', {className: lvlClass, textContent: r.level || 'INFO'})]),
        el('td', {className: 'mono', textContent: r.category || '-'}),
        el('td', {className: 'mono', textContent: [r.method, r.tool_name].filter(Boolean).join(' ') || '-'}),
        el('td', {className: 'sub', textContent: (r.status || '-') + (r.duration_ms ? (' · ' + r.duration_ms + 'ms') : '')}),
        el('td', {className: 'detail-clip sub', textContent: r.detail_summary || '-'})
      ]));
    });
  }

  function renderEndpoints(){
    const box = document.getElementById('endpoint-strip');
    clear(box);
    box.appendChild(el('div', {}, [el('strong', {textContent: 'MCP：'}), el('span', {className: 'mono', textContent: state.service.public_mcp_url})]));
    box.appendChild(el('div', {}, [el('strong', {textContent: 'Bridge WS：'}), el('span', {className: 'mono', textContent: state.service.public_ws_url})]));
  }

  function switchTab(name){
    activeTab = name;
    document.querySelectorAll('.tab').forEach(function(t){
      t.classList.toggle('active', t.dataset.tab === name);
    });
    ['devices', 'sessions', 'accounts', 'audit'].forEach(function(k){
      document.getElementById('tab-' + k).classList.toggle('hidden', k !== name);
    });
  }

  async function loadOverview(){
    try {
      const data = await apiGet('/api/overview?limit=120');
      if (!data) return;
      state = data;
      showErrorBanner('');
      renderKpis();
      renderOwnerSelect();
      renderDevices();
      renderSessions();
      renderOwnersAndClients();
      renderAudit(data.audit);
      renderEndpoints();
    } catch (e) {
      showErrorBanner('刷新失败：' + e.message);
    }
  }

  function bindEvents(){
    document.querySelectorAll('.tab').forEach(function(t){
      t.addEventListener('click', function(){ switchTab(t.dataset.tab); });
    });
    document.getElementById('btn-refresh').addEventListener('click', loadOverview);
    document.getElementById('btn-new-pair').addEventListener('click', openCreatePairModal);
    document.getElementById('btn-new-owner').addEventListener('click', openCreateOwnerModal);
    document.getElementById('btn-new-client').addEventListener('click', openCreateClientModal);
    document.getElementById('owner-filter').addEventListener('change', function(e){
      ownerFilter = e.target.value;
      if (state) renderDevices();
    });
    document.getElementById('audit-query').addEventListener('input', function(e){
      auditQuery = e.target.value;
      if (state) renderAudit(state.audit);
    });
    document.getElementById('audit-level').addEventListener('change', function(e){
      auditLevel = e.target.value;
      if (state) renderAudit(state.audit);
    });
    document.getElementById('auto-refresh').addEventListener('change', function(e){
      if (e.target.checked) {
        autoTimer = setInterval(loadOverview, 10000);
      } else if (autoTimer) {
        clearInterval(autoTimer);
        autoTimer = null;
      }
    });
    document.getElementById('modal-cancel').addEventListener('click', closeModal);
    document.getElementById('modal-backdrop').addEventListener('click', function(e){
      if (e.target.id === 'modal-backdrop') closeModal();
    });
    document.getElementById('modal-confirm').addEventListener('click', async function(){
      if (!modalOnConfirm) return;
      const btn = document.getElementById('modal-confirm');
      btn.disabled = true;
      try {
        await modalOnConfirm();
      } catch (e) {
        showErrorBanner(e.message);
        closeModal();
      } finally {
        btn.disabled = false;
      }
    });
  }

  bindEvents();
  autoTimer = setInterval(loadOverview, 10000);
  loadOverview();
})();
"""


class AdminService:
    """Self-contained admin console backed by an independent password file."""

    def __init__(
        self,
        cfg: GatewayConfig,
        store: GatewayStore,
        router: BridgeRouter,
        mcp_sessions: Dict[str, Dict[str, Any]],
        secret_key: bytes,
        password_file: str,
        totp_secret_file: str = "",
    ) -> None:
        self.cfg = cfg
        self.store = store
        self.router = router
        self._mcp_sessions = mcp_sessions
        self.secret_key = secret_key
        self.password_file = password_file
        self.totp_secret_file = totp_secret_file
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._last_totp_step: int = -1
        self._ip_login_limiter = RateLimiter(rpm=10, burst=5)
        self._global_login_limiter = RateLimiter(rpm=30, burst=15)

    @property
    def admin_base(self) -> str:
        prefix = self.cfg.path_prefix or ""
        return f"{prefix}/admin"

    def _load_admin_password(self) -> str:
        if not self.password_file:
            return ""
        path = Path(self.password_file)
        if not path.is_file():
            return ""
        try:
            return path.read_text(encoding="utf-8").strip()
        except OSError:
            return ""

    def is_enabled(self) -> bool:
        return bool(self._load_admin_password())

    def _current_password_hash(self) -> str:
        pw = self._load_admin_password()
        if not pw:
            return ""
        return hash_secret(self.secret_key, pw)

    def _load_totp_secret(self) -> str:
        if not self.totp_secret_file:
            return ""
        path = Path(self.totp_secret_file)
        if not path.is_file():
            return ""
        try:
            return path.read_text(encoding="utf-8").strip()
        except OSError:
            return ""

    def _current_totp_hash(self) -> str:
        raw = self._load_totp_secret()
        if not raw:
            return ""
        return hash_secret(self.secret_key, _normalize_totp_secret(raw) or raw)

    def _auth_binding_hash(self, current_pw_hash: str, current_totp_hash: str) -> str:
        if not current_pw_hash:
            return ""
        return hash_secret(self.secret_key, f"{current_pw_hash}|{current_totp_hash}")

    def _is_https(self, headers: Dict[str, str]) -> bool:
        if self.cfg.public_base_url.lower().startswith("https://"):
            return True
        proto = headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        return proto == "https"

    def _cookie_header(self, value: str, headers: Dict[str, str], max_age: int) -> str:
        parts = [
            f"{SESSION_COOKIE_NAME}={value}",
            f"Path={self.admin_base}",
            f"Max-Age={max_age}",
            "HttpOnly",
            "SameSite=Lax",
        ]
        if self._is_https(headers):
            parts.append("Secure")
        return "; ".join(parts)

    def _extract_session_cookie(self, headers: Dict[str, str]) -> str:
        raw = headers.get("cookie", "")
        if not raw:
            return ""
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            return ""
        morsel = cookie.get(SESSION_COOKIE_NAME)
        return morsel.value.strip() if morsel is not None else ""

    def _purge_expired_locked(self, now: float) -> None:
        expired = [k for k, v in self._sessions.items() if v["expires_at"] <= now]
        for k in expired:
            self._sessions.pop(k, None)

    def _get_session(self, headers: Dict[str, str], binding_hash: str) -> Optional[tuple[str, Dict[str, Any]]]:
        if not binding_hash:
            return None
        sid = self._extract_session_cookie(headers)
        if not sid:
            return None
        sid_hash = hash_secret(self.secret_key, sid)
        now = time.time()
        self._purge_expired_locked(now)
        sess = self._sessions.get(sid_hash)
        if sess is None:
            return None
        if not hmac.compare_digest(sess["binding_hash"], binding_hash):
            self._sessions.pop(sid_hash, None)
            return None
        sess["last_seen_at"] = now
        return sid_hash, sess

    def _create_session(self, binding_hash: str, client_ip: str) -> tuple[str, Dict[str, Any]]:
        now = time.time()
        self._purge_expired_locked(now)
        if len(self._sessions) >= MAX_ADMIN_SESSIONS:
            oldest_key = min(self._sessions.items(), key=lambda item: item[1]["created_at"])[0]
            self._sessions.pop(oldest_key, None)
        sid = secrets.token_urlsafe(32)
        sid_hash = hash_secret(self.secret_key, sid)
        sess = {
            "csrf_token": secrets.token_urlsafe(32),
            "binding_hash": binding_hash,
            "created_at": now,
            "last_seen_at": now,
            "expires_at": now + SESSION_TTL_SEC,
            "ip": client_ip,
        }
        self._sessions[sid_hash] = sess
        return sid, sess

    def _normalize_origin_host(self, raw_netloc: str, scheme: str = "") -> str:
        clean = (raw_netloc or "").strip().lower()
        if scheme == "https" and clean.endswith(":443"):
            clean = clean[:-4]
        elif scheme == "http" and clean.endswith(":80"):
            clean = clean[:-3]
        return clean

    def _origin_allowed(self, headers: Dict[str, str], norm_path: str = "", client_ip: str = "") -> bool:
        origin = headers.get("origin", "").strip()
        sfs = headers.get("sec-fetch-site", "").strip().lower()
        if not origin:
            return True
        if origin.lower() == "null":
            if sfs == "same-origin":
                return True
            self._audit_origin_rejected(origin, headers, norm_path, client_ip)
            return False
        parsed = urlsplit(origin)
        origin_host = self._normalize_origin_host(parsed.netloc, parsed.scheme.lower())
        if not origin_host:
            self._audit_origin_rejected(origin, headers, norm_path, client_ip)
            return False
        pub = urlsplit(self.cfg.public_base_url)
        allowed = set()
        for candidate, scheme in (
            (headers.get("host", ""), "https" if self._is_https(headers) else "http"),
            (headers.get("x-forwarded-host", "").split(",")[0], "https" if self._is_https(headers) else "http"),
            (pub.netloc, pub.scheme.lower()),
        ):
            norm = self._normalize_origin_host(candidate, scheme)
            if norm:
                allowed.add(norm)
            # Also tolerate reverse proxies stripping default ports differently
            bare = self._normalize_origin_host(candidate, "https")
            bare = self._normalize_origin_host(bare, "http")
            if bare:
                allowed.add(bare)
        if origin_host in allowed:
            return True
        self._audit_origin_rejected(origin, headers, norm_path, client_ip)
        return False

    def _audit_origin_rejected(self, origin: str, headers: Dict[str, str], norm_path: str, client_ip: str) -> None:
        host = headers.get("host", "")
        xfh = headers.get("x-forwarded-host", "")
        sfs = headers.get("sec-fetch-site", "")
        self.store.record_audit(
            level="WARN",
            category="admin",
            actor_type="admin",
            method=f"POST {norm_path or '/admin'}",
            status="origin_rejected",
            detail_summary=(
                f"ip={client_ip} origin={origin[:80]} host={host[:64]} xfh={xfh[:64]} sfs={sfs[:24]}"
            ),
        )

    def _verify_csrf(self, sess: Dict[str, Any], headers: Dict[str, str], form: Optional[Dict[str, str]] = None) -> bool:
        expected = sess.get("csrf_token", "")
        if not expected:
            return False
        provided = headers.get("x-csrf-token", "").strip()
        if not provided and form is not None:
            provided = (form.get("csrf_token") or "").strip()
        if not provided:
            return False
        return hmac.compare_digest(provided, expected)

    def _render_login_html(self, error_message: str = "", totp_enabled: bool = False) -> tuple[str, str]:
        nonce = secrets.token_urlsafe(16)
        err_html = f'<div class="err-box">{html_escape(error_message)}</div>' if error_message else ""
        base = html_escape(self.admin_base)
        totp_html = ""
        sub_copy = "输入独立管理员口令以管理桌面端设备、MCP 会话与审计日志。"
        foot_copy = "此口令与普通 Owner 的 OAuth 审批口令相互独立；未配置口令文件时控制台保持关闭状态。"
        if totp_enabled:
            sub_copy = "输入独立管理员口令及微软验证器 6 位动态码以登录控制台。"
            foot_copy = "已启用双因素认证（口令 + RFC 6238 TOTP 动态码，兼容 Microsoft Authenticator）。"
            totp_html = (
                '<label class="login-label" for="totp">动态验证码（Microsoft Authenticator）</label>'
                '<input class="input mono" id="totp" name="totp" type="text" '
                'inputmode="numeric" pattern="[0-9 ]*" maxlength="7" '
                'autocomplete="one-time-code" placeholder="6 位数字" required>'
            )
        html = (
            '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>登录 · McpAgent 网关控制台</title>'
            f'<style nonce="{nonce}">{_SHARED_CSS}</style></head>'
            '<body><div class="login-wrap"><div class="card login-card">'
            '<div class="login-head"><span class="brand-dot"></span><h1>McpAgent 网关控制台</h1></div>'
            f'<p class="sub">{sub_copy}</p>'
            f'{err_html}'
            f'<form method="post" action="{base}/login" autocomplete="off">'
            '<label class="login-label" for="pw">管理员口令</label>'
            '<input class="input" id="pw" name="password" type="password" autofocus required>'
            f'{totp_html}'
            '<div class="login-actions"><button class="btn btn-primary" type="submit">登录控制台</button></div>'
            '</form>'
            f'<div class="login-foot">{foot_copy}</div>'
            '</div></div></body></html>'
        )
        return html, nonce

    def _render_console_html(self, csrf_token: str, totp_enabled: bool = False) -> tuple[str, str]:
        nonce = secrets.token_urlsafe(16)
        base = html_escape(self.admin_base)
        csrf = html_escape(csrf_token)
        tfa_pill = '<span class="pill pill-ok">2FA 已启用</span>' if totp_enabled else ""
        html = (
            '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<meta name="csrf-token" content="{csrf}">'
            f'<meta name="admin-base" content="{base}">'
            '<title>McpAgent 网关控制台</title>'
            f'<style nonce="{nonce}">{_SHARED_CSS}</style></head>'
            '<body>'
            '<header class="topbar"><div class="topbar-inner">'
            '<div class="brand"><span class="brand-dot"></span><span>McpAgent 网关控制台</span>'
            f'<span class="pill" id="version-pill">v1.0.0</span>{tfa_pill}</div>'
            '<div class="top-actions">'
            '<label class="check-label"><input type="checkbox" id="auto-refresh" checked> 10秒自动刷新</label>'
            '<button type="button" class="btn btn-sm" id="btn-refresh">立即刷新</button>'
            '<button type="button" class="btn btn-primary btn-sm" id="btn-new-pair">生成配对码</button>'
            f'<form method="post" action="{base}/logout">'
            f'<input type="hidden" name="csrf_token" value="{csrf}">'
            '<button type="submit" class="btn btn-ghost btn-sm">退出登录</button></form>'
            '</div></div></header>'
            '<main class="page">'
            '<div id="error-banner" class="err-box banner-err hidden"></div>'
            '<section class="kpi-grid" id="kpi-grid"></section>'
            '<div class="tabs-bar"><div class="tabs">'
            '<button type="button" class="tab active" data-tab="devices">桌面端设备</button>'
            '<button type="button" class="tab" data-tab="sessions">MCP 会话</button>'
            '<button type="button" class="tab" data-tab="accounts">账号与客户端</button>'
            '<button type="button" class="tab" data-tab="audit">审计日志</button>'
            '</div></div>'
            '<section class="card panel" id="tab-devices">'
            '<div class="panel-head"><h2 class="panel-title">已配对桌面端</h2>'
            '<div class="panel-tools"><select class="select select-inline" id="owner-filter"></select></div></div>'
            '<div class="table-wrap"><table><thead><tr>'
            '<th>设备</th><th>Owner</th><th>状态</th><th>版本 / 任务</th><th>最后活跃</th><th>操作</th>'
            '</tr></thead><tbody id="devices-tbody"></tbody></table></div>'
            '<div class="endpoint-strip" id="endpoint-strip"></div>'
            '</section>'
            '<section class="card panel hidden" id="tab-sessions">'
            '<div class="panel-head"><h2 class="panel-title">活跃 MCP 会话与路由绑定</h2>'
            '<span class="sub">便于确认 Gemini Web 是否持续携带 Mcp-Session-Id 及当前锁定设备</span></div>'
            '<div class="table-wrap"><table><thead><tr>'
            '<th>会话</th><th>Owner / Client</th><th>当前目标</th><th>协议</th><th>创建时间</th><th>操作</th>'
            '</tr></thead><tbody id="sessions-tbody"></tbody></table></div>'
            '</section>'
            '<div id="tab-accounts" class="hidden">'
            '<section class="card panel">'
            '<div class="panel-head"><h2 class="panel-title">Owner 账号</h2>'
            '<button type="button" class="btn btn-sm btn-primary" id="btn-new-owner">创建 Owner</button></div>'
            '<div class="table-wrap"><table><thead><tr>'
            '<th>Owner</th><th>状态</th><th>资源</th><th>创建时间</th><th>操作</th>'
            '</tr></thead><tbody id="owners-tbody"></tbody></table></div></section>'
            '<section class="card panel">'
            '<div class="panel-head"><h2 class="panel-title">静态 MCP Client Token</h2>'
            '<button type="button" class="btn btn-sm" id="btn-new-client">创建 Client</button></div>'
            '<div class="table-wrap"><table><thead><tr>'
            '<th>客户端</th><th>Owner</th><th>状态</th><th>前缀</th><th>操作</th>'
            '</tr></thead><tbody id="clients-tbody"></tbody></table></div></section>'
            '</div>'
            '<section class="card panel hidden" id="tab-audit">'
            '<div class="panel-head"><h2 class="panel-title">最近审计摘要（脱敏）</h2>'
            '<div class="panel-tools">'
            '<input type="text" class="input" id="audit-query" placeholder="筛选工具/Owner/摘要…">'
            '<select class="select select-inline" id="audit-level">'
            '<option value="">全部级别</option><option value="INFO">INFO</option>'
            '<option value="WARN">WARN</option><option value="ERROR">ERROR</option>'
            '</select></div></div>'
            '<div class="table-wrap"><table><thead><tr>'
            '<th>时间</th><th>级别</th><th>分类</th><th>方法 / 工具</th><th>状态</th><th>摘要</th>'
            '</tr></thead><tbody id="audit-tbody"></tbody></table></div>'
            '</section>'
            '</main>'
            '<div id="modal-backdrop" class="modal-backdrop hidden">'
            '<div class="card modal">'
            '<h2 id="modal-title"></h2><p id="modal-desc"></p><div id="modal-body"></div>'
            '<div class="modal-foot">'
            '<button type="button" class="btn" id="modal-cancel">取消</button>'
            '<button type="button" class="btn btn-primary" id="modal-confirm">确认</button>'
            '</div></div></div>'
            '<div id="toast" class="toast hidden"></div>'
            f'<script nonce="{nonce}">{_APP_JS}</script>'
            '</body></html>'
        )
        return html, nonce

    def _build_overview(self, audit_limit: int = 100) -> Dict[str, Any]:
        owners_raw = self.store.list_owners()
        devices_raw = self.store.list_devices()
        clients_raw = self.store.list_clients()

        live_sessions = dict(self.router._sessions)
        device_name_map: Dict[str, str] = {}
        devices: List[Dict[str, Any]] = []
        online_by_owner: Dict[str, int] = {}
        active_dev_by_owner: Dict[str, int] = {}
        online_total = 0
        active_dev_total = 0

        for d in devices_raw:
            dev_id = str(d.get("device_id", ""))
            oid = str(d.get("owner_id", ""))
            device_name_map[dev_id] = str(d.get("name", ""))
            live = live_sessions.get(dev_id)
            online = (
                live is not None
                and live.owner_id == oid
                and not live.ws.closed
                and d.get("revoked_at") is None
            )
            if d.get("revoked_at") is None:
                active_dev_total += 1
                active_dev_by_owner[oid] = active_dev_by_owner.get(oid, 0) + 1
            if online:
                online_total += 1
                online_by_owner[oid] = online_by_owner.get(oid, 0) + 1
            devices.append(
                {
                    "device_id": dev_id,
                    "owner_id": oid,
                    "name": str(d.get("name", "")),
                    "token_prefix": str(d.get("token_prefix", "")),
                    "created_at": d.get("created_at"),
                    "expires_at": d.get("expires_at"),
                    "revoked_at": d.get("revoked_at"),
                    "last_seen_at": d.get("last_seen_at"),
                    "agent_version": (live.agent_version if online and live.agent_version else d.get("agent_version")) or "",
                    "protocol_version": (live.protocol_version if online and live.protocol_version else d.get("protocol_version")) or "",
                    "online": online,
                    "paused": bool(live.paused) if online and live is not None else False,
                    "active_jobs": int(live.active_jobs) if online and live is not None else 0,
                    "queued_jobs": int(live.queued_jobs) if online and live is not None else 0,
                    "connected_at": live.connected_at if online and live is not None else None,
                    "last_heartbeat_at": live.last_heartbeat_at if online and live is not None else None,
                }
            )

        active_cli_by_owner: Dict[str, int] = {}
        for c in clients_raw:
            if c.get("revoked_at") is None:
                oid = str(c.get("owner_id", ""))
                active_cli_by_owner[oid] = active_cli_by_owner.get(oid, 0) + 1

        owners: List[Dict[str, Any]] = []
        active_owners = 0
        for o in owners_raw:
            oid = str(o.get("owner_id", ""))
            if o.get("revoked_at") is None:
                active_owners += 1
            owners.append(
                {
                    "owner_id": oid,
                    "name": str(o.get("name", "")),
                    "created_at": o.get("created_at"),
                    "revoked_at": o.get("revoked_at"),
                    "has_password": bool(o.get("has_password")),
                    "active_devices": active_dev_by_owner.get(oid, 0),
                    "online_devices": online_by_owner.get(oid, 0),
                    "active_clients": active_cli_by_owner.get(oid, 0),
                }
            )

        mcp_sessions_out: List[Dict[str, Any]] = []
        for sid, info in sorted(self._mcp_sessions.items(), key=lambda kv: kv[1].get("created_at", 0), reverse=True):
            oid = str(info.get("owner_id", ""))
            sel_id = info.get("selected_device_id")
            sel_id_str = str(sel_id) if isinstance(sel_id, str) and sel_id else None
            sel_online = self.router.is_device_online(sel_id_str, oid) if sel_id_str else False
            mcp_sessions_out.append(
                {
                    "session_ref": _session_ref(sid),
                    "session_masked": _mask_session_id(sid),
                    "owner_id": oid,
                    "client_id": str(info.get("client_id", "")),
                    "protocol_version": str(info.get("protocol_version", "")),
                    "created_at": info.get("created_at"),
                    "routing_mode": "explicit" if sel_id_str else "auto",
                    "selected_device_id": sel_id_str,
                    "selected_device_name": device_name_map.get(sel_id_str, "") if sel_id_str else "",
                    "selected_device_online": sel_online,
                }
            )

        audit_rows = list(reversed(self.store.tail_audit(limit=max(1, min(200, audit_limit)))))
        return {
            "service": {
                "name": APP_NAME,
                "version": __version__,
                "uptime_sec": self.router.uptime_sec,
                "protocol_versions": SUPPORTED_PROTOCOL_VERSIONS,
                "public_mcp_url": self.cfg.public_mcp_url,
                "public_ws_url": self.cfg.public_ws_url,
                "totp_enabled": bool(self._load_totp_secret()),
            },
            "stats": {
                "online_devices": online_total,
                "total_active_devices": active_dev_total,
                "total_owners": active_owners,
                "active_mcp_sessions": len(self._mcp_sessions),
                "inflight_requests": self.router.inflight_count,
                "total_requests": self.router.total_requests,
                "total_succeeded": self.router.total_succeeded,
                "total_failed": self.router.total_failed,
                "bytes_in": self.router.bytes_in,
                "bytes_out": self.router.bytes_out,
            },
            "owners": owners,
            "devices": devices,
            "clients": clients_raw,
            "mcp_sessions": mcp_sessions_out,
            "audit": audit_rows,
        }

    def _find_mcp_session_key_by_ref(self, ref: str) -> Optional[str]:
        if not ref:
            return None
        for sid in list(self._mcp_sessions.keys()):
            if hmac.compare_digest(_session_ref(sid), ref):
                return sid
        return None

    def _drop_mcp_sessions_for(self, *, owner_id: str = "", client_id: str = "") -> int:
        to_drop = [
            sid
            for sid, sess in self._mcp_sessions.items()
            if (owner_id and sess.get("owner_id") == owner_id)
            or (client_id and sess.get("client_id") == client_id)
        ]
        for sid in to_drop:
            self._mcp_sessions.pop(sid, None)
        return len(to_drop)

    def _parse_json_body(self, body: bytes) -> Optional[Dict[str, Any]]:
        if len(body) > MAX_API_BODY_BYTES:
            return None
        if not body.strip():
            return {}
        try:
            data = json.loads(body.decode("utf-8"))
        except Exception:
            return None
        return data if isinstance(data, dict) else None

    async def handle(
        self,
        raw_target: str,
        subpath: str,
        method: str,
        headers: Dict[str, str],
        body: bytes,
        client_ip: str,
    ) -> AdminResponse:
        # Fail-closed when admin password file is missing or empty.
        current_pw_hash = self._current_password_hash()
        if not current_pw_hash:
            return _json_response(404, {"error": "Not found"})
        raw_totp_secret = self._load_totp_secret()
        totp_enabled = bool(raw_totp_secret)
        binding_hash = self._auth_binding_hash(
            current_pw_hash,
            hash_secret(self.secret_key, _normalize_totp_secret(raw_totp_secret) or raw_totp_secret) if totp_enabled else "",
        )

        if method == "OPTIONS":
            return AdminResponse(
                status=204,
                body=b"",
                content_type="text/plain; charset=utf-8",
                headers={"Allow": "GET, HEAD, POST, OPTIONS"},
            )

        norm_path = subpath.rstrip("/") or "/"
        qs = parse_qs(urlsplit(raw_target).query, keep_blank_values=False)

        if norm_path == "/admin" and method in ("GET", "HEAD"):
            session_pair = self._get_session(headers, binding_hash)
            if session_pair is None:
                html, nonce = self._render_login_html(totp_enabled=totp_enabled)
                return _html_response(200, html, nonce)
            _, sess = session_pair
            html, nonce = self._render_console_html(sess["csrf_token"], totp_enabled=totp_enabled)
            return _html_response(200, html, nonce)

        if norm_path == "/admin/login" and method == "POST":
            if not self._origin_allowed(headers, norm_path, client_ip):
                return _json_response(403, {"error": "Origin not allowed"})
            if not self._ip_login_limiter.allow(client_ip) or not self._global_login_limiter.allow("global"):
                self.store.record_audit(
                    level="WARN",
                    category="admin",
                    actor_type="admin",
                    method="POST /admin/login",
                    status="rate_limited",
                    detail_summary=f"Admin login rate limited from {client_ip}",
                )
                html, nonce = self._render_login_html("尝试过于频繁，请稍后再试。", totp_enabled=totp_enabled)
                return _html_response(429, html, nonce)
            if len(body) > MAX_LOGIN_BODY_BYTES:
                html, nonce = self._render_login_html("请求过大。", totp_enabled=totp_enabled)
                return _html_response(413, html, nonce)
            ctype = (headers.get("content-type") or "").split(";", 1)[0].strip().lower()
            if ctype != "application/x-www-form-urlencoded":
                html, nonce = self._render_login_html("请求格式不正确。", totp_enabled=totp_enabled)
                return _html_response(415, html, nonce)
            form = {k: (v[0] if v else "") for k, v in parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True).items()}
            pw = (form.get("password") or "").strip()
            totp_input = (form.get("totp") or "").strip()
            generic_err = "管理员口令或动态码不正确。" if totp_enabled else "管理员口令不正确。"
            if not pw or not verify_secret(self.secret_key, pw, current_pw_hash):
                self.store.record_audit(
                    level="WARN",
                    category="admin",
                    actor_type="admin",
                    method="POST /admin/login",
                    status="unauthorized",
                    detail_summary=f"Admin login failed from {client_ip}",
                )
                html, nonce = self._render_login_html(generic_err, totp_enabled=totp_enabled)
                return _html_response(401, html, nonce)
            if totp_enabled:
                matched_step = verify_totp(raw_totp_secret, totp_input)
                if matched_step is None or matched_step <= self._last_totp_step:
                    reason = "totp_replayed" if matched_step is not None else "totp_invalid"
                    self.store.record_audit(
                        level="WARN",
                        category="admin",
                        actor_type="admin",
                        method="POST /admin/login",
                        status="unauthorized_totp",
                        detail_summary=f"Admin 2FA failed ({reason}) from {client_ip}",
                    )
                    html, nonce = self._render_login_html(generic_err, totp_enabled=True)
                    return _html_response(401, html, nonce)
                self._last_totp_step = matched_step
            sid, _ = self._create_session(binding_hash, client_ip)
            self.store.record_audit(
                level="INFO",
                category="admin",
                actor_type="admin",
                method="POST /admin/login",
                status="ok",
                detail_summary=f"Admin login succeeded from {client_ip} (2fa={'on' if totp_enabled else 'off'})",
            )
            return _redirect_response(
                self.admin_base,
                headers={"Set-Cookie": self._cookie_header(sid, headers, SESSION_TTL_SEC)},
            )

        if norm_path == "/admin/logout" and method == "POST":
            if not self._origin_allowed(headers, norm_path, client_ip):
                return _json_response(403, {"error": "Origin not allowed"})
            session_pair = self._get_session(headers, binding_hash)
            if session_pair is not None:
                sid_hash, sess = session_pair
                form = None
                ctype = (headers.get("content-type") or "").split(";", 1)[0].strip().lower()
                if ctype == "application/x-www-form-urlencoded":
                    form = {
                        k: (v[0] if v else "")
                        for k, v in parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True).items()
                    }
                if not self._verify_csrf(sess, headers, form):
                    return _json_response(403, {"error": "Invalid CSRF token"})
                self._sessions.pop(sid_hash, None)
                self.store.record_audit(
                    level="INFO",
                    category="admin",
                    actor_type="admin",
                    method="POST /admin/logout",
                    status="ok",
                    detail_summary=f"Admin logged out from {client_ip}",
                )
            clear_cookie = self._cookie_header("", headers, 0)
            if "application/json" in (headers.get("accept") or "").lower():
                return _json_response(200, {"ok": True}, headers={"Set-Cookie": clear_cookie})
            return _redirect_response(self.admin_base, headers={"Set-Cookie": clear_cookie})

        if norm_path.startswith("/admin/api/"):
            session_pair = self._get_session(headers, binding_hash)
            if session_pair is None:
                return _json_response(401, {"error": "Unauthorized"})
            _, sess = session_pair

            if method == "GET":
                if norm_path == "/admin/api/overview":
                    raw_lim = qs.get("limit", ["100"])[0]
                    try:
                        lim = max(1, min(200, int(raw_lim)))
                    except ValueError:
                        lim = 100
                    return _json_response(200, self._build_overview(audit_limit=lim))
                if norm_path == "/admin/api/audit":
                    raw_lim = qs.get("limit", ["100"])[0]
                    try:
                        lim = max(1, min(200, int(raw_lim)))
                    except ValueError:
                        lim = 100
                    rows = list(reversed(self.store.tail_audit(limit=lim)))
                    return _json_response(200, {"audit": rows})
                return _json_response(404, {"error": "Not found"})

            if method == "POST":
                if not self._origin_allowed(headers, norm_path, client_ip):
                    return _json_response(403, {"error": "Origin not allowed"})
                if not self._verify_csrf(sess, headers):
                    return _json_response(403, {"error": "Invalid CSRF token"})
                ctype = (headers.get("content-type") or "").split(";", 1)[0].strip().lower()
                if ctype and ctype != "application/json":
                    return _json_response(415, {"error": "Content-Type must be application/json"})
                data = self._parse_json_body(body)
                if data is None:
                    return _json_response(400, {"error": "Invalid or oversized JSON body"})
                return await self._handle_api_post(norm_path, data)

            return _json_response(405, {"error": "Method not allowed"}, headers={"Allow": "GET, POST"})

        return _json_response(404, {"error": "Not found"})

    async def _handle_api_post(self, norm_path: str, data: Dict[str, Any]) -> AdminResponse:
        if norm_path == "/admin/api/pairing-codes/create":
            owner_id = str(data.get("owner_id", "")).strip()
            label = str(data.get("label", "windows-pc")).strip()[:128] or "windows-pc"
            try:
                ttl_sec = max(60, min(3600, int(data.get("ttl_sec", 600))))
            except (TypeError, ValueError):
                return _json_response(400, {"error": "Invalid ttl_sec"})
            try:
                res = self.store.create_pairing_code(label=label, ttl_sec=ttl_sec, owner_id=owner_id)
            except ValueError as exc:
                return _json_response(400, {"error": str(exc)})
            res["public_pair_url"] = f"{self.cfg.public_base_url}{self.cfg.path_prefix}/pair"
            return _json_response(200, res)

        if norm_path == "/admin/api/owners/create":
            name = str(data.get("name", "")).strip()
            raw_oid = data.get("owner_id")
            owner_id = str(raw_oid).strip() if isinstance(raw_oid, str) and raw_oid.strip() else None
            try:
                res = self.store.create_owner(name=name, owner_id=owner_id)
            except ValueError as exc:
                return _json_response(400, {"error": str(exc)})
            return _json_response(200, res)

        if norm_path == "/admin/api/owners/rotate-password":
            owner_id = str(data.get("owner_id", "")).strip()
            if not owner_id:
                return _json_response(400, {"error": "owner_id is required"})
            res = self.store.rotate_owner_password(owner_id)
            if res is None:
                return _json_response(404, {"error": "Owner not found or already revoked"})
            return _json_response(200, res)

        if norm_path == "/admin/api/owners/revoke":
            owner_id = str(data.get("owner_id", "")).strip()
            if not owner_id:
                return _json_response(400, {"error": "owner_id is required"})
            ok = self.store.revoke_owner(owner_id)
            if not ok:
                return _json_response(404, {"error": "Owner not found or already revoked"})
            disconnected = await self.router.disconnect_owner_devices(
                owner_id, code=4001, reason="Owner revoked by admin"
            )
            dropped = self._drop_mcp_sessions_for(owner_id=owner_id)
            return _json_response(
                200, {"ok": True, "owner_id": owner_id, "disconnected_devices": disconnected, "dropped_sessions": dropped}
            )

        if norm_path == "/admin/api/devices/disconnect":
            device_id = str(data.get("device_id", "")).strip()
            if not device_id:
                return _json_response(400, {"error": "device_id is required"})
            ok = await self.router.disconnect_device(device_id, code=4000, reason="Disconnected by admin")
            self.store.record_audit(
                level="INFO",
                category="admin",
                actor_type="admin",
                method="POST /admin/api/devices/disconnect",
                status="ok" if ok else "not_found",
                detail_summary=f"device_id={device_id[:64]} disconnected={ok}",
            )
            return _json_response(200, {"ok": True, "device_id": device_id, "disconnected": ok})

        if norm_path == "/admin/api/devices/revoke":
            device_id = str(data.get("device_id", "")).strip()
            if not device_id:
                return _json_response(400, {"error": "device_id is required"})
            ok = self.store.revoke_device(device_id)
            if not ok:
                return _json_response(404, {"error": "Device not found or already revoked"})
            disconnected = await self.router.disconnect_device(device_id, code=4001, reason="Device revoked by admin")
            return _json_response(200, {"ok": True, "device_id": device_id, "disconnected": disconnected})

        if norm_path == "/admin/api/clients/create":
            owner_id = str(data.get("owner_id", "")).strip()
            name = str(data.get("name", "mcp-client")).strip()[:128] or "mcp-client"
            scope = str(data.get("scope", "workspace-auto")).strip()[:64] or "workspace-auto"
            try:
                days = max(1, min(365, int(data.get("days", 90))))
            except (TypeError, ValueError):
                return _json_response(400, {"error": "Invalid days"})
            try:
                res = self.store.create_client(name=name, scope=scope, ttl_days=days, owner_id=owner_id)
            except ValueError as exc:
                return _json_response(400, {"error": str(exc)})
            res["public_mcp_url"] = self.cfg.public_mcp_url
            return _json_response(200, res)

        if norm_path == "/admin/api/clients/revoke":
            client_id = str(data.get("client_id", "")).strip()
            if not client_id:
                return _json_response(400, {"error": "client_id is required"})
            ok = self.store.revoke_client(client_id)
            if not ok:
                return _json_response(404, {"error": "Client not found or already revoked"})
            dropped = self._drop_mcp_sessions_for(client_id=client_id)
            return _json_response(200, {"ok": True, "client_id": client_id, "dropped_sessions": dropped})

        if norm_path == "/admin/api/sessions/reset":
            ref = str(data.get("session_ref", "")).strip()
            sid = self._find_mcp_session_key_by_ref(ref)
            if sid is None:
                return _json_response(404, {"error": "Session not found"})
            sess = self._mcp_sessions.get(sid)
            if sess is not None:
                sess["selected_device_id"] = None
                self.store.record_audit(
                    level="INFO",
                    category="admin",
                    actor_type="admin",
                    method="POST /admin/api/sessions/reset",
                    status="ok",
                    detail_summary=f"owner={sess.get('owner_id', '')} session_ref={ref[:16]} device_id=auto",
                )
            return _json_response(200, {"ok": True, "session_ref": ref})

        if norm_path == "/admin/api/sessions/delete":
            ref = str(data.get("session_ref", "")).strip()
            sid = self._find_mcp_session_key_by_ref(ref)
            if sid is None:
                return _json_response(404, {"error": "Session not found"})
            removed = self._mcp_sessions.pop(sid, None)
            self.store.record_audit(
                level="INFO",
                category="admin",
                actor_type="admin",
                method="POST /admin/api/sessions/delete",
                status="ok",
                detail_summary=f"owner={(removed or {}).get('owner_id', '')} session_ref={ref[:16]}",
            )
            return _json_response(200, {"ok": True, "session_ref": ref})

        return _json_response(404, {"error": "Not found"})
