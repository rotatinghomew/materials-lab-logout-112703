"""演练用的本地 HTTP 入口：/ 查看状态，/api/* 执行操作。"""
from __future__ import annotations

import base64
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable
from urllib.parse import parse_qs, urlsplit

from .drill import Drill, load_drill
from .service import LogoutError, SignedMessage
from .signatures import message_bytes

MAX_BODY = 256 * 1024


def _error(status: int, code: str, message: str) -> bytes:
    return json.dumps({"error": code, "message": message}, ensure_ascii=False).encode("utf-8")


class DrillServer(ThreadingHTTPServer):
    def __init__(self, address, drill_factory: Callable[[], Drill], *, strict: bool = True):
        super().__init__(address, DrillHandler)
        self.drill_factory = drill_factory
        self.strict = strict
        self.drill = drill_factory()


class DrillHandler(BaseHTTPRequestHandler):
    server: DrillServer
    server_version = "LogoutDrill/1.0"

    @property
    def _strict(self) -> bool:
        """默认要求终端签名；显式 --allow-unsigned-drill 时才允许扮演。"""
        return self.server.strict

    # ------------------------------------------------------------------ 基础
    def log_message(self, fmt, *args):  # 安静的回放服务
        pass

    def _send(self, status: int, payload) -> None:
        body = payload if isinstance(payload, bytes) else json.dumps(
            payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            raise LogoutError(400, "invalid_request", "Content-Length 无效")
        if length <= 0 or length > MAX_BODY:
            raise LogoutError(400, "invalid_request", "请求体缺失或过大")
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            raise LogoutError(400, "invalid_request", "请求体不是 JSON")
        if not isinstance(body, dict):
            raise LogoutError(400, "invalid_request", "请求体必须是 JSON 对象")
        return body

    def _dispatch(self, method: str) -> None:
        url = urlsplit(self.path)
        query = {k: v[-1] for k, v in parse_qs(url.query).items()}
        path = url.path.rstrip("/") or "/"
        routes = {
            ("GET", "/"): self._page,
            ("GET", "/api/state"): self._state,
            ("GET", "/api/pending"): self._pending,
            ("GET", "/api/pending/summary"): self._pending_summary,
            ("GET", "/api/operations"): self._operation,
            ("GET", "/api/terminals"): self._terminal,
            ("GET", "/api/access"): self._access,
            ("GET", "/api/visibility"): self._visibility,
            ("POST", "/api/logout"): self._logout,
            ("POST", "/api/global-logout"): self._global_logout,
            ("POST", "/api/receipt"): self._receipt,
            ("POST", "/api/deliveries"): self._delivery,
            ("POST", "/api/reset"): self._reset,
        }
        handler = routes.get((method, path))
        if handler is None:
            if any(p == path for _, p in routes):
                self._send(405, _error(405, "method_not_allowed", "方法不允许"))
            else:
                self._send(404, _error(404, "not_found", "未知路径"))
            return
        try:
            handler(query)
        except LogoutError as exc:
            self._send(exc.status, exc.as_dict())
        except Exception as exc:  # 演练服务不泄露堆栈
            self._send(500, _error(500, "internal_error", str(exc)))

    def do_GET(self):
        self._dispatch("GET")

    def do_POST(self):
        self._dispatch("POST")

    # ------------------------------------------------------------------ 读取
    def _page(self, query: dict) -> None:
        body = DASHBOARD.replace("__THROUGH__", str(self.server.drill.through)).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _state(self, query: dict) -> None:
        self._send(200, self.server.drill.view())

    def _pending(self, query: dict) -> None:
        self._send(200, self.server.drill.coordinator.pending())

    def _pending_summary(self, query: dict) -> None:
        self._send(200, self.server.drill.coordinator.pending_summary())

    def _operation(self, query: dict) -> None:
        request = query.get("request")
        if not request:
            raise LogoutError(400, "invalid_request", "缺少 request 参数")
        self._send(200, self.server.drill.coordinator.operation_view(request))

    def _terminal(self, query: dict) -> None:
        terminal = query.get("terminal")
        if not terminal:
            raise LogoutError(400, "invalid_request", "缺少 terminal 参数")
        self._send(200, self.server.drill.coordinator.terminal_state(terminal))

    def _access(self, query: dict) -> None:
        provider = query.get("provider")
        session = query.get("session")
        if not provider or not session:
            raise LogoutError(400, "invalid_request", "缺少 provider 或 session 参数")
        self._send(200, self.server.drill.coordinator.access_check(provider, session))

    def _visibility(self, query: dict) -> None:
        try:
            self._send(200, self.server.drill.coordinator.visibility(
                query.get("provider", ""), query.get("subject", ""),
                query.get("app", ""), query.get("session", "")))
        except LogoutError as exc:
            self._send(exc.status, exc.as_dict())

    # ------------------------------------------------------------------ 写入
    def _logout(self, query: dict) -> None:
        body = self._body()
        provider = body.get("provider")
        session = body.get("session")
        request = body.get("request")
        if not provider or not session or not request:
            raise LogoutError(400, "invalid_request", "缺少 provider、session 或 request")
        operation = self.server.drill.coordinator.start_session_logout(
            provider, session, request, sender=self._signed(body, required=self._strict),
            at=body.get("at"))
        self._send(200, self.server.drill.coordinator.operation_view(operation.request))

    def _global_logout(self, query: dict) -> None:
        body = self._body()
        provider = body.get("provider")
        subject = body.get("subject")
        request = body.get("request")
        if not provider or not subject or not request:
            raise LogoutError(400, "invalid_request", "缺少 provider、subject 或 request")
        operation = self.server.drill.coordinator.start_global_logout(
            provider, subject, request, sender=self._signed(body), at=body.get("at"))
        self._send(200, self.server.drill.coordinator.operation_view(operation.request))

    def _receipt(self, query: dict) -> None:
        body = self._body()
        request = body.get("request")
        app = body.get("app")
        sessions = body.get("app_sessions")
        if not request or not app or not isinstance(sessions, list):
            raise LogoutError(400, "invalid_request", "缺少 request、app 或 app_sessions")
        message = self.server.drill.coordinator.accept_receipt(
            self._signed(body, message_type="receipt", app=app, request=request,
                         sessions=sessions, at=body.get("at")))
        self._send(200, message)

    def _delivery(self, query: dict) -> None:
        body = self._body()
        request = body.get("request")
        app = body.get("app")
        if not request or not app:
            raise LogoutError(400, "invalid_request", "缺少 request 或 app")
        result = self.server.drill.coordinator.deliver(request, app, at=body.get("at"))
        self._send(200, result)

    def _reset(self, query: dict) -> None:
        self.server.drill = self.server.drill_factory()
        self._send(200, {"reset": True})

    # ------------------------------------------------------------- 签名载荷
    def _signed(self, body: dict, *, message_type: str | None = None,
                app: str | None = None, request: str | None = None,
                sessions: list[str] | None = None, at=None, required: bool = True):
        """接受 {message, facts, public_key, signature, raw?} 形式。

        签名覆盖 raw（若提供）或按紧凑键序重构的载荷字节。
        """
        if "signature" not in body or "public_key" not in body:
            # 演练入口显式允许不签名地“扮演终端”发起，但身份方与回执必须签名。
            if not required and message_type is None:
                return None
            raise LogoutError(403, "missing_signature", "该消息必须由相应身份端签发")
        try:
            signature = base64.b64decode(body["signature"], validate=True)
        except (ValueError, TypeError):
            raise LogoutError(400, "invalid_request", "signature 必须是 base64")
        raw_b64 = body.get("raw")
        if raw_b64:
            try:
                raw = base64.b64decode(raw_b64, validate=True)
            except (ValueError, TypeError):
                raise LogoutError(400, "invalid_request", "raw 必须是 base64")
            try:
                payload = json.loads(raw)
            except json.JSONDecodeError:
                raise LogoutError(400, "invalid_request", "raw 不是 JSON")
        else:
            payload = dict(body)
            payload.pop("signature", None)
            payload.pop("raw", None)
            if message_type:
                payload = {
                    "message": message_type,
                    "at": at,
                    "app": app,
                    "action": message_type,
                    "facts": {"request": request, "app_sessions": list(sessions or [])},
                    "public_key": body["public_key"],
                }
            raw = message_bytes(payload)
        return SignedMessage(payload=payload, raw=raw, signature=signature,
                             key=payload.get("public_key") or body["public_key"], origin="api")


DASHBOARD = """<!doctype html>
<html lang="zh">
<meta charset="utf-8">
<title>公共测量终端 · 联邦退出演练</title>
<style>
body{font:14px/1.5 system-ui,sans-serif;margin:2rem;color:#1c2430;background:#f7f8fa}
h1{font-size:1.3rem} h2{font-size:1rem;margin-top:1.5rem}
table{border-collapse:collapse;width:100%;background:#fff;margin:.4rem 0 1rem}
th,td{border:1px solid #d6dbe3;padding:.35rem .55rem;text-align:left;vertical-align:top}
th{background:#eef1f6;font-weight:600}
.ok{color:#18753c}.pending{color:#9a3412}.muted{color:#6b7280}
button{font:inherit;padding:.15rem .55rem;cursor:pointer}
pre{background:#fff;border:1px solid #d6dbe3;padding:.75rem;overflow:auto}
#msg{min-height:1.2rem;color:#9a3412}
</style>
<h1>公共测量终端 · 联邦退出演练</h1>
<p class="muted">当前载入到演练时刻 __THROUGH__。身份按身份提供方的会话识别，不按邮箱合并。退出一经发出即停止旧会话访问；应用回执只按操作号归属，离线或未回执的应用一直显示为未确认。</p>
<p id="msg"></p>
<h2>未确认的应用</h2>
<table id="pending"><tr><th>应用</th><th>连接</th><th>退出操作</th><th>未确认会话</th><th>操作</th></tr></table>
<h2>终端</h2>
<table id="terminals"><tr><th>终端</th><th>当前会话</th><th>上一会话</th></tr></table>
<h2>应用会话</h2>
<table id="apps"><tr><th>应用</th><th>会话</th><th>项目</th><th>状态</th><th>退出操作</th></tr></table>
<h2>待核退出操作</h2>
<table id="ops"><tr><th>操作</th><th>类型</th><th>会话</th><th>未确认应用</th><th>每应用投送</th><th>操作</th></tr></table>
<script>
const msg=document.getElementById('msg');
async function get(p){const r=await fetch(p);const j=await r.json();if(!r.ok)throw j;return j}
async function body(r){try{return await r.json()}catch(e){return {message:'HTTP '+r.status}}}
function cell(row,text){const td=document.createElement('td');td.textContent=text;row.appendChild(td);return td}
function button(row,label,fn){const td=document.createElement('td');const b=document.createElement('button');b.textContent=label;b.onclick=fn;td.appendChild(b);row.appendChild(td)}
async function retry(request,app){
  msg.textContent='';
  const r=await fetch('/api/deliveries',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({request,app})});
  const j=await body(r);
  if(!r.ok){msg.textContent=j.message||'补投失败';return}
  msg.textContent=j.delivered?'已向 '+app+' 补投，等待应用回执':'补投未送达：'+app+' 仍不可达，保持未确认';
  refresh();
}
async function refresh(){
  try{
    const s=await get('/api/state');
    const pend=await get('/api/pending/summary');
    const pt=document.getElementById('pending');pt.length=1;
    for(const a of pend.apps){const tr=pt.insertRow();
      cell(tr,a.app);cell(tr,a.offline?'离线':'在线');cell(tr,a.requests.join(', '));cell(tr,a.pending_sessions.join(', '));
      button(tr,'重新核查',()=>retry(a.requests[0],a.app));}
    if(!pend.apps.length){const tr=pt.insertRow();const td=cell(tr,'全部应用已确认收尾');td.colSpan=5;}
    const tt=document.getElementById('terminals');tt.length=1;
    for(const t of Object.values(s.terminals)){const tr=tt.insertRow();
      cell(tr,t.terminal);cell(tr,t.current_session+' ('+(t.current_subject||'')+')');cell(tr,t.previous_session||'—');}
    const at=document.getElementById('apps');at.length=1;
    for(const a of s.app_sessions){const tr=at.insertRow();
      cell(tr,a.app);cell(tr,a.app_session);cell(tr,a.project);
      const st=cell(tr,a.state);st.className=a.state==='revoked'?'ok':(a.state==='revoking'?'pending':'');
      cell(tr,a.revoked_by||'—');}
    const ot=document.getElementById('ops');ot.length=1;
    for(const op of s.operations){
      const tr=ot.insertRow();
      cell(tr,op.request);cell(tr,op.kind==='global'?'机构全局':'终端会话');cell(tr,op.session||'—');
      cell(tr,op.pending_apps.length?op.pending_apps.join(', '):'（已完成）');
      cell(tr,op.apps.map(a=>a.app+':'+a.delivery).join(' · '));
      if(op.pending_apps.length)button(tr,'补投到 '+op.pending_apps[0],()=>retry(op.request,op.pending_apps[0]));
      else cell(tr,'—');
    }
  }catch(e){msg.textContent='读取失败：'+(e.message||e);}
}
refresh();setInterval(refresh,2000);
</script>
</html>
"""


def make_server(host: str, port: int, root=None, through: int = 10**9,
                *, strict: bool = True) -> DrillServer:
    return DrillServer((host, port),
                       lambda: load_drill(root, through=through, strict=strict),
                       strict=strict)
