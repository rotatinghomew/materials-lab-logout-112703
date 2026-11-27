"""本地联邦退出协调服务的状态机。

身份以 ``(provider, idp_session)`` 为会话键、以 ``(app, app_session)`` 为应用
会话键；邮箱从不参与归并。退出操作按操作号（request）归档，回执只按操作号
归属，因此终端换人之后到达的回执仍落在原退出操作上。

协调服务自身把“已向应用发出退出”作为立即停止访问的依据，但在收到该应用签名
的回执之前，会话始终留在未确认列表里；连接恢复不会让旧会话先恢复访问。
"""
from __future__ import annotations

import base64
import json
from collections import OrderedDict
from dataclasses import dataclass
from typing import Iterable

from .model import AppSession, Delivery, Login, Operation, Session
from .signatures import SignatureError, TrustStore, digest_bytes

APP_KIND = "app"
IDP_KIND = "idp"
TERMINAL_KIND = "terminal"


class LogoutError(Exception):
    """可映射为 HTTP 错误的拒绝。"""

    def __init__(self, status: int, code: str, message: str, details: dict | None = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.details = details or {}

    def as_dict(self) -> dict:
        return {"error": self.code, "message": self.message, "details": self.details}


@dataclass(frozen=True)
class SignedMessage:
    """一条来自某个身份端的原始消息与签名。"""

    payload: dict
    raw: bytes
    signature: bytes
    key: str
    origin: str = "input"

    def digest(self) -> str:
        return digest_bytes(self.raw)

    def signature_b64(self) -> str:
        return base64.b64encode(self.signature).decode("ascii")

    def meta(self) -> dict:
        return {
            "origin": self.origin,
            "public_key": self.key,
            "digest": self.digest(),
            "signature": self.signature_b64(),
        }


def _require_str(value, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise LogoutError(400, "invalid_request", f"字段 {field_name} 必须是非空字符串")
    return value


def _require_str_list(value, field_name: str) -> list[str]:
    if not isinstance(value, list):
        raise LogoutError(400, "invalid_request", f"字段 {field_name} 必须是数组")
    result = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise LogoutError(400, "invalid_request", f"字段 {field_name} 只能包含非空字符串")
        if item in result:
            raise LogoutError(400, "invalid_request", f"字段 {field_name} 含重复项 {item}")
        result.append(item)
    return result


def _session_key(provider: str, idp_session: str) -> tuple[str, str]:
    return (provider, idp_session)


class Coordinator:
    """保存演练事实并提供查询、退出、送达与回执处理。"""

    def __init__(self, applications: Iterable[dict], providers: Iterable[dict],
                 trust: TrustStore, *, allow_unsigned_input: bool = False):
        self.applications: OrderedDict[str, dict] = OrderedDict()
        self.providers: OrderedDict[str, dict] = OrderedDict()
        self.require_signed: bool = not allow_unsigned_input
        for row in applications:
            app_id = _require_str(row.get("id"), "applications.id")
            _require_str(row.get("issuer"), "applications.issuer")
            self.applications[app_id] = dict(row)
        for row in providers:
            provider_id = _require_str(row.get("id"), "providers.id")
            _require_str(row.get("entity"), "providers.entity")
            self.providers[provider_id] = dict(row)
        self.trust = trust
        self.allow_unsigned_input = allow_unsigned_input

        self.sessions: dict[tuple[str, str], Session] = {}
        self.app_sessions: dict[tuple[str, str], AppSession] = {}
        self.terminals: dict[str, dict] = {}
        self.operations: dict[str, Operation] = OrderedDict()
        self.messages: list[dict] = []
        self.counters = {"logout": 0, "receipt": 0, "delivery": 0}

    # ------------------------------------------------------------------ 输入
    def load_login_samples(self, rows: Iterable[dict], origin: str = "input") -> None:
        for row in rows:
            login = Login.from_mapping(row)
            self._register_session(login, created_at=None, source=origin)
            self._register_app_session(login, source=origin)
            state = self.terminals.get(login.terminal)
            if state is None:
                self.terminals[login.terminal] = {
                    "current": login.idp_session, "subject": login.subject,
                    "previous": None, "login_at": None,
                }
            elif state["current"] != login.idp_session:
                state["previous"] = state["current"]
                state["current"] = login.idp_session
                state["subject"] = login.subject
                state["login_at"] = None

    def _register_session(self, login: Login, created_at: int | None, source: str) -> Session:
        key = _session_key(login.provider, login.idp_session)
        existing = self.sessions.get(key)
        if existing is not None:
            if (existing.subject, existing.terminal) != (login.subject, login.terminal):
                raise LogoutError(
                    409, "session_conflict",
                    f"{login.provider} 的会话 {login.idp_session} 已登记给其他人员或终端",
                    {"provider": login.provider, "session": login.idp_session},
                )
            return existing
        session = Session(
            provider=login.provider, idp_session=login.idp_session, subject=login.subject,
            terminal=login.terminal, email=login.email, created_at=created_at, source=source,
        )
        self.sessions[key] = session
        return session

    def _register_app_session(self, login: Login, source: str) -> AppSession:
        key = (login.app, login.app_session)
        existing = self.app_sessions.get(key)
        if existing is not None:
            if (existing.provider, existing.idp_session, existing.project) != (
                login.provider, login.idp_session, login.project
            ):
                raise LogoutError(
                    409, "app_session_conflict",
                    f"应用 {login.app} 的会话 {login.app_session} 已登记给其他登录",
                    {"app": login.app, "app_session": login.app_session},
                )
            return existing
        if login.app not in self.applications:
            raise LogoutError(
                400, "unknown_app", f"应用 {login.app} 不在应用清单中", {"app": login.app}
            )
        session = self.sessions.get(_session_key(login.provider, login.idp_session))
        if session is None:
            raise LogoutError(400, "unknown_session",
                              f"未知的联邦会话 {login.provider}/{login.idp_session}")
        if session.revoked:
            # 已结束的联邦登录不能再开出新的应用会话。
            raise LogoutError(
                409, "session_revoked",
                f"联邦会话 {login.provider}/{login.idp_session} 已结束",
                {"provider": login.provider, "session": login.idp_session,
                 "revoked_by": session.revoked_by},
            )
        app_session = AppSession(
            app=login.app, app_session=login.app_session, provider=login.provider,
            idp_session=login.idp_session, subject=login.subject, terminal=login.terminal,
            project=login.project, email=login.email, source=source,
        )
        self.app_sessions[key] = app_session
        return app_session

    # --------------------------------------------------------------- 信任核对
    def verify_origin(self, message: SignedMessage, kind: str,
                      provider: str | None = None) -> None:
        """核对消息确实由该类身份端签发，且发送端与内容一致。"""
        facts = message.payload.get("facts") or {}
        if kind == TERMINAL_KIND:
            if message.key not in self.trust.keys_for_role("terminal"):
                raise LogoutError(403, "untrusted_sender", f"{message.key} 不是终端身份")
            return
        if kind == IDP_KIND:
            claimed = facts.get("provider") or message.payload.get("provider")
            provider = provider or claimed
            if provider is None:
                raise LogoutError(400, "invalid_request", "身份方消息缺少 provider")
            if claimed is not None and claimed != provider:
                raise LogoutError(403, "sender_mismatch", "签名消息与身份提供方不一致")
            self._verify_provider_key(provider, message.key)
            return
        if kind == APP_KIND:
            app = message.payload.get("app")
            if app not in self.applications:
                raise LogoutError(403, "unknown_app", f"未知应用 {app}")
            if message.key != app + ".pub":
                raise LogoutError(403, "untrusted_sender",
                                  f"{message.key} 不是应用 {app} 的信任材料")
            return
        raise LogoutError(400, "invalid_request", f"未知消息类别 {kind}")

    def _verify_provider_key(self, provider: str, key_name: str) -> None:
        if provider not in self.providers:
            raise LogoutError(403, "unknown_provider", f"未知身份提供方 {provider}")
        expected = provider + ".pub"
        if key_name != expected:
            raise LogoutError(
                403, "untrusted_sender", f"{key_name} 不是身份提供方 {provider} 的信任材料",
                {"provider": provider, "expected": expected},
            )

    def verify_signature(self, message: SignedMessage) -> None:
        """签名覆盖原字节；处理逻辑只看从这些字节解析出的内容。"""
        try:
            signed_payload = json.loads(message.raw)
        except (TypeError, ValueError) as exc:
            raise LogoutError(403, "invalid_message", "签名消息不是 JSON") from exc
        if not isinstance(signed_payload, dict) or signed_payload != message.payload:
            raise LogoutError(403, "payload_mismatch", "消息内容与签名字节不一致")
        if signed_payload.get("public_key") not in (None, message.key):
            raise LogoutError(403, "payload_mismatch", "签名消息的 public_key 与核对材料不一致")
        try:
            self.trust.verify(message.raw, message.signature, message.key)
        except SignatureError as exc:
            raise LogoutError(403, "bad_signature", str(exc)) from exc

    # ------------------------------------------------------------- 会话事实
    def terminal_state(self, terminal_id: str) -> dict:
        if terminal_id not in self.terminals:
            raise LogoutError(404, "unknown_terminal", f"未知终端 {terminal_id}")
        current = self.terminals[terminal_id]
        return {
            "terminal": terminal_id,
            "current_session": current.get("current"),
            "current_subject": current.get("subject"),
            "previous_session": current.get("previous"),
            "login_at": current.get("login_at"),
        }

    def sessions_for_terminal(self, terminal_id: str) -> list[Session]:
        return [s for s in self.sessions.values() if s.terminal == terminal_id]

    # --------------------------------------------------------------- 退出发起
    def start_session_logout(self, provider: str, idp_session: str, request: str,
                             *, sender: SignedMessage | None, at: int | None = None) -> Operation:
        """公共终端按本次联邦会话发起退出。"""
        provider = _require_str(provider, "provider")
        idp_session = _require_str(idp_session, "session")
        request = _require_str(request, "request")
        if provider not in self.providers:
            raise LogoutError(400, "unknown_provider", f"未知身份提供方 {provider}")
        if sender is None and self.require_signed:
            raise LogoutError(403, "missing_signature", "缺少终端签名的退出请求")
        facts: dict = {}
        if sender is not None:
            if not sender.raw or not sender.signature:
                raise LogoutError(403, "missing_signature", "缺少终端签名的退出请求")
            self.verify_signature(sender)
            self.verify_origin(sender, TERMINAL_KIND)
            facts = sender.payload.get("facts") or {}
            if facts.get("provider") != provider or facts.get("session") != idp_session:
                raise LogoutError(403, "sender_mismatch", "签名消息与退出对象不一致")
            if facts.get("request") != request:
                raise LogoutError(403, "sender_mismatch", "签名消息与操作号不一致")
        key = _session_key(provider, idp_session)
        session = self.sessions.get(key)
        if session is None:
            raise LogoutError(
                404, "unknown_session", f"未知的联邦会话 {provider}/{idp_session}",
                {"provider": provider, "session": idp_session},
            )
        if session.revoked:
            if session.revoked_by == request:
                return self._operation(request)  # 重发同一操作是幂等的。
            raise LogoutError(
                409, "session_already_revoked",
                f"会话 {provider}/{idp_session} 已由 {session.revoked_by} 结束",
                {"provider": provider, "session": idp_session,
                 "revoked_by": session.revoked_by},
            )
        replayed = self.operations.get(request)
        if replayed is not None:
            if (replayed.kind, replayed.provider, replayed.idp_session) != (
                    "session", provider, idp_session):
                raise LogoutError(409, "request_conflict", f"操作号 {request} 已经用于其他退出",
                                  {"request": request})
            return replayed  # 同一操作号重复发起是幂等的。
        operation = Operation(
            request=request, kind="session", provider=provider, subject=session.subject,
            idp_session=idp_session, terminal=session.terminal, initiator_role=TERMINAL_KIND,
            initiator_key=sender.key if sender else None,
            at=sender.payload.get("at") if sender else at,
            message=sender.raw if sender else None,
            signature=sender.signature_b64() if sender else None,
            source=sender.origin if sender else "api",
        )
        self.operations[request] = operation
        self.counters["logout"] += 1
        self._apply_session_logout(operation)
        return operation

    def start_global_logout(self, provider: str, subject: str, request: str,
                            *, sender: SignedMessage | None, at: int | None = None) -> Operation:
        """机构全局停用：须由该身份提供方为该项目外身份发出。"""
        provider = _require_str(provider, "provider")
        subject = _require_str(subject, "subject")
        request = _require_str(request, "request")
        if provider not in self.providers:
            raise LogoutError(400, "unknown_provider", f"未知身份提供方 {provider}")
        if sender is None:
            raise LogoutError(403, "missing_signature", "机构全局停用必须由身份提供方签发")
        self.verify_signature(sender)
        self.verify_origin(sender, IDP_KIND, provider)
        facts = sender.payload.get("facts") or {}
        if facts.get("subject") != subject or facts.get("request") != request:
            raise LogoutError(403, "sender_mismatch", "签名消息与停用对象或操作号不一致")
        known = any(s.provider == provider and s.subject == subject for s in self.sessions.values())
        if not known:
            raise LogoutError(404, "unknown_subject", f"{provider} 下没有该人员的会话")
        replayed = self.operations.get(request)
        if replayed is not None:
            if (replayed.kind, replayed.provider, replayed.subject) != ("global", provider, subject):
                raise LogoutError(409, "request_conflict", f"操作号 {request} 已经用于其他退出")
            return replayed
        operation = Operation(
            request=request, kind="global", provider=provider, subject=subject,
            idp_session=None, terminal=None, initiator_role=IDP_KIND,
            initiator_key=sender.key, at=sender.payload.get("at"),
            message=sender.raw, signature=sender.signature_b64(), source=sender.origin,
        )
        self.operations[request] = operation
        self.counters["logout"] += 1
        self._apply_global_logout(operation)
        return operation

    # --------------------------------------------------------------- 状态迁移
    def _apply_session_logout(self, operation: Operation) -> None:
        key = _session_key(operation.provider, operation.idp_session or "")
        session = self.sessions[key]
        if not session.revoked:
            session.revoked = True
            session.revoked_by = operation.request
            session.revoked_at = operation.at
        operation.covered_sessions.add(key)
        operation.targets = {}
        # 本次联邦会话下的所有项目、所有应用会话都立即停用；其他终端上的
        # 独立会话不在范围内。
        for app_session in self._sessions_of(key):
            self._mark_revoked(app_session, operation)
            operation.targets.setdefault(app_session.app, set()).add(app_session.app_session)
        terminal = self.terminals.get(session.terminal)
        if terminal is not None and terminal.get("current") == operation.idp_session:
            terminal["revoked"] = True
            terminal["revoked_by"] = operation.request
        self._dispatch_operation(operation)

    def _apply_global_logout(self, operation: Operation) -> None:
        operation.targets = {}
        for key, session in sorted(self.sessions.items()):
            if session.provider != operation.provider or session.subject != operation.subject:
                continue
            if not session.revoked:
                session.revoked = True
                session.revoked_by = operation.request
                session.revoked_at = operation.at
            operation.covered_sessions.add(key)
            for app_session in self._sessions_of(key):
                self._mark_revoked(app_session, operation)
                operation.targets.setdefault(app_session.app, set()).add(app_session.app_session)
        self._dispatch_operation(operation)

    def _sessions_of(self, key: tuple[str, str]) -> list[AppSession]:
        """某次联邦登录名下仍可能活着的应用会话。

        已发退出但应用始终没回执的会话仍算活着：全局停用要把它带进新的操作，
        否则离线应用恢复后旧会话仍可用。
        """
        return [a for a in self.app_sessions.values()
                if (a.provider, a.idp_session) == key and a.confirmed_at is None]

    def _mark_revoked(self, app_session: AppSession, operation: Operation) -> None:
        if not app_session.revoked:
            app_session.revoked = True
            app_session.revoked_by = operation.request
            app_session.revoked_at = operation.at

    # --------------------------------------------------------------- 送达
    def _dispatch_operation(self, operation: Operation) -> None:
        for app in sorted(operation.targets):
            self.deliver(operation.request, app, at=operation.at)

    def deliver(self, request: str, app: str, *, at: int | None = None,
                unreachable: bool | None = None) -> dict:
        """向应用投送退出请求。投送失败只记录尝试，绝不记为已确认。"""
        operation = self._operation(request)
        if app not in operation.targets:
            raise LogoutError(404, "not_targeted", f"操作 {request} 不涉及应用 {app}")
        if all(self._app_confirmed(operation, app, s) for s in operation.targets[app]):
            raise LogoutError(409, "already_confirmed",
                              f"应用 {app} 已回执 {request}，无需补投")
        self.counters["delivery"] += 1
        attempt = len(operation.delivery.get(app, [])) + 1
        if unreachable is None:
            unreachable = self.is_offline(app)
        if unreachable:
            operation.delivery.setdefault(app, []).append(
                Delivery(app=app, attempt=attempt, at=at, state="unreachable"))
            return {"request": request, "app": app, "delivered": False,
                    "attempt": attempt, "state": "unreachable"}
        operation.delivery.setdefault(app, []).append(
            Delivery(app=app, attempt=attempt, at=at, state="delivered"))
        return {"request": request, "app": app, "delivered": True,
                "attempt": attempt, "state": "delivered"}

    def is_offline(self, app: str) -> bool:
        return bool(self.applications.get(app, {}).get("offline", False))

    def set_offline(self, app: str, offline: bool) -> None:
        if app not in self.applications:
            raise LogoutError(404, "unknown_app", f"未知应用 {app}")
        self.applications[app]["offline"] = bool(offline)

    def accept_receipt(self, message: SignedMessage) -> dict:
        """处理应用回执。回执只按操作号归属，与终端当前登录无关。"""
        self.verify_signature(message)
        self.verify_origin(message, APP_KIND)
        payload = message.payload
        app = payload.get("app")
        facts = payload.get("facts") or {}
        request = _require_str(facts.get("request"), "facts.request")
        claimed = _require_str_list(facts.get("app_sessions"), "facts.app_sessions")
        self.counters["receipt"] += 1
        operation = self.operations.get(request)
        if operation is None:
            # 操作号对不上的迟到回执仍然归档，但不改动任何会话状态。
            self.messages.append({
                "request": request, "app": app, "app_sessions": claimed, "accepted": False,
                "reason": "unknown_request", "at": payload.get("at"), "message": message.meta(),
            })
            return {"request": request, "app": app, "accepted": False, "confirmed": False,
                    "confirmed_sessions": [],
                    "errors": [{"app_session": s, "error": "unknown_request"} for s in claimed]}
        if app not in operation.targets:
            # 应用签名有效，但它不是该次退出的目标，不能借此改写他人会话。
            self.messages.append({
                "request": request, "app": app, "app_sessions": claimed, "accepted": False,
                "reason": "app_not_targeted", "at": payload.get("at"), "message": message.meta(),
            })
            return {"request": request, "app": app, "accepted": False, "confirmed": False,
                    "confirmed_sessions": [],
                    "errors": [{"app_session": s, "error": "app_not_targeted"} for s in claimed]}
        confirmed, errors = [], []
        for app_session in claimed:
            known = self.app_sessions.get((app, app_session))
            if known is None:
                errors.append({"app_session": app_session, "error": "unknown_app_session"})
                continue
            if not self._operation_covers(operation, known):
                errors.append({"app_session": app_session, "error": "not_covered"})
                continue
            if known.confirmed_at is None:
                known.confirmed_by = request
                known.confirmed_at = payload.get("at")
            confirmed.append(app_session)  # 重复回执幂等，保留首次确认。
        operation.receipts.append({
            "app": app, "app_sessions": confirmed, "errors": errors,
            "at": payload.get("at"), "message": message.meta(),
        })
        self.messages.append({
            "request": request, "app": app, "app_sessions": confirmed, "accepted": True,
            "at": payload.get("at"), "message": message.meta(),
        })
        return {"request": request, "app": app, "accepted": True, "confirmed": True,
                "confirmed_sessions": confirmed, "errors": errors}

    def _operation_covers(self, operation: Operation, app_session: AppSession) -> bool:
        key = (app_session.provider, app_session.idp_session)
        return (key in operation.covered_sessions
                and app_session.app_session in operation.targets.get(app_session.app, set()))

    # ------------------------------------------------------------- 登录与查询
    def record_login(self, message: SignedMessage) -> dict:
        """登记一次登录（初始资料或演练中的新登录）。"""
        self.verify_signature(message)
        self.verify_origin(message, IDP_KIND)
        payload = message.payload
        provider = _require_str(payload.get("provider"), "provider")
        idp_session = _require_str(payload.get("idp_session"), "idp_session")
        terminal = _require_str(payload.get("terminal"), "terminal")
        app = _require_str(payload.get("app"), "app")
        row = {name: payload.get(name) for name in (
            "provider", "subject", "idp_session", "terminal", "email", "app",
            "app_session", "project")}
        login = Login.from_mapping(row)
        self._register_session(login, created_at=payload.get("at"), source=message.origin)
        state = self.terminals.setdefault(terminal, {
            "current": idp_session, "subject": login.subject, "previous": None,
            "login_at": payload.get("at"),
        })
        if state.get("current") != idp_session:
            state["previous"] = state.get("current")
            state["current"] = idp_session
            state["subject"] = login.subject
            state["login_at"] = payload.get("at")
            state.pop("revoked", None)
            state.pop("revoked_by", None)
        self._register_app_session(login, source=message.origin)
        return {"provider": provider, "session": idp_session, "terminal": terminal,
                "app": app, "app_session": login.app_session}

    def pending(self) -> dict:
        """退出期间仍未获得应用确认的操作。"""
        return {"requests": [self._operation_view(op) for op in self.operations.values()
                             if self._pending_apps(op)]}

    def operation_view(self, request: str) -> dict:
        return self._operation_view(self._operation(request))

    def _pending_apps(self, operation: Operation) -> list[str]:
        return sorted(app for app in operation.targets
                      if any(not self._app_confirmed(operation, app, s)
                             for s in operation.targets[app]))

    def _app_confirmed(self, operation: Operation, app: str, app_session: str) -> bool:
        """应用会话只要收到过该应用的回执，就不再列为未确认。

        回执归属仍记在 ``confirmed_by`` 的具体操作号上；后续操作若接续了同一
        会话，看到的是“应用已核清”，而不是又一条悬空的未确认。
        """
        known = self.app_sessions.get((app, app_session))
        return known is not None and known.confirmed_at is not None

    def _delivery_state(self, operation: Operation, app: str) -> str:
        attempts = operation.delivery.get(app, [])
        if not attempts:
            return "not_attempted"
        return attempts[-1].state

    def _operation_view(self, operation: Operation) -> dict:
        apps = []
        for app in operation.apps():
            targeted = sorted(operation.targets[app])
            pending = [s for s in targeted if not self._app_confirmed(operation, app, s)]
            apps.append({
                "app": app,
                "offline": self.is_offline(app),
                "targeted_sessions": targeted,
                "pending_sessions": pending,
                "confirmed_sessions": [s for s in targeted if s not in pending],
                "pending": bool(pending),
                "confirmed": not pending,
                "delivery": self._delivery_state(operation, app),
                "delivery_attempts": [d.view() for d in operation.delivery.get(app, [])],
            })
        pending_apps = [a["app"] for a in apps if a["pending"]]
        return {
            "request": operation.request,
            "kind": operation.kind,
            "provider": operation.provider,
            "subject": operation.subject,
            "session": operation.idp_session,
            "terminal": operation.terminal,
            "initiator": {"role": operation.initiator_role, "key": operation.initiator_key},
            "at": operation.at,
            "apps": apps,
            "pending_apps": pending_apps,
            "completed": not pending_apps,
            "awaiting_receipt": [
                {"app": a["app"], "app_session": s}
                for a in apps for s in a["pending_sessions"]
            ],
        }

    def access_check(self, provider: str, idp_session: str) -> dict:
        """判断某次联邦登录还能否打开应用。

        退出一经发出即拒绝；未确认只影响报告，不会让旧会话重新可用。
        """
        session = self.sessions.get(_session_key(provider, idp_session))
        if session is None:
            raise LogoutError(404, "unknown_session", "未知的联邦会话")
        active = [a.view() for a in self.app_sessions.values()
                  if (a.provider, a.idp_session) == (provider, idp_session)
                  and not a.revoked]
        if session.revoked:
            return {"provider": provider, "session": idp_session, "allowed": False,
                    "reason": "revoked", "revoked_by": session.revoked_by,
                    "active_app_sessions": active}
        return {"provider": provider, "session": idp_session, "allowed": True,
                "reason": "active", "active_app_sessions": active}

    def visibility(self, provider: str, subject: str, app: str, idp_session: str) -> dict:
        """某次登录在某个应用里可见的数据范围，用于演练查询。

        只返回该次登录名下的应用会话，绝不按邮箱合并其他机构或设备的访问。
        """
        if app not in self.applications:
            raise LogoutError(404, "unknown_app", f"未知应用 {app}")
        session = self.sessions.get(_session_key(provider, idp_session))
        if session is None or session.subject != subject:
            raise LogoutError(403, "not_your_session", "该登录不属于此人员")
        visible = [a.view() for a in self.app_sessions.values()
                   if (a.provider, a.idp_session, a.app) == (provider, idp_session, app)]
        return {"provider": provider, "session": idp_session, "app": app,
                "subject": subject, "sessions": visible,
                "projects": sorted({a.project for a in self.app_sessions.values()
                                    if (a.provider, a.idp_session, a.app)
                                    == (provider, idp_session, app)})}

    def snapshot(self) -> dict:
        return {
            "applications": list(self.applications.values()),
            "providers": list(self.providers.values()),
            "sessions": [s.view() for s in self.sessions.values()],
            "app_sessions": [a.view() for a in self.app_sessions.values()],
            "operations": [self._operation_view(op) for op in self.operations.values()],
            "terminals": {k: self.terminal_state(k) for k in sorted(self.terminals)},
            "counters": dict(self.counters),
        }

    def _operation(self, request: str) -> Operation:
        operation = self.operations.get(request)
        if operation is None:
            raise LogoutError(404, "unknown_request", f"未知退出操作 {request}")
        return operation

    # --------------------------------------------------------- 演练时间线输入
    def record_session_fact(self, provider: str, subject: str, idp_session: str,
                            terminal: str, *, email: str = "", at: int | None = None) -> None:
        """登记时间线里的登录事实（无独立签名材料时仅供本地演练回放）。"""
        if self.require_signed:
            raise LogoutError(403, "missing_signature", "登录事实必须由身份提供方签发")
        provider = _require_str(provider, "provider")
        subject = _require_str(subject, "subject")
        idp_session = _require_str(idp_session, "idp_session")
        terminal = _require_str(terminal, "terminal")
        if provider not in self.providers:
            raise LogoutError(400, "unknown_provider", f"未知身份提供方 {provider}")
        key = _session_key(provider, idp_session)
        session = self.sessions.get(key)
        if session is None:
            session = Session(provider=provider, idp_session=idp_session, subject=subject,
                              terminal=terminal, email=email, created_at=at, source="timeline")
            self.sessions[key] = session
        elif (session.subject, session.terminal) != (subject, terminal):
            raise LogoutError(409, "session_conflict", "登录事实与会话归属不一致")
        state = self.terminals.get(terminal)
        if state is None:
            self.terminals[terminal] = {
                "current": idp_session, "subject": subject, "previous": None, "login_at": at,
            }
        elif state.get("current") != idp_session:
            state["previous"] = state.get("current")
            state["current"] = idp_session
            state["subject"] = subject
            state["login_at"] = at
            state.pop("revoked", None)
            state.pop("revoked_by", None)

    def retry_pending_deliveries(self, app: str, *, at: int | None = None,
                                 only_unreachable: bool = False) -> list[dict]:
        """应用恢复连接后补投仍未确认的退出，不改变访问结论。"""
        results = []
        for operation in list(self.operations.values()):
            if app not in operation.targets:
                continue
            if all(self._app_confirmed(operation, app, s) for s in operation.targets[app]):
                continue
            if only_unreachable and not self.last_delivery_unreachable(operation, app):
                continue
            results.append(self.deliver(operation.request, app, at=at, unreachable=False))
        return results

    def last_delivery_unreachable(self, operation: Operation, app: str) -> bool:
        attempts = operation.delivery.get(app, [])
        return bool(attempts) and attempts[-1].state == "unreachable"

    def pending_summary(self) -> dict:
        """按应用汇总仍未确认的退出，供值班台在退出期间核查。"""
        apps: dict[str, dict] = {}
        for operation in self.operations.values():
            for app in operation.apps():
                pending = [s for s in operation.targets[app]
                           if not self._app_confirmed(operation, app, s)]
                if not pending:
                    continue
                entry = apps.setdefault(app, {
                    "app": app, "offline": self.is_offline(app), "requests": [],
                    "pending_sessions": [],
                })
                entry["requests"].append(operation.request)
                entry["pending_sessions"].extend(pending)
        for entry in apps.values():
            entry["pending_sessions"] = sorted(set(entry["pending_sessions"]))
            entry["needs_attention"] = True
        return {"apps": [apps[key] for key in sorted(apps)]}
