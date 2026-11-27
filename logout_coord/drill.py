"""载入演练资料，按演练时刻重放到可交互的协调服务。

静态资料（applications、providers、login_samples）先建立初始会话事实；随后
按时间线顺序应用离线、登录、退出、恢复与回执事件。退出请求与回执必须配有
对应身份端的签名材料，签名覆盖消息原字节。
"""
from __future__ import annotations

import json
from pathlib import Path

from .service import Coordinator, LogoutError, SignedMessage
from .signatures import TrustStore, message_bytes, read_message

REQUIRED_STREAMS = ("applications", "providers", "login_samples", "timeline")


def _read_json(path: Path):
    return json.loads(path.read_bytes())


class Drill:
    """一次演练的资料与协调服务，可停在任一演练时刻。"""

    def __init__(self, root: Path, through: int = 10**9, strict: bool = False):
        self.root = Path(root)
        self.data_dir = self.root / "data"
        self.proofs_dir = self.root / "proofs"
        self.through = through
        self.applications = _read_json(self.data_dir / "applications.json")
        self.providers = _read_json(self.data_dir / "providers.json")
        self.login_samples = _read_json(self.data_dir / "login_samples.json")
        self.timeline = _read_json(self.data_dir / "timeline.json")
        self.trust = TrustStore(self.proofs_dir / "public")
        # 载入演练资料时按资料中的签名事件驱动；strict 模式则要求交互侧
        # 也一律带签名（HTTP 入口默认如此）。
        self.strict = strict
        self.coordinator = Coordinator(self.applications, self.providers, self.trust,
                                       allow_unsigned_input=not strict)
        self.proofs = self._index_proofs()
        self.notes: list[dict] = []
        self._load()

    # ------------------------------------------------------------------ 资料
    def _index_proofs(self) -> dict[tuple, dict]:
        index = {}
        for payload_path in sorted(self.proofs_dir.glob("*.json")):
            payload = _read_json(payload_path)
            signature_path = payload_path.with_suffix(".sig")
            index[payload_path.name] = {
                "payload": payload,
                "payload_path": payload_path,
                "signature_path": signature_path,
                "key": payload.get("public_key"),
            }
        return index

    def _event_proof(self, event: dict) -> dict | None:
        for proof in self.proofs.values():
            payload = proof["payload"]
            if (payload.get("at"), payload.get("app"), payload.get("action")) == (
                    event.get("at"), event.get("app"), event.get("action")):
                return proof
        return None

    def message(self, proof: dict) -> SignedMessage:
        payload, raw = read_message(proof["payload_path"])
        return SignedMessage(payload=payload, raw=raw,
                             signature=proof["signature_path"].read_bytes(),
                             key=proof["key"], origin=proof["payload_path"].name)

    def _load(self) -> None:
        for name in REQUIRED_STREAMS:
            if not (self.data_dir / (name + ".json")).is_file():
                raise FileNotFoundError(f"缺少资料 {name}.json")
        self.coordinator.load_login_samples(self.login_samples)
        # 资料回放期间允许读取时间线事实；回放结束后恢复交互侧的签名约束。
        interactive = self.coordinator.require_signed
        self.coordinator.require_signed = False
        try:
            for event in self.timeline:
                if event["at"] > self.through:
                    break
                self._apply_event(event)
        finally:
            self.coordinator.require_signed = interactive
        self._verify_login_proofs()

    def _apply_event(self, event: dict) -> None:
        action = event["action"]
        facts = event.get("facts") or {}
        if action == "offline":
            self.coordinator.set_offline(event["app"], True)
            return
        if action == "return":
            self.coordinator.set_offline(event["app"], False)
            # 恢复连接先补投未确认的退出（含被后续全局操作接管的会话），
            # 再允许核查；旧会话不会先恢复访问。
            self.coordinator.retry_pending_deliveries(event["app"], at=event["at"],
                                                      only_unreachable=True)
            return
        if action == "login":
            self.coordinator.record_session_fact(
                facts.get("provider"), facts.get("subject"), facts.get("session"),
                facts.get("terminal"), at=event["at"])
            return
        proof = self._event_proof(event)
        if proof is None:
            self.notes.append({"at": event["at"], "action": action,
                               "note": "时间线事件缺少签名材料，未执行"})
            return
        message = self.message(proof)
        if action == "logout":
            self.coordinator.start_session_logout(
                facts.get("provider"), facts.get("session"), facts.get("request"),
                sender=message, at=event["at"])
        elif action == "global_logout":
            self.coordinator.start_global_logout(
                proof["payload"].get("app"), facts.get("subject"), facts.get("request"),
                sender=message, at=event["at"])
        elif action == "receipt":
            self.coordinator.accept_receipt(message)

    def _verify_login_proofs(self) -> None:
        """登录材料与初始样本互相核对；邮箱不参与任何归并。"""
        samples = {(row["app"], row["app_session"]): row for row in self.login_samples}
        for proof in self.proofs.values():
            payload = proof["payload"]
            if payload.get("message") != "login":
                continue
            row = samples.get((payload.get("app"), payload.get("app_session")))
            if row is None:
                continue
            for name in ("provider", "subject", "idp_session", "terminal", "app", "project"):
                if payload.get(name) != row[name]:
                    raise LogoutError(
                        409, "login_proof_mismatch",
                        f"登录材料 {payload.get('app')}/{payload.get('app_session')} 与样本不一致")
            self.coordinator.verify_signature(self.message(proof))
            self.coordinator.verify_origin(self.message(proof), "idp")

    # ------------------------------------------------------------- 交互入口
    def at(self, through: int) -> "Drill":
        return Drill(self.root, through=through, strict=self.strict)

    def logout(self, provider: str, idp_session: str, request: str | None = None) -> dict:
        """本地演练中扮演终端发起退出（仅非 strict 模式）。"""
        if self.strict:
            raise LogoutError(403, "missing_signature", "strict 模式下请用 signed_request 提交签名退出")
        operation = self.coordinator.start_session_logout(
            provider, idp_session, request or self._next_request(), sender=None,
            at=self.through)
        return self.coordinator.operation_view(operation.request)

    def global_logout(self, provider: str, subject: str, request: str | None = None) -> dict:
        """机构全局停用始终需要身份提供方签名。"""
        operation = self.coordinator.start_global_logout(
            provider, subject, request or self._next_request(), sender=None,
            at=self.through)
        return self.coordinator.operation_view(operation.request)

    def _next_request(self) -> str:
        index = 1
        while f"Lout-{index}" in self.coordinator.operations:
            index += 1
        return f"Lout-{index}"

    def signed_request(self, payload: dict, signature: bytes,
                       raw: bytes | None = None) -> dict:
        """把身份端已签名的退出请求交给协调服务。

        ``raw`` 是签名覆盖的原始消息字节；省略时按紧凑键序重构。
        """
        payload = dict(payload)
        if raw is None:
            raw = message_bytes(payload)
        if "public_key" not in payload:
            raise LogoutError(400, "invalid_request", "签名消息缺少 public_key")
        message = SignedMessage(payload=payload, raw=raw, signature=signature,
                                key=payload["public_key"], origin="api")
        action = payload.get("message")
        facts = payload.get("facts") or {}
        if action == "logout":
            operation = self.coordinator.start_session_logout(
                facts.get("provider"), facts.get("session"), facts.get("request"),
                sender=message, at=payload.get("at"))
        elif action == "global_logout":
            operation = self.coordinator.start_global_logout(
                payload.get("app"), facts.get("subject"), facts.get("request"),
                sender=message, at=payload.get("at"))
        elif action == "receipt":
            return self.coordinator.accept_receipt(message)
        else:
            raise LogoutError(400, "invalid_request", "未知消息类型")
        return self.coordinator.operation_view(operation.request)

    def deliver_pending(self, request: str, app: str) -> dict:
        return self.coordinator.deliver(request, app, at=self.through)

    def view(self) -> dict:
        snapshot = self.coordinator.snapshot()
        snapshot.update({
            "through": self.through,
            "timeline": [e for e in self.timeline if e["at"] <= self.through],
            "notes": self.notes,
            "applications": [
                {**row, "offline": self.coordinator.is_offline(row["id"])}
                for row in self.applications
            ],
        })
        return snapshot


def load_drill(root: Path | None = None, through: int = 10**9,
               strict: bool = False) -> Drill:
    root = Path(root) if root is not None else Path(__file__).resolve().parent.parent
    return Drill(root, through=through, strict=strict)
