"""演练资料与运行时共用的数据形状。"""
from __future__ import annotations

from dataclasses import dataclass, field

LOGIN_FIELDS = (
    "provider",
    "subject",
    "idp_session",
    "terminal",
    "email",
    "app",
    "app_session",
    "project",
)

SESSION_STATES = ("active", "revoking", "revoked")


@dataclass(frozen=True)
class Login:
    provider: str
    subject: str
    idp_session: str
    terminal: str
    email: str
    app: str
    app_session: str
    project: str

    @classmethod
    def from_mapping(cls, row: dict) -> "Login":
        missing = [name for name in LOGIN_FIELDS if name not in row]
        if missing:
            raise ValueError("登录记录缺少字段: " + ", ".join(missing))
        values = {}
        for name in LOGIN_FIELDS:
            value = row[name]
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"登录记录字段 {name} 必须是非空字符串")
            values[name] = value
        return cls(**values)

    def as_mapping(self) -> dict:
        return {name: getattr(self, name) for name in LOGIN_FIELDS}


@dataclass
class AppSession:
    """某应用在某次联邦登录下建立的应用会话。

    ``revoked`` 表示协调服务已为它发出退出，访问立即停止；``confirmed_at``
    只在收到该应用签名的回执后填写。未收到回执的会话始终是 ``revoking``，
    不会被写成已结束。
    """

    app: str
    app_session: str
    provider: str
    idp_session: str
    subject: str
    terminal: str
    project: str
    email: str
    revoked: bool = False
    revoked_by: str | None = None
    revoked_at: int | None = None
    confirmed_by: str | None = None
    confirmed_at: int | None = None
    source: str = "input"

    def state(self) -> str:
        if self.confirmed_at is not None:
            return "revoked"
        if self.revoked:
            return "revoking"
        return "active"

    def view(self) -> dict:
        return {
            "app": self.app,
            "app_session": self.app_session,
            "project": self.project,
            "state": self.state(),
            "revoked_by": self.revoked_by,
            "confirmed_by": self.confirmed_by,
        }


@dataclass
class Session:
    """身份提供方在某个终端上建立的联邦登录会话。"""

    provider: str
    idp_session: str
    subject: str
    terminal: str
    email: str
    created_at: int | None = None
    source: str = "input"
    revoked: bool = False
    revoked_by: str | None = None
    revoked_at: int | None = None

    def view(self) -> dict:
        return {
            "provider": self.provider,
            "session": self.idp_session,
            "subject": self.subject,
            "terminal": self.terminal,
            "state": "revoked" if self.revoked else "active",
            "revoked_by": self.revoked_by,
        }


@dataclass
class Delivery:
    app: str
    attempt: int
    at: int | None
    state: str  # delivered | unreachable
    detail: str = ""

    def view(self) -> dict:
        return {"attempt": self.attempt, "at": self.at, "state": self.state, "detail": self.detail}


@dataclass
class Operation:
    """一次退出操作。会话级与机构全局级共用操作号空间。"""

    request: str
    kind: str  # "session" | "global"
    provider: str
    subject: str
    idp_session: str | None
    terminal: str | None
    initiator_role: str
    initiator_key: str | None
    at: int | None
    targets: dict[str, set[str]] = field(default_factory=dict)
    covered_sessions: set[tuple[str, str]] = field(default_factory=set)
    receipts: list[dict] = field(default_factory=list)
    delivery: dict[str, list[Delivery]] = field(default_factory=dict)
    message: bytes | None = None
    signature: str | None = None
    source: str = "api"

    def apps(self) -> list[str]:
        return sorted(self.targets)
