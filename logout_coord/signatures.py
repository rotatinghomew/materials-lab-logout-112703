"""用 OpenSSL 3 核对演练消息的 Ed25519 原始字节签名。"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tempfile
from pathlib import Path


class SignatureError(ValueError):
    """签名或信任材料不符。"""


def message_bytes(payload: dict) -> bytes:
    """把收到的演练消息还原成待签名字节。

    演练资料把消息体按原始 JSON 字节存放，签名覆盖的正是这些字节；这里对
    生成的消息采用同一套紧凑、键序稳定的写法。核对来自 proof 文件的材料时应
    直接使用文件原字节，见 :func:`read_message`。
    """
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def read_message(path: Path) -> tuple[dict, bytes]:
    """读取原始消息字节，签名必须覆盖这些原字节。"""
    raw = Path(path).read_bytes()
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        raise SignatureError(f"消息 {path} 不是 JSON 对象")
    return payload, raw


def digest_bytes(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class TrustStore:
    """只接受 proofs/public 下登记的公钥。"""

    def __init__(self, public_dir: Path):
        self.public_dir = Path(public_dir)
        self._keys = {}
        self._fallback_dirs = []

    def size(self) -> int:
        return len(self._keys)

    def add(self, name: str, pem: str) -> None:
        path = self.public_dir / name
        path.write_text(pem if pem.endswith("\n") else pem + "\n", encoding="utf-8")
        self._keys[name] = pem

    def names(self) -> list[str]:
        if not self._keys:
            self._load()
        return sorted(self._keys)

    def _load(self) -> None:
        if not self.public_dir.is_dir():
            return
        for path in sorted(self.public_dir.glob("*.pub")):
            self._keys[path.name] = path.read_text(encoding="utf-8")

    def pem(self, name: str) -> str:
        if name not in self._keys:
            self._load()
        if name not in self._keys:
            raise SignatureError(f"未登记的信任材料: {name}")
        return self._keys[name]

    def keys_for_role(self, role: str) -> list[str]:
        """依据信任材料命名约定返回某角色可用的公钥。

        身份提供方使用 ``idp-*.pub``；应用使用 ``<app>.pub``；终端使用
        ``terminal*.pub``。调用方仍须结合 data 中的标识做交叉核对。
        """
        if not self._keys:
            self._load()
        if role == "idp":
            return [n for n in self.names() if n.startswith("idp-")]
        if role == "terminal":
            return [n for n in self.names() if n.startswith("terminal")]
        return [n for n in self.names() if n == role + ".pub"]

    def verify(self, raw: bytes, signature: bytes, key_name: str) -> None:
        pem = self.pem(key_name)
        if not isinstance(signature, (bytes, bytearray)) or not signature:
            raise SignatureError(f"{key_name} 的签名缺失")
        binary = shutil.which("openssl")
        if binary is None:
            raise SignatureError("需要 OpenSSL 3 才能核对签名")
        with tempfile.TemporaryDirectory(prefix="logout-sig-") as tmp:
            work = Path(tmp)
            data = work / "payload"
            sig = work / "payload.sig"
            key = work / "key.pem"
            data.write_bytes(bytes(raw))
            sig.write_bytes(bytes(signature))
            key.write_text(pem, encoding="utf-8")
            result = subprocess.run(
                [binary, "pkeyutl", "-verify", "-rawin", "-pubin",
                 "-inkey", str(key), "-in", str(data), "-sigfile", str(sig)],
                capture_output=True,
            )
        if result.returncode != 0:
            message = result.stderr.decode("utf-8", "replace").strip() or result.stdout.decode(
                "utf-8", "replace"
            ).strip()
            raise SignatureError(f"{key_name} 的签名不成立: {message}")


_DEFAULT: TrustStore | None = None


def default_trust_store(repo_root: Path) -> TrustStore:
    global _DEFAULT
    if _DEFAULT is None or _DEFAULT.public_dir != Path(repo_root) / "proofs" / "public":
        _DEFAULT = TrustStore(Path(repo_root) / "proofs" / "public")
    return _DEFAULT
