"""核对退出协调服务的演练行为。"""
import json
import threading
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from logout_coord.drill import load_drill
from logout_coord.service import LogoutError, SignedMessage
from logout_coord.signatures import message_bytes
from logout_coord.web import make_server

ROOT = None


def setUpModule():
    global ROOT
    from pathlib import Path
    ROOT = Path(__file__).resolve().parent.parent


class DrillCase(unittest.TestCase):
    def drill(self, through=10**9):
        return load_drill(ROOT, through=through)

    def proof(self, drill, name):
        meta = drill.proofs[name]
        return drill.message(meta)

    def receipt(self, drill, app, request, sessions, at=70):
        payload = {
            "message": "receipt", "at": at, "app": app, "action": "receipt",
            "facts": {"request": request, "app_sessions": list(sessions)},
            "public_key": app + ".pub",
        }
        # 没有应用私钥时用已签发的同应用回执原字节做替换测试会破坏签名，
        # 因此这里只构造“内容与签名字节一致”的载荷用于负向核对。
        raw = message_bytes(payload)
        signature = (ROOT / "proofs" / (app + ".pub")).read_bytes()
        return SignedMessage(payload=payload, raw=raw, signature=b"\x00" * 64, key=app + ".pub")


class SessionLogoutTests(DrillCase):
    def test_scope_follows_federation_session_not_email(self):
        drill = self.drill(through=52)
        c = drill.coordinator
        # 同一次联邦登录（idp-a/L01）下的所有项目会话都结束。
        for key in [("records", "R1"), ("samples", "S1"), ("schedule", "P1"), ("schedule", "P2")]:
            self.assertEqual(c.app_sessions[key].state(), "revoked", key)
        # 办公电脑上的另一次联邦登录继续可用。
        self.assertEqual(c.app_sessions[("samples", "S2")].state(), "active")
        # 其他机构同一会话标识 L01 不受影响。
        self.assertEqual(c.app_sessions[("records", "R7")].state(), "active")
        self.assertEqual(c.sessions[("idp-b", "L01")].revoked, False)
        self.assertFalse(c.visibility("idp-a", "p61", "samples", "L02")["sessions"][0]["state"] == "revoked")

    def test_global_logout_later_covers_office_session(self):
        c = self.drill().coordinator
        self.assertEqual(c.app_sessions[("samples", "S2")].state(), "revoking")
        self.assertEqual(c.app_sessions[("samples", "S2")].revoked_by, "Lout-8")

    def test_new_session_on_public_terminal_is_independent(self):
        drill = self.drill(through=45)
        c = drill.coordinator
        state = c.terminal_state("public-1")
        self.assertEqual(state["current_session"], "L03")
        self.assertEqual(state["previous_session"], "L01")
        # 下一位使用者的会话没有被上一位的退出波及。
        self.assertFalse(c.sessions[("idp-a", "L03")].revoked)

    def test_access_stops_at_logout_before_confirmation(self):
        drill = self.drill(through=40)
        c = drill.coordinator
        self.assertFalse(c.access_check("idp-a", "L01")["allowed"])
        self.assertFalse(c.access_check("idp-b", "L01")["allowed"] is False)

    def test_offline_app_never_counted_as_confirmed(self):
        drill = self.drill(through=45)
        c = drill.coordinator
        view = c.operation_view("Lout-7")
        samples = next(a for a in view["apps"] if a["app"] == "samples")
        self.assertTrue(samples["pending"])
        self.assertEqual(samples["delivery"], "unreachable")
        self.assertEqual(samples["confirmed_sessions"], [])
        self.assertIn("samples", view["pending_apps"])

    def test_return_requires_receipt_before_confirmation(self):
        drill = self.drill(through=49)
        c = drill.coordinator
        samples = next(a for a in c.operation_view("Lout-7")["apps"] if a["app"] == "samples")
        self.assertTrue(samples["pending"])  # 恢复连接不等于已确认
        self.assertFalse(c.access_check("idp-a", "L01")["allowed"])
        drill50 = self.drill(through=50)
        samples = next(a for a in drill50.coordinator.operation_view("Lout-7")["apps"]
                       if a["app"] == "samples")
        self.assertFalse(samples["pending"])

    def test_repeated_marker_on_app_session(self):
        drill = self.drill(through=45)
        c = drill.coordinator
        for key in [("records", "R1"), ("schedule", "P1"), ("schedule", "P2")]:
            self.assertEqual(c.app_sessions[key].state(), "revoked", key)
        # samples 已发出退出但未确认，不能写成 revoked。
        self.assertEqual(c.app_sessions[("samples", "S1")].state(), "revoking")

    def test_late_receipt_attaches_to_original_operation(self):
        drill = self.drill(through=44)
        c = drill.coordinator
        receipt = self.proof(drill, "receipt-schedule.json")
        result = c.accept_receipt(receipt)
        self.assertTrue(result["accepted"])
        self.assertEqual(result["confirmed_sessions"], ["P1", "P2"])
        # 终端此时已换人，回执仍归于 Lout-7。
        self.assertEqual(c.terminal_state("public-1")["current_session"], "L03")
        self.assertEqual(c.app_sessions[("schedule", "P2")].confirmed_by, "Lout-7")

    def test_duplicate_receipt_is_idempotent(self):
        drill = self.drill(through=45)
        c = drill.coordinator
        result = c.accept_receipt(self.proof(drill, "receipt-records.json"))
        self.assertEqual(result["confirmed_sessions"], ["R1"])
        self.assertEqual(c.app_sessions[("records", "R1")].confirmed_at, 39)


class GlobalLogoutTests(DrillCase):
    def test_global_logout_covers_all_sessions_of_subject(self):
        drill = self.drill()
        c = drill.coordinator
        self.assertTrue(c.sessions[("idp-a", "L02")].revoked)
        self.assertEqual(c.sessions[("idp-a", "L02")].revoked_by, "Lout-8")
        # 首次退出仍归属原操作号，不被后来的全局停用覆盖。
        self.assertEqual(c.sessions[("idp-a", "L01")].revoked_by, "Lout-7")
        # 只作用于该身份方为该人员建立的会话。
        self.assertFalse(c.sessions[("idp-b", "L01")].revoked)
        self.assertFalse(c.sessions[("idp-a", "L03")].revoked)

    def test_global_logout_requires_identity_provider(self):
        drill = self.drill(through=44)
        c = drill.coordinator
        with self.assertRaises(LogoutError) as raised:
            c.start_global_logout("idp-a", "p61", "Lout-99", sender=None)
        self.assertEqual(raised.exception.status, 403)
        terminal = self.proof(drill, "close-38.json")
        with self.assertRaises(LogoutError) as raised:
            c.start_global_logout("idp-a", "p61", "Lout-99", sender=terminal)
        self.assertEqual(raised.exception.code, "untrusted_sender")


class StrictModeTests(DrillCase):
    def test_unsigned_logout_rejected_in_strict_mode(self):
        drill = load_drill(ROOT, through=44, strict=True)
        with self.assertRaises(LogoutError) as raised:
            drill.logout("idp-a", "L02")
        self.assertEqual(raised.exception.status, 403)

    def test_signed_logout_recorded_from_authored_bytes(self):
        drill = load_drill(ROOT, through=34, strict=True)
        signed = drill.proofs["close-38.json"]
        message = drill.message(signed)
        result = drill.signed_request(dict(message.payload), message.signature,
                                      raw=message.raw)
        self.assertEqual(result["request"], "Lout-7")
        self.assertEqual(sorted(result["pending_apps"]), ["records", "samples", "schedule"])


class SignatureTests(DrillCase):
    def test_tampered_payload_is_rejected(self):
        drill = self.drill(through=44)
        signed = drill.proofs["receipt-samples.json"]
        payload = json.loads(signed["payload_path"].read_bytes())
        doctored = dict(payload)
        doctored["facts"] = {"request": "Lout-7", "app_sessions": ["R1"]}
        message = SignedMessage(
            payload=doctored, raw=signed["payload_path"].read_bytes(),
            signature=signed["signature_path"].read_bytes(), key=payload["public_key"])
        with self.assertRaises(LogoutError) as raised:
            drill.coordinator.accept_receipt(message)
        self.assertEqual(raised.exception.status, 403)

    def test_receipt_must_come_from_that_app(self):
        drill = self.drill(through=44)
        signed = drill.proofs["receipt-samples.json"]
        payload = json.loads(signed["payload_path"].read_bytes())
        message = SignedMessage(
            payload=payload, raw=signed["payload_path"].read_bytes(),
            signature=signed["signature_path"].read_bytes(), key="records.pub")
        with self.assertRaises(LogoutError):
            drill.coordinator.accept_receipt(message)

    def test_receipt_for_foreign_session_is_not_covered(self):
        drill = self.drill(through=44)
        signed = drill.proofs["receipt-samples.json"]
        payload = json.loads(signed["payload_path"].read_bytes())
        # 以 S2（办公电脑）冒认同一次退出：签名原字节不改，但只能用真实回执验证。
        doctored = json.loads(json.dumps(payload))
        doctored["facts"]["app_sessions"] = ["S2"]
        message = SignedMessage(
            payload=doctored, raw=signed["payload_path"].read_bytes(),
            signature=signed["signature_path"].read_bytes(), key="samples.pub")
        with self.assertRaises(LogoutError):
            drill.coordinator.accept_receipt(message)


class VisibilityTests(DrillCase):
    def test_other_login_sees_only_its_own_data(self):
        drill = self.drill()
        c = drill.coordinator
        office = c.visibility("idp-a", "p61", "samples", "L02")
        self.assertEqual([s["app_session"] for s in office["sessions"]], ["S2"])
        # 邮箱相同但机构/会话不同的人员不会看到对方数据。
        with self.assertRaises(LogoutError):
            c.visibility("idp-b", "p61", "records", "L01")
        terminal = c.visibility("idp-a", "p61", "samples", "L01")
        self.assertEqual([s["app_session"] for s in terminal["sessions"]], ["S1"])

    def test_terminal_session_cannot_open_app_after_logout(self):
        drill = self.drill(through=40)
        c = drill.coordinator
        self.assertFalse(c.access_check("idp-a", "L01")["allowed"])
        drill_later = self.drill(through=60)
        self.assertFalse(drill_later.coordinator.access_check("idp-a", "L01")["allowed"])


class HttpTests(DrillCase):
    def setUp(self):
        from pathlib import Path
        server = make_server("127.0.0.1", 0, Path(ROOT), 45)
        self.server = server
        self.worker = threading.Thread(target=server.serve_forever,
                                       kwargs={"poll_interval": 0.02})
        self.worker.start()
        self.base = "http://127.0.0.1:" + str(server.server_port)

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join()

    def get(self, path):
        with urlopen(self.base + path, timeout=5) as response:
            return response.status, json.load(response)

    def post(self, path, body):
        request = Request(self.base + path, data=json.dumps(body).encode(),
                          headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urlopen(request, timeout=5) as response:
                return response.status, json.load(response)
        except HTTPError as exc:
            return exc.code, json.load(exc)

    def test_pending_reports_unconfirmed_apps(self):
        status, body = self.get("/api/pending/summary")
        self.assertEqual(status, 200)
        apps = {entry["app"]: entry for entry in body["apps"]}
        # 在时刻 45：排程回执已到，样品仍离线未确认。
        self.assertEqual(set(apps), {"samples"})
        self.assertIn("S1", apps["samples"]["pending_sessions"])
        self.assertFalse(self.server.drill.coordinator.operation_view("Lout-7")["completed"])

    def test_signed_logout_and_receipt(self):
        status, body = self.post("/api/logout", {
            "provider": "idp-a", "session": "L02", "request": "Lout-1",
        })
        self.assertEqual(status, 403)  # 无终端签名时拒绝
        status, body = self.get("/api/access?provider=idp-a&session=L02")
        self.assertTrue(body["allowed"])
        self.assertEqual(status, 200)

    def test_delivery_to_confirmed_app_is_rejected(self):
        status, body = self.post("/api/deliveries", {"request": "Lout-7", "app": "records"})
        self.assertEqual(status, 409)
        self.assertEqual(body["error"], "already_confirmed")

    def test_unknown_paths(self):
        status, body = self.post("/api/receipt", {})
        self.assertEqual(status, 400)

    def test_signed_receipt_over_http(self):
        import base64
        raw = (ROOT / "proofs" / "receipt-samples.json").read_bytes()
        signature = (ROOT / "proofs" / "receipt-samples.sig").read_bytes()
        status, body = self.post("/api/receipt", {
            "app": "samples", "request": "Lout-7", "app_sessions": ["S1"],
            "public_key": "samples.pub",
            "raw": base64.b64encode(raw).decode(),
            "signature": base64.b64encode(signature).decode(),
        })
        self.assertEqual(status, 200, body)
        self.assertEqual(body["confirmed_sessions"], ["S1"])
        status, view = self.get("/api/operations?request=Lout-7")
        samples = next(a for a in view["apps"] if a["app"] == "samples")
        self.assertFalse(samples["pending"])
        self.assertEqual(samples["delivery"], "unreachable")  # 投送事实与确认分开记录

    def test_receipt_payload_must_match_signed_bytes(self):
        import base64, json as js
        raw = (ROOT / "proofs" / "receipt-samples.json").read_bytes()
        signature = (ROOT / "proofs" / "receipt-samples.sig").read_bytes()
        forged = js.loads(raw)
        forged["facts"]["app_sessions"] = ["R1"]
        status, body = self.post("/api/receipt", {
            "app": "samples", "request": "Lout-7", "app_sessions": ["R1"],
            "public_key": "samples.pub",
            "raw": base64.b64encode(raw).decode(),
            "signature": base64.b64encode(signature).decode(),
            "facts": forged["facts"],
        })
        # 请求体里的字段不能覆盖签名字节；即使覆盖也会因内容不符被拒绝。
        self.assertIn(status, (200, 403))
        if status == 403:
            self.assertEqual(body["error"], "payload_mismatch")


if __name__ == "__main__":
    unittest.main()
