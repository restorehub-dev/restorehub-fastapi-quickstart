import hashlib
import hmac
import json
import time

import httpx
from fastapi.testclient import TestClient

from app.main import create_app, verify_signature

SECRET = "whsec_test"


def sign(raw: bytes, t: int | None = None, secret: str = SECRET) -> str:
    t = t or int(time.time())
    return f"t={t},v1=" + hmac.new(secret.encode(), f"{t}.".encode() + raw, hashlib.sha256).hexdigest()


def mock(valid=True, server_id="srv_1"):
    def handler(req: httpx.Request):
        assert req.url.path.endswith("/widget/verify-token")
        assert json.loads(req.content) == {"token": "jwt"}
        return httpx.Response(200, json={"valid": valid, "serverId": server_id, "user": {"id": "123456789012345678", "username": "u"}, "autoPull": {"attempted": False, "result": None, "reason": None}})
    return httpx.MockTransport(handler)


def test_verify_signature():
    raw = b'{"a":1}'
    assert verify_signature(SECRET, raw, sign(raw))
    assert not verify_signature(SECRET, raw, sign(raw, int(time.time()) - 301))
    assert not verify_signature(SECRET, raw + b" ", sign(raw))
    assert not verify_signature(SECRET, raw, sign(raw, secret="x"))
    assert not verify_signature(SECRET, raw, "junk")


def test_auth_widget(monkeypatch):
    monkeypatch.setenv("RESTOREHUB_SERVER_ID", "srv_1")
    c = TestClient(create_app(mock()))
    r = c.post("/auth/widget", json={"token": "jwt"})
    assert r.status_code == 200 and r.json()["user"]["id"] == "123456789012345678"
    assert TestClient(create_app(mock(valid=False))).post("/auth/widget", json={"token": "jwt"}).status_code == 401
    assert TestClient(create_app(mock(server_id="other"))).post("/auth/widget", json={"token": "jwt"}).status_code == 401


def test_webhook(monkeypatch):
    monkeypatch.setenv("RESTOREHUB_WEBHOOK_SECRET", SECRET)
    c = TestClient(create_app())
    raw = json.dumps({"id": "evt_1", "type": "member.verified", "data": {}}).encode()
    assert c.post("/webhooks/restorehub", content=raw, headers={"x-restorehub-signature": sign(raw)}).json() == {"ok": True}
    assert c.post("/webhooks/restorehub", content=raw, headers={"x-restorehub-signature": sign(raw)}).json() == {"duplicate": True}
    assert c.post("/webhooks/restorehub", content=raw, headers={"x-restorehub-signature": sign(raw, secret="x")}).status_code == 401
