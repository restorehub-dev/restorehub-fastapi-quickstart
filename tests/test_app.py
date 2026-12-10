import hashlib
import hmac
import json
import time

import urllib.parse

import httpx
from authlib.jose import JsonWebKey, jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.main import create_app, verify_signature

SECRET = "whsec_test"


def sign(raw: bytes, t: int | None = None, secret: str = SECRET) -> str:
    t = t or int(time.time())
    return f"t={t},v1=" + hmac.new(secret.encode(), f"{t}.".encode() + raw, hashlib.sha256).hexdigest()


def test_verify_signature():
    raw = b'{"a":1}'
    assert verify_signature(SECRET, raw, sign(raw))
    assert not verify_signature(SECRET, raw, sign(raw, int(time.time()) - 301))
    assert not verify_signature(SECRET, raw + b" ", sign(raw))
    assert not verify_signature(SECRET, raw, sign(raw, secret="x"))
    assert not verify_signature(SECRET, raw, "junk")


ISSUER = "https://api.restorehub.net/api/oauth2"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
JWK = {**JsonWebKey.import_key(KEY.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo), {"kty": "RSA"}).as_dict(), "kid": "k1", "alg": "RS256", "use": "sig"}


def oidc_mock(seen: dict):
    def handler(req: httpx.Request):
        path = req.url.path
        if path.endswith("/openid-configuration"):
            return httpx.Response(200, json={
                "issuer": ISSUER, "authorization_endpoint": f"{ISSUER}/authorize", "token_endpoint": f"{ISSUER}/token",
                "userinfo_endpoint": f"{ISSUER}/userinfo", "jwks_uri": f"{ISSUER}/.well-known/jwks.json",
                "id_token_signing_alg_values_supported": ["RS256"],
            })
        if path.endswith("/jwks.json"):
            return httpx.Response(200, json={"keys": [JWK]})
        if path.endswith("/token"):
            form = dict(urllib.parse.parse_qsl(req.content.decode()))
            seen["token_form"] = form
            now = int(time.time())
            id_token = jwt.encode(
                {"alg": "RS256", "kid": "k1"},
                {"iss": ISSUER, "aud": "rhc_test", "sub": "42", "iat": now, "exp": now + 600, "nonce": seen["nonce"],
                 "name": "alice", "email": "a@x.test", "restorehub_server_id": "srv_1"},
                PEM,
            ).decode()
            return httpx.Response(200, json={"access_token": "rha_x", "token_type": "Bearer", "expires_in": 3600, "id_token": id_token, "scope": "openid profile email guilds"})
        if path.endswith("/userinfo"):
            assert req.headers["authorization"] == "Bearer rha_x"
            return httpx.Response(200, json={"sub": "42", "guilds": [{"id": "1", "name": "Guild"}]})
        return httpx.Response(404)
    return httpx.MockTransport(handler)


def test_oidc_login_flow():
    seen: dict = {}
    c = TestClient(create_app(oidc_mock(seen)), base_url="http://testserver")
    assert c.get("/me").status_code == 401
    r = c.get("/login", follow_redirects=False)
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(r.headers["location"]).query))
    assert r.headers["location"].startswith(f"{ISSUER}/authorize?")
    assert q["client_id"] == "rhc_test" and q["code_challenge_method"] == "S256" and q["code_challenge"]
    assert q["scope"] == "openid profile email guilds" and q["redirect_uri"] == "http://testserver/auth/callback"
    seen["nonce"] = q["nonce"]
    r = c.get(f"/auth/callback?code=c1&state={q['state']}", follow_redirects=False)
    assert r.status_code == 303
    assert seen["token_form"]["code_verifier"] and seen["token_form"]["client_secret"] == "rhs_test"
    assert c.get("/me").json() == {"sub": "42", "name": "alice", "email": "a@x.test", "server_id": "srv_1", "guilds": [{"id": "1", "name": "Guild"}]}


def test_oidc_rejects_bad_state():
    seen: dict = {}
    c = TestClient(create_app(oidc_mock(seen)))
    c.get("/login", follow_redirects=False)
    assert c.get("/auth/callback?code=c1&state=wrong").status_code == 401


def test_webhook(monkeypatch):
    monkeypatch.setenv("RESTOREHUB_WEBHOOK_SECRET", SECRET)
    c = TestClient(create_app())
    raw = json.dumps({"id": "evt_1", "type": "member.verified", "data": {}}).encode()
    assert c.post("/webhooks/restorehub", content=raw, headers={"x-restorehub-signature": sign(raw)}).json() == {"ok": True}
    assert c.post("/webhooks/restorehub", content=raw, headers={"x-restorehub-signature": sign(raw)}).json() == {"duplicate": True}
    assert c.post("/webhooks/restorehub", content=raw, headers={"x-restorehub-signature": sign(raw, secret="x")}).status_code == 401
