import hashlib
import hmac
import json
import os
import time

import httpx
from authlib.integrations.starlette_client import OAuth, OAuthError
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import RedirectResponse
from starlette.middleware.sessions import SessionMiddleware

ISSUER = os.environ.get("RESTOREHUB_ISSUER", "https://api.restorehub.net/api/oauth2")


def verify_signature(secret: str, raw: bytes, header: str | None, tolerance: int = 300, now: float | None = None) -> bool:
    """X-RestoreHub-Signature: t=<unix>,v1=<hex HMAC-SHA256 of f"{t}.{raw}">."""
    if not secret or not header:
        return False
    parts = dict(p.strip().split("=", 1) for p in header.split(",") if "=" in p)
    t, v1 = parts.get("t"), parts.get("v1")
    if not t or not v1 or not t.isdigit() or abs((now or time.time()) - int(t)) > tolerance:
        return False
    expected = hmac.new(secret.encode(), f"{t}.".encode() + raw, hashlib.sha256).hexdigest()
    return hmac.compare_digest(v1, expected)


def create_app(transport: httpx.AsyncBaseTransport | None = None) -> FastAPI:
    app = FastAPI(title="Restore Hub FastAPI quickstart")
    # Signed cookie session: holds PKCE verifier/state/nonce during login, then the user.
    app.add_middleware(SessionMiddleware, secret_key=os.environ["SESSION_SECRET"], https_only=os.environ.get("HTTPS_ONLY") == "1")

    # Login with Restore Hub: standard OIDC (discovery, code + PKCE S256, id_token checked against JWKS + nonce).
    oauth = OAuth()
    secret = os.environ.get("RESTOREHUB_CLIENT_SECRET") or None
    oauth.register(
        "restorehub",
        client_id=os.environ["RESTOREHUB_CLIENT_ID"],
        client_secret=secret,
        server_metadata_url=f"{ISSUER}/.well-known/openid-configuration",
        code_challenge_method="S256",
        client_kwargs={
            "scope": os.environ.get("RESTOREHUB_SCOPE", "openid profile email guilds"),
            # No secret = public PKCE client.
            "token_endpoint_auth_method": "client_secret_post" if secret else "none",
            **({"transport": transport} if transport else {}),
        },
    )

    @app.get("/login")
    async def login(request: Request):
        return await oauth.restorehub.authorize_redirect(request, str(request.url_for("auth_callback")))

    @app.get("/auth/callback")
    async def auth_callback(request: Request):
        try:
            token = await oauth.restorehub.authorize_access_token(request)
        except OAuthError as e:
            raise HTTPException(401, e.error) from e
        claims = token["userinfo"]  # verified id_token claims; sub = Discord user id
        # guilds come from /userinfo (with the guilds scope), not the id_token.
        info = await oauth.restorehub.userinfo(token=token)
        request.session["user"] = {
            "sub": claims["sub"],
            "name": claims.get("name"),
            "email": claims.get("email"),
            "server_id": claims.get("restorehub_server_id"),
            "guilds": [{"id": g.get("id"), "name": g.get("name")} for g in info.get("guilds") or []],
        }
        return RedirectResponse("/me", 303)

    @app.get("/me")
    async def me(request: Request):
        user = request.session.get("user")
        if not user:
            raise HTTPException(401, "not signed in: visit /login")
        return user

    @app.post("/logout")
    async def logout(request: Request):
        request.session.clear()
        return {"ok": True}

    # shortcut: in-memory dedupe, lost on restart and per-process; use Redis/DB in production.
    seen: set[str] = set()

    @app.post("/webhooks/restorehub")
    async def webhook(request: Request):
        raw = await request.body()
        if not verify_signature(os.environ.get("RESTOREHUB_WEBHOOK_SECRET", ""), raw, request.headers.get("x-restorehub-signature")):
            raise HTTPException(401, "bad signature")
        event = json.loads(raw)
        if event["id"] in seen:
            return {"duplicate": True}
        print("restorehub event", event["type"], event.get("data"))  # dispatch on event["type"] here
        seen.add(event["id"])
        return {"ok": True}

    return app


app = create_app()
