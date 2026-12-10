import hashlib
import hmac
import json
import os
import time

import httpx
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel

API_URL = os.environ.get("RESTOREHUB_API_URL", "https://api.restorehub.net/api/v1")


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
    # shortcut: in-memory dedupe, lost on restart and per-process; use Redis/DB in production.
    seen: set[str] = set()

    class WidgetLogin(BaseModel):
        token: str

    @app.post("/auth/widget")
    async def auth_widget(body: WidgetLogin):
        # Never trust the browser's `user`: re-verify the widget JWT server-side (no API key needed).
        async with httpx.AsyncClient(transport=transport, timeout=10) as client:
            r = await client.post(f"{API_URL}/widget/verify-token", json={"token": body.token})
        if r.status_code != 200 or not r.json().get("valid"):
            raise HTTPException(401, "invalid widget token")
        data = r.json()
        server_id = os.environ.get("RESTOREHUB_SERVER_ID")
        if server_id and data.get("serverId") != server_id:
            raise HTTPException(401, "token is for another server")
        # Issue your own session here (cookie/JWT). This sample just returns the identity.
        return {"user": data["user"], "autoPull": data.get("autoPull")}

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
