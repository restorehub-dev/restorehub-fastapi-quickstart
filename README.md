# Restore Hub: FastAPI quickstart

[![CI](https://github.com/restorehub-dev/restorehub-fastapi-quickstart/actions/workflows/ci.yml/badge.svg)](https://github.com/restorehub-dev/restorehub-fastapi-quickstart/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Two endpoints for a Python backend behind the [Restore Hub](https://restorehub.net) "Login with Discord" widget:

- `POST /auth/widget` `{ "token": "<widget JWT>" }`: re-verifies the token with `POST /api/v1/widget/verify-token`
  (no API key needed) and checks `serverId`. Never trust the `user` object the browser hands you.
- `POST /webhooks/restorehub`: verifies `X-RestoreHub-Signature` (`t=..,v1=..`, HMAC-SHA256 of `"{t}.{rawBody}"`,
  300 s window, `hmac.compare_digest`) on the raw body, then de-duplicates on event `id`.

## Run

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env && set -a && . ./.env && set +a
uvicorn app.main:app --reload
pytest -q
```

Front end (any page on an allowed origin):

```html
<script src="https://restorehub.net/widget.js"></script>
<script>
  RestoreHub.init({ serverSlug: "your-server", onSuccess: ({ token }) =>
    fetch("/auth/widget", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ token }) }) });
  RestoreHub.open();
</script>
```

## Notes

- Dedupe uses an in-memory set. Use Redis or a DB unique key when you run more than one process.
- The `restorehub` PyPI SDK is not published yet, so this uses `httpx` directly. Swap in the SDK when it ships.
- Dispatch on `event["type"]`: `member.verified`, `member.unverified`, `member.token_revoked`, `member.joined_guild`,
  `member.left_guild`, `member.role_changed`, `pull.completed`, `pull.failed`. See the
  [Express quickstart](https://github.com/restorehub-dev/restorehub-express-webhooks-quickstart) for per-event handlers.

Docs: https://restorehub.net/docs
