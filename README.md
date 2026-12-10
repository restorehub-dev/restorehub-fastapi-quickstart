# Restore Hub: FastAPI quickstart

[![CI](https://github.com/restorehub-dev/restorehub-fastapi-quickstart/actions/workflows/ci.yml/badge.svg)](https://github.com/restorehub-dev/restorehub-fastapi-quickstart/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Login with Restore Hub** for a Python backend, using [Authlib](https://docs.authlib.org) with Restore Hub as a
standard OpenID Connect provider, plus a signed webhook receiver.

- `GET /login` -> Restore Hub (discovered from `https://api.restorehub.net/api/oauth2/.well-known/openid-configuration`),
  authorization code + PKCE S256, state and nonce.
- `GET /auth/callback`: exchanges the code, verifies the id_token against the JWKS (iss, aud, exp, nonce), fetches
  `/userinfo` for `guilds`, and stores the user in a signed session cookie.
- `GET /me`: `sub` (the Discord user id), name, email, Restore Hub server id, guilds. `POST /logout` clears it.
- `POST /webhooks/restorehub`: verifies `X-RestoreHub-Signature` (`t=..,v1=..`, HMAC-SHA256 of `"{t}.{rawBody}"`,
  300 s window, `hmac.compare_digest`) on the raw body, then de-duplicates on event `id`.

Your OAuth client (`rhc_...`) is bound to one Restore Hub server: signing in verifies the member on that server.
No client secret = public PKCE client (`token_endpoint_auth_method: none`).

## Run

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env && set -a && . ./.env && set +a
uvicorn app.main:app --reload
pytest -q
```

Create an OAuth client in the dashboard with redirect URI `http://localhost:8000/auth/callback`, then open
http://localhost:8000/login.

## Notes

- Dedupe uses an in-memory set. Use Redis or a DB unique key when you run more than one process.
- The Restore Hub widget is deprecated. Use this OIDC flow for new apps.
- Access tokens last 1 hour. Add `offline_access` to `RESTOREHUB_SCOPE` for a refresh token.
- Dispatch on `event["type"]`: `member.verified`, `member.unverified`, `member.token_revoked`, `member.joined_guild`,
  `member.left_guild`, `member.role_changed`, `pull.completed`, `pull.failed`. See the
  [Express quickstart](https://github.com/restorehub-dev/restorehub-express-webhooks-quickstart) for per-event handlers.

Docs: https://restorehub.net/docs
