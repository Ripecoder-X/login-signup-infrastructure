# Auth Infrastructure

Self-hostable, modular authentication backend. Developers clone this repo,
configure `.env`, deploy it, and connect their existing applications to its
REST API — no authentication logic to implement themselves.

Backend only. No frontend framework required.

## 1. Architecture

```
app/
  core/          Authentication business logic (provider-independent)
  providers/     Database/auth provider adapters (PostgreSQL, Firebase)
  models/        SQLAlchemy models (PostgreSQL provider)
  routes/        Flask REST API (versioned /api/v1)
  services/      Account lifecycle, applications, email abstraction
  middleware/    Security headers, CORS, rate limiting, error handling
  extensions/    SQLAlchemy engine/session
  schemas/       Pydantic request/response validation
```

- Core business logic depends **only** on provider interfaces (`app/providers/base.py`).
- Database-specific code lives entirely inside provider adapters.
- JWT access/refresh tokens, password hashing (Argon2id), and session/refresh-token rotation are provider-independent.
- Multi-application isolation: every table is scoped by `application_id`; tokens carry the `app_id` claim.

## 2. Features

- User registration, login, logout, get/update/delete current user
- Password hashing with **Argon2id** (never plaintext)
- Password change, forgot password, password reset via single-use expiring tokens
- Email verification with expiring, single-use tokens (resend supported)
- Sessions: list active sessions, revoke one, revoke all, track last activity
- Tokens: short-lived JWT access tokens, refresh tokens, **refresh token rotation**, reuse detection (revokes all sessions on reuse)
- Multi-application: register applications, client credentials, per-app origins/roles/permissions/session isolation
- RBAC: roles, permissions, role assignment, permission checking, protected routes
- Rate limiting on auth endpoints, brute-force protection
- CORS, secure cookies, HTTP security headers, audit logging
- Provider abstraction: PostgreSQL (primary) and Firebase adapters
- Docker + Docker Compose deployment
- OpenAPI / Swagger UI at `/docs` and `/api/v1/openapi.yaml`
- Health check at `/health`
- Pytest test suite (integration tests against real PostgreSQL)

## 3. Supported database providers

| Provider | Status | Notes |
|----------|--------|-------|
| PostgreSQL (self-hosted, Supabase, Neon, any compatible) | Fully implemented & tested | Primary provider; all features |
| Firebase | Adapter implemented | Users via Firebase Auth. Sessions, RBAC, audit, and multi-application isolation are **not natively supported** by Firebase Auth and raise `NotSupportedError` (501) with a clear message. Use custom claims for simple authorization. |

## 4. Quick start

### Local development

```bash
git clone https://github.com/Ripecoder-X/login-signup-infrastructure.git
cd login-signup-infrastructure
cp .env.example .env
# edit .env: set DATABASE_URL, SECRET_KEY, etc.

# Create the database (PostgreSQL), then run migrations
DATABASE_URL=... alembic upgrade head

# Run the app
pip install -r requirements.txt
flask --app app.main create_app run --port 8000
# or
python -m gunicorn -b 0.0.0.0:8000 "app.main:create_app()"
```

### Docker Compose

```bash
cp .env.example .env
# edit .env
docker compose up --build
```

The app is available at `http://localhost:8000`. API docs at `http://localhost:8000/docs`.

## 5. Configuration (`.env`)

See `.env.example` for the full list. Key variables:

| Variable | Purpose |
|----------|---------|
| `DATABASE_PROVIDER` | `postgresql` \| `firebase` |
| `DATABASE_URL` | PostgreSQL connection URL |
| `FIREBASE_CREDENTIALS_PATH` | Firebase service account JSON path |
| `SECRET_KEY` | Signing key (generate: `python -c "import secrets; print(secrets.token_urlsafe(32))"`) |
| `ACCESS_TOKEN_EXPIRY` | Access token lifetime seconds (default 900) |
| `REFRESH_TOKEN_EXPIRY` | Refresh token lifetime seconds (default 604800) |
| `SESSION_EXPIRY` | Session lifetime seconds (default 604800) |
| `CORS_ORIGINS` | Comma-separated allowed origins |
| `RATE_LIMIT_AUTH` | Auth endpoint rate limit (default 10/minute) |
| `EMAIL_PROVIDER` | `smtp` \| `log` \| `test` |
| `SMTP_HOST/PORT/USER/PASSWORD` | SMTP delivery |
| `COOKIE_SECURE` | Set `true` in production behind HTTPS |
| `ENVIRONMENT` | `development` \| `staging` \| `production` \| `testing` |
| `LOG_LEVEL` | Logging level |

Configuration is validated at startup; invalid config fails fast.

## 6. API reference

Versioned at `/api/v1`. Full OpenAPI 3.0 spec: `docs/openapi.yaml`
Interactive Swagger UI: `/docs`

### Authentication

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/v1/auth/register` | Register user |
| POST | `/api/v1/auth/login` | Login (access + refresh tokens) |
| POST | `/api/v1/auth/logout` | Revoke a session |
| POST | `/api/v1/auth/refresh` | Rotate access token |
| POST | `/api/v1/auth/forgot-password` | Request reset email |
| POST | `/api/v1/auth/reset-password` | Reset password via token |
| POST | `/api/v1/auth/verify-email` | Verify email via token |

### Users

| Method | Endpoint |
|--------|----------|
| GET | `/api/v1/users/me` |
| PATCH | `/api/v1/users/me` |
| DELETE | `/api/v1/users/me` |
| POST | `/api/v1/users/me/change-password` |

### Sessions

| Method | Endpoint |
|--------|----------|
| GET | `/api/v1/sessions` |
| DELETE | `/api/v1/sessions/{session_id}` |
| DELETE | `/api/v1/sessions` (all) |

### Applications (multi-tenant)

| Method | Endpoint |
|--------|----------|
| GET | `/api/v1/applications` |
| POST | `/api/v1/applications` (returns `client_secret` once) |
| GET | `/api/v1/applications/{app_id}` |
| POST | `/api/v1/applications/{app_id}/rotate-secret` |

### RBAC

| Method | Endpoint |
|--------|----------|
| GET/POST | `/api/v1/roles` |
| POST | `/api/v1/roles/{user_id}/assign-role` |
| DELETE | `/api/v1/roles/{user_id}/roles/{role_id}` |
| GET | `/api/v1/roles/{user_id}/roles` |
| GET/POST | `/api/v1/permissions` |
| POST | `/api/v1/permissions/{role_id}/grant/{permission_id}` |
| GET | `/api/v1/permissions/me` |

Use the `X-App-Id` header (application id or `client_id`) on auth endpoints to
target a specific application. Protected routes derive the application from the
access token's `app_id` claim — clients cannot spoof another app's identity.

## 7. Client integration examples

See `integrations/` for framework-agnostic examples:

- `integrations/javascript/auth-client.js` — vanilla fetch client
- `integrations/python/auth_client.py` — requests-based client
- `integrations/react/AuthProvider.jsx` — React context provider
- `integrations/flask/flask_client.py` — Flask app delegating token verification

Developers can use any HTTP client in any language.

## 8. Deployment

### Docker (single container)

```bash
docker build -t auth-infra .
docker run -p 8000:8000 --env-file .env auth-infra
```

The entrypoint runs `alembic upgrade head` before starting gunicorn.

### Production checklist

- Set `ENVIRONMENT=production` and a strong `SECRET_KEY`
- Set `COOKIE_SECURE=true` and serve behind HTTPS
- Restrict `CORS_ORIGINS` to your domains
- Use a managed PostgreSQL (Supabase, Neon, RDS) or self-hosted
- Rotate application client secrets periodically
- Set `EMAIL_PROVIDER=smtp` with real SMTP credentials

## 9. Security measures

- Argon2id password hashing (no plaintext passwords)
- Refresh tokens stored hashed; never plaintext
- Refresh token rotation + reuse detection (revokes all user sessions on reuse)
- Short-lived JWT access tokens
- Rate limiting on `/api/v1/auth/*` (brute-force protection)
- Generic error messages (no account enumeration)
- Parameterized SQLAlchemy ORM queries (SQL injection protection)
- CORS with configurable origins
- Secure cookie flags (`HttpOnly`, `SameSite=Lax`, optional `Secure`)
- HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options`, `HSTS` in production)
- Audit logging of auth/security events
- No passwords, tokens, or secrets logged or returned in responses
- Multi-application isolation enforced at the data layer

## 10. Tests

```bash
pip install -r requirements.txt
pytest tests/
```

37 integration/unit tests covering registration, login, invalid credentials,
password hashing, email verification, password recovery, token validation,
refresh rotation, session revocation, application isolation, RBAC, rate
limiting, and unauthorized access. Tests run against a real PostgreSQL
database.

## 11. Known limitations & remaining work

- Firebase provider: sessions, RBAC, audit storage, and multi-application
  isolation are not natively supported by Firebase Auth and raise
  `NotSupportedError` (501). Use Firebase custom claims for simple cases.
- Password change does not automatically revoke existing sessions (the old
  access token remains valid until expiry).
- Email delivery uses SMTP/log/test providers; plug in your own ESP by
  implementing `app/services/email_service.py:EmailSender`.
- Refresh tokens are bound to sessions (one refresh token per session).

## 12. License

MIT
