# Client integration examples

This directory contains framework-agnostic examples showing how to connect an
existing application to the auth infrastructure over plain HTTP.

The backend is framework-agnostic: any HTTP client in any language can call it.

## Base URL

All examples assume the auth backend is running at:

```
BASE_URL=http://localhost:8000
```

## Authentication flow (typical)

1. `POST /api/v1/auth/register` - create an account (email verification required)
2. `POST /api/v1/auth/login` - get `access_token` + `refresh_token`
3. Include `Authorization: Bearer <access_token>` on protected requests
4. `POST /api/v1/auth/refresh` - rotate the access token before it expires
5. `POST /api/v1/auth/logout` - revoke a session

## Multi-application

Use the `X-App-Id` header (application id or `client_id`) on
`/api/v1/auth/*` endpoints to target a specific registered application. The
access token itself is scoped to the application it was issued for.
