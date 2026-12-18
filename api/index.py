"""Vercel serverless function entrypoint.

All HTTP requests are routed to this WSGI app by vercel.json.

Configure environment variables in the Vercel project dashboard:
  Settings > Environment Variables

Required variables:
  SECRET_KEY              - signing key (python -c "import secrets; print(secrets.token_urlsafe(32))")
  DATABASE_URL            - PostgreSQL connection URL (Supabase, Neon, RDS, etc.)
                          OR use SUPABASE_PROJECT_REF + SUPABASE_DB_PASSWORD
  SUPABASE_PROJECT_REF    - your Supabase project reference (alternative to DATABASE_URL)
  SUPABASE_DB_PASSWORD    - your Supabase database password
  CORS_ORIGINS            - comma-separated allowed origins (e.g. https://myapp.vercel.app)
  ENVIRONMENT             - production (recommended on Vercel)

Optional variables:
  VERCEL                  - set to 1 automatically by Vercel
  VERCEL_RATE_LIMIT=1     - enable rate limiting (not recommended on serverless)
  EMAIL_PROVIDER          - smtp | log | test (default: log)
  SMTP_*                  - SMTP settings if EMAIL_PROVIDER=smtp
  ACCESS_TOKEN_EXPIRY     - seconds (default: 900)
  REFRESH_TOKEN_EXPIRY    - seconds (default: 604800)

Database migrations:
  Run `alembic upgrade head` against your database before deploying, or use
  your database provider's migration tool. Vercel serverless functions cannot
  run migrations automatically on cold start.

Local development (simulates Vercel):
  VERCEL=1 flask --app app.main create_app run --port 8000
"""

from app.main import create_app

app = create_app()
