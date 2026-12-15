#!/bin/sh
# Entrypoint: wait for DB, run migrations, then start the app.
set -e

# Run database migrations (with retries while DB comes up)
if [ -n "$DATABASE_URL" ]; then
  echo "Running database migrations..."
  for i in $(seq 1 30); do
    if alembic upgrade head; then
      echo "Migrations complete."
      break
    fi
    echo "Database not ready yet ($i/30), retrying in 2s..."
    sleep 2
  done
fi

echo "Starting auth infrastructure..."
exec "$@"
