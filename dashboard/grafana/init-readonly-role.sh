#!/bin/sh
set -eu
set +x

DB_HOST="${DB_HOST:-postgres}"
DB_PORT="${DB_PORT:-5432}"
DB_NAME="${DB_NAME:-vulntriage}"
DB_USER="${DB_USER:-postgres}"
DB_PASSWORD="${DB_PASSWORD}"
GRAFANA_DB_PASSWORD="${GRAFANA_DB_PASSWORD}"

TIMEOUT=60
ELAPSED=0

echo "Waiting for PostgreSQL at ${DB_HOST}:${DB_PORT}..."
while [ $ELAPSED -lt $TIMEOUT ]; do
    if pg_isready -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" >/dev/null 2>&1; then
        echo "PostgreSQL is ready."
        break
    fi
    ELAPSED=$((ELAPSED + 5))
    sleep 5
done

if [ $ELAPSED -ge $TIMEOUT ]; then
    echo "Timeout: PostgreSQL did not become ready within ${TIMEOUT}s" >&2
    exit 1
fi

export PGPASSWORD="$DB_PASSWORD"

echo "Creating dashboard views..."
psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" \
    -v ON_ERROR_STOP=1 \
    -f /dashboard/dashboard-views.sql

echo "Setting up grafana_ro role..."

GRAFANA_PASSWORD_SQL=$(echo "$GRAFANA_DB_PASSWORD" | sed "s/'/''/g")

psql -h "$DB_HOST" -p "$DB_PORT" -U "$DB_USER" -d "$DB_NAME" \
    -v ON_ERROR_STOP=1 \
    -v pwd="$GRAFANA_PASSWORD_SQL" \
    <<'EOSQL'
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM grafana_ro;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM grafana_ro;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA public FROM grafana_ro;
REVOKE ALL ON SCHEMA public FROM grafana_ro;
REVOKE ALL ON DATABASE vulntriage FROM grafana_ro;
DROP ROLE IF EXISTS grafana_ro;

CREATE ROLE grafana_ro LOGIN CONNECTION LIMIT 5;
ALTER ROLE grafana_ro WITH PASSWORD :'pwd';

ALTER ROLE grafana_ro SET default_transaction_read_only = on;
ALTER ROLE grafana_ro SET statement_timeout = '10s';

GRANT USAGE ON SCHEMA public TO grafana_ro;
GRANT SELECT ON dash_scans TO grafana_ro;
GRANT SELECT ON dash_scores TO grafana_ro;
GRANT SELECT ON dash_findings_by_source TO grafana_ro;
GRANT SELECT ON dash_issues TO grafana_ro;
EOSQL

echo "Dashboard initialization complete."
