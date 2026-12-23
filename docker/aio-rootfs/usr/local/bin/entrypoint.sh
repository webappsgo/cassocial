#!/bin/bash
set -euo pipefail

if [[ -n "${TZ:-}" && -f "/usr/share/zoneinfo/${TZ}" ]]; then
    ln -snf "/usr/share/zoneinfo/${TZ}" /etc/localtime
    printf '%s\n' "$TZ" > /etc/timezone
fi

mkdir -p /data/db/postgres /data/db/valkey /data/log/postgres /run/postgresql /run/valkey
chown -R postgres:postgres /data/db/postgres /data/log/postgres /run/postgresql
chown -R valkey:valkey /data/db/valkey /run/valkey
chmod 0700 /data/db/postgres
chmod 0755 /run/postgresql
chmod 0770 /run/valkey
export CONFIG_DIR=/config
export DATA_DIR=/data
export LOG_DIR=/data/logs
export BACKUP_DIR=/data/backup

DB_NAME="${DB_NAME:-cassocial}"
DB_USER="${DB_USER:-cassocial}"
if [[ ${#DB_NAME} -gt 63 || ${#DB_USER} -gt 63 || ! "$DB_NAME" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ || ! "$DB_USER" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]]; then
    printf '%s\n' 'DB_NAME and DB_USER must be valid PostgreSQL identifiers of at most 63 characters.' >&2
    exit 1
fi
DB_PASSWORD="${DB_PASSWORD:-$(openssl rand -hex 24)}"
DB_PASSWORD_SQL="${DB_PASSWORD//\'/\'\'}"
export DB_NAME DB_USER
export DATABASE_DRIVER=pgx
export DATABASE_URL="postgres://${DB_USER}@/${DB_NAME}?host=/run/postgresql"

if [[ ! -f /data/db/postgres/PG_VERSION ]]; then
    install -d -o postgres -g postgres -m 0700 /data/db/postgres
    su -s /bin/bash postgres -c 'initdb -D /data/db/postgres --auth-local=trust --auth-host=scram-sha-256'
    cp /usr/share/cassocial/postgres/postgresql.conf /data/db/postgres/postgresql.conf
    chown postgres:postgres /data/db/postgres/postgresql.conf
    su -s /bin/bash postgres -c 'pg_ctl -D /data/db/postgres -l /data/log/postgres/init.log -w start'
    psql -h /run/postgresql -U postgres -d postgres -v ON_ERROR_STOP=1 <<SQL
CREATE USER "$DB_USER" WITH PASSWORD '$DB_PASSWORD_SQL';
CREATE DATABASE "$DB_NAME" OWNER "$DB_USER";
GRANT ALL PRIVILEGES ON DATABASE "$DB_NAME" TO "$DB_USER";
SQL
    su -s /bin/bash postgres -c 'pg_ctl -D /data/db/postgres -m fast -w stop'
fi

exec /usr/bin/supervisord -c /etc/supervisor/supervisord.conf
