#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres --set=monitor_password="$MONITOR_DB_PASSWORD" <<'SQL'
CREATE ROLE monitor LOGIN PASSWORD :'monitor_password';
CREATE DATABASE sample_app;
GRANT CONNECT ON DATABASE sample_app TO monitor;
GRANT pg_monitor TO monitor;
SQL
