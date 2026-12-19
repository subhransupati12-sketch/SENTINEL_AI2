from datetime import datetime, timezone
from typing import Any

from sqlalchemy import text

from backend.database.connection import monitored_engine


class PostgresMonitor:
    """Read-only PostgreSQL collector. It never returns SQL text or credentials."""

    def __init__(self, engine_factory=monitored_engine):
        self.engine_factory = engine_factory

    def _run(self, statement: str, params: dict | None = None) -> list[dict[str, Any]]:
        engine = self.engine_factory()
        with engine.connect() as conn:
            result = conn.execute(text(statement), params or ())
            return [dict(row._mapping) for row in result]

    def status(self) -> dict[str, Any]:
        try:
            rows = self._run("""SELECT current_database() AS database_name,
                current_setting('server_version') AS version,
                pg_database_size(current_database()) AS size_bytes,
                current_setting('max_connections')::int AS max_connections,
                (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()) AS connections,
                (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND state='active') AS active_connections,
                (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND state='idle') AS idle_connections""")
            row = rows[0]
            row.update(status="available", collected_at=datetime.now(timezone.utc).isoformat())
            return row
        except Exception as exc:
            return {"status": "unavailable", "source": "postgresql", "error": _safe_error(exc)}

    def metrics(self) -> dict[str, Any]:
        try:
            row = self._run("""SELECT datname AS database_name, numbackends AS connections,
                xact_commit AS commits, xact_rollback AS rollbacks, deadlocks,
                temp_files, temp_bytes, blks_hit, blks_read,
                CASE WHEN blks_hit + blks_read = 0 THEN NULL
                     ELSE round(100.0 * blks_hit / (blks_hit + blks_read), 2) END AS cache_hit_ratio_pct
                FROM pg_stat_database WHERE datname=current_database()""")[0]
            capacity = self._run("""SELECT current_setting('max_connections')::int AS max_connections,
                (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event IS NOT NULL) AS waiting_connections,
                (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND state='idle in transaction') AS idle_in_transaction,
                (SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND state='active' AND now()-query_start > interval '30 seconds') AS long_running_queries,
                (SELECT count(*) FROM pg_locks WHERE NOT granted) AS lock_waits""")[0]
            row.update(capacity)
            row["connection_utilization_pct"] = round(100 * row["connections"] / max(row["max_connections"], 1), 2)
            row["status"] = "available"
            row["collected_at"] = datetime.now(timezone.utc).isoformat()
            return row
        except Exception as exc:
            return {"status": "unavailable", "source": "postgresql", "error": _safe_error(exc)}

    def connections(self) -> dict[str, Any]:
        try:
            rows = self._run("""SELECT state, count(*) AS count FROM pg_stat_activity
                WHERE datname=current_database() GROUP BY state ORDER BY state""")
            return {"status": "available", "source": "pg_stat_activity", "by_state": rows}
        except Exception as exc:
            return {"status": "unavailable", "source": "postgresql", "error": _safe_error(exc)}

    def queries(self) -> dict[str, Any]:
        try:
            # Return query duration and state only; query strings may contain sensitive data.
            rows = self._run("""SELECT pid, usename, state, wait_event_type, wait_event,
                extract(epoch from (now()-query_start))::int AS duration_seconds,
                CASE WHEN state='active' AND now()-query_start > interval '30 seconds' THEN true ELSE false END AS is_long_running
                FROM pg_stat_activity WHERE datname=current_database() AND pid<>pg_backend_pid()
                ORDER BY query_start NULLS LAST LIMIT 100""")
            return {"status": "available", "source": "pg_stat_activity", "queries": rows}
        except Exception as exc:
            return {"status": "unavailable", "source": "postgresql", "error": _safe_error(exc)}

    def locks(self) -> dict[str, Any]:
        try:
            rows = self._run("""SELECT blocked.pid AS blocked_pid, blocker.pid AS blocking_pid,
                blocked.wait_event_type, blocked.wait_event, now()-blocked.query_start AS wait_duration
                FROM pg_stat_activity blocked JOIN pg_locks bl ON bl.pid=blocked.pid AND NOT bl.granted
                JOIN pg_locks kl ON kl.locktype=bl.locktype AND kl.database IS NOT DISTINCT FROM bl.database
                  AND kl.relation IS NOT DISTINCT FROM bl.relation AND kl.page IS NOT DISTINCT FROM bl.page
                  AND kl.tuple IS NOT DISTINCT FROM bl.tuple AND kl.virtualxid IS NOT DISTINCT FROM bl.virtualxid
                  AND kl.transactionid IS NOT DISTINCT FROM bl.transactionid AND kl.classid IS NOT DISTINCT FROM bl.classid
                  AND kl.objid IS NOT DISTINCT FROM bl.objid AND kl.objsubid IS NOT DISTINCT FROM bl.objsubid
                  AND kl.pid<>bl.pid AND kl.granted
                JOIN pg_stat_activity blocker ON blocker.pid=kl.pid WHERE blocked.datname=current_database() LIMIT 100""")
            return {"status": "available", "source": "pg_locks", "blocking_queries": rows}
        except Exception as exc:
            return {"status": "unavailable", "source": "postgresql", "error": _safe_error(exc)}

    def health(self) -> dict[str, Any]:
        status, metrics = self.status(), self.metrics()
        if status["status"] != "available":
            return {"status": "unavailable", "checks": [], "error": status.get("error")}
        checks = []
        utilization = (metrics.get("connection_utilization_pct") or 0) if metrics["status"] == "available" else None
        if utilization is not None:
            checks.append({"name": "connection_capacity", "status": "critical" if utilization >= 95 else "warning" if utilization >= 80 else "healthy", "value_pct": utilization})
        if metrics.get("lock_waits") is not None:
            checks.append({"name": "lock_waits", "status": "warning" if metrics["lock_waits"] else "healthy", "count": metrics["lock_waits"]})
        if metrics.get("long_running_queries") is not None:
            checks.append({"name": "long_running_queries", "status": "warning" if metrics["long_running_queries"] else "healthy", "count": metrics["long_running_queries"]})
        return {"status": "available", "checks": checks, "database": status["database_name"], "collected_at": status["collected_at"]}


def _safe_error(exc: Exception) -> str:
    # Avoid returning URLs, passwords, or SQL driver detail to clients.
    name = type(exc).__name__
    return "Connection or permission check failed (" + name + "). Verify the read-only account and network access."
