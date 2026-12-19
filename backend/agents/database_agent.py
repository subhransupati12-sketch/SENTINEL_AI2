from backend.agents.base import BaseAgent
from backend.tools.database_monitor import PostgresMonitor


class DatabaseAgent(BaseAgent):
    name = "database-investigation-agent"

    def __init__(self, monitor: PostgresMonitor | None = None):
        self.monitor = monitor or PostgresMonitor()

    def investigate(self, incident_id: str, context: dict) -> dict:
        metrics = self.monitor.metrics()
        if metrics["status"] != "available":
            context_text = " ".join(str(context.get(key) or "") for key in ("title", "summary", "source")).lower()
            db_terms = ("database", "postgres", "sql", "query", "connection", "deadlock", "lock", "pool")
            observed = [term for term in db_terms if term in context_text]
            finding = "Incident context contains database-related signals: " + ", ".join(observed) + "; no live PostgreSQL metrics were available to confirm a database fault." if observed else "No database-specific signal was present in the incident summary, and live PostgreSQL metrics were unavailable."
            return self.result(incident_id, execution_status="partial", data_source="incident-context;monitored-postgresql-unavailable", findings=[finding], evidence=[{"source_status": "unavailable", "reason": "Monitored PostgreSQL metrics could not be collected; no database metrics are inferred."}], confidence=0.25 if observed else 0.1, recommendations=["Check the database source status and correlate the incident timestamp with database connection, lock, and latency metrics."])
        causes, findings, recs, plans = [], [], [], []
        utilization = metrics["connection_utilization_pct"]
        if utilization >= 80:
            evidence = f"Database connection utilization is {utilization}% ({metrics['connections']}/{metrics['max_connections']})."
            findings.append(evidence)
            causes.append("Connection pool saturation or excess concurrent clients")
            recs.append("Inspect application pool sizing and connection leaks before changing database limits.")
            plans.append(self.plan(
                problem="PostgreSQL connection capacity is approaching its configured limit.", evidence=[evidence],
                affected_component=metrics.get("database_name", "PostgreSQL"), severity="CRITICAL" if utilization >= 95 else "HIGH",
                impact="New application connections can be delayed or rejected as available slots run out.", possible_root_cause="Excess concurrent clients or application connections that are not returned to the pool.",
                recommended_solution="Identify the largest connection consumers and pool leaks before considering a limit change.",
                implementation_steps=["Review connection counts by state and application role.", "Compare application pool maximums with PostgreSQL capacity across all replicas.", "Check that every transaction and connection is closed or returned to its pool.", "Test a targeted pool adjustment in staging before production."],
                commands=["SELECT usename, application_name, state, count(*) FROM pg_stat_activity WHERE datname = current_database() GROUP BY usename, application_name, state ORDER BY count(*) DESC;"],
                expected_result="Connection utilization returns below the warning threshold and new requests connect without increasing database saturation.",
                verification_steps=["Compare connection utilization and connection errors before and after the change.", "Confirm all application replicas remain within the reviewed pool budget."],
                confidence=0.88, risk="Increasing max_connections consumes memory and can worsen overload; require capacity review and approval."))
        if metrics.get("long_running_queries", 0):
            evidence = f"{metrics['long_running_queries']} query(ies) have run longer than 30 seconds. Query text is intentionally not collected."
            findings.append(evidence)
            causes.append("Long-running database work may be retaining connections or locks")
            recs.append("Inspect query plans and transaction duration in an approved database console; avoid logging query literals.")
            plans.append(self.plan(
                problem="One or more PostgreSQL queries exceeded the 30-second investigation threshold.", evidence=[evidence],
                affected_component=metrics.get("database_name", "PostgreSQL"), severity="HIGH",
                impact="Long-running work can retain connections and locks, increasing latency for other requests.", possible_root_cause="An inefficient query, missing index, large workload, or blocked transaction may be extending query duration; query text was not collected.",
                recommended_solution="Identify the query safely in the database console, inspect its plan, and optimize it in staging before release.",
                implementation_steps=["Use database monitoring to identify the query owner and duration without copying sensitive literals into application logs.", "Inspect EXPLAIN (ANALYZE, BUFFERS) only in a safe environment with a representative dataset.", "Review indexes, row estimates, and transaction scope.", "Benchmark the proposed change in staging before approval."],
                commands=["SELECT pid, usename, application_name, now() - query_start AS duration, wait_event_type, wait_event FROM pg_stat_activity WHERE datname = current_database() AND state = 'active' AND now() - query_start > interval '30 seconds';"],
                expected_result="The identified workload completes within its expected duration and connection/lock pressure decreases.",
                verification_steps=["Compare query duration and database wait metrics against the same workload baseline.", "Confirm application latency improves without increased CPU, IO, or error rates."], confidence=0.72,
                risk="Query or index changes can alter latency and write cost; validate on representative data and require review."))
        if metrics.get("lock_waits", 0):
            evidence = f"PostgreSQL reports {metrics['lock_waits']} ungranted lock(s)."
            findings.append(evidence)
            causes.append("Lock contention may be delaying transactions")
            recs.append("Inspect the blocking and blocked sessions, then review transaction ordering and scope.")
            plans.append(self.plan(
                problem="PostgreSQL has ungranted locks that may be blocking transactions.", evidence=[evidence],
                affected_component=metrics.get("database_name", "PostgreSQL"), severity="HIGH",
                impact="Blocked transactions can increase request latency and consume application connections.", possible_root_cause="Concurrent transactions may hold conflicting locks for too long or acquire locks in inconsistent order.",
                recommended_solution="Identify blockers and correct transaction scope or ordering; do not terminate sessions without an approved operational decision.",
                implementation_steps=["Inspect blocked and blocking PIDs and their wait duration using the read-only lock view.", "Correlate PIDs with application names and transaction start times.", "Review transaction boundaries and lock acquisition order in the owning service.", "Reproduce the contention in staging and validate the fix."],
                commands=["SELECT blocked.pid AS blocked_pid, blocker.pid AS blocking_pid, blocked.wait_event, now() - blocked.query_start AS wait_duration FROM pg_stat_activity blocked JOIN pg_locks bl ON bl.pid=blocked.pid AND NOT bl.granted JOIN pg_locks kl ON kl.locktype=bl.locktype AND kl.database IS NOT DISTINCT FROM bl.database AND kl.relation IS NOT DISTINCT FROM bl.relation AND kl.pid<>bl.pid AND kl.granted JOIN pg_stat_activity blocker ON blocker.pid=kl.pid WHERE blocked.datname=current_database();"],
                expected_result="Lock waits decline and affected requests complete without data consistency regressions.",
                verification_steps=["Monitor lock waits and deadlock counts during the same workload.", "Run transaction and concurrency tests for the changed code path."], confidence=0.82,
                risk="Terminating a session can roll back work; do not run destructive SQL without an operator-approved playbook."))
        if metrics.get("deadlocks", 0):
            evidence = f"PostgreSQL's cumulative deadlock counter is {metrics['deadlocks']} since statistics were last reset; the counter alone does not establish when deadlocks occurred."
            findings.append(evidence)
            causes.append("Concurrent transactions are contending for locks")
            recs.append("Review transaction lock ordering and keep transactions short; validate in staging before release.")
            plans.append(self.plan(
                problem="PostgreSQL's deadlock counter is nonzero; current incident correlation is unconfirmed.", evidence=[evidence],
                affected_component=metrics.get("database_name", "PostgreSQL"), severity="HIGH",
                impact="Deadlocks can roll back one transaction, but this cumulative counter does not prove a current user impact.", possible_root_cause="Concurrent transactions may acquire the same locks in different orders; inspect timestamped deadlock logs to confirm.",
                recommended_solution="Make transaction lock acquisition order consistent and keep the transaction scope minimal.",
                implementation_steps=["Correlate deadlock timestamps with application request failures.", "Inspect the database deadlock report in the database console; the monitor intentionally does not collect query text.", "Update transaction ordering or add bounded retry handling only for safe idempotent operations.", "Run concurrent integration tests before deploying."],
                commands=["SELECT deadlocks, xact_commit, xact_rollback FROM pg_stat_database WHERE datname = current_database();"],
                expected_result="Timestamped evidence confirms whether deadlocks are current, and any validated fix stops new deadlock events under the reproduced workload.",
                verification_steps=["Compare deadlock counters over equal workload windows.", "Verify retry paths are idempotent and monitor rollback/error rates."], confidence=0.48,
                risk="Retries can duplicate non-idempotent operations; changes require transaction-safety review."))
        severity = "CRITICAL" if utilization >= 95 else "HIGH" if plans else "LOW"
        return self.result(incident_id, execution_status="completed", data_source="pg_stat_database, pg_stat_activity, pg_locks", severity=severity, confidence=0.88 if plans else 0.45, findings=findings or ["Collected live PostgreSQL metrics; no configured database threshold was exceeded."], evidence=[{"type": "postgres_metrics", "metrics": metrics}], possible_root_causes=causes, recommendations=recs or ["No database threshold breach was observed; continue monitoring and compare against the normal workload baseline."], solution_plans=plans)
