import asyncio
import logging
from datetime import datetime, timedelta, timezone
from hashlib import sha256

from sqlalchemy import delete, select

from backend.config import get_settings
from backend.database.models import AuditLog, Incident, IncidentEvent, MonitoringMetric
from backend.database.session import session_scope
from backend.services.investigation_service import run_incident_investigation
from backend.services.log_analysis_service import enqueue_detected_logs
from backend.monitoring.telemetry import DATABASE_SOURCE_AVAILABLE, HOST_SOURCE_AVAILABLE
from backend.services.realtime import event_hub
from backend.tools.database_monitor import PostgresMonitor
from backend.tools.log_reader import analyze_logs
from backend.tools.prometheus_monitor import PrometheusMonitor
from backend.tools.metrics_collector import collect_host_metrics

logger = logging.getLogger(__name__)
_investigations: set[asyncio.Task] = set()


def _schedule_investigation(payload: dict):
    task = asyncio.create_task(run_incident_investigation(payload), name=f"investigate-{payload['id']}")
    _investigations.add(task)
    task.add_done_callback(_investigations.discard)


async def _announce_incident(payload: dict):
    await event_hub.publish("incident.created", payload)
    _schedule_investigation(payload)


def _persist_snapshot(source: str, metrics: dict) -> None:
    if not get_settings().platform_database_url:
        return
    try:
        with session_scope() as db:
            for name, value in metrics.items():
                if isinstance(value, (int, float)) and name not in {"pid"}:
                    db.add(MonitoringMetric(source=source, metric_name=name, value=float(value), collected_at=datetime.now(timezone.utc)))
            db.execute(delete(MonitoringMetric).where(MonitoringMetric.collected_at < datetime.now(timezone.utc) - timedelta(days=30)))
    except Exception as exc:
        logger.info("Metric persistence skipped: %s", type(exc).__name__)


def _persist_incident(source: str, title: str, severity: str, summary: str, rule: str) -> dict | None:
    if not get_settings().platform_database_url:
        return None
    fingerprint = sha256(f"{source}:{rule}".encode()).hexdigest()
    try:
        with session_scope() as db:
            incident = db.scalar(select(Incident).where(Incident.fingerprint == fingerprint))
            if incident and incident.status != "RESOLVED":
                return None
            if incident:
                incident.status = "OPEN"
                incident.severity = severity
                incident.summary = summary
            else:
                incident = Incident(title=title, severity=severity, source=source, summary=summary, fingerprint=fingerprint)
                db.add(incident)
                db.flush()
            db.add(IncidentEvent(incident_id=incident.id, event_type="detected", payload={"rule": rule, "summary": summary}))
            return {"id": incident.id, "title": title, "severity": severity, "status": "OPEN", "source": source, "summary": summary, "created_at": incident.created_at.isoformat() if incident.created_at else None}
    except Exception as exc:
        logger.info("Incident persistence skipped: %s", type(exc).__name__)
        return None


async def collect_once(*, detailed: bool = True) -> dict:
    settings = get_settings()
    db_monitor = PostgresMonitor()
    db_status = await asyncio.to_thread(db_monitor.status)
    db_metrics = await asyncio.to_thread(db_monitor.metrics) if detailed else {"status": "not_collected"}
    host_metrics = await asyncio.to_thread(PrometheusMonitor(settings.prometheus_url).collect) if settings.prometheus_url else await asyncio.to_thread(collect_host_metrics)
    DATABASE_SOURCE_AVAILABLE.set(1 if db_status.get("status") == "available" else 0)
    HOST_SOURCE_AVAILABLE.set(1 if host_metrics.get("status") == "available" else 0)
    log_metrics = await asyncio.to_thread(analyze_logs, settings.log_file, 500) if detailed else {"status": "not_collected"}
    if detailed and log_metrics.get("error_events"):
        enqueue_detected_logs(log_metrics["error_events"])
    snapshot = {"database": {"status": db_status.get("status"), "metrics": db_metrics}, "infrastructure": host_metrics, "logs": {"status": log_metrics.get("status"), "error_count": len(log_metrics.get("error_events", [])), "warning_count": len(log_metrics.get("warnings", []))}, "collected_at": datetime.now(timezone.utc).isoformat()}
    await event_hub.publish("monitoring.snapshot", snapshot)
    if detailed and log_metrics.get("status") == "available" and len(log_metrics.get("error_events", [])) >= 5:
        incident = await asyncio.to_thread(_persist_incident, "application-logs", "Application error spike", "HIGH", f"{len(log_metrics['error_events'])} error log entries were found in the latest scan.", "application-error-spike")
        if incident:
            await _announce_incident(incident)
    if db_metrics.get("status") == "available":
        await asyncio.to_thread(_persist_snapshot, "monitored-postgresql", db_metrics)
        if db_metrics.get("connection_utilization_pct", 0) >= 80:
            incident = await asyncio.to_thread(_persist_incident, "monitored-postgresql", "PostgreSQL connection utilization high", "CRITICAL" if db_metrics["connection_utilization_pct"] >= 95 else "HIGH", f"Connection usage is {db_metrics['connection_utilization_pct']}%.", "connection-saturation")
            if incident:
                await _announce_incident(incident)
        for name, label in (("lock_waits", "PostgreSQL lock contention"), ("long_running_queries", "Long-running PostgreSQL queries")):
            if db_metrics.get(name, 0) > 0:
                incident = await asyncio.to_thread(_persist_incident, "monitored-postgresql", label, "HIGH", f"Observed {db_metrics[name]} {name.replace('_', ' ')}.", name)
                if incident:
                    await _announce_incident(incident)
    if host_metrics.get("status") == "available":
        await asyncio.to_thread(_persist_snapshot, "local-host", host_metrics)
        for metric in ("cpu_pct", "memory_pct", "disk_pct"):
            if host_metrics.get(metric) is not None and host_metrics[metric] >= 90:
                incident = await asyncio.to_thread(_persist_incident, "local-host", f"Host {metric.removesuffix('_pct')} utilization high", "HIGH", f"Host {metric} is {host_metrics[metric]}%.", metric)
                if incident:
                    await _announce_incident(incident)
    return snapshot


async def run_monitoring(stop: asyncio.Event):
    settings = get_settings()
    last_detailed = 0.0
    while not stop.is_set():
        now = asyncio.get_running_loop().time()
        detailed = now - last_detailed >= settings.poll_metrics_seconds
        if detailed:
            last_detailed = now
        try:
            await collect_once(detailed=detailed)
        except Exception:
            logger.exception("Monitoring collection failed")
        interval = settings.poll_health_seconds
        try:
            await asyncio.wait_for(stop.wait(), timeout=interval)
        except asyncio.TimeoutError:
            pass
