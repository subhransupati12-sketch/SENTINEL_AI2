import asyncio
from datetime import datetime, timezone
from hashlib import sha256
from typing import Annotated
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import desc, select

from backend.agents.database_agent import DatabaseAgent
from backend.config import get_settings
from backend.database.models import AgentExecution, AgentFinding, AuditLog, Incident, IncidentEvent, InvestigationReport, LogEvent, MonitoringMetric
from backend.database.session import session_scope
from backend.orchestrator.workflow import AGENTS
from backend.schemas.common import AgentFindingOut, AgentInfoOut, IncidentCreate, IncidentDetailsOut, IncidentOut, IncidentStatusUpdate, InvestigationReportOut
from backend.schemas.log_analysis import LogAnalyzeRequest
from backend.tools.database_monitor import PostgresMonitor
from backend.tools.metrics_collector import collect_host_metrics
from backend.services.realtime import event_hub
from backend.services.log_analysis_service import analyze_log_event, generate_log_assessment, redact_log_text, _persist_assessment
from backend.services.investigation_service import run_incident_investigation

router = APIRouter(prefix="/api/v1")
db_monitor = PostgresMonitor()


def require_auth():
    """Local development is open only to loopback; deployments must configure API_KEY."""
    from fastapi import Request
    from fastapi.security.utils import get_authorization_scheme_param

    async def dependency(request: Request):
        settings = get_settings()
        scheme, token = get_authorization_scheme_param(request.headers.get("Authorization"))
        if settings.api_key:
            import secrets
            if scheme.lower() != "bearer" or not secrets.compare_digest(token, settings.api_key.get_secret_value()):
                raise HTTPException(status_code=401, detail="Valid bearer token required")
        elif settings.environment.lower() != "development" or request.client is None or request.client.host not in {"127.0.0.1", "::1", "testclient"}:
            raise HTTPException(status_code=503, detail="Configure API_KEY before exposing the API")
    return dependency


auth = Depends(require_auth())


def _db():
    try:
        context = session_scope()
        session = context.__enter__()
        return context, session
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Platform PostgreSQL storage is unavailable. Configure DATABASE_URL and apply migrations.") from exc


def _close(context, error=None):
    try:
        if error:
            try:
                context.__exit__(type(error), error, error.__traceback__)
            except type(error):
                pass
        else:
            context.__exit__(None, None, None)
    except Exception as exc:
        raise HTTPException(status_code=503, detail="Platform PostgreSQL storage operation failed.") from exc


def _incident_or_404(db, incident_id: str) -> Incident:
    row = db.get(Incident, incident_id)
    if not row:
        raise HTTPException(status_code=404, detail="Incident not found")
    return row


@router.get("/incidents", response_model=list[IncidentOut], dependencies=[auth])
def list_incidents(limit: Annotated[int, Query(ge=1, le=200)] = 50, offset: Annotated[int, Query(ge=0)] = 0, status: str | None = None):
    context, db = _db()
    try:
        query = select(Incident).order_by(desc(Incident.created_at)).limit(limit).offset(offset)
        if status:
            if status not in {"OPEN", "INVESTIGATING", "RESOLVED", "ACKNOWLEDGED"}:
                raise HTTPException(status_code=422, detail="Invalid incident status")
            query = query.where(Incident.status == status)
        rows = db.scalars(query).all()
        _close(context)
        return rows
    except Exception as exc:
        _close(context, exc)
        raise


@router.post("/incidents", response_model=IncidentOut, status_code=201, dependencies=[auth])
async def create_incident(body: IncidentCreate):
    fingerprint = sha256(f"manual:{body.title}:{uuid4()}".encode()).hexdigest()
    context, db = _db()
    try:
        incident = Incident(title=body.title, severity=body.severity, source=body.source, summary=body.summary, fingerprint=fingerprint)
        db.add(incident)
        db.flush()
        db.add(IncidentEvent(incident_id=incident.id, event_type="created", payload={"source": body.source}))
        db.add(AuditLog(actor="api-user", action="incident.created", resource=incident.id, details={"severity": body.severity}))
        db.flush()
        result = IncidentOut.model_validate(incident)
        _close(context)
    except Exception as exc:
        _close(context, exc)
        raise
    await event_hub.publish("incident.created", result.model_dump(mode="json"))
    return result


@router.get("/incidents/{incident_id}", response_model=IncidentOut, dependencies=[auth])
def get_incident(incident_id: str):
    context, db = _db()
    try:
        result = IncidentOut.model_validate(_incident_or_404(db, incident_id))
        _close(context)
        return result
    except Exception as exc:
        _close(context, exc)
        raise


@router.patch("/incidents/{incident_id}", response_model=IncidentOut, dependencies=[auth])
async def update_incident(incident_id: str, body: IncidentStatusUpdate):
    context, db = _db()
    try:
        incident = _incident_or_404(db, incident_id)
        before = incident.status
        incident.status = body.status
        db.add(IncidentEvent(incident_id=incident.id, event_type="status_changed", payload={"from": before, "to": body.status}))
        db.add(AuditLog(actor="api-user", action="incident.status_changed", resource=incident.id, details={"from": before, "to": body.status}))
        db.flush()
        result = IncidentOut.model_validate(incident)
        _close(context)
    except Exception as exc:
        _close(context, exc)
        raise
    await event_hub.publish("incident.updated", result.model_dump(mode="json"))
    return result


async def _investigate(incident_id: str, refresh: bool):
    context, db = _db()
    try:
        incident = _incident_or_404(db, incident_id)
        payload = {"id": incident.id, "title": incident.title, "severity": incident.severity, "summary": incident.summary, "source": incident.source, "created_at": incident.created_at.isoformat() if incident.created_at else None}
        _close(context)
    except Exception as exc:
        _close(context, exc)
        raise
    return await run_incident_investigation(payload, refresh=refresh)


@router.post("/incidents/{incident_id}/investigate", dependencies=[auth])
async def investigate_incident(incident_id: str, refresh: bool = False):
    return await _investigate(incident_id, refresh)


@router.post("/incidents/{incident_id}/refresh", dependencies=[auth])
async def refresh_investigation(incident_id: str):
    return await _investigate(incident_id, True)


@router.get("/incidents/{incident_id}/findings", response_model=list[AgentFindingOut], dependencies=[auth])
def get_findings(incident_id: str):
    context, db = _db()
    try:
        _incident_or_404(db, incident_id)
        rows = db.scalars(select(AgentFinding).where(AgentFinding.incident_id == incident_id).order_by(AgentFinding.timestamp)).all()
        output = [{"agent_name": x.agent_name, "incident_id": x.incident_id, "timestamp": x.timestamp, "findings": x.findings, "evidence": x.evidence, "shared_evidence": x.shared_evidence or [], "cross_agent_observations": x.cross_agent_observations or [], "collaboration_status": "shared" if x.shared_evidence else "reviewed_no_overlap", "severity": x.severity, "confidence": x.confidence, "possible_root_causes": x.hypotheses, "recommendations": x.recommendations, "solution_plans": x.solution_plans or [], "execution_status": x.execution_status, "data_source": x.data_source} for x in rows]
        _close(context)
        return output
    except Exception as exc:
        _close(context, exc)
        raise


@router.get("/incidents/{incident_id}/report", response_model=InvestigationReportOut, dependencies=[auth])
def get_report(incident_id: str):
    context, db = _db()
    try:
        _incident_or_404(db, incident_id)
        report = db.scalar(select(InvestigationReport).where(InvestigationReport.incident_id == incident_id))
        if not report:
            raise HTTPException(status_code=404, detail="No investigation report is available yet")
        data = {"incident_id": report.incident_id, "incident_summary": report.incident_summary, "severity": report.severity, "probable_root_cause": report.probable_root_cause, "confirmed_facts": report.confirmed_facts, "hypotheses": report.hypotheses, "supporting_evidence": report.supporting_evidence, "contributing_factors": report.contributing_factors, "affected_services": report.affected_services, "cross_agent_observations": report.cross_agent_observations, "recommendations": report.recommendations, "validation_steps": report.validation_steps, "rollback_guidance": report.rollback_guidance, "remaining_risks": report.remaining_risks, "solution_plan": report.solution_plan, "generated_by": report.generated_by, "confidence": report.confidence, "created_at": report.created_at}
        _close(context)
        return data
    except Exception as exc:
        _close(context, exc)
        raise


@router.get("/incidents/{incident_id}/details", response_model=IncidentDetailsOut, dependencies=[auth])
def get_incident_details(incident_id: str):
    context, db = _db()
    try:
        incident = _incident_or_404(db, incident_id)
        events = db.scalars(select(IncidentEvent).where(IncidentEvent.incident_id == incident_id).order_by(IncidentEvent.created_at)).all()
        executions = db.scalars(select(AgentExecution).where(AgentExecution.incident_id == incident_id).order_by(AgentExecution.started_at, AgentExecution.agent_name)).all()
        findings = db.scalars(select(AgentFinding).where(AgentFinding.incident_id == incident_id).order_by(AgentFinding.timestamp)).all()
        report = db.scalar(select(InvestigationReport).where(InvestigationReport.incident_id == incident_id))
        payload = {
            "incident": IncidentOut.model_validate(incident).model_dump(mode="json"),
            "timeline": [{"event_type": event.event_type, "payload": event.payload, "created_at": event.created_at.isoformat()} for event in events],
            "executions": [{"agent_name": execution.agent_name, "status": execution.status, "started_at": execution.started_at.isoformat(), "finished_at": execution.finished_at.isoformat() if execution.finished_at else None} for execution in executions],
            "findings": [{"agent_name": row.agent_name, "incident_id": row.incident_id, "timestamp": row.timestamp.isoformat(), "findings": row.findings or [], "evidence": row.evidence or [], "shared_evidence": row.shared_evidence or [], "cross_agent_observations": row.cross_agent_observations or [], "collaboration_status": "shared" if row.shared_evidence else "reviewed_no_overlap", "severity": row.severity, "confidence": row.confidence, "possible_root_causes": row.hypotheses or [], "recommendations": row.recommendations or [], "solution_plans": row.solution_plans or [], "execution_status": row.execution_status, "data_source": row.data_source} for row in findings],
            "report": None,
        }
        if report:
            payload["report"] = {"incident_id": report.incident_id, "incident_summary": report.incident_summary, "severity": report.severity, "probable_root_cause": report.probable_root_cause, "confirmed_facts": report.confirmed_facts or [], "hypotheses": report.hypotheses or [], "supporting_evidence": report.supporting_evidence or [], "contributing_factors": report.contributing_factors or [], "affected_services": report.affected_services or [], "cross_agent_observations": report.cross_agent_observations or [], "recommendations": report.recommendations or [], "validation_steps": report.validation_steps or [], "rollback_guidance": report.rollback_guidance or [], "remaining_risks": report.remaining_risks or [], "solution_plan": report.solution_plan, "generated_by": report.generated_by, "confidence": report.confidence, "created_at": report.created_at.isoformat()}
        _close(context)
        return payload
    except Exception as exc:
        _close(context, exc)
        raise


@router.get("/metrics", dependencies=[auth])
async def metrics():
    database, host = await asyncio.gather(asyncio.to_thread(db_monitor.metrics), asyncio.to_thread(collect_host_metrics))
    try:
        context, db = _db()
        try:
            stored = db.scalar(select(MonitoringMetric).order_by(desc(MonitoringMetric.collected_at)).limit(1))
            _close(context)
        except Exception as exc:
            _close(context, exc)
            stored = None
    except HTTPException:
        # Live collection is useful even before the platform-store schema is configured.
        stored = None
    return {"database": database, "infrastructure": host, "latest_persisted_metric_at": stored.collected_at if stored else None}


def _log_event_out(row: LogEvent) -> dict:
    return {"id": row.id, "source": row.source, "service": row.service, "level": row.severity, "message": row.message, "occurred_at": row.occurred_at, "detected_at": row.detected_at, "analysis_status": row.analysis_status, "analysis": row.analysis, "persisted": True}


@router.get("/logs", dependencies=[auth])
def list_log_events(limit: Annotated[int, Query(ge=1, le=200)] = 50, offset: Annotated[int, Query(ge=0)] = 0, analysis_status: str | None = None):
    context, db = _db()
    try:
        query = select(LogEvent).order_by(desc(LogEvent.detected_at)).limit(limit).offset(offset)
        if analysis_status:
            if analysis_status not in {"pending", "completed", "fallback"}:
                raise HTTPException(status_code=422, detail="Invalid analysis status")
            query = query.where(LogEvent.analysis_status == analysis_status)
        rows = db.scalars(query).all()
        output = [_log_event_out(row) for row in rows]
        _close(context)
        return output
    except Exception as exc:
        _close(context, exc)
        raise


@router.post("/logs/analyze", dependencies=[auth])
async def analyze_submitted_log(body: LogAnalyzeRequest):
    event = body.model_dump(mode="json")
    event["message"] = redact_log_text(event["message"])
    return await analyze_log_event(event)


@router.get("/logs/{log_id}", dependencies=[auth])
def get_log_event(log_id: str):
    context, db = _db()
    try:
        row = db.get(LogEvent, log_id)
        if not row:
            raise HTTPException(status_code=404, detail="Log event not found")
        output = _log_event_out(row)
        _close(context)
        return output
    except Exception as exc:
        _close(context, exc)
        raise


@router.post("/logs/{log_id}/analyze", dependencies=[auth])
async def reanalyze_log_event(log_id: str):
    context, db = _db()
    try:
        row = db.get(LogEvent, log_id)
        if not row:
            raise HTTPException(status_code=404, detail="Log event not found")
        event = {"id": row.id, "source": row.source, "service": row.service, "level": row.severity, "message": row.message, "occurred_at": row.occurred_at.isoformat()}
        row.analysis_status = "pending"
        row.analysis = None
        _close(context)
    except Exception as exc:
        _close(context, exc)
        raise
    analysis = await generate_log_assessment(event)
    await asyncio.to_thread(_persist_assessment, log_id, analysis)
    result = {**event, "analysis_status": analysis["analysis_status"], "analysis": analysis, "persisted": True}
    await event_hub.publish("log.analysis.completed", result)
    return result


@router.get("/agents", response_model=list[AgentInfoOut], dependencies=[auth])
def list_agents():
    settings = get_settings()
    sources = {
        "log-analysis-agent": bool(settings.log_file or settings.loki_url or settings.azure_log_analytics_workspace_id),
        "database-investigation-agent": bool(settings.monitored_database_url),
        "infrastructure-agent": True,
        "deployment-agent": bool(settings.deployment_events_url),
        "dependency-agent": bool(settings.service_health_urls),
    }
    responsibilities = {
        "log-analysis-agent": "Inspects configured logs and incident text for error patterns and affected services.",
        "database-investigation-agent": "Checks PostgreSQL metrics or database-related incident evidence.",
        "infrastructure-agent": "Checks host/Prometheus metrics or infrastructure signals in incident context.",
        "deployment-agent": "Correlates deployment events when available and otherwise records that release history is unverified.",
        "dependency-agent": "Checks configured service health endpoints or dependency signals in incident context.",
    }
    return [{"name": agent.name, "execution_status": "ready", "source_status": "configured" if sources.get(agent.name) else "context-fallback", "responsibility": responsibilities.get(agent.name, "Specialized incident investigation"), "description": agent.__class__.__doc__ or "Specialized investigation agent"} for agent in AGENTS]


@router.get("/monitoring/sources", dependencies=[auth])
def monitoring_sources():
    settings = get_settings()
    return [
        {"name": "monitored-postgresql", "kind": "postgresql", "configured": bool(settings.monitored_database_url), "status": "configured" if settings.monitored_database_url else "unavailable"},
        {"name": "platform-postgresql", "kind": "postgresql-storage", "configured": bool(settings.platform_database_url), "status": "configured" if settings.platform_database_url else "unavailable"},
        {"name": "application-log", "kind": "local-file", "configured": bool(settings.log_file), "status": "configured" if settings.log_file else "unavailable"},
        {"name": "loki", "kind": "loki", "configured": bool(settings.loki_url), "status": "configured" if settings.loki_url else "unavailable"},
        {"name": "azure-monitor-logs", "kind": "azure-log-analytics", "configured": bool(settings.azure_log_analytics_workspace_id and settings.azure_monitor_token), "status": "configured" if settings.azure_log_analytics_workspace_id and settings.azure_monitor_token else "unavailable"},
        {"name": "infrastructure", "kind": "host/prometheus", "configured": True, "status": "prometheus" if settings.prometheus_url else "host-collector"},
        {"name": "deployment-events", "kind": "deployment", "configured": bool(settings.deployment_events_url), "status": "configured" if settings.deployment_events_url else "unavailable"},
        {"name": "service-dependencies", "kind": "service-map", "configured": bool(settings.service_health_urls), "status": "configured" if settings.service_health_urls else "unavailable"},
    ]


@router.get("/database/status", dependencies=[auth])
async def database_status(): return await asyncio.to_thread(db_monitor.status)


@router.get("/database/metrics", dependencies=[auth])
async def database_metrics(): return await asyncio.to_thread(db_monitor.metrics)


@router.get("/database/connections", dependencies=[auth])
async def database_connections(): return await asyncio.to_thread(db_monitor.connections)


@router.get("/database/queries", dependencies=[auth])
async def database_queries(): return await asyncio.to_thread(db_monitor.queries)


@router.get("/database/locks", dependencies=[auth])
async def database_locks(): return await asyncio.to_thread(db_monitor.locks)


@router.get("/database/health", dependencies=[auth])
async def database_health(): return await asyncio.to_thread(db_monitor.health)


@router.post("/database/investigate", dependencies=[auth])
async def database_investigate():
    incident_id = str(uuid4())
    return await asyncio.to_thread(DatabaseAgent().investigate, incident_id, {})
