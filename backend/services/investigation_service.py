import asyncio
import logging
import weakref
from datetime import datetime, timedelta, timezone

from sqlalchemy import delete, exists, or_, select, update

from backend.database.models import AgentExecution, AgentFinding, AuditLog, Incident, IncidentEvent, InvestigationReport
from backend.database.session import session_scope
from backend.orchestrator.workflow import AGENTS, investigate
from backend.services.realtime import event_hub

logger = logging.getLogger(__name__)
_loop_locks = weakref.WeakKeyDictionary()
_STALE_INVESTIGATION_AFTER = timedelta(minutes=15)


def _finding_out(row: AgentFinding) -> dict:
    return {
        "agent_name": row.agent_name, "incident_id": row.incident_id, "timestamp": row.timestamp.isoformat(),
        "findings": row.findings or [], "evidence": row.evidence or [], "shared_evidence": row.shared_evidence or [],
        "cross_agent_observations": row.cross_agent_observations or [], "severity": row.severity,
        "collaboration_status": "shared" if row.shared_evidence else "reviewed_no_overlap",
        "confidence": row.confidence, "possible_root_causes": row.hypotheses or [],
        "recommendations": row.recommendations or [], "solution_plans": row.solution_plans or [],
        "execution_status": row.execution_status, "data_source": row.data_source,
    }


def _report_out(row: InvestigationReport) -> dict:
    return {
        "incident_id": row.incident_id, "incident_summary": row.incident_summary,
        "severity": row.severity, "probable_root_cause": row.probable_root_cause,
        "confirmed_facts": row.confirmed_facts or [], "hypotheses": row.hypotheses or [],
        "supporting_evidence": row.supporting_evidence or [], "contributing_factors": row.contributing_factors or [],
        "affected_services": row.affected_services or [], "cross_agent_observations": row.cross_agent_observations or [],
        "recommendations": row.recommendations or [], "validation_steps": row.validation_steps or [],
        "rollback_guidance": row.rollback_guidance or [], "remaining_risks": row.remaining_risks or [],
        "solution_plan": row.solution_plan, "generated_by": row.generated_by,
        "confidence": row.confidence, "created_at": row.created_at.isoformat(),
    }


def _load_cached(incident_id: str) -> dict | None:
    with session_scope() as db:
        incident = db.get(Incident, incident_id)
        if not incident:
            return None
        if incident.status == "INVESTIGATING":
            latest_start = db.scalar(select(AgentExecution.started_at).where(AgentExecution.incident_id == incident_id).order_by(AgentExecution.started_at.desc()).limit(1))
            if latest_start:
                if latest_start.tzinfo is None:
                    latest_start = latest_start.replace(tzinfo=timezone.utc)
                if datetime.now(timezone.utc) - latest_start < _STALE_INVESTIGATION_AFTER:
                    return {"status": "running", "incident_id": incident_id}
            return {"status": "stale", "incident_id": incident_id}
        report = db.scalar(select(InvestigationReport).where(InvestigationReport.incident_id == incident_id))
        if not report:
            return {"status": "not_started", "incident_id": incident_id}
        findings = db.scalars(select(AgentFinding).where(AgentFinding.incident_id == incident_id).order_by(AgentFinding.timestamp)).all()
        return {"status": "completed", "incident_id": incident_id, "findings": [_finding_out(item) for item in findings], "report": _report_out(report), "cached": True}


def _claim_investigation(incident_id: str) -> bool:
    stale_before = datetime.now(timezone.utc) - _STALE_INVESTIGATION_AFTER
    active_execution = exists(select(AgentExecution.id).where(AgentExecution.incident_id == incident_id, AgentExecution.started_at >= stale_before))
    with session_scope() as db:
        result = db.execute(
            update(Incident).where(Incident.id == incident_id, or_(Incident.status != "INVESTIGATING", ~active_execution)).values(status="INVESTIGATING")
        )
        if result.rowcount != 1:
            return False
        db.execute(delete(AgentFinding).where(AgentFinding.incident_id == incident_id))
        db.execute(delete(AgentExecution).where(AgentExecution.incident_id == incident_id))
        now = datetime.now(timezone.utc)
        for agent in AGENTS:
            db.add(AgentExecution(incident_id=incident_id, agent_name=agent.name, status="waiting", started_at=now))
        db.add(IncidentEvent(incident_id=incident_id, event_type="investigation.started", payload={"agents": len(AGENTS)}))
        db.add(AuditLog(actor="system", action="investigation.started", resource=incident_id, details={"agents": len(AGENTS)}))
        return True


def _persist_complete(incident_id: str, findings: list[dict], report: dict) -> None:
    with session_scope() as db:
        incident = db.get(Incident, incident_id)
        if not incident:
            return
        for finding in findings:
            timestamp = datetime.fromisoformat(finding["timestamp"].replace("Z", "+00:00"))
            db.add(AgentFinding(
                incident_id=incident_id, agent_name=finding["agent_name"], severity=finding["severity"],
                confidence=finding["confidence"], findings=finding["findings"], evidence=finding["evidence"],
                shared_evidence=finding.get("shared_evidence", []), cross_agent_observations=finding.get("cross_agent_observations", []),
                hypotheses=finding["possible_root_causes"], recommendations=finding["recommendations"],
                solution_plans=finding.get("solution_plans", []), execution_status=finding["execution_status"],
                data_source=finding["data_source"], timestamp=timestamp,
            ))
            execution = db.scalar(select(AgentExecution).where(AgentExecution.incident_id == incident_id, AgentExecution.agent_name == finding["agent_name"]))
            if execution:
                execution.status = finding["execution_status"]
                execution.finished_at = datetime.now(timezone.utc)
        stored = db.scalar(select(InvestigationReport).where(InvestigationReport.incident_id == incident_id))
        values = {
            "probable_root_cause": report["probable_root_cause"], "confirmed_facts": report["confirmed_facts"],
            "hypotheses": report["hypotheses"], "recommendations": report["recommendations"],
            "incident_summary": report.get("incident_summary", incident.summary or incident.title),
            "severity": report.get("severity", incident.severity),
            "supporting_evidence": report.get("supporting_evidence", []),
            "contributing_factors": report.get("contributing_factors", []),
            "affected_services": report.get("affected_services", []),
            "cross_agent_observations": report.get("cross_agent_observations", []),
            "validation_steps": report.get("validation_steps", []),
            "rollback_guidance": report.get("rollback_guidance", []),
            "remaining_risks": report.get("remaining_risks", []),
            "solution_plan": report.get("solution_plan"), "confidence": report["confidence"],
            "generated_by": report.get("generated_by", "evidence-correlator"),
        }
        if stored:
            for key, value in values.items():
                setattr(stored, key, value)
        else:
            db.add(InvestigationReport(incident_id=incident_id, **values))
        incident.status = "OPEN"
        incident.severity = values["severity"]
        db.add(IncidentEvent(incident_id=incident_id, event_type="investigation.completed", payload={"agents": len(findings), "confidence": report["confidence"]}))
        db.add(AuditLog(actor="system", action="investigation.completed", resource=incident_id, details={"finding_count": len(findings)}))


async def run_incident_investigation(payload: dict, *, refresh: bool = False) -> dict:
    incident_id = payload["id"]
    loop = asyncio.get_running_loop()
    locks = _loop_locks.setdefault(loop, {})
    lock = locks.setdefault(incident_id, asyncio.Lock())
    if lock.locked():
        return {"status": "running", "incident_id": incident_id, "findings": [], "report": None}
    async with lock:
        cached = await asyncio.to_thread(_load_cached, incident_id)
        if cached is None:
            raise ValueError("Incident not found")
        if cached.get("status") == "completed" and not refresh:
            return cached
        if cached.get("status") == "running":
            return cached
        claimed = await asyncio.to_thread(_claim_investigation, incident_id)
        if not claimed:
            return {"status": "running", "incident_id": incident_id, "findings": [], "report": None}

        await event_hub.publish("investigation.started", {"incident_id": incident_id, "refresh": refresh})
        for agent in AGENTS:
            await event_hub.publish("agent.progress", {"incident_id": incident_id, "agent_name": agent.name, "stage": "waiting"})
        try:
            result = await asyncio.wait_for(investigate(payload), timeout=120)
            await asyncio.to_thread(_persist_complete, incident_id, result["findings"], result["report"])
            await event_hub.publish("agent.findings", {"incident_id": incident_id, "findings": result["findings"]})
            await event_hub.publish("investigation.completed", {"incident_id": incident_id, "report": result["report"]})
            return {"status": "completed", **result}
        except Exception as exc:
            logger.exception("Incident investigation failed for %s", incident_id)

            def record_failure():
                with session_scope() as db:
                    incident = db.get(Incident, incident_id)
                    if incident:
                        incident.status = "OPEN"
                    executions = db.scalars(select(AgentExecution).where(AgentExecution.incident_id == incident_id)).all()
                    for execution in executions:
                        if execution.status not in {"completed", "partial"}:
                            execution.status = "failed"
                            execution.finished_at = datetime.now(timezone.utc)
                    db.add(IncidentEvent(incident_id=incident_id, event_type="investigation.failed", payload={"reason": type(exc).__name__}))

            await asyncio.to_thread(record_failure)
            await event_hub.publish("investigation.failed", {"incident_id": incident_id, "reason": type(exc).__name__})
            raise
