import asyncio

from backend.agents.base import BaseAgent
from backend.config import get_settings
from backend.services.log_analysis_service import generate_log_assessment, redact_log_text
from backend.tools.log_reader import analyze_logs


class LogAnalysisAgent(BaseAgent):
    name = "log-analysis-agent"

    async def investigate(self, incident_id: str, context: dict) -> dict:
        data = await asyncio.to_thread(analyze_logs, get_settings().log_file)
        if data["status"] != "available":
            context_text = " ".join(str(context.get(key) or "") for key in ("title", "summary", "source")).strip()
            evidence = ["No readable configured log source was available; this agent reviewed incident context only."]
            if context_text:
                evidence.append(f"Incident context: {redact_log_text(context_text)[:800]}")
            return self.result(incident_id, execution_status="partial", data_source="incident-context;logs-unavailable", findings=["Log pattern analysis was limited because no configured log source returned readable entries."], evidence=[{"source_status": "unavailable", "items": evidence}], confidence=0.15, recommendations=["Attach or configure logs around the incident timestamp, preserving request or correlation IDs while redacting secrets."])
        error_events = data.get("error_events", [])
        if not error_events:
            return self.result(incident_id, execution_status="completed", data_source=data["source"], severity="LOW", confidence=0.45, findings=[f"Scanned {data['lines_scanned']} recent log lines; found no error/fatal entries and {len(data['warnings'])} warnings."], evidence=[{"type": "warning_count", "count": len(data["warnings"])}], recommendations=["Continue monitoring; no log-based remediation is suggested without an error event."])

        # Turn the actual error entries into focused per-event assessments so the
        # log specialist can offer a solution tied to what it observed.
        selected_events = error_events[-10:]
        assessments = await asyncio.gather(*(
            generate_log_assessment({
                **event,
                "message": redact_log_text(event.get("message", "")),
            }) for event in selected_events
        ))
        assessed_events = list(zip(selected_events, assessments))

        causes = list(dict.fromkeys(
            cause["cause"]
            for _, assessment in assessed_events
            for cause in assessment.get("suspected_causes", [])
            if cause.get("cause")
        ))
        recommendations = list(dict.fromkeys(
            f"{change['change']} ({change['rationale']})" if change.get("rationale") else change["change"]
            for _, assessment in assessed_events
            for change in assessment.get("suggested_changes", [])
            if change.get("change")
        ))
        findings = list(dict.fromkeys(
            f"{event.get('service') or event.get('source')}: {assessment.get('summary', 'Error event assessed.')}"
            for event, assessment in assessed_events
        ))
        evidence = [{
            "type": "per_log_assessment",
            "source": event.get("source"),
            "service": event.get("service"),
            "level": event.get("level"),
            "occurred_at": event.get("occurred_at"),
            "message": redact_log_text(event.get("message", ""))[:1500],
            "suspected_causes": [cause.get("cause") for cause in assessment.get("suspected_causes", [])],
            "suggestions": [change.get("change") for change in assessment.get("suggested_changes", [])],
            "analysis_source": assessment.get("generated_by", "rules"),
        } for event, assessment in assessed_events]
        solution_plans = [assessment["solution_plan"] for _, assessment in assessed_events if assessment.get("solution_plan")]
        confidences = [cause.get("confidence", 0) for _, assessment in assessed_events for cause in assessment.get("suspected_causes", [])]
        return self.result(
            incident_id,
            execution_status="completed",
            data_source=data["source"],
            severity="HIGH",
            confidence=round(sum(confidences) / len(confidences), 2) if confidences else 0.55,
            findings=[f"Assessed {len(assessed_events)} error event(s) from {data['lines_scanned']} recent log lines.", *findings],
            evidence=evidence,
            possible_root_causes=causes or ["The log errors need corroboration from service and infrastructure telemetry."],
            recommendations=recommendations or ["Correlate the error timestamps with database, dependency health, and deployment events before changing production."],
            solution_plans=solution_plans,
        )
