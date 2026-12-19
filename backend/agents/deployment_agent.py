from backend.agents.base import BaseAgent
from backend.config import get_settings
import httpx
from datetime import datetime, timedelta, timezone


class DeploymentAgent(BaseAgent):
    name = "deployment-agent"

    def investigate(self, incident_id: str, context: dict) -> dict:
        settings = get_settings()
        if not settings.deployment_events_url:
            return self.result(incident_id, execution_status="partial", data_source="incident-context;deployment-provider-unavailable", findings=["Deployment history is not configured, so no release event or deployment cause can be confirmed."], evidence=[{"source_status": "unavailable", "incident_time": context.get("created_at"), "deployment_events": "not collected"}], confidence=0.1, recommendations=["Compare the incident start time with the release history in the deployment system; no deployment is assumed from the timestamp alone."])
        try:
            headers = {"Authorization": f"Bearer {settings.deployment_api_token.get_secret_value()}"} if settings.deployment_api_token else {}
            response = httpx.get(settings.deployment_events_url, headers=headers, timeout=5.0)
            response.raise_for_status()
            payload = response.json()
            events = payload if isinstance(payload, list) else payload.get("events", [])
            if not isinstance(events, list):
                raise ValueError("Expected an array of deployment events")
            summaries = [{key: event.get(key) for key in ("environment", "created_at", "sha", "version", "state", "name") if event.get(key) is not None} for event in events[:50] if isinstance(event, dict)]
            incident_time = _parse_time(context.get("created_at"))
            correlated = []
            if incident_time:
                correlated = [event for event in summaries if (deployment_time := _parse_time(event.get("created_at"))) and timedelta(0) <= incident_time - deployment_time <= timedelta(hours=1)]
            if correlated:
                evidence = [f"Deployment {event.get('name') or event.get('version') or event.get('sha') or 'unknown'} at {event.get('created_at')} is within one hour before incident creation (state: {event.get('state', 'unknown')})." for event in correlated]
                plan = self.plan(
                    problem="A deployment was recorded shortly before this incident; timing correlation is a lead, not proof of regression.", evidence=evidence,
                    affected_component=str(context.get("source") or "deployment environment"), severity="HIGH",
                    impact="A regression could affect services in the deployed release; affected routes and users must be confirmed from telemetry.",
                    possible_root_cause="The release may have introduced a regression if the failure began after rollout and changed code or configuration intersects the failing path.",
                    recommended_solution="Compare the release diff with the observed failure and use the approved rollback path only if the deployment is confirmed as the cause.",
                    implementation_steps=["Match the release timestamp to the first failing request or metric change.", "Review the release's changed code, configuration, and affected services against the incident evidence.", "Reproduce or validate the suspected regression in staging when possible.", "If confirmed, have the release owner approve a rollback or narrowly scoped forward fix."],
                    commands=["git show --stat <deployment-sha>", "git diff <last-known-good-sha>..<deployment-sha> -- <affected-path>"],
                    expected_result="The affected service returns to its prior healthy behavior after a confirmed and approved release correction.",
                    verification_steps=["Compare error rate and latency before and after the release correction.", "Confirm the deployed version and health checks match the intended state."],
                    confidence=0.56, risk="Rollback can discard unrelated fixes or trigger data/schema incompatibility; deployment owner approval and rollback compatibility checks are required.",
                )
                causes = ["A deployment preceded the incident within the configured correlation window; causal linkage remains unconfirmed."]
                recs = ["Compare the deployment diff and rollout timeline with the first failure; use the approved rollback only if evidence supports the release as the cause."]
            else:
                plan = None
                causes = []
                recs = ["No timestamp-correlated release was found; check deployment history manually if the failure onset is known."] if summaries else []
                evidence = [f"Retrieved {len(summaries)} deployment event(s); no deployment timestamp was within one hour before incident creation." if incident_time else f"Retrieved {len(summaries)} deployment event(s); incident/deployment timestamps were insufficient for correlation."]
            return self.result(incident_id, execution_status="completed", data_source="deployment-api", severity="MEDIUM" if correlated else "LOW", confidence=0.56 if correlated else 0.4, findings=evidence, evidence=[{"type": "deployment_events", "events": summaries, "correlated_count": len(correlated)}], possible_root_causes=causes, recommendations=recs, solution_plans=[plan] if plan else [])
        except Exception as exc:
            return self.result(incident_id, execution_status="partial", data_source="incident-context;deployment-api-error", findings=[f"Deployment history could not be retrieved ({type(exc).__name__}); no deployment is assumed."], evidence=[{"source_status": "error", "incident_time": context.get("created_at"), "deployment_events": "not collected"}], confidence=0.1, recommendations=["Verify deployment API connectivity, permissions, and event timestamps, then rerun correlation."])


def _parse_time(value):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed
    except ValueError:
        return None
