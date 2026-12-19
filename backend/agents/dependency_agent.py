from backend.agents.base import BaseAgent
from backend.config import get_settings
import httpx
import json


class DependencyAgent(BaseAgent):
    name = "dependency-agent"

    def investigate(self, incident_id: str, context: dict) -> dict:
        raw = get_settings().service_health_urls
        if not raw:
            context_text = " ".join(str(context.get(key) or "") for key in ("title", "summary", "source")).lower()
            signals = [term for term in ("dependency", "upstream", "timeout", "connection refused", "unavailable", "health check") if term in context_text]
            detail = "Incident context mentions dependency signals: " + ", ".join(signals) + "; no health checks were available to verify an affected dependency." if signals else "Incident context did not identify a dependency, and no dependency health checks are configured."
            return self.result(incident_id, execution_status="partial", data_source="incident-context;service-map-unavailable", findings=[detail], evidence=[{"source_status": "unavailable", "health_checks": "not configured"}], confidence=0.15 if signals else 0.1, recommendations=["Correlate the incident with dependency traces and configure health endpoints for the services involved."])
        try:
            targets = json.loads(raw)
            if not isinstance(targets, dict) or len(targets) > 50 or any(not isinstance(k, str) or not isinstance(v, str) or not v.startswith(("http://", "https://")) for k, v in targets.items()):
                raise ValueError("Expected a small JSON object of HTTP(S) health URLs")
            results = []
            for service, url in targets.items():
                try:
                    response = httpx.get(url, timeout=3.0, follow_redirects=False)
                    results.append({"service": service, "status_code": response.status_code, "healthy": response.is_success})
                except httpx.HTTPError as exc:
                    results.append({"service": service, "healthy": False, "error": type(exc).__name__})
            if not results:
                return self.result(incident_id, execution_status="partial", data_source="configured-service-health-urls", findings=["The service health map is empty, so no dependency health check was performed."], evidence=[{"type": "service_health", "results": []}], confidence=0.1, recommendations=["Configure health endpoints for the dependencies relevant to this incident."])
            failed = [item["service"] for item in results if not item["healthy"]]
            evidence = [f"Health checks did not return success for: {', '.join(failed)}."] if failed else [f"All {len(results)} configured health endpoints returned success."]
            plan = self.plan(
                problem=f"Configured health checks failed for {', '.join(failed)}.", evidence=evidence,
                affected_component=", ".join(failed), severity="HIGH",
                impact="Callers that depend on the unhealthy endpoint may see errors or timeouts; the affected caller path needs trace correlation.",
                possible_root_cause="The dependency may be unavailable, overloaded, or returning a failing health response; this check does not determine which condition applies.",
                recommended_solution="Restore the failing dependency's health first, then verify its callers recover before changing retry or timeout settings.",
                implementation_steps=["Check the dependency's health endpoint and service-level logs at the incident time.", "Confirm DNS, network route, TLS certificate, and upstream health from the caller environment.", "Review dependency latency and saturation before modifying retries or timeouts.", "Apply service-specific recovery only through the dependency owner's approved runbook."],
                commands=["curl.exe -i --max-time 5 <configured-health-url>"],
                expected_result="The dependency health check returns success and dependent request failures decline.",
                verification_steps=["Repeat the configured health check from the application environment.", "Correlate request traces and error rates for dependent services over the next monitoring window."],
                confidence=0.72, risk="Blind retries can amplify an outage; recovery and configuration changes require the dependency owner's review.",
            ) if failed else None
            return self.result(incident_id, execution_status="completed", data_source="configured-service-health-urls", severity="HIGH" if failed else "LOW", confidence=0.72 if failed else 0.48, findings=[f"Checked {len(results)} configured service health endpoint(s); {len(failed)} did not respond successfully."], evidence=[{"type": "service_health", "results": results}], possible_root_causes=[f"Unhealthy dependency endpoint(s): {', '.join(failed)}."] if failed else [], recommendations=["Check the failing service and its upstream dependencies."] if failed else [], solution_plans=[plan] if plan else [])
        except Exception as exc:
            return self.result(incident_id, execution_status="partial", data_source="incident-context;configured-service-health-urls-error", findings=[f"Dependency health checks could not run ({type(exc).__name__}); no dependency health result is assumed."], evidence=[{"source_status": "error", "health_checks": "not completed"}], confidence=0.1, recommendations=["Verify the service health map and rerun the checks."])
