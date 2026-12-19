import pytest

from backend.agents.database_agent import DatabaseAgent
from backend.agents.base import BaseAgent
from backend.orchestrator.coordinator import correlate_findings
from backend.schemas.common import Finding, IncidentCreate
from backend.tools.database_monitor import PostgresMonitor
from backend.tools.log_reader import analyze_logs
from backend.services.log_analysis_service import _fallback_assessment, redact_log_text


@pytest.fixture
def isolated_sources(monkeypatch):
    from backend.config import get_settings

    for name in ("DATABASE_URL", "MONITORED_DATABASE_URL", "GEMINI_API_KEY", "AZURE_LOG_ANALYTICS_WORKSPACE_ID", "AZURE_MONITOR_TOKEN", "AZURE_MONITOR_QUERY", "API_KEY", "LOG_FILE", "PROMETHEUS_URL", "LOKI_URL"):
        monkeypatch.setenv(name, "")
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


def test_incident_input_validation():
    incident = IncidentCreate(title="Connection saturation", severity="HIGH")
    assert incident.severity == "HIGH"


def test_report_uses_agent_evidence_and_labels_hypothesis():
    report = correlate_findings([{
        "execution_status": "completed", "severity": "HIGH", "findings": ["Connection utilization is 88%"],
        "possible_root_causes": ["Connection pool saturation"], "recommendations": ["Inspect the app pool"], "confidence": 0.8,
    }])
    assert "88%" in report["confirmed_facts"][0]
    assert "Connection pool saturation" in report["probable_root_cause"]
    assert report["confidence"] == 0.8


def test_correlator_does_not_claim_missing_sources_are_confirmed():
    report = correlate_findings([{"execution_status": "unavailable", "severity": "LOW", "findings": [], "possible_root_causes": [], "recommendations": [], "confidence": 0}])
    assert report["confirmed_facts"] == []
    assert "No investigation source" in report["probable_root_cause"]


def test_agent_shares_only_peer_findings_with_overlapping_signals():
    own = {"agent_name": "log-analysis-agent", "findings": ["Payment API reports database connection timeout."], "possible_root_causes": ["Database connection pool saturation"], "recommendations": [], "evidence": [{"event": "connection timeout"}]}
    peers = [
        {"agent_name": "database-investigation-agent", "findings": ["Connection utilization reached 92%."], "possible_root_causes": ["Pool saturation"], "evidence": [{"metric": "connection_utilization", "value": 92}]},
        {"agent_name": "deployment-agent", "findings": ["No deployment timestamps correlated."], "possible_root_causes": [], "evidence": []},
    ]
    result = BaseAgent().collaborate(own, peers)
    assert [item["agent_name"] for item in result["shared_evidence"]] == ["database-investigation-agent"]
    assert "correlation lead" in result["cross_agent_observations"][0]


def test_log_reader_detects_error_and_warning(tmp_path):
    path = tmp_path / "service.log"
    path.write_text("INFO started\nERROR database unavailable\nWARNING retrying\n", encoding="utf-8")
    result = analyze_logs(str(path))
    assert result["status"] == "available"
    assert len(result["errors"]) == 1
    assert len(result["warnings"]) == 1
    assert result["error_events"][0]["service"] == "service"
    assert result["error_events"][0]["level"] == "ERROR"


def test_log_reader_reports_unavailable_source():
    result = analyze_logs(None)
    assert result["status"] == "unavailable"
    assert result["errors"] == []


def test_log_reader_merges_local_and_loki_events(monkeypatch, isolated_sources, tmp_path):
    from backend.tools import log_reader

    path = tmp_path / "service.log"
    path.write_text("ERROR local service failed\n", encoding="utf-8")
    from backend.config import get_settings
    monkeypatch.setenv("LOKI_URL", "http://loki")
    get_settings.cache_clear()
    monkeypatch.setattr(log_reader, "collect_loki", lambda url, query, limit=500: {"status": "available", "source": "loki", "lines_scanned": 1, "raw_entries": [{"source": "loki", "service": "payments", "level": "ERROR", "line": "upstream timeout", "timestamp": "2026-12-20T10:00:00+0000"}]})
    result = log_reader.analyze_logs(str(path))
    assert result["source_statuses"] == {"local": "available", "loki": "available"}
    assert len(result["error_events"]) == 2
    assert {event["provider"] for event in result["error_events"]} == {None, "loki"}


def test_azure_collector_normalizes_rows_without_exposing_token(monkeypatch, isolated_sources):
    from backend.config import get_settings
    from backend.tools import azure_log_collector

    monkeypatch.setenv("AZURE_LOG_ANALYTICS_WORKSPACE_ID", "synthetic-workspace")
    monkeypatch.setenv("AZURE_MONITOR_TOKEN", "synthetic-only-token")
    get_settings.cache_clear()

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"tables": [{"name": "AppTraces", "columns": [{"name": "TimeGenerated"}, {"name": "SeverityLevel"}, {"name": "Message"}, {"name": "AppRoleName"}], "rows": [["2026-12-20T10:00:00Z", 3, "database timeout", "orders"]]}]}

    def fake_post(url, **kwargs):
        assert "synthetic-workspace" in url
        assert kwargs["headers"]["Authorization"] == "Bearer synthetic-only-token"
        return FakeResponse()

    monkeypatch.setattr(azure_log_collector.httpx, "post", fake_post)
    result = azure_log_collector.collect_azure_logs()
    assert result["status"] == "available"
    assert result["events"][0]["level"] == "ERROR"
    assert result["events"][0]["service"] == "orders"
    assert "synthetic-only-token" not in str(result)


def test_log_secret_redaction_and_per_event_fallback_suggestions():
    sanitized = redact_log_text("ERROR database password=hunter2 Authorization: Bearer abc123")
    assert "hunter2" not in sanitized
    assert "abc123" not in sanitized
    sanitized_url = redact_log_text("database=postgresql+psycopg://analyst:privatepass@db.local/app")
    assert "privatepass" not in sanitized_url
    assert "analyst" in sanitized_url
    result = _fallback_assessment({"source": "service.log", "service": "payments-api", "level": "ERROR", "message": "database connection refused"})
    assert result["suspected_causes"]
    assert result["affected_services"][0]["service"] == "payments-api"
    assert result["suggested_changes"][0]["approval_required"] is True
    assert "Check database" in result["solution"]


def test_google_model_builder_uses_gemini_api_key(monkeypatch):
    import sys
    from types import ModuleType

    from backend.config import Settings
    from backend.services.google_ai import build_google_chat_model

    captured = {}

    class FakeChatModel:
        def __init__(self, **kwargs):
            captured.update(kwargs)

    fake_module = ModuleType("langchain_google_genai")
    fake_module.ChatGoogleGenerativeAI = FakeChatModel
    monkeypatch.setitem(sys.modules, "langchain_google_genai", fake_module)
    settings = Settings(gemini_api_key="test-only-key")
    model, provider = build_google_chat_model(settings, temperature=0)
    assert isinstance(model, FakeChatModel)
    assert provider == "gemini-api"
    assert captured["api_key"] == "test-only-key"


def test_log_agent_builds_suggestions_from_each_error_event(monkeypatch, isolated_sources):
    import asyncio

    from backend.agents import log_analysis_agent

    monkeypatch.setattr(log_analysis_agent, "analyze_logs", lambda _path: {
        "status": "available", "source": "service.log", "lines_scanned": 4, "warnings": [],
        "error_events": [{"source": "service.log", "service": "payments-api", "level": "ERROR", "message": "database connection refused", "occurred_at": None}],
    })

    async def assessed(event):
        assert event["service"] == "payments-api"
        return {"summary": "Database connection failed.", "suspected_causes": [{"cause": "Database endpoint unavailable", "confidence": 0.8}], "suggested_changes": [{"change": "Check database reachability", "rationale": "Connection was refused"}], "generated_by": "gemini"}

    monkeypatch.setattr(log_analysis_agent, "generate_log_assessment", assessed)
    finding = asyncio.run(log_analysis_agent.LogAnalysisAgent().investigate("incident-1", {"title": "Payment failures"}))
    assert finding["possible_root_causes"] == ["Database endpoint unavailable"]
    assert finding["recommendations"] == ["Check database reachability (Connection was refused)"]
    assert finding["evidence"][0]["service"] == "payments-api"


def test_database_agent_surfaces_unavailable_database_without_fabricating_metrics():
    class MissingMonitor:
        def metrics(self):
            return {"status": "unavailable", "error": "not configured"}

    result = DatabaseAgent(MissingMonitor()).investigate("incident-1", {})
    assert result["execution_status"] == "unavailable"
    assert result["evidence"][0]["source_status"] == "unavailable"
    assert "connection" not in result["findings"][0].lower() or "could not" in result["findings"][0]


def test_database_agent_creates_plan_from_saturation_evidence():
    class FullMonitor:
        def metrics(self):
            return {"status": "available", "database_name": "orders", "connection_utilization_pct": 92, "connections": 92, "max_connections": 100, "long_running_queries": 0, "lock_waits": 0, "deadlocks": 0}

    result = DatabaseAgent(FullMonitor()).investigate("incident-1", {})
    assert result["solution_plans"][0]["affected_component"] == "orders"
    assert "connection utilization" in result["solution_plans"][0]["evidence"][0].lower()
    assert result["solution_plans"][0]["requires_approval"] is True


def test_infrastructure_agent_plan_is_grounded_in_measured_metric(monkeypatch):
    from backend.agents import infrastructure_agent

    monkeypatch.setattr(infrastructure_agent, "collect_host_metrics", lambda: {"status": "available", "source": "test-host", "cpu_pct": 97, "memory_pct": 40, "disk_pct": 55})
    result = infrastructure_agent.InfrastructureAgent().investigate("incident-1", {})
    assert result["solution_plans"][0]["severity"] == "HIGH"
    assert "97%" in result["solution_plans"][0]["evidence"][0]
    assert result["solution_plans"][0]["verification_steps"]


def test_coordinator_builds_structured_report_from_agent_plans(isolated_sources):
    import asyncio

    from backend.orchestrator.coordinator import generate_report

    result = asyncio.run(generate_report([{
        "agent_name": "database-investigation-agent", "execution_status": "completed", "severity": "HIGH", "confidence": 0.8,
        "findings": ["Connection utilization is 92%"], "possible_root_causes": ["Pool saturation"], "recommendations": ["Review pool sizing"],
        "solution_plans": [{"problem": "Database connection saturation", "evidence": ["92% utilization"], "affected_component": "orders", "severity": "HIGH", "impact": "Requests may fail.", "possible_root_cause": "Pool saturation", "recommended_solution": "Find leaks before scaling.", "implementation_steps": ["Inspect usage", "Test a pool change"], "commands": ["SELECT state, count(*) FROM pg_stat_activity GROUP BY state;"], "expected_result": "Utilization falls below threshold.", "verification_steps": ["Compare connection errors."], "confidence": 0.8, "requires_approval": True, "risk": "Increasing limits uses more memory."}],
    }], {"id": "incident-1", "title": "Orders failing", "source": "orders-api", "severity": "HIGH"}))
    assert result["solution_plan"]["problem"] == "Orders failing"
    assert result["solution_plan"]["evidence"] == ["92% utilization"]
    assert result["solution_plan"]["commands"]
    assert result["solution_plan"]["requires_approval"] is True


def test_postgres_monitor_without_configuration_returns_unavailable(isolated_sources):
    result = PostgresMonitor().status()
    assert result["status"] == "unavailable"
    assert "error" in result


def test_langgraph_runs_five_agents_and_aggregates_report(isolated_sources):
    import asyncio

    from backend.orchestrator.workflow import investigate

    result = asyncio.run(investigate({"id": "test-incident", "title": "Synthetic unit test", "severity": "LOW", "summary": "No external systems are configured."}))
    assert len(result["findings"]) == 5
    assert {item["agent_name"] for item in result["findings"]} == {
        "log-analysis-agent", "database-investigation-agent", "infrastructure-agent", "deployment-agent", "dependency-agent",
    }
    assert all("shared_evidence" in item and "collaboration_status" in item for item in result["findings"])
    assert all(item["execution_status"] in {"completed", "partial", "failed"} for item in result["findings"])
    assert "cross_agent_observations" in result["report"]
    assert result["report"]["generated_by"] == "evidence-correlator"


def test_structured_agent_finding_rejects_out_of_range_confidence():
    try:
        Finding(agent_name="test", incident_id="i", confidence=1.3)
    except ValueError:
        return
    raise AssertionError("Confidence outside 0..1 should be rejected")


def test_incident_rest_api_with_isolated_sqlite_storage(monkeypatch, isolated_sources):
    from contextlib import contextmanager

    from fastapi.testclient import TestClient
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from sqlalchemy.pool import StaticPool

    from backend.api import routes
    from backend.database.models import Base
    from backend.main import app
    from backend.services import investigation_service
    from backend.schemas.common import Finding, TroubleshootingPlan

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)

    @contextmanager
    def sqlite_session_scope():
        with Session(engine, expire_on_commit=False) as session:
            try:
                yield session
                session.commit()
            except Exception:
                session.rollback()
                raise

    monkeypatch.setattr(routes, "session_scope", sqlite_session_scope)
    monkeypatch.setattr(investigation_service, "session_scope", sqlite_session_scope)
    captured = {}

    async def fake_log_analysis(event):
        captured.update(event)
        return {"id": "LOG-test", **event, "analysis_status": "fallback", "analysis": {"suspected_causes": [], "affected_services": [], "suggested_changes": [], "generated_by": "rules", "analysis_status": "fallback"}, "persisted": False}

    monkeypatch.setattr(routes, "analyze_log_event", fake_log_analysis)

    async def fake_investigation(incident):
        plan = TroubleshootingPlan(problem="Synthetic connection issue", evidence=["A test observed connection saturation."], affected_component="orders-api", severity="HIGH", impact="Some requests may fail.", possible_root_cause="Pool saturation", recommended_solution="Inspect pool usage before changing capacity.", implementation_steps=["Inspect usage", "Validate in staging"], commands=["SELECT state, count(*) FROM pg_stat_activity GROUP BY state;"], expected_result="Utilization returns below threshold.", verification_steps=["Check connection errors."], confidence=0.8)
        finding = Finding(agent_name="database-investigation-agent", incident_id=incident["id"], severity="HIGH", confidence=0.8, findings=["Connection saturation observed."], evidence=[{"metric": "connection_utilization", "value": 92}], possible_root_causes=["Pool saturation"], recommendations=["Review the pool."], solution_plans=[plan])
        report_plan = plan.model_dump(mode="json")
        return {"findings": [finding.model_dump(mode="json")], "report": {"probable_root_cause": "Pool saturation", "confirmed_facts": ["Connection saturation observed."], "hypotheses": ["Pool saturation"], "recommendations": ["Review the pool."], "confidence": 0.8, "generated_by": "evidence-correlator", "solution_plan": report_plan}}

    run_count = {"value": 0}

    async def counted_investigation(incident):
        run_count["value"] += 1
        return await fake_investigation(incident)

    monkeypatch.setattr(investigation_service, "investigate", counted_investigation)
    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["platform_storage"] == "unavailable"
        prom = client.get("/metrics")
        assert prom.status_code == 200
        assert prom.headers["content-type"].startswith("text/plain")
        assert b"multiagent_http_requests_total" in prom.content
        live_metrics = client.get("/api/v1/metrics")
        assert live_metrics.status_code == 200
        assert live_metrics.json()["infrastructure"]["status"] == "available"
        analyzed_log = client.post("/api/v1/logs/analyze", json={"source": "manual", "service": "auth-api", "level": "ERROR", "message": "password=do-not-send authentication failed"})
        assert analyzed_log.status_code == 200
        assert "do-not-send" not in captured["message"]
        created = client.post("/api/v1/incidents", json={"title": "Test connection saturation", "severity": "HIGH", "source": "test"})
        assert created.status_code == 201
        incident_id = created.json()["id"]
        assert client.get("/api/v1/incidents/" + incident_id).json()["severity"] == "HIGH"
        assert client.get("/api/v1/incidents?limit=10&offset=0").json()[0]["id"] == incident_id
        assert client.patch("/api/v1/incidents/" + incident_id, json={"status": "ACKNOWLEDGED"}).json()["status"] == "ACKNOWLEDGED"
        investigated = client.post("/api/v1/incidents/" + incident_id + "/investigate")
        assert investigated.status_code == 200
        assert investigated.json()["findings"][0]["solution_plans"][0]["commands"]
        assert client.get("/api/v1/incidents/" + incident_id + "/findings").json()[0]["solution_plans"][0]["affected_component"] == "orders-api"
        assert client.get("/api/v1/incidents/" + incident_id + "/report").json()["solution_plan"]["recommended_solution"] == "Inspect pool usage before changing capacity."
        assert client.get("/api/v1/incidents/" + incident_id + "/details").json()["report"]["severity"] == "HIGH"
        cached = client.post("/api/v1/incidents/" + incident_id + "/investigate")
        assert cached.json()["cached"] is True
        assert run_count["value"] == 1
        refreshed = client.post("/api/v1/incidents/" + incident_id + "/refresh")
        assert refreshed.status_code == 200
        assert run_count["value"] == 2
    engine.dispose()
