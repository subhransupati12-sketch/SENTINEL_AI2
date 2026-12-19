from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class TroubleshootingPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    problem: str = Field(min_length=1, max_length=1000)
    evidence: list[str] = Field(default_factory=list)
    affected_component: str = "unknown"
    severity: Severity = "LOW"
    impact: str = "Impact is not confirmed by the available evidence."
    possible_root_cause: str = "Insufficient evidence to identify a likely cause."
    root_cause_is_hypothesis: bool = True
    recommended_solution: str = "Collect additional evidence before changing production."
    implementation_steps: list[str] = Field(default_factory=list)
    technical_explanation: str = ""
    files_to_inspect: list[str] = Field(default_factory=list)
    code_examples: list[str] = Field(default_factory=list)
    prevention_recommendations: list[str] = Field(default_factory=list)
    commands: list[str] = Field(default_factory=list)
    expected_result: str = "No outcome can be confirmed until the change is tested."
    verification_steps: list[str] = Field(default_factory=list)
    rollback_guidance: list[str] = Field(default_factory=list)
    evidence_limitations: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0, ge=0, le=1)
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    requires_approval: bool = True
    risk: str = "Validate proposed changes in a safe environment before applying them."


class CollaborativeInvestigationReport(BaseModel):
    incident_summary: str = "Incident summary was not provided."
    severity: Severity = "LOW"
    probable_root_cause: str
    confirmed_facts: list[str] = Field(default_factory=list)
    hypotheses: list[str] = Field(default_factory=list)
    supporting_evidence: list[str] = Field(default_factory=list)
    contributing_factors: list[str] = Field(default_factory=list)
    affected_services: list[str] = Field(default_factory=list)
    cross_agent_observations: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    validation_steps: list[str] = Field(default_factory=list)
    rollback_guidance: list[str] = Field(default_factory=list)
    remaining_risks: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0, ge=0, le=1)
    solution_plan: TroubleshootingPlan


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_name: str
    incident_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    findings: list[str] = Field(default_factory=list)
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    shared_evidence: list[dict[str, Any]] = Field(default_factory=list)
    cross_agent_observations: list[str] = Field(default_factory=list)
    collaboration_status: Literal["waiting", "investigating", "sharing", "correlating", "shared", "reviewed_no_overlap"] = "waiting"
    severity: Severity = "LOW"
    confidence: float = Field(default=0, ge=0, le=1)
    possible_root_causes: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    solution_plans: list[TroubleshootingPlan] = Field(default_factory=list)
    execution_status: Literal["completed", "partial", "unavailable", "failed"] = "completed"
    data_source: str = "unknown"


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=240)
    severity: Severity = "MEDIUM"
    source: str = Field(default="manual", max_length=120)
    summary: str = Field(default="", max_length=10000)


class IncidentStatusUpdate(BaseModel):
    status: Literal["OPEN", "INVESTIGATING", "RESOLVED", "ACKNOWLEDGED"]


class IncidentOut(BaseModel):
    id: str
    title: str
    severity: str
    status: str
    source: str
    summary: str
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class InvestigationReportOut(BaseModel):
    incident_id: str
    probable_root_cause: str
    confirmed_facts: list[str]
    hypotheses: list[str]
    recommendations: list[str]
    incident_summary: str = ""
    severity: Severity = "LOW"
    supporting_evidence: list[str] = Field(default_factory=list)
    contributing_factors: list[str] = Field(default_factory=list)
    affected_services: list[str] = Field(default_factory=list)
    cross_agent_observations: list[str] = Field(default_factory=list)
    validation_steps: list[str] = Field(default_factory=list)
    rollback_guidance: list[str] = Field(default_factory=list)
    remaining_risks: list[str] = Field(default_factory=list)
    solution_plan: TroubleshootingPlan | None = None
    generated_by: str
    confidence: float
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AgentFindingOut(BaseModel):
    agent_name: str
    incident_id: str
    timestamp: datetime
    findings: list[str] = Field(default_factory=list)
    evidence: list[dict[str, Any]] = Field(default_factory=list)
    shared_evidence: list[dict[str, Any]] = Field(default_factory=list)
    cross_agent_observations: list[str] = Field(default_factory=list)
    collaboration_status: Literal["waiting", "investigating", "sharing", "correlating", "shared", "reviewed_no_overlap"] = "reviewed_no_overlap"
    severity: Severity = "LOW"
    confidence: float = Field(default=0, ge=0, le=1)
    possible_root_causes: list[str] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    solution_plans: list[TroubleshootingPlan] = Field(default_factory=list)
    execution_status: Literal["completed", "partial", "unavailable", "failed"]
    data_source: str


class AgentExecutionOut(BaseModel):
    agent_name: str
    status: str
    started_at: datetime
    finished_at: datetime | None = None


class IncidentTimelineEventOut(BaseModel):
    event_type: str
    payload: dict[str, Any]
    created_at: datetime


class IncidentDetailsOut(BaseModel):
    incident: IncidentOut
    timeline: list[IncidentTimelineEventOut] = Field(default_factory=list)
    executions: list[AgentExecutionOut] = Field(default_factory=list)
    findings: list[AgentFindingOut] = Field(default_factory=list)
    report: InvestigationReportOut | None = None


class AgentInfoOut(BaseModel):
    name: str
    execution_status: str
    source_status: str
    responsibility: str
    description: str
