from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import Boolean, DateTime, Float, ForeignKey, Index, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship
from sqlalchemy.types import JSON


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Base(DeclarativeBase):
    pass


JsonType = JSON().with_variant(JSONB, "postgresql")


class Incident(Base):
    __tablename__ = "incidents"
    __table_args__ = (Index("ix_incidents_status_created", "status", "created_at"),)

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="MEDIUM")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="OPEN")
    source: Mapped[str] = mapped_column(String(120), nullable=False, default="manual")
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
    events: Mapped[list["IncidentEvent"]] = relationship(back_populates="incident", cascade="all, delete-orphan")
    findings: Mapped[list["AgentFinding"]] = relationship(back_populates="incident", cascade="all, delete-orphan")
    report: Mapped["InvestigationReport | None"] = relationship(back_populates="incident", cascade="all, delete-orphan", uselist=False)


class IncidentEvent(Base):
    __tablename__ = "incident_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    payload: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    incident: Mapped[Incident] = relationship(back_populates="events")


class MonitoringMetric(Base):
    __tablename__ = "monitoring_metrics"
    __table_args__ = (Index("ix_metrics_source_time", "source", "collected_at"),)
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    source: Mapped[str] = mapped_column(String(120), nullable=False)
    metric_name: Mapped[str] = mapped_column(String(120), nullable=False)
    value: Mapped[float] = mapped_column(Float, nullable=False)
    unit: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    labels: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)


class LogEvent(Base):
    __tablename__ = "log_events"
    __table_args__ = (Index("ix_log_events_detected", "detected_at"), Index("ix_log_events_service_level", "service", "severity"))
    id: Mapped[str] = mapped_column(String(40), primary_key=True, default=lambda: "LOG-" + uuid4().hex[:16])
    fingerprint: Mapped[str] = mapped_column(String(64), unique=True, nullable=False)
    source: Mapped[str] = mapped_column(String(240), nullable=False)
    service: Mapped[str] = mapped_column(String(160), nullable=False, default="unknown")
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    analysis_status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    analysis: Mapped[dict | None] = mapped_column(JsonType)


class AgentExecution(Base):
    __tablename__ = "agent_executions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid4()))
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    agent_name: Mapped[str] = mapped_column(String(100), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    error: Mapped[str | None] = mapped_column(Text)


class AgentFinding(Base):
    __tablename__ = "agent_findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), index=True)
    agent_name: Mapped[str] = mapped_column(String(100), nullable=False)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    findings: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    evidence: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    shared_evidence: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    cross_agent_observations: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    hypotheses: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    recommendations: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    solution_plans: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    execution_status: Mapped[str] = mapped_column(String(24), nullable=False)
    data_source: Mapped[str] = mapped_column(String(120), nullable=False)
    incident: Mapped[Incident] = relationship(back_populates="findings")


class InvestigationReport(Base):
    __tablename__ = "investigation_reports"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[str] = mapped_column(ForeignKey("incidents.id", ondelete="CASCADE"), unique=True)
    probable_root_cause: Mapped[str] = mapped_column(Text, nullable=False)
    confirmed_facts: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    hypotheses: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    recommendations: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    incident_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="LOW")
    supporting_evidence: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    contributing_factors: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    affected_services: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    cross_agent_observations: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    validation_steps: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    rollback_guidance: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    remaining_risks: Mapped[list] = mapped_column(JsonType, nullable=False, default=list)
    solution_plan: Mapped[dict | None] = mapped_column(JsonType)
    generated_by: Mapped[str] = mapped_column(String(80), nullable=False, default="evidence-correlator")
    confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    incident: Mapped[Incident] = relationship(back_populates="report")


class MonitoringSource(Base):
    __tablename__ = "monitoring_sources"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(120), unique=True, nullable=False)
    kind: Mapped[str] = mapped_column(String(40), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    config: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)
    last_status: Mapped[str] = mapped_column(String(24), default="UNKNOWN", nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor: Mapped[str] = mapped_column(String(120), nullable=False)
    action: Mapped[str] = mapped_column(String(120), nullable=False)
    resource: Mapped[str] = mapped_column(String(160), nullable=False)
    details: Mapped[dict] = mapped_column(JsonType, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
