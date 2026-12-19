from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

from backend.schemas.common import TroubleshootingPlan


class SuspectedCause(BaseModel):
    cause: str
    evidence_basis: str
    confidence: float = Field(ge=0, le=1)


class AffectedService(BaseModel):
    service: str
    impact: str
    confidence: float = Field(ge=0, le=1)


class SuggestedChange(BaseModel):
    change: str
    rationale: str
    risk: str
    approval_required: Literal[True] = True


class LogAnalysisResult(BaseModel):
    summary: str
    solution: str
    solution_plan: TroubleshootingPlan
    suspected_causes: list[SuspectedCause] = Field(default_factory=list)
    affected_services: list[AffectedService] = Field(default_factory=list)
    suggested_changes: list[SuggestedChange] = Field(default_factory=list)
    generated_by: Literal["gemini", "rules"]
    provider: Literal["gemini-api", "rules"] = "rules"
    analysis_status: Literal["completed", "fallback"]
    created_at: datetime


class LogAnalyzeRequest(BaseModel):
    source: str = Field(default="manual", min_length=1, max_length=240)
    service: str = Field(default="unknown", min_length=1, max_length=160)
    level: str = Field(default="ERROR", min_length=1, max_length=24)
    message: str = Field(min_length=1, max_length=12000)
    occurred_at: datetime | None = None
