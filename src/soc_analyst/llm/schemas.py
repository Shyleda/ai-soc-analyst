"""The shape the model must answer in."""
from typing import Literal

from pydantic import BaseModel, Field


class Observation(BaseModel):
    statement: str = Field(description="A fact visible in the evidence")
    event_ref: str


class IncidentAnalysis(BaseModel):
    # There is deliberately no "confirmed" option.
    assessment: Literal["suspicious", "likely_benign", "inconclusive"]
    summary: str
    why_alerted: str
    observations: list[Observation] = Field(min_length=1)
    hypotheses: list[str]
    investigation_steps: list[str] = Field(min_length=1)
    remediation_recommendations: list[str]
    references: list[str] = Field(description="IDs of reference documents used")


class Source(BaseModel):
    id: str
    title: str
    url: str | None = None


class Explanation(BaseModel):
    status: Literal["ok", "unavailable"]
    model: str
    analysis: IncidentAnalysis | None = None
    error: str | None = None
    sources: list[Source] = []
