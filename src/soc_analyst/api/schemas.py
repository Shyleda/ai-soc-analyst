"""Response shapes. Pydantic validates them and builds the API documentation."""
from collections import Counter
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from soc_analyst.storage.repository import StoredAnalysis


class FromObject(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class DetectionOut(FromObject):
    detection_id: str
    event_ref: str
    rule_id: str
    rule_name: str
    explanation: str
    evidence: dict[str, str]
    severity: str
    confidence: str
    mitre: list[str]
    benign_causes: str


class IncidentOut(FromObject):
    incident_id: str
    computer: str | None
    score: int
    severity: str
    confidence: str
    breakdown: list[str]
    detections: list[DetectionOut]


class EventOut(FromObject):
    event_ref: str
    event_id: int
    source: str
    category: str
    timestamp: datetime | None
    computer: str | None
    user: str | None
    process_name: str | None
    parent_name: str | None
    command_line: str | None
    destination_ip: str | None
    destination_port: int | None
    raw: dict[str, Any]
    issues: list[str]


class Summary(BaseModel):
    analysis_id: str
    filename: str
    created_at: datetime
    event_count: int
    alert_count: int
    incident_count: int
    severity_counts: dict[str, int]
    errors: list[str]

    @classmethod
    def of(cls, item: StoredAnalysis) -> "Summary":
        r = item.result
        counts = Counter(d.severity for d in r.detections)
        return cls(
            analysis_id=item.analysis_id, filename=item.filename,
            created_at=item.created_at, event_count=len(r.events),
            alert_count=len(r.detections), incident_count=len(r.incidents),
            severity_counts={s: counts[s] for s in ("critical", "high", "medium", "low")},
            errors=r.errors[:50],
        )


class AnalysisOut(Summary):
    incidents: list[IncidentOut]
