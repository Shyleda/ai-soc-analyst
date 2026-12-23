"""The whole analysis in one call, shared by the command line and later the API."""
from dataclasses import dataclass

from soc_analyst.config import Settings
from soc_analyst.detection.engine import detect
from soc_analyst.detection.models import Detection
from soc_analyst.ingestion.loader import load_bytes
from soc_analyst.normalization.normalizer import normalize
from soc_analyst.normalization.schema import NormalizedEvent
from soc_analyst.scoring.scorer import Incident, correlate


@dataclass(frozen=True)
class AnalysisResult:
    events: list[NormalizedEvent]
    detections: list[Detection]
    incidents: list[Incident]
    errors: list[str]


def analyze(filename: str, data: bytes, settings: Settings) -> AnalysisResult:
    parsed = load_bytes(filename, data, settings.max_upload_mb)
    events = normalize(parsed.events, settings.source_timezone, settings.day_first)
    detections = detect(events)
    incidents = correlate(detections, events, settings.correlation_minutes)
    return AnalysisResult(events, detections, incidents, parsed.errors)
