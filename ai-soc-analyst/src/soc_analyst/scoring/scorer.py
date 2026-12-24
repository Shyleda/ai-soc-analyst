"""Group related alerts into incidents and score them with visible arithmetic.

The weights are hand-chosen heuristics for triage order, not probabilities.
"""
from dataclasses import dataclass
from datetime import timedelta

from soc_analyst.detection.models import Detection
from soc_analyst.normalization.schema import NormalizedEvent

SEVERITY_POINTS = {"low": 20, "medium": 40, "high": 65, "critical": 85}
CONFIDENCE_WEIGHT = {"low": 0.6, "medium": 0.8, "high": 1.0}
BANDS = ((80, "critical"), (60, "high"), (35, "medium"), (0, "low"))


@dataclass(frozen=True)
class Incident:
    incident_id: str
    computer: str | None
    score: int
    severity: str
    confidence: str
    breakdown: tuple[str, ...]
    detections: tuple[Detection, ...]


def alert_score(alert: Detection) -> int:
    return round(SEVERITY_POINTS[alert.severity] * CONFIDENCE_WEIGHT[alert.confidence])


def _identity(event: NormalizedEvent) -> tuple[str, ...]:
    """Which process an event belongs to. ProcessGuid is the reliable choice."""
    if guid := event.raw.get("ProcessGuid"):
        return (event.computer or "", str(guid))
    if event.process_path:
        return (event.computer or "", event.user or "", event.process_path.lower())
    return (event.event_ref,)  # nothing to link on


def _score(alerts: list[Detection], events: list[NormalizedEvent]) -> Incident:
    top = max(alerts, key=alert_score)
    rules = {a.rule_id for a in alerts}
    categories = {e.category for e in events}
    breakdown = [f"{alert_score(top)} from strongest alert ({top.rule_id})"]
    score = alert_score(top)
    if extra := min(10 * (len(rules) - 1), 20):
        score += extra
        breakdown.append(f"+{extra} for {len(rules)} different rules")
    if len(categories) > 1:
        score += 10
        breakdown.append("+10 for more than one kind of telemetry")
    score = min(score, 100)

    if len(rules) > 1 and len(categories) > 1:
        confidence = "high"
    elif len(rules) > 1 or any(a.confidence != "low" for a in alerts):
        confidence = "medium"
    else:
        confidence = "low"
    return Incident(
        incident_id="INC-" + min(a.detection_id for a in alerts)[:8],
        computer=events[0].computer,
        score=score,
        severity=next(name for floor, name in BANDS if score >= floor),
        confidence=confidence,
        breakdown=tuple(breakdown),
        detections=tuple(alerts),
    )


def correlate(
    detections: list[Detection], events: list[NormalizedEvent], window_minutes: int = 10
) -> list[Incident]:
    """Events must be time-ordered, as returned by normalize()."""
    by_ref: dict[str, list[Detection]] = {}
    for alert in detections:
        by_ref.setdefault(alert.event_ref, []).append(alert)

    window = timedelta(minutes=window_minutes)
    groups: list[tuple[list[Detection], list[NormalizedEvent]]] = []
    latest: dict[tuple[str, ...], int] = {}
    for event in events:
        if event.event_ref not in by_ref:
            continue
        key = _identity(event)
        index = latest.get(key)
        if index is not None:
            previous = groups[index][1][-1].timestamp
            if not (previous and event.timestamp and event.timestamp - previous <= window):
                index = None
        if index is None:
            index = latest[key] = len(groups)
            groups.append(([], []))
        groups[index][0].extend(by_ref[event.event_ref])
        groups[index][1].append(event)
    incidents = [_score(alerts, grouped) for alerts, grouped in groups]
    return sorted(incidents, key=lambda i: i.score, reverse=True)
