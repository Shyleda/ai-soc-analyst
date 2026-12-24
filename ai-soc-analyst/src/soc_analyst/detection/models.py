"""Detection output and the rule interface."""
from abc import ABC, abstractmethod
from dataclasses import dataclass

from soc_analyst.normalization.schema import NormalizedEvent


@dataclass(frozen=True)
class Finding:
    """What a rule saw in one event."""

    evidence: dict[str, str]
    mitre: tuple[str, ...] = ()
    severity: str | None = None  # overrides the rule default
    confidence: str | None = None


@dataclass(frozen=True)
class Detection:
    detection_id: str
    event_ref: str
    rule_id: str
    rule_name: str
    explanation: str
    evidence: dict[str, str]
    severity: str
    confidence: str
    mitre: tuple[str, ...]
    benign_causes: str


class Rule(ABC):
    rule_id: str
    name: str
    explanation: str
    benign_causes: str
    severity = "medium"
    confidence = "low"

    @abstractmethod
    def check(self, event: NormalizedEvent) -> Finding | None:
        """Return a Finding if the event matches, otherwise None."""
