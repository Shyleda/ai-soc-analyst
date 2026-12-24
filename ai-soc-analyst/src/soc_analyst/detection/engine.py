"""Run every rule against every event."""
import hashlib
import logging
from collections.abc import Sequence

from soc_analyst.detection.models import Detection, Rule
from soc_analyst.detection.rules import DEFAULT_RULES
from soc_analyst.normalization.schema import NormalizedEvent

logger = logging.getLogger(__name__)


def detect(
    events: list[NormalizedEvent], rules: Sequence[Rule] = DEFAULT_RULES
) -> list[Detection]:
    found: list[Detection] = []
    for event in events:
        for rule in rules:
            try:
                finding = rule.check(event)
            except Exception:  # one faulty rule must not stop the others
                logger.exception("%s failed on %s", rule.rule_id, event.event_ref)
                continue
            if finding is None:
                continue
            key = f"{rule.rule_id}|{event.event_ref}".encode()
            found.append(Detection(
                detection_id=hashlib.sha256(key).hexdigest()[:16],
                event_ref=event.event_ref,
                rule_id=rule.rule_id,
                rule_name=rule.name,
                explanation=rule.explanation,
                evidence=finding.evidence,
                severity=finding.severity or rule.severity,
                confidence=finding.confidence or rule.confidence,
                mitre=finding.mitre,
                benign_causes=rule.benign_causes,
            ))
    return found
