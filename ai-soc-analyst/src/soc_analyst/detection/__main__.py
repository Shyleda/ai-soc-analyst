"""Usage: python -m soc_analyst.detection <file>"""
import sys
from pathlib import Path

from soc_analyst.config import get_settings
from soc_analyst.detection.engine import detect
from soc_analyst.ingestion.loader import load_bytes
from soc_analyst.ingestion.models import IngestionError
from soc_analyst.normalization.normalizer import normalize


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    s = get_settings()
    path = Path(sys.argv[1])
    try:
        if path.stat().st_size > s.max_upload_mb * 1024 * 1024:
            raise IngestionError("File is too large")
        result = load_bytes(path.name, path.read_bytes(), s.max_upload_mb)
    except (OSError, IngestionError) as exc:
        print(f"Rejected: {exc}")
        return 1
    events = normalize(result.events, s.source_timezone, s.day_first)
    alerts = detect(events)
    print(f"Events: {len(events)}  Alerts: {len(alerts)}")
    for a in alerts:
        print(f"\n[{a.severity}/{a.confidence}] {a.rule_id} {a.rule_name} ({a.event_ref})")
        print("  MITRE:", ", ".join(a.mitre) or "not mapped")
        for key, value in a.evidence.items():
            print(f"  {key}: {value[:120]!r}")
    return 0


raise SystemExit(main())
