"""Usage: python -m soc_analyst.scoring <file>"""
import sys
from pathlib import Path

from soc_analyst.config import get_settings
from soc_analyst.ingestion.models import IngestionError
from soc_analyst.pipeline import analyze


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    settings = get_settings()
    path = Path(sys.argv[1])
    try:
        if path.stat().st_size > settings.max_upload_mb * 1024 * 1024:
            raise IngestionError("File is too large")
        result = analyze(path.name, path.read_bytes(), settings)
    except (OSError, IngestionError) as exc:
        print(f"Rejected: {exc}")
        return 1
    print(f"Alerts: {len(result.detections)}  Incidents: {len(result.incidents)}")
    for i in result.incidents:
        print(f"\n{i.incident_id} score={i.score} severity={i.severity} confidence={i.confidence}")
        for line in i.breakdown:
            print("  ", line)
        print("   rules:", ", ".join(a.rule_id for a in i.detections))
    return 0


raise SystemExit(main())
