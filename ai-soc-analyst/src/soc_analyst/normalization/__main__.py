"""Usage: python -m soc_analyst.normalization <file>"""
import sys
from pathlib import Path

from soc_analyst.config import get_settings
from soc_analyst.ingestion.loader import load_bytes
from soc_analyst.ingestion.models import IngestionError
from soc_analyst.normalization.normalizer import normalize


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    settings = get_settings()
    path = Path(sys.argv[1])
    try:
        if path.stat().st_size > settings.max_upload_mb * 1024 * 1024:
            raise IngestionError("File is too large")
        result = load_bytes(path.name, path.read_bytes(), settings.max_upload_mb)
    except (OSError, IngestionError) as exc:
        print(f"Rejected: {exc}")
        return 1
    events = normalize(result.events, settings.source_timezone, settings.day_first)
    print(f"Parsed: {len(result.events)}  Unique: {len(events)}  Errors: {len(result.errors)}")
    for e in events[:10]:
        print(e.timestamp, e.source, e.category, e.process_name, e.issues or "")
    return 0


raise SystemExit(main())
