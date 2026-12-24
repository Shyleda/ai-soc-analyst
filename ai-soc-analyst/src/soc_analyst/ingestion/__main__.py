"""Usage: python -m soc_analyst.ingestion <file>"""
import sys
from pathlib import Path

from soc_analyst.config import get_settings
from soc_analyst.ingestion.loader import load_bytes
from soc_analyst.ingestion.models import IngestionError


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    path = Path(sys.argv[1])
    limit = get_settings().max_upload_mb
    try:
        if path.stat().st_size > limit * 1024 * 1024:
            raise IngestionError(f"File is larger than {limit} MB")
        result = load_bytes(path.name, path.read_bytes(), limit)
    except (OSError, IngestionError) as exc:
        print(f"Rejected: {exc}")
        return 1
    print(f"Events: {len(result.events)}  Errors: {len(result.errors)}")
    for e in result.events[:5]:
        print(e.event_ref, e.event_id, e.timestamp, e.process_name, e.destination_ip)
    for error in result.errors[:5]:
        print(error)
    return 0


raise SystemExit(main())
