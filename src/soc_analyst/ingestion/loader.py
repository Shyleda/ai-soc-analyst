"""Validate an uploaded file and parse it. Content is only read, never executed."""
import csv
import hashlib
import io
import json
import logging
from collections.abc import Iterator
from pathlib import PurePath
from typing import Any

from soc_analyst.ingestion.extractor import extract
from soc_analyst.ingestion.models import IngestionError, IngestionResult

logger = logging.getLogger(__name__)
MAX_RECORDS = 50_000
csv.field_size_limit(2_000_000)  # script blocks can be very long


def _decode(data: bytes) -> str:
    if data.startswith(b"ElfFile"):
        raise IngestionError("Binary .evtx files are not supported; export to JSON or CSV")
    # Windows PowerShell 5.1 often writes UTF-16 with a byte order mark.
    utf16 = data.startswith((b"\xff\xfe", b"\xfe\xff"))
    try:
        text = data.decode("utf-16" if utf16 else "utf-8-sig")
    except UnicodeDecodeError:
        raise IngestionError("File is not valid UTF-8 or UTF-16 text") from None
    if "\x00" in text:
        raise IngestionError("File looks binary")
    return text


def _json_records(text: str, errors: list[str]) -> Iterator[tuple[int, Any]]:
    try:
        document = json.loads(text)
    except RecursionError:
        raise IngestionError("JSON is nested too deeply") from None
    except json.JSONDecodeError:
        # Fall back to JSON Lines: one object per line.
        for number, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                yield number, json.loads(line)
            except (json.JSONDecodeError, RecursionError):
                errors.append(f"record {number}: invalid JSON")
        return
    yield from enumerate(document if isinstance(document, list) else [document], 1)


def _csv_records(text: str) -> Iterator[tuple[int, Any]]:
    # Event Viewer adds an unnamed last column holding the message.
    reader = csv.DictReader(io.StringIO(text, newline=""), restkey="Message")
    try:
        for number, row in enumerate(reader, 1):
            if isinstance(row.get("Message"), list):
                row["Message"] = "\n".join(row["Message"])
            yield number, row
    except csv.Error as exc:
        raise IngestionError(f"Malformed CSV: {exc}") from None


def load_bytes(filename: str, data: bytes, max_mb: int = 20) -> IngestionResult:
    """Parse an upload. Bad records are reported, bad files raise IngestionError."""
    suffix = PurePath(filename).suffix.lower()
    if suffix not in {".json", ".csv"}:
        raise IngestionError("Only .json and .csv files are accepted")
    if not data:
        raise IngestionError("File is empty")
    if len(data) > max_mb * 1024 * 1024:
        raise IngestionError(f"File is larger than {max_mb} MB")

    text = _decode(data)
    digest = hashlib.sha256(data).hexdigest()[:12]
    result = IngestionResult()
    records = (
        _json_records(text, result.errors) if suffix == ".json" else _csv_records(text)
    )
    for count, (number, record) in enumerate(records, 1):
        if count > MAX_RECORDS:
            raise IngestionError(f"More than {MAX_RECORDS} records")
        try:
            if not isinstance(record, dict):
                raise ValueError("not an object")
            result.events.append(extract(record, f"{digest}:{number}"))
        except (ValueError, RecursionError) as exc:
            result.errors.append(f"record {number}: {exc}")
    logger.info("Parsed %d events, %d errors", len(result.events), len(result.errors))
    return result
