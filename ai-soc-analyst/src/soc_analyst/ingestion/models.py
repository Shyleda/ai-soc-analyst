"""Data structures produced by ingestion."""
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class ParsedEvent:
    """Extracted fields (still unnormalized) plus the original evidence."""

    event_ref: str
    event_id: int
    timestamp: str | None
    computer: str | None
    channel: str | None
    process_name: str | None
    parent_process: str | None
    command_line: str | None
    script_block: str | None
    user: str | None
    source_ip: str | None
    destination_ip: str | None
    destination_port: str | None
    raw: dict[str, Any]


@dataclass
class IngestionResult:
    events: list[ParsedEvent] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class IngestionError(ValueError):
    """The whole file is unacceptable."""
