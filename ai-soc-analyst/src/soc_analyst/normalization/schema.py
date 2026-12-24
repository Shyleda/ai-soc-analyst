"""The one event shape that every later stage uses."""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class NormalizedEvent:
    event_ref: str
    event_id: int
    source: str  # sysmon, security, powershell, wmi or unknown
    category: str
    timestamp: datetime | None  # always UTC when present
    computer: str | None
    user: str | None
    process_name: str | None  # lowercase file name, for matching
    process_path: str | None
    parent_name: str | None
    parent_path: str | None
    command_line: str | None
    script_block: str | None
    source_ip: str | None
    destination_ip: str | None
    destination_port: int | None
    raw: dict[str, Any]  # original evidence, never modified
    issues: list[str] = field(default_factory=list)
    duplicate_refs: list[str] = field(default_factory=list)
