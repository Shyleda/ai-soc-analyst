"""Turn ParsedEvent objects into clean, ordered, de-duplicated events."""
import json
from pathlib import PureWindowsPath

import pandas as pd

from soc_analyst.ingestion.models import ParsedEvent
from soc_analyst.normalization.schema import NormalizedEvent
from soc_analyst.normalization.timestamps import SYSMON_UTC, parse_timestamp

# The same Event ID means different things in different logs.
CATEGORIES = {
    ("sysmon", 1): "process_creation",
    ("sysmon", 3): "network_connection",
    ("sysmon", 19): "wmi_activity",
    ("sysmon", 20): "wmi_activity",
    ("sysmon", 21): "wmi_activity",
    ("security", 4688): "process_creation",
    ("powershell", 4104): "script_block",
    ("wmi", 5861): "wmi_activity",
}


def _clean(value: str | None) -> str | None:
    value = (value or "").strip()
    return None if value in ("", "-") else value


def _source(event: ParsedEvent) -> str:
    channel = (event.channel or "").lower()
    for marker, source in (("sysmon", "sysmon"), ("powershell", "powershell"),
                           ("wmi-activity", "wmi"), ("security", "security")):
        if marker in channel:
            return source
    if not channel:
        if event.event_id in (4688, 4104):
            return "security" if event.event_id == 4688 else "powershell"
        if SYSMON_UTC.fullmatch(event.timestamp or ""):
            return "sysmon"
    return "unknown"


def _normalize_one(event: ParsedEvent, zone: str, day_first: bool) -> NormalizedEvent:
    issues: list[str] = []
    timestamp = None
    if event.timestamp:
        try:
            timestamp = parse_timestamp(event.timestamp, zone, day_first)
        except (ValueError, OverflowError, OSError):
            issues.append("unreadable timestamp")
    else:
        issues.append("missing timestamp")

    port = None
    if text := _clean(event.destination_port):
        if text.isdecimal() and int(text) <= 65535:
            port = int(text)
        else:
            issues.append("invalid destination port")

    path, parent = _clean(event.process_name), _clean(event.parent_process)
    source = _source(event)
    return NormalizedEvent(
        event_ref=event.event_ref,
        event_id=event.event_id,
        source=source,
        category=CATEGORIES.get((source, event.event_id), "other"),
        timestamp=timestamp,
        computer=_clean(event.computer),
        user=_clean(event.user),
        process_name=PureWindowsPath(path).name.lower() if path else None,
        process_path=path,
        parent_name=PureWindowsPath(parent).name.lower() if parent else None,
        parent_path=parent,
        command_line=_clean(event.command_line),
        script_block=_clean(event.script_block),
        source_ip=_clean(event.source_ip),
        destination_ip=_clean(event.destination_ip),
        destination_port=port,
        raw=event.raw,
        issues=issues,
    )


def normalize(
    events: list[ParsedEvent], zone: str = "UTC", day_first: bool = True
) -> list[NormalizedEvent]:
    """Remove exact duplicate records and sort by time (unknown times last)."""
    if not events:
        return []
    items = [_normalize_one(e, zone, day_first) for e in events]
    frame = pd.DataFrame({
        "key": [json.dumps(e.raw, sort_keys=True, default=str) for e in items],
        "time": pd.Series([e.timestamp for e in items], dtype="object"),
    })
    for positions in frame.groupby("key", sort=False).indices.values():
        first, *copies = positions
        items[first].duplicate_refs = [items[i].event_ref for i in copies]
    unique = frame.drop_duplicates("key").copy()
    unique["time"] = pd.to_datetime(unique["time"], utc=True, errors="coerce")
    order = unique.sort_values("time", kind="stable", na_position="last").index
    return [items[i] for i in order]
