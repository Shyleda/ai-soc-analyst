"""Map the field names used by different exports to one set of attributes."""
import re
from typing import Any

from soc_analyst.ingestion.models import ParsedEvent

# Keys are compared lowercased with spaces and underscores removed.
ALIASES: dict[str, tuple[str, ...]] = {
    "event_id": ("eventid", "id"),
    "timestamp": ("utctime", "systemtime", "timecreated", "dateandtime", "timestamp"),
    "computer": ("computer", "machinename"),
    "channel": ("channel", "logname", "source"),
    "process_name": ("image", "newprocessname", "processname"),
    "parent_process": ("parentimage", "parentprocessname", "creatorprocessname"),
    "command_line": ("commandline", "processcommandline"),
    "script_block": ("scriptblocktext",),
    "user": ("user", "subjectusername", "accountname"),
    "source_ip": ("sourceip", "sourceaddress"),
    "destination_ip": ("destinationip", "destinationaddress", "destaddress"),
    "destination_port": ("destinationport", "destport"),
}
MESSAGE_LINE = re.compile(r"^[ \t]*([A-Za-z][A-Za-z ]+):[ \t]*(.*?)[ \t\r]*$", re.M)


def _key(name: str) -> str:
    return name.lower().replace(" ", "").replace("_", "")


def _flatten(record: dict[str, Any], out: dict[str, Any]) -> None:
    """Collect leaf values from flat or nested (Event/System/EventData) records."""
    for name, value in record.items():
        if isinstance(value, dict):
            if "#text" in value:
                out.setdefault(_key(str(name)), value["#text"])
            else:
                _flatten(value, out)
        elif value not in (None, "", "-"):
            out.setdefault(_key(str(name)), value)


def extract(record: dict[str, Any], event_ref: str) -> ParsedEvent:
    """Build a ParsedEvent. Raises ValueError if there is no usable Event ID."""
    values: dict[str, Any] = {}
    _flatten(record, values)
    # Rendered message text is a fallback: structured fields always win.
    for name, value in MESSAGE_LINE.findall(str(values.get("message", ""))):
        if value not in ("", "-"):
            values.setdefault(_key(name), value)

    found = {
        attr: next((str(values[a]) for a in names if a in values), None)
        for attr, names in ALIASES.items()
    }
    try:
        event_id = int(found.pop("event_id") or "")
    except ValueError:
        raise ValueError("missing or non-numeric Event ID") from None
    return ParsedEvent(event_ref=event_ref, event_id=event_id, raw=record, **found)
