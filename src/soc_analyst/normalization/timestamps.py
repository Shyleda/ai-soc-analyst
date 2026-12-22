"""Convert the timestamp styles found in Windows exports to UTC."""
import re
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

SYSMON_UTC = re.compile(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d+")
DOTNET = re.compile(r"/Date\((\d+)\)/")


def parse_timestamp(text: str, local_zone: str = "UTC", day_first: bool = True) -> datetime:
    """Return an aware UTC datetime, or raise ValueError."""
    text = text.strip()
    if match := DOTNET.fullmatch(text):  # Windows PowerShell 5.1 ConvertTo-Json
        return datetime.fromtimestamp(int(match[1]) / 1000, timezone.utc)
    if SYSMON_UTC.fullmatch(text):  # Sysmon UtcTime has no offset but is UTC
        return datetime.fromisoformat(text).replace(tzinfo=timezone.utc)
    try:
        value = datetime.fromisoformat(text)
    except ValueError:
        value = _parse_viewer(text, day_first)
    if value.tzinfo is None:
        value = value.replace(tzinfo=ZoneInfo(local_zone))
    return value.astimezone(timezone.utc)


def _parse_viewer(text: str, day_first: bool) -> datetime:
    """Event Viewer CSV dates depend on the Windows region settings."""
    date = "%d-%m-%Y" if day_first else "%m-%d-%Y"
    cleaned = text.replace("/", "-")
    for clock in ("%H:%M:%S", "%H:%M", "%I:%M:%S %p", "%I:%M %p"):
        try:
            return datetime.strptime(cleaned, f"{date} {clock}")
        except ValueError:
            continue
    raise ValueError(f"unrecognized timestamp: {text!r}")
