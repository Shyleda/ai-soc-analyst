from pathlib import Path

import pytest

from soc_analyst.ingestion.extractor import extract
from soc_analyst.ingestion.loader import load_bytes
from soc_analyst.normalization.normalizer import normalize
from soc_analyst.normalization.timestamps import parse_timestamp

SAMPLES = Path(__file__).parents[1] / "data" / "samples"


@pytest.mark.parametrize("text,zone", [
    ("2026-01-15 10:00:00.000", "Asia/Kolkata"),
    ("2026-01-15T10:00:00.0000000Z", "UTC"),
    ("2026-01-15T15:30:00+05:30", "UTC"),
    ("15-01-2026 15:30", "Asia/Kolkata"),
    ("/Date(1768471200000)/", "UTC"),
])
def test_timestamps_become_utc(text, zone):
    assert parse_timestamp(text, zone).isoformat() == "2026-01-15T10:00:00+00:00"


def test_duplicates_are_recorded_and_order_is_by_time():
    late = {"EventID": 1, "UtcTime": "2026-01-15 11:00:00.000"}
    early = {"EventID": 1, "UtcTime": "2026-01-15 09:00:00.000"}
    bad = {"EventID": 1, "TimeCreated": "nonsense"}
    events = normalize([extract(r, str(i)) for i, r in enumerate([bad, late, early, late])])
    assert [e.event_ref for e in events] == ["2", "1", "0"]
    assert events[1].duplicate_refs == ["3"]
    assert events[2].issues == ["unreadable timestamp"]


def test_sample_fields():
    path = SAMPLES / "sysmon_sample.json"
    first = normalize(load_bytes(path.name, path.read_bytes()).events)[0]
    assert (first.source, first.category) == ("sysmon", "process_creation")
    assert (first.process_name, first.parent_name) == ("powershell.exe", "winword.exe")
    assert first.raw["Image"].endswith("powershell.exe")


def test_same_id_from_unknown_log_is_not_a_process_event():
    event = normalize([extract({"EventID": 1, "Channel": "Application"}, "a")])[0]
    assert event.category == "other"


def test_empty_input():
    assert normalize([]) == []
