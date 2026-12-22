import json
from pathlib import Path

import pytest

from soc_analyst.ingestion.loader import load_bytes
from soc_analyst.ingestion.models import IngestionError

SAMPLES = Path(__file__).parents[1] / "data" / "samples"


def test_sysmon_sample_keeps_good_records_and_reports_bad():
    path = SAMPLES / "sysmon_sample.json"
    result = load_bytes(path.name, path.read_bytes())
    assert [e.event_id for e in result.events] == [1, 3]
    assert len(result.errors) == 1
    assert result.events[1].destination_port == "4444"


def test_security_csv():
    path = SAMPLES / "security_sample.csv"
    event = load_bytes(path.name, path.read_bytes()).events[0]
    assert event.user == "bob"
    assert event.parent_process.endswith("explorer.exe")


def test_event_viewer_csv_message_column():
    data = (
        "Level,Date and Time,Source,Event ID,Task Category\r\n"
        'Information,15-01-2026 10:00,Sysmon,1,x,"Process Create:\r\n'
        'Image: C:\\a.exe\r\nCommandLine: a.exe -x"\r\n'
    ).encode()
    event = load_bytes("viewer.csv", data).events[0]
    assert (event.process_name, event.command_line) == ("C:\\a.exe", "a.exe -x")


def test_nested_utf16_json():
    record = {"Event": {"System": {"EventID": {"#text": 1}},
                        "EventData": {"Image": "a.exe"}}}
    event = load_bytes("n.json", json.dumps(record).encode("utf-16")).events[0]
    assert (event.event_id, event.process_name, event.raw) == (1, "a.exe", record)


def test_json_lines_with_a_bad_line():
    result = load_bytes("l.json", b'{"Id": 1}\nnot json\n{"Id": 3}')
    assert (len(result.events), len(result.errors)) == (2, 1)


@pytest.mark.parametrize(
    "name,data",
    [("a.exe", b"x"), ("a.json", b""), ("a.csv", b"ElfFile\x00"), ("a.csv", b"a\x00b")],
)
def test_bad_files_are_rejected(name, data):
    with pytest.raises(IngestionError):
        load_bytes(name, data)


def test_size_limit():
    with pytest.raises(IngestionError):
        load_bytes("big.json", b" " * (1024 * 1024 + 1), max_mb=1)
