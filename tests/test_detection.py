from pathlib import Path

import pytest

from soc_analyst.detection.engine import detect
from soc_analyst.ingestion.extractor import extract
from soc_analyst.ingestion.loader import load_bytes
from soc_analyst.normalization.normalizer import normalize

SYS = "C:\\Windows\\System32\\"


def run(**fields):
    record = {"EventID": 1, "Channel": "Microsoft-Windows-Sysmon/Operational", **fields}
    return {d.rule_id for d in detect(normalize([extract(record, "t:1")]))}


@pytest.mark.parametrize("fields,rule", [
    ({"Image": SYS + "powershell.exe",
      "CommandLine": "powershell -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA"}, "SOC-001"),
    ({"Image": SYS + "powershell.exe", "CommandLine": "powershell -w hidden iex x"}, "SOC-002"),
    ({"Image": SYS + "cmd.exe", "ParentImage": "C:\\Office\\EXCEL.EXE"}, "SOC-003"),
    ({"Image": SYS + "cmd.exe", "ParentImage": SYS + "wbem\\WmiPrvSE.exe"}, "SOC-004"),
    ({"Image": "C:\\Users\\Public\\svchost.exe"}, "SOC-005"),
    ({"Image": SYS + "certutil.exe",
      "CommandLine": "certutil -urlcache -f http://example.com/a.txt a.txt"}, "SOC-006"),
    ({"EventID": 3, "Image": SYS + "cmd.exe", "DestinationIp": "203.0.113.9"}, "SOC-007"),
])
def test_rules_match(fields, rule):
    assert rule in run(**fields)


@pytest.mark.parametrize("fields", [
    {"Image": SYS + "powershell.exe", "CommandLine": "powershell -ep RemoteSigned Get-Service"},
    {"Image": SYS + "svchost.exe"},
    {"Image": SYS + "certutil.exe", "CommandLine": "certutil -hashfile a.txt SHA256"},
    {"EventID": 3, "Image": SYS + "cmd.exe", "DestinationIp": "192.168.1.5"},
])
def test_ordinary_activity_is_not_flagged(fields):
    assert run(**fields) == set()


def test_sample_produces_expected_alerts():
    path = Path(__file__).parents[1] / "data" / "samples" / "sysmon_sample.json"
    events = normalize(load_bytes(path.name, path.read_bytes()).events)
    assert sorted(d.rule_id for d in detect(events)) == ["SOC-001", "SOC-003", "SOC-007"]
