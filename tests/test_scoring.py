from pathlib import Path

from soc_analyst.config import Settings
from soc_analyst.ingestion.extractor import extract
from soc_analyst.detection.engine import detect
from soc_analyst.normalization.normalizer import normalize
from soc_analyst.pipeline import analyze
from soc_analyst.scoring.scorer import correlate


def shell(time, guid, computer="PC"):
    return {"EventID": 1, "UtcTime": f"2026-01-15 {time}.000", "Computer": computer,
            "ProcessGuid": guid, "Image": "C:\\Windows\\System32\\cmd.exe",
            "ParentImage": "C:\\Office\\winword.exe"}


def incidents(*records):
    events = normalize([extract(r, f"t:{i}") for i, r in enumerate(records)])
    return correlate(detect(events), events)


def test_single_alert_score():
    (only,) = incidents(shell("10:00:00", "a"))
    assert (only.score, only.severity, only.confidence) == (52, "medium", "medium")


def test_same_process_is_grouped_without_score_inflation():
    (only,) = incidents(shell("10:00:00", "a"), shell("10:01:00", "a"))
    assert (len(only.detections), only.score) == (2, 52)


def test_unrelated_activity_stays_separate():
    assert len(incidents(shell("10:00:00", "a"), shell("10:00:00", "b"))) == 2
    assert len(incidents(shell("10:00:00", "a"), shell("11:00:00", "a"))) == 2
    assert len(incidents(shell("10:00:00", "a"), shell("10:00:00", "a", "OTHER"))) == 2


def test_no_alerts_no_incidents():
    assert incidents({"EventID": 1, "Image": "C:\\Windows\\notepad.exe"}) == []


def test_sample_becomes_one_incident():
    path = Path(__file__).parents[1] / "data" / "samples" / "sysmon_sample.json"
    result = analyze(path.name, path.read_bytes(), Settings(_env_file=None))
    (only,) = result.incidents
    assert (only.score, only.severity, only.confidence) == (82, "critical", "high")
