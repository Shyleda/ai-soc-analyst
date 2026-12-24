from pathlib import Path

import pytest

from soc_analyst.config import Settings
from soc_analyst.pipeline import analyze

SAMPLES = Path(__file__).parents[1] / "data" / "samples"


@pytest.mark.parametrize("name,rules,incidents", [
    ("sysmon_sample.json", {"SOC-001", "SOC-003", "SOC-007"}, 1),
    ("lolbin_wmi_sample.json", {"SOC-004", "SOC-006"}, 2),
    ("benign_sample.json", set(), 0),
    ("security_sample.csv", set(), 0),
])
def test_sample_outcomes(name, rules, incidents):
    result = analyze(name, (SAMPLES / name).read_bytes(), Settings(_env_file=None))
    assert {d.rule_id for d in result.detections} == rules
    assert len(result.incidents) == incidents
