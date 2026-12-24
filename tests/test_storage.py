from pathlib import Path

from soc_analyst.config import Settings
from soc_analyst.pipeline import analyze
from soc_analyst.storage.repository import SQLiteRepository

PATH = Path(__file__).parents[1] / "data" / "samples" / "sysmon_sample.json"


def test_results_survive_a_new_repository(tmp_path):
    result = analyze(PATH.name, PATH.read_bytes(), Settings(_env_file=None))
    saved = SQLiteRepository(tmp_path / "a.db").add("s.json", result)
    reopened = SQLiteRepository(tmp_path / "a.db")
    assert reopened.get(saved.analysis_id) == saved
    assert [a.analysis_id for a in reopened.list()] == [saved.analysis_id]
    assert reopened.get("x' OR '1'='1") is None


def test_explanation_is_saved_and_replaced(tmp_path):
    repo = SQLiteRepository(tmp_path / "a.db")
    item = repo.add("s.json", analyze("a.json", b"[]", Settings(_env_file=None)))
    for body in ("first", "second"):
        repo.save_explanation(item.analysis_id, "INC-1", body)
    assert repo.get_explanation(item.analysis_id, "INC-1") == "second"
    assert repo.get_explanation(item.analysis_id, "INC-2") is None
