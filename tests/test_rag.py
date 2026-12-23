from pathlib import Path

from soc_analyst.config import PROJECT_ROOT, Settings
from soc_analyst.pipeline import analyze
from soc_analyst.rag.knowledge import KnowledgeBase, load_documents

PATH = Path(__file__).parents[1] / "data" / "samples" / "sysmon_sample.json"
INCIDENT = analyze(PATH.name, PATH.read_bytes(), Settings(_env_file=None)).incidents[0]
FOLDER = PROJECT_ROOT / "knowledge_base"


def fake_embed(texts):  # avoids downloading a model during tests
    words = ("powershell", "network", "office", "wmi")
    return [[t.lower().count(w) + 0.1 for w in words] for t in texts]


def test_every_rule_technique_has_a_document():
    ids = {d.id for d in load_documents(FOLDER)}
    assert {"T1059.001", "T1571", "T1546.003", "T1197", "SOC-007"} <= ids


def test_retrieves_incident_techniques():
    found = KnowledgeBase(FOLDER, "unused", fake_embed).retrieve(INCIDENT)
    assert len(found) == 6
    assert {"T1059.001", "T1571"} <= {d.id for d in found}


def test_failure_returns_no_documents():
    def broken(texts):
        raise OSError("model not downloaded")
    assert KnowledgeBase(FOLDER, "unused", broken).retrieve(INCIDENT) == []
