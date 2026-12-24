import json
from pathlib import Path

from soc_analyst.config import Settings
from soc_analyst.llm.analyst import explain
from soc_analyst.llm.client import LLMError, OllamaClient
from soc_analyst.pipeline import analyze

PATH = Path(__file__).parents[1] / "data" / "samples" / "sysmon_sample.json"
INCIDENT = analyze(PATH.name, PATH.read_bytes(), Settings(_env_file=None)).incidents[0]


class Fake:
    model = "fake"

    def __init__(self, reply):
        self.reply, self.calls = reply, 0

    def chat(self, *args):
        self.calls += 1
        if isinstance(self.reply, Exception):
            raise self.reply
        return self.reply


def answer(ref, assessment="suspicious"):
    return json.dumps({
        "assessment": assessment, "summary": "s", "why_alerted": "w",
        "observations": [{"statement": "x", "event_ref": ref}], "hypotheses": [],
        "investigation_steps": ["check"], "remediation_recommendations": [], "references": []})


def test_valid_answer():
    ref = INCIDENT.detections[0].event_ref
    assert explain(INCIDENT, Fake(answer(ref))).status == "ok"


def test_invented_event_is_rejected_after_retry():
    fake = Fake(answer("made-up:9"))
    assert explain(INCIDENT, fake).status == "unavailable"
    assert fake.calls == 2


def test_bad_json_and_confirmed_verdict_are_rejected():
    ref = INCIDENT.detections[0].event_ref
    for reply in ("not json", answer(ref, "confirmed")):
        assert explain(INCIDENT, Fake(reply)).status == "unavailable"


def test_model_offline():
    assert explain(INCIDENT, Fake(LLMError("offline"))).error == "offline"


def test_real_client_handles_closed_port():
    client = OllamaClient("http://127.0.0.1:1", "m", 2)
    assert explain(INCIDENT, client).status == "unavailable"
