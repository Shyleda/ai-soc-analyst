from pathlib import Path

from fastapi.testclient import TestClient
from streamlit.testing.v1 import AppTest

from soc_analyst import api_client
from soc_analyst.api.main import create_app
from soc_analyst.config import Settings

ROOT = Path(__file__).parents[1]


def test_both_pages_render(monkeypatch, tmp_path):
    client = TestClient(create_app(Settings(_env_file=None, log_dir=tmp_path)))
    sample = (ROOT / "data" / "samples" / "sysmon_sample.json").read_bytes()
    client.post("/api/analyses", files={"file": ("s.json", sample)})

    def fake(method, base, path, timeout=60, **kwargs):
        return client.request(method, path, **kwargs).json()

    monkeypatch.setattr(api_client, "request_json", fake)
    monkeypatch.setattr(api_client, "request_bytes",
                        lambda base, path: client.get(path).content)
    app = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=60).run()
    assert not app.exception
    assert [m.value for m in app.metric][:3] == ["2", "3", "1"]
    app.sidebar.radio[0].set_value("Investigation").run()
    assert not app.exception
    assert len(app.expander) == 3
