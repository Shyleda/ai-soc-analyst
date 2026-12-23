from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from soc_analyst.api.main import create_app
from soc_analyst.config import Settings

SAMPLE = Path(__file__).parents[1] / "data" / "samples" / "sysmon_sample.json"


@pytest.fixture
def client(tmp_path):
    return TestClient(create_app(Settings(_env_file=None, log_dir=tmp_path, max_upload_mb=1)))


def upload(client, name, data):
    return client.post("/api/analyses", files={"file": (name, data)})


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_upload_then_read_back(client):
    created = upload(client, "s.json", SAMPLE.read_bytes())
    assert created.status_code == 201
    body = created.json()
    assert (body["alert_count"], body["incidents"][0]["score"]) == (3, 82)
    url = f"/api/analyses/{body['analysis_id']}"
    assert client.get(url).json() == body
    assert len(client.get(url + "/events?limit=1").json()) == 1
    assert len(client.get("/api/analyses").json()) == 1


@pytest.mark.parametrize("name,data,status", [
    ("a.exe", b"x", 400),
    ("a.json", b"", 400),
    ("a.json", b" " * (1024 * 1024 + 1), 413),
])
def test_bad_uploads(client, name, data, status):
    assert upload(client, name, data).status_code == status


def test_unknown_id(client):
    assert client.get("/api/analyses/nope").status_code == 404


def test_foreign_host_is_rejected(client):
    assert client.get("/health", headers={"host": "evil.example"}).status_code == 400
