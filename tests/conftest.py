import pytest


@pytest.fixture(autouse=True)
def temporary_database(monkeypatch, tmp_path):
    """Keep tests away from the real database."""
    monkeypatch.setenv("SOC_DATABASE_PATH", str(tmp_path / "test.db"))
