import pytest
from pydantic import ValidationError

from soc_analyst.config import Settings
from soc_analyst.logging_config import configure_logging


def test_defaults(monkeypatch):
    monkeypatch.delenv("SOC_MAX_UPLOAD_MB", raising=False)
    assert Settings(_env_file=None).max_upload_mb == 20


def test_environment_overrides_default(monkeypatch):
    monkeypatch.setenv("SOC_MAX_UPLOAD_MB", "5")
    assert Settings(_env_file=None).max_upload_mb == 5


def test_invalid_value_is_rejected(monkeypatch):
    monkeypatch.setenv("SOC_MAX_UPLOAD_MB", "-1")
    with pytest.raises(ValidationError):
        Settings(_env_file=None)


def test_logging_does_not_duplicate_handlers(tmp_path):
    settings = Settings(_env_file=None, log_dir=tmp_path)
    first = len(configure_logging(settings).handlers)
    assert len(configure_logging(settings).handlers) == first
