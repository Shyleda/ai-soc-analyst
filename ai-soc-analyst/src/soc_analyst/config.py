"""Central, validated application configuration."""
from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# src/soc_analyst/config.py -> project root (valid for an editable install)
PROJECT_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Values come from SOC_* environment variables, then .env, then defaults."""

    model_config = SettingsConfigDict(
        env_prefix="SOC_",
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    data_dir: Path = PROJECT_ROOT / "data"
    log_dir: Path = PROJECT_ROOT / "logs"
    max_upload_mb: int = Field(default=20, gt=0, le=200)
    ollama_base_url: str = "http://127.0.0.1:11434"
    database_path: Path = PROJECT_ROOT / "data" / "soc.db"
    api_url: str = "http://127.0.0.1:8000"
    knowledge_dir: Path = PROJECT_ROOT / "knowledge_base"
    embedding_model: str = "sentence-transformers/all-MiniLM-L6-v2"
    ollama_model: str = "llama3.1:8b"
    llm_timeout_seconds: int = Field(default=300, gt=0)
    source_timezone: str = "UTC"  # for timestamps that carry no offset
    day_first: bool = True  # 15-01-2026 rather than 01-15-2026
    correlation_minutes: int = Field(default=10, gt=0, le=1440)


@lru_cache
def get_settings() -> Settings:
    """Load settings once and reuse them."""
    return Settings()
