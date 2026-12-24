"""Setup check: python -m soc_analyst"""
import sys

from pydantic import ValidationError

from soc_analyst.config import get_settings
from soc_analyst.logging_config import configure_logging


def main() -> int:
    try:
        settings = get_settings()
        logger = configure_logging(settings)
        (settings.data_dir / "uploads").mkdir(parents=True, exist_ok=True)
    except (ValidationError, OSError) as exc:
        print(f"Setup failed: {exc}", file=sys.stderr)
        return 1
    logger.info("Setup OK. Python %s", sys.version.split()[0])
    logger.info("Data directory: %s", settings.data_dir)
    logger.info("LLM model (used from Stage 7): %s", settings.ollama_model)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
