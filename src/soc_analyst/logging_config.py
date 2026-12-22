"""Console and rotating-file logging."""
import logging
from logging.handlers import RotatingFileHandler

from soc_analyst.config import Settings

LOGGER_NAME = "soc_analyst"


def configure_logging(settings: Settings) -> logging.Logger:
    """Configure the application logger. Safe to call more than once."""
    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(settings.log_level)
    if logger.handlers:  # avoid duplicate lines (Streamlit reruns scripts)
        return logger

    settings.log_dir.mkdir(parents=True, exist_ok=True)
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    handlers: list[logging.Handler] = [
        logging.StreamHandler(),
        RotatingFileHandler(
            settings.log_dir / "app.log",
            maxBytes=1_000_000,
            backupCount=3,
            encoding="utf-8",
        ),
    ]
    for handler in handlers:
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger
