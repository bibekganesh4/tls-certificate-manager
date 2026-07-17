import logging
from logging.handlers import RotatingFileHandler
from .constants import LOG_DIR
from .security.redaction import RedactingFilter


def configure_logging() -> None:
    LOG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    handler = RotatingFileHandler(LOG_DIR / "application.log", maxBytes=1_000_000, backupCount=3)
    handler.addFilter(RedactingFilter())
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    if not root.handlers:
        root.addHandler(handler)
