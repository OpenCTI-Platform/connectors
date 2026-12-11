"""The log of the tool: one line per task switch, on standard error."""

import logging
import sys

LOG_FORMAT = "%(asctime)s %(levelname)s %(message)s"


def configure_logging(level: str) -> None:
    """Write the tool's own log lines to standard error from ``level`` on.

    Only the ``test_connector`` loggers are set: the providers keep their own."""
    logger = logging.getLogger("test_connector")
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter(LOG_FORMAT))
    logger.addHandler(handler)
    logger.setLevel(level)
