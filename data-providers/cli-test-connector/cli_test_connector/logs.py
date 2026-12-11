"""The log of the tool: one line per task switch, on standard error."""

import logging
import sys

LOG_FORMAT = "%(asctime)s %(levelname)s %(message)s"


def error_line(error: BaseException) -> str:
    """An error as one line, ``<ExceptionType>: <message>``. The traceback goes to DEBUG."""
    return f"{type(error).__name__}: {error}"


def configure_logging(level: str) -> None:
    """Write the tool's own log lines to standard error from ``level`` on.

    Only the ``cli_test_connector`` loggers are set: the providers keep their own. Calling it
    again only changes the level."""
    logger = logging.getLogger("cli_test_connector")
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter(LOG_FORMAT))
        logger.addHandler(handler)
    logger.setLevel(level)
