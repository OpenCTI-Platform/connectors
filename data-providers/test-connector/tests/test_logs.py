import logging
from collections.abc import Iterator
from pathlib import Path

import pytest

from test_connector.logs import configure_logging


@pytest.fixture
def tool_logger() -> Iterator[logging.Logger]:
    logger = logging.getLogger("test_connector")
    yield logger
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    logger.setLevel(logging.NOTSET)


def test_lines_go_to_standard_error_from_the_chosen_level(
    capsys: pytest.CaptureFixture[str], tool_logger: logging.Logger
) -> None:
    configure_logging("INFO")

    logging.getLogger("test_connector.run").debug("hidden detail")
    logging.getLogger("test_connector.run").info("shown step")

    err = capsys.readouterr().err
    assert "INFO shown step" in err
    assert "hidden detail" not in err
