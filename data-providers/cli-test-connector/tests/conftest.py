"""Keep the environment of each test apart: load_dotenv writes into os.environ."""

import logging
from collections.abc import Iterator

import pytest

ENVIRONMENT_NAMES = [
    "FAKE_API_KEY",
    "FAKE_LABEL",
    "CLI_TEST_CONNECTOR_OUTPUT_DIR",
    "CLI_TEST_CONNECTOR_LOG_LEVEL",
]


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    # Set then delete: monkeypatch then restores each name to absent after the test,
    # including the values a test loads from a .env file.
    for name in ENVIRONMENT_NAMES:
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)


@pytest.fixture(autouse=True)
def clean_tool_logger() -> Iterator[None]:
    # configure_logging adds a handler bound to the stderr of the test: remove it after.
    yield
    logger = logging.getLogger("cli_test_connector")
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    logger.setLevel(logging.NOTSET)
