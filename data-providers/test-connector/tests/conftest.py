"""Keep the environment of each test apart: load_dotenv writes into os.environ."""

import pytest

ENVIRONMENT_NAMES = [
    "FAKE_API_KEY",
    "FAKE_LABEL",
    "TEST_CONNECTOR_OUTPUT_DIR",
    "TEST_CONNECTOR_LOG_LEVEL",
]


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    # Set then delete: monkeypatch then restores each name to absent after the test,
    # including the values a test loads from a .env file.
    for name in ENVIRONMENT_NAMES:
        monkeypatch.setenv(name, "")
        monkeypatch.delenv(name)
