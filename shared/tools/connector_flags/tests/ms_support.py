"""A synthetic repository holding one connector that meets all 12 criteria.

A ``.git`` directory marks the repository root. A test breaks one thing through
``overrides`` (path -> new content, or ``None`` to delete the file) and asserts
that the matching criterion fails.
"""

from pathlib import Path

from connector_linter.models import ConnectorContext

GOOD_UUID = "0d3f6c3e-5b1a-4e2f-9c2d-7a1b8e4f6a10"
OTHER_UUID = "7c9e6679-7425-40de-944b-e07fc1f90ae7"

MANIFEST = '{\n  "title": "Good",\n  "manager_supported": false\n}'

REQUIREMENTS = (
    "pydantic >=2.8.2, <3\n"
    "connectors-sdk @ git+https://github.com/OpenCTI-Platform/connectors.git"
    "@master#subdirectory=connectors-sdk\n"
)

SETTINGS = f'''\
"""Good connector settings."""

from connectors_sdk import (
    BaseConfigModel,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
    ListFromString,
)
from pydantic import Field


class GoodConnectorConfig(BaseExternalImportConnectorConfig):
    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="{GOOD_UUID}",
    )
    scope: ListFromString = Field(description="Scope.", default=["good"])


class GoodConfig(BaseConfigModel):
    url: str = Field(description="URL.")


class ConnectorSettings(BaseExternalImportConnectorSettings):
    connector: GoodConnectorConfig = Field(default_factory=GoodConnectorConfig)
    good: GoodConfig = Field(default_factory=GoodConfig)
'''

INIT = 'from settings import ConnectorSettings\n\n__all__ = ["ConnectorSettings"]\n'

MAIN = """\
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings


class GoodConnector:
    def __init__(self):
        self.config = ConnectorSettings()
        self.helper = OpenCTIConnectorHelper(config=self.config.to_helper_config())


if __name__ == "__main__":
    GoodConnector()
"""

COMPOSE = """\
services:
  connector-good:
    image: opencti/connector-good:latest
    environment:
      - OPENCTI_URL=http://localhost
      - OPENCTI_TOKEN=ChangeMe
      - CONNECTOR_ID=ChangeMe
      - GOOD_URL=ChangeMe
"""

CONFIG_SAMPLE = """\
opencti:
  url: 'http://localhost'
  token: 'ChangeMe'

connector:
  type: 'EXTERNAL_IMPORT'
  id: 'ChangeMe'

good:
  url: 'ChangeMe'
"""

TEST_SETTINGS = """\
import pytest
from connectors_sdk import ConfigValidationError
from src import ConnectorSettings


class FakeConnectorSettings(ConnectorSettings):
    pass


def test_settings_should_accept_valid_input():
    settings = FakeConnectorSettings()
    assert settings


def test_settings_should_apply_defaults():
    assert FakeConnectorSettings().connector.name


def test_settings_should_default_connector_id():
    assert FakeConnectorSettings().connector.id


def test_settings_should_raise_when_invalid_input():
    with pytest.raises(ConfigValidationError):
        FakeConnectorSettings()
"""

TEST_MAIN = """\
def test_connector_settings_is_instantiated():
    assert True


def test_opencti_connector_helper_is_instantiated():
    assert True


def test_connector_is_instantiated():
    assert True
"""

TEST_REQUIREMENTS = "-r ../src/requirements.txt\npytest==9.1.1\n"
CONFTEST = (
    "import os\nimport sys\n\n"
    'sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))\n'
)


def good_files() -> dict[str, str]:
    return {
        "__metadata__/connector_manifest.json": MANIFEST,
        "src/requirements.txt": REQUIREMENTS,
        "src/__init__.py": INIT,
        "src/settings.py": SETTINGS,
        "src/main.py": MAIN,
        "docker-compose.yml": COMPOSE,
        "config.yml.sample": CONFIG_SAMPLE,
        "tests/test-requirements.txt": TEST_REQUIREMENTS,
        "tests/conftest.py": CONFTEST,
        "tests/tests_connector/test_settings.py": TEST_SETTINGS,
        "tests/test_main.py": TEST_MAIN,
    }


class Repo:
    """A synthetic repository with its fully compliant connector."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.path = root / "external-import" / "good"

    def build(self, overrides: dict[str, str | None] | None = None) -> Path:
        files = {**good_files(), **(overrides or {})}
        for rel, content in files.items():
            target = self.path / rel
            if content is None:
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
        (self.path / "Dockerfile").write_text("FROM python:3.12-alpine\n")
        return self.path

    def add(self, rel: str, content: str) -> Path:
        """Add a file anywhere in the repository (outside the connector)."""
        target = self.root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)
        return target

    def ctx(self) -> ConnectorContext:
        return ConnectorContext.load(self.path)
