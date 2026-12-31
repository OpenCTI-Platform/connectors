import os
import sys
from typing import Any
from unittest.mock import MagicMock

import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from connector import ConnectorSettings  # noqa: E402
from connectors_sdk import EnrichmentMessage  # noqa: E402
from connectors_sdk.models import URL, DomainName, Hostname  # noqa: E402
from tests_connector.fake_api import FakeApi  # noqa: E402

API_KEY = "test-api-key"
SETTINGS_DICT: dict[str, Any] = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {
        "id": "connector-id",
        "name": "Test Connector",
        "scope": "Url,Domain-Name,Hostname",
        "log_level": "error",
        "auto": True,
    },
    "automatio": {"api_base_url": "https://automatio.test", "api_key": API_KEY},
}


def build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    class StubConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return StubConnectorSettings()


@pytest.fixture
def settings() -> ConnectorSettings:
    return build_settings(SETTINGS_DICT)


@pytest.fixture
def api(monkeypatch) -> FakeApi:
    """The Automatio API and its picture storage, with no network."""
    fake = FakeApi()
    monkeypatch.setattr(
        "requests.Session.request",
        lambda session, method, url, **kwargs: fake.request(
            session, method, url, **kwargs
        ),
    )
    return fake


@pytest.fixture
def mock_opencti_connector_helper(monkeypatch):
    """Mock all heavy dependencies of OpenCTIConnectorHelper."""

    module_import_path = "pycti.connector.opencti_connector_helper"
    monkeypatch.setattr(f"{module_import_path}.killProgramHook", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.sched.scheduler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.ConnectorInfo", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIApiClient", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIConnector", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.OpenCTIMetricHandler", MagicMock())
    monkeypatch.setattr(f"{module_import_path}.PingAlive", MagicMock())


OBSERVABLES = {"Url": URL, "Domain-Name": DomainName, "Hostname": Hostname}


def message_data(
    value: str, entity_type: str = "Url", tlp: str | None = None, **stix: Any
) -> dict[str, Any]:
    """The data OpenCTI sends for an observable. `tlp` is written `TLP:GREEN`."""
    stix_entity = {
        **dict(OBSERVABLES[entity_type](value=value).to_stix2_object()),
        **stix,
    }
    return {
        "entity_id": "opencti-internal-id",
        "enrichment_entity": {
            "id": "opencti-internal-id",
            "entity_type": entity_type,
            "objectMarking": (
                [{"definition_type": "TLP", "definition": tlp}] if tlp else []
            ),
        },
        "stix_entity": stix_entity,
        "stix_objects": [stix_entity],
    }


def build_message(*args: Any, **kwargs: Any) -> EnrichmentMessage:
    """The enrichment message the processor receives."""
    return EnrichmentMessage.model_validate(
        {**message_data(*args, **kwargs), "from_playbook": False}
    )
