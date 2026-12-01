import copy
from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import BaseConfigModel, ConfigValidationError
from elastic_security_intel_connector.settings import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {
        "url": "http://localhost:8080",
        "token": "test-token",
    },
    "connector": {
        "id": "test-connector-id",
        "live_stream_id": "live",
    },
    "elastic_security": {
        "url": "https://localhost:9200",
        "api_key": "test-api-key",
    },
}

FULL_VALID_SETTINGS_DICT = {
    "opencti": {
        "url": "http://localhost:8080",
        "token": "test-token",
    },
    "connector": {
        "id": "test-connector-id",
        "name": "Test Connector",
        "scope": "test, connector",
        "log_level": "info",
        "live_stream_id": "live",
        "live_stream_listen_delete": True,
        "live_stream_no_dependencies": False,
    },
    "elastic_security": {
        "url": "https://elastic.test:9200",
        "api_key": "test-api-key",
        "client_cert": "/certs/client.pem",
        "client_key": "/certs/client.key",
        "ca_cert": "/certs/ca.pem",
        "verify_ssl": False,
        "index_name": "logs-ti_custom_test.indicator",
        "kibana_url": "https://kibana.test:5601",
        "opencti_external_url": "https://opencti.example.com",
        "indicator_expire_time": 30,
        "batch_size": 50,
    },
}


def _build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    """Build `ConnectorSettings` from a dict instead of env/config vars."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def _without(settings_dict: dict, section: str, key: str) -> dict:
    """Return a deep copy of `settings_dict` without `section.key`."""
    result = copy.deepcopy(settings_dict)
    del result[section][key]
    return result


def _with(settings_dict: dict, section: str, key: str, value: Any) -> dict:
    """Return a deep copy of `settings_dict` with `section.key` set to `value`."""
    result = copy.deepcopy(settings_dict)
    result[section][key] = value
    return result


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(FULL_VALID_SETTINGS_DICT, id="full_valid_settings_dict"),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = _build_settings(settings_dict)

    assert isinstance(settings.opencti, BaseConfigModel)
    assert isinstance(settings.connector, BaseConfigModel)
    assert isinstance(settings.elastic_security, BaseConfigModel)
    assert (
        settings.elastic_security.api_key.get_secret_value()
        == settings_dict["elastic_security"]["api_key"]
    )


def test_settings_should_apply_full_input():
    settings = _build_settings(FULL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "Test Connector"
    assert settings.connector.scope == ["test", "connector"]
    assert settings.connector.live_stream_no_dependencies is False
    elastic_security = settings.elastic_security
    assert elastic_security.url == "https://elastic.test:9200"
    assert elastic_security.client_cert == "/certs/client.pem"
    assert elastic_security.client_key == "/certs/client.key"
    assert elastic_security.ca_cert == "/certs/ca.pem"
    assert elastic_security.verify_ssl is False
    assert elastic_security.index_name == "logs-ti_custom_test.indicator"
    assert elastic_security.kibana_url == "https://kibana.test:5601"
    assert elastic_security.opencti_external_url == "https://opencti.example.com"
    assert elastic_security.indicator_expire_time == 30
    assert elastic_security.batch_size == 50


def test_settings_should_apply_defaults():
    settings = _build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "Elastic Security Intel"
    assert settings.connector.scope == ["elastic-security-intel"]
    assert settings.connector.type == "STREAM"
    assert settings.connector.live_stream_id == "live"
    elastic_security = settings.elastic_security
    assert elastic_security.client_cert is None
    assert elastic_security.client_key is None
    assert elastic_security.ca_cert is None
    assert elastic_security.verify_ssl is True
    assert elastic_security.index_name == "logs-ti_custom_opencti.indicator"
    assert elastic_security.kibana_url is None
    assert elastic_security.opencti_external_url is None
    assert elastic_security.indicator_expire_time == 90
    assert elastic_security.batch_size == 100


def test_settings_should_default_connector_id():
    settings = _build_settings(_without(MINIMAL_VALID_SETTINGS_DICT, "connector", "id"))

    assert settings.connector.id == "124643f8-a960-4413-80d2-c55f1b3dfc82"
    assert UUID(settings.connector.id).version == 4


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            _without(MINIMAL_VALID_SETTINGS_DICT, "opencti", "token"),
            id="missing_opencti_token",
        ),
        pytest.param(
            _with(MINIMAL_VALID_SETTINGS_DICT, "connector", "id", 123456),
            id="connector_id_as_int",
        ),
        pytest.param(
            _without(MINIMAL_VALID_SETTINGS_DICT, "connector", "live_stream_id"),
            id="missing_connector_live_stream_id",
        ),
        pytest.param(
            _without(MINIMAL_VALID_SETTINGS_DICT, "elastic_security", "url"),
            id="missing_elastic_security_url",
        ),
        pytest.param(
            _without(MINIMAL_VALID_SETTINGS_DICT, "elastic_security", "api_key"),
            id="missing_elastic_security_api_key",
        ),
        pytest.param(
            _with(MINIMAL_VALID_SETTINGS_DICT, "elastic_security", "batch_size", 0),
            id="elastic_security_batch_size_below_one",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        _build_settings(settings_dict)
    assert "Error validating configuration" in str(err)
