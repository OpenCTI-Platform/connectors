from typing import Any

import pytest
from connector import ConnectorSettings
from connectors_sdk import (
    BaseConfigModel,
    BaseInternalEnrichmentConnectorSettings,
    ConfigValidationError,
)


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "connector": {
                    "id": "connector-id",
                    "name": "Test Connector",
                    "scope": "ipv4-addr,ipv6-addr",
                    "log_level": "error",
                    "auto": True,
                    "max_tlp": "TLP:CLEAR",
                },
                "ivre": {
                    "db_url": "mongodb://localhost/ivre",
                    "db_url_data": "maxmind:///usr/share/ivre/geoip",
                    "db_url_passive": "mongodb://localhost/ivre",
                    "db_url_scans": "mongodb://localhost/ivre",
                    "use_data": False,
                    "use_passive": True,
                    "use_passive_as": False,
                    "use_passive_domain": False,
                    "use_scans": True,
                    "use_scans_as": True,
                    "use_scans_domain": True,
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "connector": {},
            },
            id="minimal_valid_settings_dict",
        ),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    """
    Test that `ConnectorSettings` (implementation of `BaseConnectorSettings` from `connectors-sdk`) accepts valid input.
    For the test purpose, `BaseConnectorSettings._load_config_dict` is overridden to return
    a fake but valid dict (instead of the env/config vars parsed from `config.yml`, `.env` or env vars).

    :param settings_dict: The dict to use as `ConnectorSettings` input
    """

    # Given: Valid input
    class FakeConnectorSettings(ConnectorSettings):
        """
        Subclass of `ConnectorSettings` (implementation of `BaseConnectorSettings`) for testing purpose.
        It overrides `BaseConnectorSettings._load_config_dict` to return a fake but valid config dict.
        """

        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    # When: We create an ConnectorSettings instance with valid input data
    settings = FakeConnectorSettings()

    # Then: The ConnectorSettings instance should be created successfully
    assert isinstance(settings.opencti, BaseConfigModel) is True
    assert isinstance(settings.connector, BaseConfigModel) is True
    assert isinstance(settings.ivre, BaseConfigModel) is True


@pytest.mark.parametrize(
    "settings_dict, field_name",
    [
        pytest.param(
            {},
            "settings",
            id="empty_settings_dict",
        ),
        pytest.param(
            {
                "opencti": {
                    "url": "http://localhost:PORT",
                    "token": "test-token",
                },
                "connector": {
                    "id": "connector-id",
                },
            },
            "opencti.url",
            id="invalid_opencti_url",
        ),
        pytest.param(
            {
                "opencti": {
                    "url": "http://localhost:8080",
                    "token": "test-token",
                },
                "connector": {
                    "id": "connector-id",
                },
                "ivre": {
                    "use_scans": "not a boolean",
                },
            },
            "ivre.use_scans",
            id="invalid_ivre_use_scans",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict, field_name):
    """
    Test that `ConnectorSettings` (implementation of `BaseConnectorSettings` from `connectors-sdk`) raises on invalid input.
    For the test purpose, `BaseConnectorSettings._load_config_dict` is overridden to return
    a fake and invalid dict (instead of the env/config vars parsed from `config.yml`, `.env` or env vars).

    :param settings_dict: The dict to use as `ConnectorSettings` input
    """

    class FakeConnectorSettings(ConnectorSettings):
        """
        Subclass of `ConnectorSettings` (implementation of `BaseConnectorSettings`) for testing purpose.
        It overrides `BaseConnectorSettings._load_config_dict` to return a fake but valid config dict.
        """

        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    with pytest.raises(ConfigValidationError) as err:
        FakeConnectorSettings()
    assert str("Error validating configuration") in str(err)


def test_settings_defaults():
    """Without any `ivre` section, the defaults of the legacy connector are kept."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": {},
                }
            )

    settings = FakeConnectorSettings()

    assert settings.connector.name == "IVRE"
    assert settings.connector.scope == [
        "autonomous-system",
        "domain-name",
        "ipv4-addr",
        "ipv6-addr",
        "mac-addr",
        "x509-certificate",
    ]
    assert settings.connector.auto is False
    assert settings.ivre.db_url is None
    assert settings.ivre.db_url_data is None
    assert settings.ivre.db_url_passive is None
    assert settings.ivre.db_url_scans is None
    assert settings.ivre.use_data is True
    assert settings.ivre.use_passive is True
    assert settings.ivre.use_passive_as is True
    assert settings.ivre.use_passive_domain is True
    assert settings.ivre.use_scans is True
    assert settings.ivre.use_scans_as is False
    assert settings.ivre.use_scans_domain is False


def test_settings_migrates_deprecated_ivre_max_tlp():
    """The legacy `IVRE_MAX_TLP` is migrated to `CONNECTOR_MAX_TLP`."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": {},
                    "ivre": {"max_tlp": "TLP:RED"},
                }
            )

    with pytest.warns(UserWarning):
        settings = FakeConnectorSettings()

    assert settings.connector.max_tlp == "red"


def test_settings_are_internal_enrichment_settings():
    """The catalog reads the connector type from the settings class, not from `CONNECTOR_TYPE`."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": {"id": "connector-id"},
                }
            )

    settings = FakeConnectorSettings()

    assert isinstance(settings, BaseInternalEnrichmentConnectorSettings)
    assert settings.connector.type == "INTERNAL_ENRICHMENT"


def test_db_urls_are_secret():
    """The IVRE database URLs may embed credentials: they must be secret."""
    from pydantic import SecretStr

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "t"},
                    "connector": {},
                    "ivre": {"db_url": "http://user:password@host/cgi"},
                }
            )

    settings = FakeConnectorSettings()

    assert isinstance(settings.ivre.db_url, SecretStr)
    assert settings.ivre.db_url.get_secret_value() == "http://user:password@host/cgi"
    assert "password" not in repr(settings.ivre)
    assert settings.ivre.db_url_scans is None
    props = type(settings.ivre).model_json_schema()["properties"]
    for key in ("db_url", "db_url_data", "db_url_passive", "db_url_scans"):
        assert {"format": "password", "type": "string", "writeOnly": True} in props[
            key
        ]["anyOf"]
