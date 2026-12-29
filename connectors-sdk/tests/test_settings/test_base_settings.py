import logging
import sys
from pathlib import Path
from typing import Annotated
from unittest.mock import patch

import pytest
from connectors_sdk.models.enums import TLPLevel
from connectors_sdk.settings._settings_loader import _SettingsLoader
from connectors_sdk.settings.base_settings import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseExternalImportConnectorConfig,
    BaseExternalImportConnectorSettings,
    BaseInternalEnrichmentConnectorConfig,
    BaseInternalEnrichmentConnectorSettings,
    BaseInternalExportFileConnectorConfig,
    BaseInternalExportFileConnectorSettings,
    BaseInternalImportFileConnectorConfig,
    BaseInternalImportFileConnectorSettings,
    BaseStreamConnectorConfig,
    BaseStreamConnectorSettings,
)
from connectors_sdk.settings.deprecations import Deprecate, DeprecatedField
from connectors_sdk.settings.exceptions import ConfigValidationError
from pydantic import Field, HttpUrl, SecretStr, ValidationError


def test_base_config_model_should_retrieve_deprecated_fields():
    """Test that `BaseConfigModel` subclasses can retrieve deprecated fields metadata."""

    # Given: A BaseConfigModel subclass declaring one DeprecatedField
    class TestConfig(BaseConfigModel):
        test_field: str = Field(default="test")
        old_field: str = DeprecatedField(removal_date="2026-12-31")

    # When: The model is built
    # Then: The deprecated field is tracked in model's deprecated fields
    assert len(TestConfig.model_fields) == 2
    assert "old_field" in TestConfig.model_fields
    assert len(TestConfig._model_deprecated_fields) == 1
    assert "old_field" in TestConfig._model_deprecated_fields


def test_base_config_model_should_retrieve_fields_with_deprecate_annotation():
    """Test that `BaseConfigModel` subclasses can retrieve fields with `Deprecate` metadata."""

    # Given: A BaseConfigModel subclass with a field using Deprecate annotation
    class TestConfig(BaseConfigModel):
        test_field: str = Field(default="test")
        old_field: Annotated[
            str, Field(description="Test field"), Deprecate(removal_date="2026-12-31")
        ]

    # When: The model is built
    # Then: The annotated field is tracked in model's deprecated fields
    assert len(TestConfig.model_fields) == 2
    assert "old_field" in TestConfig.model_fields
    assert len(TestConfig._model_deprecated_fields) == 1
    assert "old_field" in TestConfig._model_deprecated_fields


def test_base_config_model_should_make_deprecated_fields_optional():
    """Test that `BaseConfigModel` subclasses set `default` to `None` for deprecated fields."""

    # Given: A deprecated field explicitly defined as required (non-optional)
    class TestConfig(BaseConfigModel):
        old_field: str = DeprecatedField()  # type should be overwritten to `str | None`

    # When: The model field definitions are built
    # Then: Deprecated field annotation is normalized to `str | None` to make it optional
    assert TestConfig.model_fields["old_field"].annotation == str | None
    assert TestConfig._model_deprecated_fields["old_field"].annotation == str | None


def test_base_config_model_should_set_default_to_none_for_deprecated_fields():
    """Test that `BaseConfigModel` subclasses set `default` to `None` for deprecated fields."""

    # Given: A deprecated field explicitly defines a non-None default
    class TestConfig(BaseConfigModel):
        old_field: str = DeprecatedField(
            default="deprecated default"  # should be overwritten to None
        )

    # When: The model field definitions are built
    # Then: Deprecated field defaults are normalized to None
    assert TestConfig.model_fields["old_field"].default is None
    assert TestConfig._model_deprecated_fields["old_field"].default is None


def test_base_config_model_should_disable_validate_default_for_deprecated_fields():
    """Test that `BaseConfigModel` subclasses set `validate_default` to `False` for deprecated fields."""

    # Given: A deprecated field that would normally validate its default
    class TestConfig(BaseConfigModel):
        test_field: str = Field(default="test")
        old_field: str = DeprecatedField(
            default="deprecated default"  # should be overwritten to None
        )

    # When: A model instance is created
    config = TestConfig()

    # Then: Deprecated defaults do not trigger validation and resolve to None
    assert config.old_field is None


def test_base_config_model_should_set_json_schema_extra_on_deprecated_fields():
    """Test that `BaseConfigModel` subclasses set `json_schema_extra` with deprecation info for deprecated fields."""

    # Given: A deprecated field with replacement metadata
    class TestConfig(BaseConfigModel):
        test_field: str = Field(default="test")
        old_field: str = DeprecatedField(
            new_namespaced_var="test_field",
            removal_date="2026-12-31",
        )

    # When: The model is built
    # Then: Deprecation information is exposed in field's json_schema_extra
    assert TestConfig.model_fields["old_field"].json_schema_extra == {
        "new_namespace": None,
        "new_namespaced_var": "test_field",
        "removal_date": "2026-12-31",
    }


def test_settings_loader_should_get_connector_main_path(mock_main_path):
    """
    Test that `_SettingsLoader._get_connector_main_path` locates connector's `main.py`.
    For testing purpose, a fake path is assigned to `sys.modules[__main__].__file__`.
    """

    # Given: The connector main module path is available
    # When: The main path resolver is executed
    main_path = _SettingsLoader._get_connector_main_path()

    # Then: The resolved main.py path matches the expected connector location
    assert main_path == Path("/app/src/main.py").resolve()


def test_settings_loader_should_raise_when_main_module_misses_file_attribute(
    mock_main_path,
):
    """
    Test that `_SettingsLoader._get_connector_main_path` raises a meaningful error in case `__main__.__file__` is missing.
    For testing purpose, `sys.modules[__main__].__file__` is set to `None`.
    """

    # Given: The __main__.__file__ attribute is missing
    sys.modules["__main__"].__file__ = None

    # When: The main path resolver is executed
    # Then: A runtime error is raised to signal invalid execution context
    with pytest.raises(RuntimeError):
        _SettingsLoader._get_connector_main_path()


def test_settings_loader_should_get_legacy_config_yml_file_path(
    mock_main_path,
):
    """
    Test that `_SettingsLoader._get_config_yml_file_path` locates connector's `config.yml` (legacy path).
    For testing purpose, a fake path is assigned to `sys.modules[__main__].__file__`.
    """

    def is_file(self: Path) -> bool:
        return self.name == "config.yml"

    # Given: Legacy config file (/src/config.yml) is present
    with patch("pathlib.Path.is_file", is_file):
        # When: The config.yml path resolver is executed
        config_yml_file_path = _SettingsLoader._get_config_yml_file_path()

    # Then: The legacy config.yml path is returned
    assert config_yml_file_path == Path("/app/src/config.yml").resolve()


def test_settings_loader_should_get_config_yml_file_path(mock_main_path):
    """
    Test that `_SettingsLoader._get_config_yml_file_path` locates connector's `config.yml` (new path).
    For testing purpose, a fake path is assigned to `sys.modules[__main__].__file__`.
    """

    def is_file(self: Path) -> bool:
        return self.name == "config.yml" and self.parent.name != "src"

    # Given: Root config file (/config.yml) is present
    with patch("pathlib.Path.is_file", is_file):
        # When: The config.yml path resolver is executed
        config_yml_file_path = _SettingsLoader._get_config_yml_file_path()

    # Then: The new config.yml path is returned
    assert config_yml_file_path == Path("/app/config.yml").resolve()


def test_settings_loader_should_get_dot_env_file_path(mock_main_path):
    """
    Test that `_SettingsLoader._get_dot_env_file_path` locates connector's `.env`.
    For testing purpose, a fake path is assigned to `sys.modules[__main__].__file__`.
    """

    def is_file(self: Path) -> bool:
        return self.name == ".env"

    # Given: Root env file (/.env) is present
    with patch("pathlib.Path.is_file", is_file):
        # When: The .env path resolver is executed
        dot_env_file_path = _SettingsLoader._get_dot_env_file_path()

    # Then: The .env file path is returned
    assert dot_env_file_path == Path("/app/.env").resolve()


def test_settings_loader_should_parse_config_yml_file(mock_config_yml_file_presence):
    """
    Test that `_SettingsLoader()` parses config vars in `config.yml`.
    For testing purpose, the path of `config.yml` file is `tests/test_settings/data/config.test.yml`.
    """
    # Given: A valid config.yml
    # When: The settings loader is instantiated and dumped
    settings_loader = _SettingsLoader()
    settings_dict = settings_loader.model_dump()

    # Then: Parsed nested settings match expected config.yml values
    assert settings_dict == {
        "opencti": {
            "url": "http://localhost:8080",
            "token": "changeme",
        },
        "connector": {
            "id": "connector-poc--uid",
            "name": "Test Connector",
            "duration_period": "PT5M",
            "log_level": "debug",
            "scope": "scope1,scope2",
        },
    }


def test_settings_loader_should_parse_dot_env_file(mock_dot_env_file_presence):
    """
    Test that `_SettingsLoader()` parses env vars in `.env`.
    For testing purpose, the path of `.env` file is `tests/test_settings/data/.env.test`.
    """

    # Given: A valid .env file
    # When: The settings loader is instantiated and dumped
    settings_loader = _SettingsLoader()
    settings_dict = settings_loader.model_dump()

    # Then: Parsed flat settings match expected environment variables
    assert settings_dict == {
        "opencti_url": "http://localhost:8080",
        "opencti_token": "changeme",
        "connector_id": "connector-poc--uid",
        "connector_name": "Test Connector",
        "connector_duration_period": "PT5M",
        "connector_log_level": "debug",
        "connector_scope": "scope1,scope2",
    }


def test_settings_loader_should_not_parse_os_environ(mock_environment):
    """
    Test that `_SettingsLoader()` does not parse env vars from `os.environ` (for security purposes).
    For testing purpose, `os.environ` is patched.
    """

    # Given: Valid environment variables
    # When: The settings loader is instantiated and dumped
    settings_loader = _SettingsLoader()
    settings_dict = settings_loader.model_dump()

    # Then: No implicit values are parsed
    assert settings_dict == {}


def test_settings_loader_should_parse_config_yml_from_model(
    mock_config_yml_file_presence,
):
    """
    Test that `_SettingsLoader.build_loader_from_model` returns a `BaseSettings` subclass
    capable of parsing `config.yml` according to the given `BaseModel`.
    For testing purpose, the path of `config.yml` file is `tests/test_settings/data/config.test.yml`.
    """

    # Given: A model-aware loader is built for BaseConnectorSettings with config.yml fixture
    # When: The loader instance parses and dumps values
    settings_loader = _SettingsLoader.build_loader_from_model(BaseConnectorSettings)
    settings_dict = settings_loader().model_dump()

    # Then: Parsed nested settings expose expected OpenCTI and connector values
    assert settings_dict["opencti"]["url"] == "http://localhost:8080"
    assert settings_dict["opencti"]["token"] == "changeme"
    assert settings_dict["connector"]["id"] == "connector-poc--uid"
    assert settings_dict["connector"]["name"] == "Test Connector"
    assert settings_dict["connector"]["scope"] == "scope1,scope2"
    assert settings_dict["connector"]["log_level"] == "debug"


def test_settings_loader_should_parse_dot_env_from_model(mock_dot_env_file_presence):
    """
    Test that `_SettingsLoader.build_loader_from_model` returns a `BaseSettings` subclass
    capable of parsing `.env` according to the given `BaseModel`.
    For testing purpose, the path of `.env` file is `tests/test_settings/data/.env.test`.
    """

    # Given: A model-aware loader is built for BaseConnectorSettings with .env fixture
    # When: The loader instance parses and dumps values
    settings_loader = _SettingsLoader.build_loader_from_model(BaseConnectorSettings)
    settings_dict = settings_loader().model_dump()

    # Then: Parsed nested settings expose expected OpenCTI and connector values
    assert settings_dict["opencti"]["url"] == "http://localhost:8080"
    assert settings_dict["opencti"]["token"] == "changeme"
    assert settings_dict["connector"]["id"] == "connector-poc--uid"
    assert settings_dict["connector"]["name"] == "Test Connector"
    assert settings_dict["connector"]["scope"] == "scope1,scope2"
    assert settings_dict["connector"]["log_level"] == "debug"


def test_settings_loader_should_parse_os_environ_from_model(mock_environment):
    """
    Test that `_SettingsLoader.build_loader_from_model` returns a `BaseSettings` subclass
    capable of parsing `os.environ` according to the given `BaseModel`.
    For testing purpose, `os.environ` is patched.
    """

    # Given: A model-aware loader is built for BaseConnectorSettings with patched os.environ
    # When: The loader instance parses and dumps values
    settings_loader = _SettingsLoader.build_loader_from_model(BaseConnectorSettings)
    settings_dict = settings_loader().model_dump()

    # Then: Parsed nested settings expose expected OpenCTI and connector values
    assert settings_dict["opencti"]["url"] == "http://localhost:8080"
    assert settings_dict["opencti"]["token"] == "changeme"
    assert settings_dict["connector"]["id"] == "connector-poc--uid"
    assert settings_dict["connector"]["name"] == "Test Connector"
    assert settings_dict["connector"]["scope"] == "scope1,scope2"
    assert settings_dict["connector"]["log_level"] == "error"


def test_base_connector_settings_should_keep_a_logging_setup_made_by_others(
    mock_environment, monkeypatch
):
    """Test that settings do not change a logging setup made by the developer.

    JSON logging is disabled in the tests (see `conftest.py`), so the developer owns
    the logging setup. Here, pytest's capture handlers are on the root logger, so
    creating settings changes nothing.
    """
    # Given: A configured log level, and a root logger filtering on another one
    monkeypatch.setenv("CONNECTOR_LOG_LEVEL", "debug")
    logging.getLogger().setLevel(logging.CRITICAL)

    # When: Settings are instantiated
    BaseConnectorSettings()

    # Then: The root logger still filters on its own level
    assert logging.getLogger().level == logging.CRITICAL


@pytest.mark.parametrize(
    "env_value, expected",
    [
        pytest.param(None, True, id="default"),
        pytest.param("true", True, id="true"),
        pytest.param("false", False, id="false"),
        pytest.param("0", False, id="0"),
        pytest.param("no", False, id="no"),
    ],
)
def test_base_connector_settings_should_read_json_logging(
    mock_environment, monkeypatch, env_value, expected
):
    """Test that `OPENCTI_JSON_LOGGING` is read as a boolean, JSON by default."""
    # Given: The environment variable, set or not
    if env_value is None:
        monkeypatch.delenv("OPENCTI_JSON_LOGGING", raising=False)
    else:
        monkeypatch.setenv("OPENCTI_JSON_LOGGING", env_value)

    # When: Settings are instantiated
    settings = BaseConnectorSettings()

    # Then: The value is a boolean
    assert settings.opencti.json_logging is expected


def test_base_connector_settings_should_configure_logging(
    mock_environment, monkeypatch
):
    """Test that the validated log level and format apply as soon as they are known."""
    # Given: A log level and a format
    monkeypatch.setenv("CONNECTOR_LOG_LEVEL", "debug")
    monkeypatch.setenv("OPENCTI_JSON_LOGGING", "false")

    # When: Settings are instantiated
    with patch(
        "connectors_sdk.settings.base_settings.configure_logging"
    ) as configure_logging:
        BaseConnectorSettings()

    # Then: Logging is configured with the validated values
    configure_logging.assert_called_once_with(log_level="debug", json_logging=False)


def test_base_connector_settings_should_never_log_settings_values(
    mock_environment, monkeypatch, caplog
):
    """Test that settings values (possibly secrets) never end up in logs."""
    # Given: Debug logs enabled
    monkeypatch.setenv("CONNECTOR_LOG_LEVEL", "debug")
    caplog.set_level(logging.DEBUG)

    # When: Settings are instantiated
    BaseConnectorSettings()

    # Then: Settings are logged, without any value
    assert caplog.records
    assert "changeme" not in caplog.text  # OPENCTI_TOKEN
    assert not any(hasattr(record, "attributes") for record in caplog.records)


def test_base_connector_settings_should_validate_settings_from_dot_env_file(
    mock_dot_env_file_presence,
):
    """
    Test that `BaseConnectorSettings` casts and validates env vars in `.env`.
    For testing purpose, the path of `.env` file is `tests/test_settings/data/.env.test`.
    """

    # Given: Valid connector settings are provided through .env fixture
    # When: BaseConnectorSettings is instantiated
    settings = BaseConnectorSettings()

    # Then: Values are validated and cast to expected runtime types
    assert settings.opencti.url == HttpUrl("http://localhost:8080/")
    assert settings.opencti.token == SecretStr("changeme")
    assert settings.connector.id == "connector-poc--uid"
    assert settings.connector.name == "Test Connector"
    assert settings.connector.scope == ["scope1", "scope2"]
    assert settings.connector.log_level == "debug"


def test_base_connector_settings_should_validate_settings_from_os_environ(
    mock_environment,
):
    """
    Test that `BaseConnectorSettings` casts and validates env vars in `os.environ`.
    For testing purpose, `os.environ` is patched.
    """

    # Given: Valid connector settings are provided through patched os.environ
    # When: BaseConnectorSettings is instantiated
    settings = BaseConnectorSettings()

    # Then: Values are validated and cast to expected runtime types
    assert settings.opencti.url == HttpUrl("http://localhost:8080/")
    assert settings.opencti.token == SecretStr("changeme")
    assert settings.connector.id == "connector-poc--uid"
    assert settings.connector.name == "Test Connector"
    assert settings.connector.scope == ["scope1", "scope2"]
    assert settings.connector.log_level == "error"


@pytest.mark.parametrize(
    "env_value, expected",
    [
        pytest.param("DEBUG", "debug", id="debug"),
        pytest.param("Info", "info", id="info"),
        pytest.param("WARN", "warn", id="warn"),
        pytest.param("Warning", "warning", id="warning"),
        pytest.param("ERROR", "error", id="error"),
    ],
)
def test_base_connector_settings_should_accept_log_level_in_any_case(
    mock_environment, monkeypatch, env_value, expected
):
    """Test that `CONNECTOR_LOG_LEVEL` is case-insensitive, as it was with pycti."""
    # Given: A log level set in uppercase or mixed case
    monkeypatch.setenv("CONNECTOR_LOG_LEVEL", env_value)
    monkeypatch.setenv("OPENCTI_JSON_LOGGING", "false")

    # When: Settings are instantiated
    with patch(
        "connectors_sdk.settings.base_settings.configure_logging"
    ) as configure_logging:
        settings = BaseConnectorSettings()

    # Then: The log level is normalized to lowercase and applied
    assert settings.connector.log_level == expected
    configure_logging.assert_called_once_with(log_level=expected, json_logging=False)


def test_base_connector_settings_should_still_reject_unknown_log_level(
    mock_environment, monkeypatch
):
    """Test that lowercasing the log level does not accept unknown values."""
    # Given: An unknown log level
    monkeypatch.setenv("CONNECTOR_LOG_LEVEL", "TRACE")

    # When: Settings are instantiated
    # Then: Validation fails
    with pytest.raises(ConfigValidationError):
        BaseConnectorSettings()


def test_connector_config_should_reject_non_string_log_level():
    """Test that a non-string log level is left to validation and rejected."""
    # Given: A non-string log level
    # When: The connector config is validated
    # Then: Validation fails
    with pytest.raises(ValidationError):
        BaseInternalEnrichmentConnectorConfig(
            id="connector-poc--uid",
            name="Test Connector",
            scope=["scope1", "scope2"],
            log_level=1,
        )


@pytest.mark.parametrize("value", ['""', "''"])
def test_base_connector_settings_should_parse_quoted_empty_env_var_as_empty_list(
    mock_environment, monkeypatch, value
):
    """
    Test that an empty pair of quotes kept literally in an env var (catalog form,
    docker-compose list syntax) gives an empty list, as settings are not decoded.
    """

    # Given: A list env var set to an empty pair of quotes
    monkeypatch.setenv("CONNECTOR_SCOPE", value)

    # When: BaseConnectorSettings is instantiated
    settings = BaseConnectorSettings()

    # Then: The list is empty
    assert settings.connector.scope == []


def test_base_connector_settings_should_validate_settings_from_config_yaml_file(
    mock_config_yml_file_presence,
):
    """
    Test that `BaseConnectorSettings` casts and validates config vars in `config.yml`.
    For testing purpose, the path of `config.yml` file is `tests/test_settings/data/config.test.yml`.
    """

    # Given: Valid connector settings are provided through config.yml fixture
    # When: BaseConnectorSettings is instantiated
    settings = BaseConnectorSettings()

    # Then: Values are validated and cast to expected runtime types
    assert settings.opencti.url == HttpUrl("http://localhost:8080/")
    assert settings.opencti.token == SecretStr("changeme")
    assert settings.connector.id == "connector-poc--uid"
    assert settings.connector.name == "Test Connector"
    assert settings.connector.scope == ["scope1", "scope2"]
    assert settings.connector.log_level == "debug"


def test_base_connector_settings_should_raise_when_missing_mandatory_env_vars():
    """Test that `BaseConnectorSettings` raises a `ValidationError` when no value is provided for required fields."""
    # Given: Mandatory connector settings are absent from env vars
    # When: BaseConnectorSettings is instantiated
    # Then: A ConfigValidationError is raised
    with pytest.raises(ConfigValidationError):
        BaseConnectorSettings()


def test_base_connector_settings_should_provide_helper_config(
    mock_environment, monkeypatch
):
    """
    Test that `BaseConnectorSettings().to_helper_config` returns a valid `config` dict for `pycti.OpenCTIConnectorHelper`.
    For testing purpose, `os.environ` is patched.
    """

    # Given: A valid BaseConnectorSettings instance built from patched environment
    # (without `OPENCTI_JSON_LOGGING`, whatever the shell running the tests sets)
    monkeypatch.delenv("OPENCTI_JSON_LOGGING", raising=False)
    # When: OpenCTIConnectorHelper config dict is generated
    settings = BaseConnectorSettings()
    json_dump = settings.model_dump(mode="json")
    opencti_dict = settings.to_helper_config()

    # Then: The regular JSON dump of settings does not expose the secret token value
    assert json_dump["opencti"]["token"] == "**********"
    assert json_dump["connector"]["scope"] == ["scope1", "scope2"]

    # Then: The resulting helper config dict matches expected structure and values
    assert opencti_dict == {
        "opencti": {
            "token": "changeme",  # clear token
            "url": "http://localhost:8080/",
            "json_logging": True,
        },
        "connector": {
            "duration_period": "PT5M",
            "id": "connector-poc--uid",
            "log_level": "error",
            "name": "Test Connector",
            "scope": "scope1,scope2",  # comma-separated string
        },
    }


def test_base_connector_settings_model_json_schema_generates_the_default_json_schema():
    """Test that model_json_schema generates the default JSON schema."""

    # Given: BaseConnectorSettings uses default JSON schema generation
    # When: model_json_schema is called
    schema = BaseConnectorSettings.model_json_schema()

    # Then: The resulting schema contains top-level connector and opencti properties
    assert "$defs" in schema or "properties" in schema
    assert "opencti" in schema["properties"]
    assert "connector" in schema["properties"]


def test_base_connector_settings_config_json_schema():
    """Test config_json_schema generation."""
    # Given: A connector name for config JSON schema generation
    # When: config_json_schema is called
    schema = BaseConnectorSettings.config_json_schema(connector_name="test-connector")

    # Then: The config JSON schema contains standard schema metadata and properties
    assert "$schema" in schema
    assert "$id" in schema
    assert "test-connector" in schema["$id"]
    assert "properties" in schema

    # Then: Property names are uppercased
    assert "OPENCTI_URL" in schema["properties"]
    assert "OPENCTI_TOKEN" in schema["properties"]
    assert "CONNECTOR_NAME" in schema["properties"]

    # Then: CONNECTOR_ID is intentionally excluded from generated properties
    assert "CONNECTOR_ID" not in schema["properties"]

    # Then: OPENCTI_JSON_LOGGING is not a setting for end users
    assert "OPENCTI_JSON_LOGGING" not in schema["properties"]


def test_base_stream_connector_config_recovery_fields_default_to_none():
    """Test that `BaseStreamConnectorConfig` recovery fields are optional and default to None."""

    # Given: A stream connector config with only the mandatory live stream id
    config = BaseStreamConnectorConfig(
        id="connector--uid", name="Test", scope=["scope1"], live_stream_id="stream--uid"
    )

    # When/Then: Recovery fields are optional with sensible defaults
    assert config.live_stream_start_timestamp is None
    assert config.live_stream_recover is True
    assert config.live_stream_recover_iso_date is None


def test_base_stream_connector_config_accepts_recovery_values():
    """Test that `BaseStreamConnectorConfig` casts and keeps provided recovery values."""

    # Given: A stream connector config with recovery values provided
    config = BaseStreamConnectorConfig(
        id="connector--uid",
        name="Test",
        scope=["scope1"],
        live_stream_id="stream--uid",
        live_stream_start_timestamp=1788426304677,
        live_stream_recover_iso_date="2026-09-07T00:00:00Z",
    )

    # When/Then: Values are validated and the recover date serializes to an ISO string for pycti
    assert config.live_stream_start_timestamp == 1788426304677
    dumped = config.model_dump(mode="json")
    assert dumped["live_stream_recover_iso_date"] == "2026-09-07T00:00:00Z"


def test_base_stream_connector_config_rejects_start_timestamp_in_seconds():
    """Test that `BaseStreamConnectorConfig` rejects an epoch start timestamp given in seconds."""

    # Given/When/Then: A 10-digit (seconds) timestamp is rejected to avoid a silent full replay
    with pytest.raises(ValidationError):
        BaseStreamConnectorConfig(
            id="connector--uid",
            name="Test",
            scope=["scope1"],
            live_stream_id="stream--uid",
            live_stream_start_timestamp=1788426304,
        )


def test_base_stream_connector_config_recover_false_disables_recovery_for_pycti():
    """Test that `live_stream_recover=False` serializes the recover date to "none" for pycti."""

    # Given: A stream connector config disabling recovery via the boolean toggle
    config = BaseStreamConnectorConfig(
        id="connector--uid",
        name="Test",
        scope=["scope1"],
        live_stream_id="stream--uid",
        live_stream_recover=False,
    )

    # When: The config is serialized for the pycti helper
    pycti_value = config.model_dump(mode="json", context={"mode": "pycti"})[
        "live_stream_recover_iso_date"
    ]

    # Then: The recover date is converted to the "none" keyword understood by pycti
    assert pycti_value == "none"


def test_base_stream_connector_config_json_schema_exposes_recovery_vars():
    """Test that the generated config JSON schema exposes the recovery env vars for stream connectors."""

    # Given: A stream connector settings class
    class _StreamSettings(BaseConnectorSettings):
        connector: BaseStreamConnectorConfig = Field(
            default_factory=BaseStreamConnectorConfig  # type: ignore[arg-type]
        )

    # When: The config JSON schema is generated
    schema = _StreamSettings.config_json_schema(connector_name="test-stream")

    # Then: The recovery env vars are exposed as properties
    assert "CONNECTOR_LIVE_STREAM_START_TIMESTAMP" in schema["properties"]
    assert "CONNECTOR_LIVE_STREAM_RECOVER" in schema["properties"]
    assert "CONNECTOR_LIVE_STREAM_RECOVER_ISO_DATE" in schema["properties"]


def test_base_internal_enrichment_connector_config_max_tlp_defaults_to_amber():
    """Test that `BaseInternalEnrichmentConnectorConfig.max_tlp` defaults to `amber`."""

    # Given/When: An internal enrichment connector config without max_tlp
    config = BaseInternalEnrichmentConnectorConfig(
        id="connector--uid", name="Test", scope=["IPv4-Addr"]
    )

    # Then: The default max TLP is amber
    assert config.max_tlp is TLPLevel.AMBER


@pytest.mark.parametrize(
    "value, expected",
    [
        ("TLP:RED", TLPLevel.RED),
        ("amber+strict", TLPLevel.AMBER_STRICT),
        (" TLP:Amber+Strict ", TLPLevel.AMBER_STRICT),
        ("clear", TLPLevel.CLEAR),
        ("WHITE", TLPLevel.WHITE),
    ],
)
def test_base_internal_enrichment_connector_config_normalizes_max_tlp(value, expected):
    """Test that `max_tlp` accepts levels with or without `TLP:` prefix, in any case."""

    # Given/When: An internal enrichment connector config with a non-canonical max_tlp
    config = BaseInternalEnrichmentConnectorConfig(
        id="connector--uid", name="Test", scope=["IPv4-Addr"], max_tlp=value
    )

    # Then: The value is normalized to the matching TLP level
    assert config.max_tlp is expected


@pytest.mark.parametrize("value", ["purple", "TLP:PURPLE", 3])
def test_base_internal_enrichment_connector_config_rejects_invalid_max_tlp(value):
    """Test that `max_tlp` rejects unknown TLP levels."""

    # Given/When/Then: An unknown TLP level is rejected
    with pytest.raises(ValidationError):
        BaseInternalEnrichmentConnectorConfig(
            id="connector--uid", name="Test", scope=["IPv4-Addr"], max_tlp=value
        )


def test_base_internal_enrichment_connector_config_json_schema_exposes_max_tlp():
    """Test that the generated config JSON schema exposes `CONNECTOR_MAX_TLP`."""

    # Given: An internal enrichment connector settings class
    class _EnrichmentSettings(BaseConnectorSettings):
        connector: BaseInternalEnrichmentConnectorConfig = Field(
            default_factory=BaseInternalEnrichmentConnectorConfig  # type: ignore[arg-type]
        )

    # When: The config JSON schema is generated
    schema = _EnrichmentSettings.config_json_schema(connector_name="test-enrichment")

    # Then: The max TLP env var is exposed with its default and allowed values
    max_tlp = schema["properties"]["CONNECTOR_MAX_TLP"]
    assert max_tlp["default"] == "amber"
    assert "amber+strict" in max_tlp["enum"]


# (settings class, config class, connector type, type-specific env var, extra env vars)
PER_TYPE_SETTINGS = [
    pytest.param(
        BaseExternalImportConnectorSettings,
        BaseExternalImportConnectorConfig,
        "EXTERNAL_IMPORT",
        "CONNECTOR_DURATION_PERIOD",
        {},
        id="external-import",
    ),
    pytest.param(
        BaseInternalEnrichmentConnectorSettings,
        BaseInternalEnrichmentConnectorConfig,
        "INTERNAL_ENRICHMENT",
        "CONNECTOR_MAX_TLP",
        {},
        id="internal-enrichment",
    ),
    pytest.param(
        BaseStreamConnectorSettings,
        BaseStreamConnectorConfig,
        "STREAM",
        "CONNECTOR_LIVE_STREAM_ID",
        {"CONNECTOR_LIVE_STREAM_ID": "stream--uid"},
        id="stream",
    ),
    # This config adds no field of its own: `CONNECTOR_TYPE` is the type-specific
    # variable checked.
    pytest.param(
        BaseInternalExportFileConnectorSettings,
        BaseInternalExportFileConnectorConfig,
        "INTERNAL_EXPORT_FILE",
        "CONNECTOR_TYPE",
        {},
        id="internal-export-file",
    ),
    pytest.param(
        BaseInternalImportFileConnectorSettings,
        BaseInternalImportFileConnectorConfig,
        "INTERNAL_IMPORT_FILE",
        "CONNECTOR_AUTO",
        {},
        id="internal-import-file",
    ),
]


@pytest.mark.parametrize(
    "settings_class, config_class, connector_type, env_var, extra_env",
    PER_TYPE_SETTINGS,
)
def test_per_type_connector_settings_should_narrow_connector_field(
    settings_class, config_class, connector_type, env_var, extra_env
):
    """Test that each per-type settings class types `connector` as its config class."""

    # Given/When: A per-type settings class
    annotation = settings_class.model_fields["connector"].annotation

    # Then: The `connector` field is annotated with the matching config class
    assert annotation is config_class
    assert issubclass(settings_class, BaseConnectorSettings)


@pytest.mark.parametrize(
    "settings_class, config_class, connector_type, env_var, extra_env",
    PER_TYPE_SETTINGS,
)
def test_per_type_connector_settings_should_load_matching_connector_config(
    mock_environment,
    monkeypatch,
    settings_class,
    config_class,
    connector_type,
    env_var,
    extra_env,
):
    """Test that each per-type settings class loads a `connector` of the matching type."""

    # Given: Valid connector settings in the environment (plus type-specific ones)
    for name, value in extra_env.items():
        monkeypatch.setenv(name, value)

    # When: The per-type settings class is instantiated
    settings = settings_class()

    # Then: `connector` is an instance of the matching config class, with its type
    assert isinstance(settings.connector, config_class)
    assert settings.connector.type == connector_type
    assert settings.connector.id == "connector-poc--uid"


def test_base_external_import_connector_settings_should_load_duration_period(
    mock_environment,
):
    """Test that `BaseExternalImportConnectorSettings` exposes `duration_period` (required, no default)."""

    # Given: CONNECTOR_DURATION_PERIOD is set to PT5M in the environment
    # When: The external import settings are instantiated
    settings = BaseExternalImportConnectorSettings()

    # Then: duration_period is a timedelta of 5 minutes
    assert settings.connector.duration_period.total_seconds() == 300


def test_base_external_import_connector_settings_should_require_duration_period(
    mock_environment, monkeypatch
):
    """Test that `BaseExternalImportConnectorSettings` requires `CONNECTOR_DURATION_PERIOD`."""

    # Given: CONNECTOR_DURATION_PERIOD is not set
    monkeypatch.delenv("CONNECTOR_DURATION_PERIOD")

    # When/Then: Instantiating the settings raises a ConfigValidationError
    with pytest.raises(ConfigValidationError):
        BaseExternalImportConnectorSettings()


@pytest.mark.parametrize(
    "settings_class, config_class, connector_type, env_var, extra_env",
    PER_TYPE_SETTINGS,
)
def test_per_type_connector_settings_config_json_schema_exposes_type_specific_vars(
    settings_class, config_class, connector_type, env_var, extra_env
):
    """Test that the config JSON schema of each per-type settings class exposes its type-specific vars."""

    # Given: A per-type settings class
    # When: The config JSON schema is generated
    schema = settings_class.config_json_schema(connector_name="test-connector")

    # Then: The type-specific env var and the connector type are exposed
    assert env_var in schema["properties"]
    assert schema["properties"]["CONNECTOR_TYPE"]["default"] == connector_type
