import copy
from datetime import timedelta
from typing import Any
from uuid import UUID

import pytest
from connectors_sdk import ConfigValidationError
from settings import ConnectorSettings

MINIMAL_VALID_SETTINGS_DICT = {
    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
    "connector": {"id": "connector-id"},
    "cape": {
        "api_url": "https://cape.example.com/apiv2/",
        "base_url": "https://cape.example.com/",
    },
}


def build_settings(settings_dict: dict[str, Any]) -> ConnectorSettings:
    """Build `ConnectorSettings` from a dict, without reading env vars or files."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(copy.deepcopy(settings_dict))

    return FakeConnectorSettings()


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param(
            {
                "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                "connector": {
                    "id": "connector-id",
                    "name": "CAPE",
                    "scope": "cape",
                    "log_level": "error",
                    "duration_period": "PT1H",
                },
                "cape": {
                    "api_url": "https://cape.example.com/apiv2/",
                    "base_url": "https://cape.example.com/",
                    "create_indicators": True,
                    "enable_network_traffic": True,
                    "enable_registry_keys": True,
                    "start_task_id": 10,
                    "report_score": 7,
                    "verify_ssl": False,
                },
            },
            id="full_valid_settings_dict",
        ),
        pytest.param(MINIMAL_VALID_SETTINGS_DICT, id="minimal_valid_settings_dict"),
    ],
)
def test_settings_should_accept_valid_input(settings_dict):
    settings = build_settings(settings_dict)

    assert settings.cape.api_url == settings_dict["cape"]["api_url"]
    assert settings.cape.base_url == settings_dict["cape"]["base_url"]


def test_settings_should_apply_defaults():
    settings = build_settings(MINIMAL_VALID_SETTINGS_DICT)

    assert settings.connector.name == "CAPE"
    assert settings.connector.scope == ["cape"]
    assert settings.connector.duration_period == timedelta(minutes=30)
    assert settings.cape.create_indicators is False
    assert settings.cape.enable_network_traffic is False
    assert settings.cape.enable_registry_keys is False
    assert settings.cape.start_task_id == 0
    assert settings.cape.report_score == 0
    assert settings.cape.verify_ssl is True


def test_settings_should_default_connector_id():
    settings_dict = {
        **MINIMAL_VALID_SETTINGS_DICT,
        "connector": {},
    }

    settings = build_settings(settings_dict)

    assert settings.connector.id == "24c56b1f-481a-4b3e-9847-7000771a906c"
    assert UUID(settings.connector.id).version == 4


@pytest.mark.parametrize(
    "settings_dict",
    [
        pytest.param({}, id="empty_settings_dict"),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "opencti": {"url": "http://localhost:8080"},
            },
            id="missing_opencti_token",
        ),
        pytest.param(
            {**MINIMAL_VALID_SETTINGS_DICT, "connector": {"id": 1}},
            id="connector_id_as_int",
        ),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "cape": {"base_url": "https://cape.example.com/"},
            },
            id="missing_cape_api_url",
        ),
        pytest.param(
            {
                **MINIMAL_VALID_SETTINGS_DICT,
                "cape": {"api_url": "https://cape.example.com/apiv2/"},
            },
            id="missing_cape_base_url",
        ),
    ],
)
def test_settings_should_raise_when_invalid_input(settings_dict):
    with pytest.raises(ConfigValidationError) as err:
        build_settings(settings_dict)

    assert "Error validating configuration" in str(err.value)


def test_settings_should_migrate_deprecated_interval():
    settings_dict = {
        **MINIMAL_VALID_SETTINGS_DICT,
        "cape": {**MINIMAL_VALID_SETTINGS_DICT["cape"], "interval": 15},
    }

    with pytest.warns(UserWarning, match="cape.interval"):
        settings = build_settings(settings_dict)

    assert settings.connector.duration_period == timedelta(minutes=15)


def test_settings_should_prefer_duration_period_over_deprecated_interval():
    settings_dict = {
        "opencti": MINIMAL_VALID_SETTINGS_DICT["opencti"],
        "connector": {"id": "connector-id", "duration_period": "PT2H"},
        "cape": {**MINIMAL_VALID_SETTINGS_DICT["cape"], "interval": 15},
    }

    with pytest.warns(UserWarning, match="Using only 'connector.duration_period'"):
        settings = build_settings(settings_dict)

    assert settings.connector.duration_period == timedelta(hours=2)


def test_settings_should_migrate_deprecated_verify_ssl():
    settings_dict = {**MINIMAL_VALID_SETTINGS_DICT, "verify": {"ssl": False}}

    with pytest.warns(UserWarning, match="verify.ssl"):
        settings = build_settings(settings_dict)

    assert settings.cape.verify_ssl is False


def test_settings_should_prefer_verify_ssl_over_deprecated_verify_ssl():
    settings_dict = {
        **MINIMAL_VALID_SETTINGS_DICT,
        "cape": {**MINIMAL_VALID_SETTINGS_DICT["cape"], "verify_ssl": True},
        "verify": {"ssl": False},
    }

    with pytest.warns(UserWarning, match="Using only 'cape.verify_ssl'"):
        settings = build_settings(settings_dict)

    assert settings.cape.verify_ssl is True


@pytest.mark.parametrize("report_score", [0, 10])
def test_settings_should_accept_report_score_bounds(report_score):
    settings_dict = {
        **MINIMAL_VALID_SETTINGS_DICT,
        "cape": {**MINIMAL_VALID_SETTINGS_DICT["cape"], "report_score": report_score},
    }

    assert build_settings(settings_dict).cape.report_score == report_score


@pytest.mark.parametrize(
    "report_score, message",
    [(-1, "greater than or equal to 0"), (11, "less than or equal to 10")],
)
def test_settings_should_reject_out_of_range_report_score(report_score, message):
    settings_dict = {
        **MINIMAL_VALID_SETTINGS_DICT,
        "cape": {**MINIMAL_VALID_SETTINGS_DICT["cape"], "report_score": report_score},
    }

    with pytest.raises(ConfigValidationError) as err:
        build_settings(settings_dict)
    assert message in str(err.value.__cause__)


@pytest.mark.parametrize("field", ["api_url", "base_url"])
@pytest.mark.parametrize("url", ["http://cape.local", "https://cape.example.com/x/"])
def test_settings_should_accept_http_urls(field, url):
    settings_dict = {
        **MINIMAL_VALID_SETTINGS_DICT,
        "cape": {**MINIMAL_VALID_SETTINGS_DICT["cape"], field: url},
    }

    assert getattr(build_settings(settings_dict).cape, field) == url


@pytest.mark.parametrize("field", ["api_url", "base_url"])
@pytest.mark.parametrize("url", ["", "not-a-url", "ftp://cape.example.com", "https://"])
def test_settings_should_reject_non_http_urls(field, url):
    settings_dict = {
        **MINIMAL_VALID_SETTINGS_DICT,
        "cape": {**MINIMAL_VALID_SETTINGS_DICT["cape"], field: url},
    }

    with pytest.raises(ConfigValidationError) as err:
        build_settings(settings_dict)
    assert "must be an http(s) URL with a host" in str(err.value.__cause__)


@pytest.mark.parametrize("duration_period", ["PT0S", "PT0.5S"])
def test_settings_should_reject_duration_period_under_one_second(duration_period):
    settings_dict = {
        **MINIMAL_VALID_SETTINGS_DICT,
        "connector": {"id": "connector-id", "duration_period": duration_period},
    }

    with pytest.raises(ConfigValidationError):
        build_settings(settings_dict)


def test_settings_should_accept_one_second_duration_period():
    settings_dict = {
        **MINIMAL_VALID_SETTINGS_DICT,
        "connector": {"id": "connector-id", "duration_period": "PT1S"},
    }

    assert build_settings(settings_dict).connector.duration_period == timedelta(
        seconds=1
    )


def test_settings_should_reject_deprecated_interval_of_zero():
    settings_dict = {
        **MINIMAL_VALID_SETTINGS_DICT,
        "cape": {**MINIMAL_VALID_SETTINGS_DICT["cape"], "interval": 0},
    }

    with pytest.warns(UserWarning, match="cape.interval"):
        with pytest.raises(ConfigValidationError):
            build_settings(settings_dict)
