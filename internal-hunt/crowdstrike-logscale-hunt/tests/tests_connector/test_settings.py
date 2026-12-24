import pytest
from conftest import FALCON, LOGSCALE, settings_of
from connector import ConnectorSettings
from connectors_sdk import ConfigValidationError


def test_defaults(falcon):
    assert falcon.connector.type == "INTERNAL_HUNT"
    # The Falcon sensor records neither: they would wrongly be reported as not seen.
    assert not {"url", "sha1"} & set(falcon.connector.scope)
    assert falcon.crowdstrike_logscale_hunt.repository == "search-all"


@pytest.mark.parametrize(
    "platform, connector",
    [
        ({**FALCON, "retention_days": None}, {}),
        ({k: v for k, v in FALCON.items() if k != "retention_days"}, {}),
        ({**FALCON, "client_secret": " "}, {}),
        ({**LOGSCALE, "api_token": None}, {}),
        ({**FALCON, "ipv4_fields": "a = b | drop()"}, {}),
        (FALCON, {"scope": "ipv4,spl"}),
        ({**FALCON, "ipv4_fields": []}, {"scope": "ipv4"}),
    ],
)
def test_the_connector_does_not_start_with_a_wrong_setting(platform, connector):
    with pytest.raises(ConfigValidationError):
        settings_of(platform, **connector)


def test_environment_variables(monkeypatch):
    variables = {
        "OPENCTI_URL": "http://localhost:8080",
        "OPENCTI_TOKEN": "test-token",
        "CONNECTOR_ID": "connector-id",
        "CONNECTOR_SCOPE": "ipv4,sigma",
        **{f"CROWDSTRIKE_LOGSCALE_HUNT_{k.upper()}": str(v) for k, v in FALCON.items()},
        "CROWDSTRIKE_LOGSCALE_HUNT_IPV4_FIELDS": "a,b.c",
    }
    for name, value in variables.items():
        monkeypatch.setenv(name, value)
    settings = ConnectorSettings()
    assert settings.connector.scope == ["ipv4", "sigma"]
    assert settings.crowdstrike_logscale_hunt.fields_of("ipv4") == ["a", "b.c"]
    assert settings.crowdstrike_logscale_hunt.retention_days == 7
