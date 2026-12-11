import warnings
from typing import Any

import pytest
from connector import ConnectorSettings


def load_settings(api_base_url: str) -> ConnectorSettings:
    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "silentpush": {
                        "api_key": "test-api-key",
                        "api_base_url": api_base_url,
                    },
                }
            )

    return FakeConnectorSettings()


@pytest.mark.parametrize(
    "legacy_url",
    [
        "https://app.silentpush.com/api/v2/",
        "https://app.silentpush.com/api/v2",  # without trailing slash
    ],
)
def test_legacy_v2_api_base_url_is_migrated_to_v1(legacy_url):
    # Given: a deployment that saved the former default URL
    # When: the settings are loaded
    # Then: a warning is emitted and the v1 URL is used
    with pytest.warns(UserWarning, match="old v2 API"):
        settings = load_settings(legacy_url)
    assert str(settings.silentpush.api_base_url) == "https://api.silentpush.com/api/v1/"


@pytest.mark.parametrize(
    "custom_url",
    [
        "https://api.silentpush.com/api/v1/",
        "https://proxy.example.com/silentpush/api/v2/",
    ],
)
def test_custom_api_base_url_is_kept(custom_url):
    # Given: any other URL, including a custom v2 one
    # When: the settings are loaded
    # Then: the URL is kept as is, without warning
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        settings = load_settings(custom_url)
    assert str(settings.silentpush.api_base_url) == custom_url
