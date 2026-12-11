"""
Proxy configuration, end to end, with the real API clients of both backends.

Proxy support has broken three times, each time stopping the connector for customers
behind a corporate proxy: credentials in the URL (#3726), the proxy URL handed over as a
pydantic `HttpUrl` (#6141), and Titan's `Configuration` rejecting a `proxy` argument
(#6912). The other backend tests mock the client `Configuration`, so they can't catch
that kind of breakage. These follow the connector's own path instead: `INTEL471_PROXY`
through `ConnectorSettings`, `get_client()` as `Intel471Connector` calls it, and the real
SDK `ApiClient`, down to the urllib3 pool its requests go through. Building it makes no
network call.
"""

import base64
from typing import Any

import pytest
import urllib3
from intel471 import ConnectorSettings
from intel471.backend import BackendName, get_client

BACKENDS = [
    pytest.param(BackendName.TITAN, id="titan"),
    pytest.param(BackendName.VERITY471, id="verity471"),
]


def _settings(proxy: str | None) -> ConnectorSettings:
    settings_dict = {
        "opencti": {"url": "http://localhost:8080", "token": "test-token"},
        "connector": {},
        "intel471": {
            "api_username": "test-username",
            "api_key": "test-api-key",
            "interval_indicators": 60,
            "proxy": proxy,
        },
    }

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(settings_dict)

    return FakeConnectorSettings()


def _pool_manager(backend_name: BackendName, proxy: str | None):
    """The urllib3 pool the real API client sends its requests through."""
    intel471_settings = _settings(proxy).intel471
    # As in Intel471Connector.__init__
    client_wrapper = get_client(
        backend_name,
        intel471_settings.api_username,
        intel471_settings.api_key.get_secret_value(),
        intel471_settings.proxy,
    )
    with client_wrapper.module.ApiClient(client_wrapper.config) as api_client:
        return api_client.rest_client.pool_manager


def _proxy_credentials(pool_manager) -> str | None:
    header = pool_manager.proxy_headers.get("proxy-authorization")
    return base64.b64decode(header.removeprefix("Basic ")).decode() if header else None


@pytest.mark.parametrize("backend_name", BACKENDS)
def test_without_proxy_requests_go_direct(backend_name):
    pool_manager = _pool_manager(backend_name, None)

    assert not isinstance(pool_manager, urllib3.ProxyManager)


@pytest.mark.parametrize("backend_name", BACKENDS)
def test_proxy_from_settings_is_used_by_the_api_client(backend_name):
    pool_manager = _pool_manager(backend_name, "http://proxy.example.com:3128")

    assert isinstance(pool_manager, urllib3.ProxyManager)
    assert (pool_manager.proxy.host, pool_manager.proxy.port) == (
        "proxy.example.com",
        3128,
    )
    assert _proxy_credentials(pool_manager) is None


@pytest.mark.parametrize("backend_name", BACKENDS)
def test_proxy_credentials_are_sent_as_proxy_authorization(backend_name):
    # urllib3 doesn't use credentials in the proxy URL itself (#3726)
    pool_manager = _pool_manager(
        backend_name, "http://user:pass@proxy.example.com:3128"
    )

    assert isinstance(pool_manager, urllib3.ProxyManager)
    assert (pool_manager.proxy.host, pool_manager.proxy.port) == (
        "proxy.example.com",
        3128,
    )
    assert _proxy_credentials(pool_manager) == "user:pass"


@pytest.mark.xfail(
    strict=True,
    reason="get_client() sends percent-encoded proxy credentials without decoding them",
)
@pytest.mark.parametrize("backend_name", BACKENDS)
def test_percent_encoded_proxy_credentials_are_decoded(backend_name):
    # A password with `@`, `:`, `/`, `#` or `%` must be percent-encoded in the URL
    pool_manager = _pool_manager(
        backend_name, "http://us%40er:p%3Ass@proxy.example.com:3128"
    )

    assert _proxy_credentials(pool_manager) == "us@er:p:ss"
