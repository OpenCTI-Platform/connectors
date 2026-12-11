from unittest.mock import MagicMock, patch

import pytest
from connectors_sdk import ApiUnauthorizedError
from ip2location_client import IP2LocationClient, IPGeolocation
from tests_connector.mock_responses import FREE_PLAN_RESPONSE


@pytest.fixture
def client() -> IP2LocationClient:
    return IP2LocationClient(base_url="https://api.ip2location.io", api_key="test-key")


def test_api_key_is_sent_in_the_authorization_header(client):
    assert client.session_headers["Authorization"] == "Bearer test-key"


def test_api_key_is_not_sent_in_the_url(client):
    response = MagicMock(status_code=200, headers={"Content-Type": "application/json"})
    response.json.return_value = FREE_PLAN_RESPONSE
    with patch("requests.Session.request", return_value=response) as request:
        client.get_ip_geolocation("8.8.8.8")

    _, kwargs = request.call_args
    assert kwargs["params"] == {"ip": "8.8.8.8"}
    assert "test-key" not in str(request.call_args.args)
    assert client._session.headers["Authorization"] == "Bearer test-key"


def test_get_ip_geolocation_calls_the_root_endpoint(client):
    with patch.object(client, "_get", return_value=FREE_PLAN_RESPONSE) as get:
        result = client.get_ip_geolocation("8.8.8.8")

    get.assert_called_once_with("/", params={"ip": "8.8.8.8"})
    assert isinstance(result, IPGeolocation)
    assert result.asn == 15169
    assert result.as_name == "Google LLC"


def test_get_ip_geolocation_raises_api_errors(client):
    with patch.object(client, "_get", side_effect=ApiUnauthorizedError("Invalid key")):
        with pytest.raises(ApiUnauthorizedError):
            client.get_ip_geolocation("8.8.8.8")
