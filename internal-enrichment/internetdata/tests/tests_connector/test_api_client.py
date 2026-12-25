from unittest.mock import patch

import pytest
from connectors_sdk import ApiClientError, ApiUnauthorizedError
from fixtures import KEYLESS_TOR
from internetdata_client import InternetDataClient, IPAnswer


def test_headers_without_key_send_no_authorization():
    client = InternetDataClient(base_url="https://api.internetdata.io")
    headers = client.session_headers
    assert "Authorization" not in headers
    assert headers["User-Agent"].startswith("internetdata-opencti/")


def test_headers_with_key_send_it_as_bearer():
    client = InternetDataClient(base_url="https://api.internetdata.io", api_key="k")
    assert client.session_headers["Authorization"] == "Bearer k"


def test_lookup_validates_the_answer():
    client = InternetDataClient(base_url="https://api.internetdata.io")
    with patch.object(client, "_get", return_value=KEYLESS_TOR) as get:
        answer = client.lookup("185.220.101.1")
    get.assert_called_once_with("/185.220.101.1")
    assert isinstance(answer, IPAnswer)
    assert answer.is_tor is True
    assert answer.is_vpn is None
    assert answer.abuse is None


def test_lookup_puts_an_ipv6_address_in_the_path():
    client = InternetDataClient(base_url="https://api.internetdata.io")
    with patch.object(client, "_get", return_value={"ip": "2001:db8::1"}) as get:
        client.lookup("2001:db8::1")
    get.assert_called_once_with("/2001:db8::1")


def test_lookup_returns_none_on_a_refused_address():
    client = InternetDataClient(base_url="https://api.internetdata.io")
    error = ApiClientError("Bad request", status_code=400)
    with patch.object(client, "_get", side_effect=error):
        assert client.lookup("999.1.1.1") is None


def test_lookup_raises_other_errors():
    client = InternetDataClient(base_url="https://api.internetdata.io", api_key="k")
    error = ApiUnauthorizedError("Unauthorized", status_code=401)
    with patch.object(client, "_get", side_effect=error):
        with pytest.raises(ApiClientError):
            client.lookup("45.83.91.1")
