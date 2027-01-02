from unittest.mock import patch

import pytest
from connectors_sdk import ApiClientError
from fixtures import DOMAIN
from otilabs_client import OTILabsClient


@pytest.fixture
def client() -> OTILabsClient:
    return OTILabsClient(base_url="https://oti-labs.com", api_key="k")


def test_the_key_goes_in_a_header(client):
    assert client.session_headers["X-OTI-Key"] == "k"


def test_lookup_validates_the_answer(client):
    with patch.object(client, "_get", return_value=DOMAIN) as get:
        answer = client.lookup("microsoft.com")
    get.assert_called_once_with("/lookup/microsoft.com")
    assert answer.whois.registrar == "MarkMonitor Inc."


def test_lookup_escapes_the_value(client):
    with patch.object(client, "_get", return_value={"domain": "x"}) as get:
        client.lookup("a/../b?c")
    get.assert_called_once_with("/lookup/a%2F..%2Fb%3Fc")


def test_lookup_reads_null_as_missing(client):
    answer = {"domain": "x.com", "whois": {"status": None, "nameservers": None}}
    with patch.object(client, "_get", return_value=answer):
        assert client.lookup("x.com").whois.status == []


def test_lookup_returns_none_on_a_refused_name(client):
    error = ApiClientError("Bad request", status_code=400)
    with patch.object(client, "_get", side_effect=error):
        assert client.lookup("not a domain") is None


@pytest.mark.parametrize("status", [401, 402, 429, 500])
def test_lookup_raises_other_errors(client, status):
    error = ApiClientError("Refused", status_code=status)
    with patch.object(client, "_get", side_effect=error):
        with pytest.raises(ApiClientError):
            client.lookup("example.com")
