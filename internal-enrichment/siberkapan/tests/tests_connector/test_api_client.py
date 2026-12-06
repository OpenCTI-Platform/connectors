"""Tests of `SiberkapanClient`. `_get` (from `BaseClientApi`) is a mock."""

from unittest.mock import patch

import pytest
from connectors_sdk import ApiNotFoundError
from siberkapan_client import DomainLookup, IPRecord, SiberkapanClient


@pytest.fixture
def client() -> SiberkapanClient:
    """A `SiberkapanClient` for a fake API."""
    return SiberkapanClient(base_url="https://siberkapan.example")


def test_session_headers_should_not_send_credentials(client):
    """The public API needs no API key."""
    assert "Authorization" not in client.session_headers
    assert client.session_headers["Accept"] == "application/json"


def test_get_ip_should_return_a_validated_model(client):
    response = {
        "ip": "198.51.100.7",
        "score": 90,
        "attack_types": ["honeypot_ssh"],
        "asn": "AS64500",
        "noise": {"noise_score": 60, "noise_class": "mass"},
        "extra_field": "ignored",
    }
    with patch.object(client, "_get", return_value=response) as get:
        record = client.get_ip("198.51.100.7")

    get.assert_called_once_with("/api/v1/ip/198.51.100.7")
    assert isinstance(record, IPRecord)
    assert record.score == 90
    assert record.noise.noise_class == "mass"


def test_get_ip_should_raise_api_errors(client):
    with patch.object(client, "_get", side_effect=ApiNotFoundError("Not found")):
        with pytest.raises(ApiNotFoundError):
            client.get_ip("192.0.2.1")


def test_lookup_domain_should_send_the_value_as_query_parameter(client):
    response = {
        "host": "login.bad-example.test",
        "listed": True,
        "matches": [
            {
                "indicator": "bad-example.test",
                "match": "parent",
                "category": "PH",
                "category_desc": "Phishing",
                "criticality_level": 5,
                "source": "siberkapan",
            }
        ],
        "reference": "https://siberkapan.org/phishing-feed",
    }
    with patch.object(client, "_get", return_value=response) as get:
        lookup = client.lookup_domain("https://login.bad-example.test/signin")

    get.assert_called_once_with(
        "/api/v1/domain", params={"q": "https://login.bad-example.test/signin"}
    )
    assert isinstance(lookup, DomainLookup)
    assert lookup.matches[0].match == "parent"
