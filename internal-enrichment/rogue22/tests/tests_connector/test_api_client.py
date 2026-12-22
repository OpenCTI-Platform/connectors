"""Tests of `Rogue22Client`. The HTTP call (`_get`) is mocked."""

from unittest.mock import patch

import pytest
from connectors_sdk import ApiForbiddenError, ApiRateLimitError
from rogue22_client import IPProfile, Rogue22Client


@pytest.fixture
def client() -> Rogue22Client:
    """A `Rogue22Client` for a fake API."""
    return Rogue22Client(base_url="https://api.example.com/v1", api_key="test-key")


def test_get_ip_profile_should_return_a_validated_model(client):
    """Test that the API response is validated into an `IPProfile`."""
    # Given: the API returns the profile of an address, with fields we ignore
    response = {
        "ip": "1.2.3.4",
        "threat": True,
        "confidence": 99,
        "attempts": 10,
        "sensors": 2,
        "network_info": {"asn": 64496, "org": "Example AS", "country": "US"},
        "external": {"count": 1, "lists": ["AbuseIPDB"], "summary": "ignored"},
        "top_usernames": [{"name": "<attacker-controlled>", "attempts": 10}],
    }

    with patch.object(client, "_get", return_value=response) as get:
        # When: the profile is fetched
        profile = client.get_ip_profile("1.2.3.4")

    # Then: the right endpoint is called and the response is validated
    get.assert_called_once_with("/ip/1.2.3.4")
    assert profile.threat is True
    assert profile.confidence == 99
    assert profile.network_info.asn == 64496
    assert profile.external.lists == ["AbuseIPDB"]


def test_ip_profile_should_not_expose_attacker_controlled_fields():
    """Test that usernames sent by attackers are never part of the model."""
    assert "top_usernames" not in IPProfile.model_fields
    assert "recent_attacks" not in IPProfile.model_fields


def test_session_headers_should_carry_the_key(client):
    """Test that the API key goes in the `X-API-Key` header."""
    assert client.session_headers["X-API-Key"] == "test-key"


@pytest.mark.parametrize("error", [ApiForbiddenError("no"), ApiRateLimitError("slow")])
def test_get_ip_profile_should_raise_api_errors(client, error):
    """Test that the client lets API errors go up to the processor."""
    with patch.object(client, "_get", side_effect=error):
        with pytest.raises(type(error)):
            client.get_ip_profile("1.2.3.4")
