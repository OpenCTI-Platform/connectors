"""Tests of `Rogue22FeedClient`. The HTTP layer is mocked."""

from unittest.mock import MagicMock, patch

import pytest
from connectors_sdk import ApiClientError, ApiForbiddenError
from rogue22_feed_client import FeedIndicator, Rogue22FeedClient


@pytest.fixture
def client() -> Rogue22FeedClient:
    """A client for a fake API."""
    return Rogue22FeedClient(base_url="https://api.example.com/v1", api_key="test-key")


BUNDLE = {
    "type": "bundle",
    "objects": [
        {"type": "identity", "id": "identity--1"},
        {
            "type": "indicator",
            "pattern": "[ipv4-addr:value = '1.2.3.4']",
            "confidence": 95,
            "x_rogue22_attempts": 6293,
            "x_rogue22_sensors": 3,
            "description": "Seen attacking SSH",
            "valid_from": "2026-12-21T00:00:00.000Z",
            "valid_until": "2026-12-22T20:00:00.000Z",
        },
        {"type": "indicator", "pattern": "[ipv6-addr:value = '2001:db8::5']"},
        {"type": "indicator", "pattern": "[domain-name:value = 'example.org']"},
    ],
}


def test_get_indicators_should_keep_only_address_indicators(client):
    """Test that the bundle is reduced to its address indicators."""
    with patch.object(client, "_get", return_value=BUNDLE) as get:
        indicators = client.get_indicators(
            days=1, min_attempts=3, min_sensors=3, ttl_hours=48
        )

    get.assert_called_once_with(
        "/feed/daily.stix.json",
        params={"days": 1, "min": 3, "sensors": 3, "ttl": 48},
    )
    assert [i.ip for i in indicators] == ["1.2.3.4", "2001:db8::5"]
    first = indicators[0]
    assert (first.version, first.score, first.attempts, first.sensors) == (
        4,
        95,
        6293,
        3,
    )
    assert first.valid_until.year == 2026
    assert indicators[1].version == 6


@pytest.mark.parametrize(
    "body",
    [
        "oops",
        None,
        {"error": "nope"},
        {"type": "bundle"},
        {"type": "bundle", "objects": "x"},
    ],
)
def test_get_indicators_should_reject_a_response_that_is_not_a_bundle(client, body):
    """Test that an error page or a JSON error object is a failure, not an empty import."""
    with patch.object(client, "_get", return_value=body):
        with pytest.raises(ApiClientError):
            client.get_indicators(1, 3, 3, 48)


def test_get_indicators_should_accept_an_empty_bundle(client):
    """Test that a valid bundle with no indicator is a successful, empty result."""
    with patch.object(client, "_get", return_value={"type": "bundle", "objects": []}):
        assert client.get_indicators(1, 3, 3, 48) == []


def test_get_indicators_should_skip_a_malformed_indicator_and_keep_the_rest(client):
    """Test that one bad entry does not stop its neighbours from being imported."""
    bundle = {
        "type": "bundle",
        "objects": [
            {"type": "indicator", "pattern": "[ipv4-addr:value = '1.1.1.1']"},
            {
                "type": "indicator",
                "pattern": "[ipv4-addr:value = '2.2.2.2']",
                "x_rogue22_attempts": "unknown",
            },
            {"type": "indicator", "pattern": "[ipv4-addr:value = '3.3.3.3']"},
        ],
    }
    with patch.object(client, "_get", return_value=bundle):
        indicators = client.get_indicators(1, 3, 3, 48)
    assert [i.ip for i in indicators] == ["1.1.1.1", "3.3.3.3"]


def test_get_indicators_should_raise_api_errors(client):
    """Test that a 403 (no realtime data) goes up to the connector."""
    with patch.object(client, "_get", side_effect=ApiForbiddenError("no")):
        with pytest.raises(ApiForbiddenError):
            client.get_indicators(1, 3, 3, 48)


def test_stix_json_should_be_parsed_as_json(client):
    """Test that `application/stix+json` bodies are parsed, not returned as bytes."""
    response = MagicMock()
    response.headers = {"Content-Type": "application/stix+json;version=2.1"}
    response.text = '{"type": "bundle", "objects": []}'
    assert client._parse_response(response) == {"type": "bundle", "objects": []}


def test_session_headers_should_carry_the_key(client):
    """Test that the key goes in `X-API-Key`."""
    assert client.session_headers["X-API-Key"] == "test-key"


def test_from_stix_should_ignore_other_objects():
    """Test that objects that are not address indicators give `None`."""
    assert FeedIndicator.from_stix({"type": "identity"}) is None
