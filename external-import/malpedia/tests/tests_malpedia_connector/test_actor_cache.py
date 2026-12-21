"""Actor metadata caching must preserve conversion and error handling."""

from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import requests
from connectors_sdk import ApiNotFoundError, ApiServerError
from malpedia_connector import MalpediaConnector


@pytest.fixture
def connector():
    config = MagicMock()
    config.malpedia.auth_key = None
    config.malpedia.default_marking = "TLP:WHITE"
    config.connector.duration_period.total_seconds.return_value = 300
    helper = MagicMock()
    helper.connect_name = "Malpedia"
    connector = MalpediaConnector(config=config, helper=helper)
    connector.api_client = MagicMock()
    connector.api_client.get_actor.return_value = {
        "value": "APT Test",
        "description": "Synthetic actor",
        "meta": {"refs": ["https://example.com/actor"], "synonyms": []},
    }
    connector.converter.generate_malpedia_stix_identity()
    return connector


def test_repeated_lookups_use_one_request_and_isolate_nested_mutations(connector):
    original = deepcopy(connector.api_client.get_actor.return_value)

    for _ in range(138):
        actor = connector._get_actor_cached("apt_test")
        assert actor == original
        actor["meta"]["refs"].insert(0, "https://example.com/mutated")

    connector.api_client.get_actor.assert_called_once_with("apt_test")
    assert connector.api_client.get_actor.return_value == original


def test_distinct_actors_are_cached_separately(connector):
    for actor in ("apt_test", "another_actor", "apt_test", "another_actor"):
        connector._get_actor_cached(actor)
    assert connector.api_client.get_actor.call_count == 2


@pytest.mark.parametrize(
    "error",
    [
        ApiNotFoundError("Not found (404)"),
        ApiServerError("Server error (503)"),
        requests.exceptions.ConnectionError("Synthetic connection failure"),
    ],
)
def test_failed_requests_are_not_cached(connector, error):
    response = deepcopy(connector.api_client.get_actor.return_value)
    connector.api_client.get_actor.side_effect = [error, response]

    with pytest.raises(type(error)):
        connector._get_actor_cached("apt_test")
    assert connector._get_actor_cached("apt_test") == response
    assert connector._get_actor_cached("apt_test") == response
    assert connector.api_client.get_actor.call_count == 2


@pytest.mark.parametrize("response", [{"value": ""}, {"value": None}, {}, None, []])
def test_empty_or_malformed_responses_are_not_cached(connector, response):
    connector.api_client.get_actor.return_value = response
    assert connector._get_actor_cached("apt_test") == response
    assert connector._get_actor_cached("apt_test") == response
    assert connector.api_client.get_actor.call_count == 2


def test_each_cycle_refreshes_actor_metadata(connector):
    connector._process_families = lambda: connector._get_actor_cached("apt_test")

    for cycle in range(10):
        connector.api_client.get_actor.return_value = {"value": f"Actor {cycle}"}
        connector._run_malpedia_process()
        assert connector._get_actor_cached("apt_test") == {"value": f"Actor {cycle}"}
        assert connector.api_client.get_actor.call_count == cycle + 1


def test_next_cycle_refreshes_cache_after_interruption(connector):
    def interrupted():
        connector._get_actor_cached("apt_test")
        raise RuntimeError("interrupted import")

    connector._process_families = interrupted
    with pytest.raises(RuntimeError, match="interrupted import"):
        connector._run_malpedia_process()
    connector.api_client.get_actor.return_value = {"value": "Updated actor"}
    connector._process_families = lambda: connector._get_actor_cached("apt_test")

    connector._run_malpedia_process()

    assert connector._get_actor_cached("apt_test") == {"value": "Updated actor"}
    assert connector.api_client.get_actor.call_count == 2


def test_native_actor_conversion_does_not_accumulate_reference_urls(connector):
    original = deepcopy(connector.api_client.get_actor.return_value)
    family = SimpleNamespace(attribution=["APT Test"], malpedia_name="win.test")
    malware_id = "malware--4d2b3fb1-36e9-4b3c-9d4f-9c3b0d0a5a11"

    for _ in range(3):
        connector._generate_intrusion_set_associated_with_malware(family, malware_id)

    connector.api_client.get_actor.assert_called_once_with("apt_test")
    assert connector.api_client.get_actor.return_value == original
    assert len(connector.stix_objects) == 3
    assert len(connector.stix_relationships) == 3
    assert all(len(actor.external_references) == 2 for actor in connector.stix_objects)
    connector.helper.connector_logger.error.assert_not_called()
