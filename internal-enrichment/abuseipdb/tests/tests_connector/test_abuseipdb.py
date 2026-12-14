from unittest.mock import MagicMock, patch

import pytest
import requests
from pydantic import SecretStr
from src.connector import ConnectorAbuseIPDB

STIX_OBJECTS = [{"type": "ipv4-addr", "id": "ipv4-addr--1", "value": "1.2.3.4"}]


@pytest.fixture
def helper():
    helper = MagicMock()
    helper.api.label.read_or_create_unchecked.return_value = {"value": "whitelist"}
    helper.stix2_create_bundle.side_effect = lambda objects: list(objects)
    return helper


@pytest.fixture
def connector(helper):
    config = MagicMock()
    config.abuseipdb.api_key = SecretStr("test-api-key")
    config.abuseipdb.max_tlp = "TLP:AMBER"
    return ConnectorAbuseIPDB(config, helper)


def make_message(playbook: bool, tlp: str = "TLP:CLEAR") -> dict:
    message = {
        "enrichment_entity": {
            "observable_value": "1.2.3.4",
            "objectMarking": [{"definition_type": "TLP", "definition": tlp}],
        },
        "stix_entity": dict(STIX_OBJECTS[0]),
        "stix_objects": [dict(STIX_OBJECTS[0])],
    }
    if not playbook:
        message["event_type"] = "create"
    return message


def test_api_error_is_raised(connector, helper):
    response = MagicMock()
    response.raise_for_status.side_effect = requests.HTTPError("429 Too Many Requests")

    with patch("src.connector.abuseipdb.requests.get", return_value=response):
        with pytest.raises(requests.HTTPError, match="429 Too Many Requests"):
            connector._process_message(make_message(playbook=False))

    helper.send_stix2_bundle.assert_not_called()


def test_tlp_error_is_raised(connector, helper):
    with patch("src.connector.abuseipdb.requests.get") as mock_get:
        with pytest.raises(ValueError, match="TLP of the observable is greater"):
            connector._process_message(make_message(playbook=False, tlp="TLP:RED"))

    mock_get.assert_not_called()
    helper.send_stix2_bundle.assert_not_called()


def test_playbook_gets_original_bundle_before_the_error(connector, helper):
    response = MagicMock()
    response.raise_for_status.side_effect = requests.HTTPError("500 Server Error")

    with patch("src.connector.abuseipdb.requests.get", return_value=response):
        with pytest.raises(requests.HTTPError, match="500 Server Error"):
            connector._process_message(make_message(playbook=True))

    helper.send_stix2_bundle.assert_called_once_with(STIX_OBJECTS)


def test_playbook_gets_original_bundle_when_tlp_is_refused(connector, helper):
    with pytest.raises(ValueError, match="TLP of the observable is greater"):
        connector._process_message(make_message(playbook=True, tlp="TLP:RED"))

    helper.send_stix2_bundle.assert_called_once_with(STIX_OBJECTS)


def test_successful_run_sends_one_bundle(connector, helper):
    response = MagicMock()
    response.json.return_value = {
        "data": {"isWhitelisted": False, "abuseConfidenceScore": 0, "reports": []}
    }

    with patch("src.connector.abuseipdb.requests.get", return_value=response):
        result = connector._process_message(make_message(playbook=True))

    assert result == "IP found in AbuseIPDB, knowledge attached."
    helper.send_stix2_bundle.assert_called_once()
