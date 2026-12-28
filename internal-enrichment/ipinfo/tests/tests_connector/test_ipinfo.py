from unittest.mock import MagicMock, patch

import pytest
import requests
from pydantic import SecretStr
from src.__main__ import IpInfoConnector

STIX_OBJECTS = [
    {
        "type": "ipv4-addr",
        "id": "ipv4-addr--cbc2f6e8-3d4a-5c3b-9f63-0d4f1c0a8e11",
        "value": "8.8.8.8",
    }
]
IPINFO_RESPONSE = {
    "ip": "8.8.8.8",
    "city": "Mountain View",
    "country": "US",
    "loc": "37.4056,-122.0775",
    "org": "AS15169 Google LLC",
}


@pytest.fixture
def helper():
    helper = MagicMock()
    helper.connect_confidence_level = 75
    helper.stix2_create_bundle.side_effect = lambda objects: list(objects)
    helper.send_stix2_bundle.return_value = ["bundle"]
    return helper


@pytest.fixture
def connector(helper):
    connector = IpInfoConnector.__new__(IpInfoConnector)
    connector.helper = helper
    connector.token = SecretStr("test-token")
    connector.max_tlp = "TLP:AMBER"
    connector.use_asn_name = True
    return connector


def make_message(playbook: bool, tlp: str = "TLP:CLEAR") -> dict:
    message = {
        "enrichment_entity": {
            "objectMarking": [{"definition_type": "TLP", "definition": tlp}],
        },
        "stix_entity": dict(STIX_OBJECTS[0]),
        "stix_objects": [dict(STIX_OBJECTS[0])],
    }
    if not playbook:
        message["event_type"] = "create"
    return message


def make_response(json_data=None, status_code=200, reason="OK"):
    response = MagicMock(status_code=status_code, reason=reason)
    if status_code >= 400:
        response.raise_for_status.side_effect = requests.HTTPError(response=response)
    response.json.return_value = json_data
    return response


def test_rate_limit_is_raised_with_its_cause(connector, helper):
    response = make_response(status_code=429, reason="Too Many Requests")

    with patch("src.__main__.requests.request", return_value=response):
        with pytest.raises(ValueError, match="Rate limit exceeded, Error 429") as err:
            connector._process_message(make_message(playbook=False))

    assert isinstance(err.value.__cause__, requests.HTTPError)
    helper.send_stix2_bundle.assert_not_called()


def test_connection_error_is_raised_with_its_message(connector):
    with patch(
        "src.__main__.requests.request",
        side_effect=requests.ConnectionError("ipinfo.io unreachable"),
    ):
        with pytest.raises(ConnectionError, match="ipinfo.io unreachable") as err:
            connector._process_message(make_message(playbook=False))

    assert isinstance(err.value.__cause__, requests.ConnectionError)


def test_invalid_json_is_not_reported_as_a_connection_error(connector):
    response = make_response()
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Expecting value", "not json", 0
    )

    with patch("src.__main__.requests.request", return_value=response):
        with pytest.raises(ValueError, match="Invalid JSON in response"):
            connector._process_message(make_message(playbook=False))


def test_token_is_sent_in_a_header_not_in_the_url(connector):
    with patch(
        "src.__main__.requests.request", return_value=make_response(IPINFO_RESPONSE)
    ) as mock_request:
        connector._process_message(make_message(playbook=False))

    _, url = mock_request.call_args.args
    assert "test-token" not in url
    assert mock_request.call_args.kwargs["headers"]["authorization"] == (
        "Bearer test-token"
    )


def test_playbook_gets_original_bundle_before_the_error(connector, helper):
    response = make_response(status_code=500, reason="Server Error")

    with patch("src.__main__.requests.request", return_value=response):
        with pytest.raises(ValueError, match="Unexpected HTTP Error 500"):
            connector._process_message(make_message(playbook=True))

    helper.send_stix2_bundle.assert_called_once_with(STIX_OBJECTS)


def test_playbook_gets_original_bundle_when_tlp_is_refused(connector, helper):
    with pytest.raises(ValueError, match="TLP of the observable is greater"):
        connector._process_message(make_message(playbook=True, tlp="TLP:RED"))

    helper.send_stix2_bundle.assert_called_once_with(STIX_OBJECTS)


def test_playbook_gets_unmodified_objects_when_building_fails(connector, helper):
    # An organization without AS number fails after the labels were set on the IP
    json_data = {
        **IPINFO_RESPONSE,
        "org": "Unknown Google LLC",
        "privacy": {
            "vpn": True,
            "proxy": False,
            "tor": False,
            "relay": False,
            "hosting": False,
            "service": "",
        },
    }

    with patch("src.__main__.requests.request", return_value=make_response(json_data)):
        with pytest.raises(KeyError):
            connector._process_message(make_message(playbook=True))

    helper.send_stix2_bundle.assert_called_once_with(STIX_OBJECTS)


def test_successful_run_sends_one_bundle(connector, helper):
    with patch(
        "src.__main__.requests.request", return_value=make_response(IPINFO_RESPONSE)
    ):
        result = connector._process_message(make_message(playbook=True))

    assert result == "Sent 1 stix bundle(s) for worker import"
    helper.send_stix2_bundle.assert_called_once()
    sent_types = {obj["type"] for obj in helper.send_stix2_bundle.call_args.args[0]}
    assert sent_types == {"ipv4-addr", "autonomous-system", "location", "relationship"}
