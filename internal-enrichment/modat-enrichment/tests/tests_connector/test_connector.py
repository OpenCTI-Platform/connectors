from typing import Any
from unittest.mock import MagicMock

import pytest
import requests
from connector import ConnectorSettings
from connector.connector import ModatConnector

IP_ID = "ipv4-addr--11111111-1111-4111-8111-111111111111"


def _connector() -> ModatConnector:
    class _Settings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test-token"},
                    "connector": {"id": "connector-id"},
                    "modat": {"api_key": "test-api-key"},
                }
            )

    helper = MagicMock()
    helper.connect_scope = "ipv4-addr"
    connector = ModatConnector(config=_Settings(), helper=helper)
    connector.client = MagicMock()
    return connector


def _message() -> dict:
    return {
        "enrichment_entity": {"objectMarking": [], "entity_type": "IPv4-Addr"},
        "stix_objects": [],
        "stix_entity": {"id": IP_ID, "type": "ipv4-addr", "value": "198.51.100.10"},
    }


def _http_error(status: int) -> requests.HTTPError:
    response = requests.Response()
    response.status_code = status
    return requests.HTTPError(f"{status} Client Error: raw text", response=response)


@pytest.mark.parametrize("status", [401, 403])
def test_a_rejected_api_key_error_names_the_setting(status):
    """The work shows the raised message: it MUST tell the user which key to check."""
    connector = _connector()
    connector.client.get_host_details.side_effect = _http_error(status)

    with pytest.raises(requests.HTTPError, match="check MODAT_API_KEY") as err:
        connector.process_message(_message())

    assert f"HTTP {status}" in str(err.value)
    assert err.value.response.status_code == status


def test_other_http_errors_keep_the_original_error():
    """Only authentication errors are reworded."""
    connector = _connector()
    connector.client.get_host_details.side_effect = _http_error(500)

    with pytest.raises(requests.HTTPError, match="500 Client Error: raw text"):
        connector.process_message(_message())
