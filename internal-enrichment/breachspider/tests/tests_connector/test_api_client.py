"""Tests of `BreachSpiderClient`. The API is not called: `_post` is replaced with a mock."""

from unittest.mock import patch

import pytest
from breachspider_client import BreachSpiderClient, DeviceResult
from connectors_sdk import ApiServerError
from fixtures_response import RESPONSE


@pytest.fixture
def client() -> BreachSpiderClient:
    return BreachSpiderClient(base_url="https://breachspider.com", api_key="test-key")


def test_check_device_sends_only_vendor_product_version(client):
    with patch.object(client, "_post", return_value=RESPONSE) as post:
        result = client.check_device(
            "Moxa", "EDS-518A", "3.5", page_size=100, confirmed_only=True
        )
    path = post.call_args.args[0]
    body = post.call_args.kwargs["json"]
    assert path == "/api/v1/assets/correlate-cves"
    assert body["assets"] == [
        {
            "asset_id": "opencti-software",
            "vendor": "Moxa",
            "product": "EDS-518A",
            "version": "3.5",
        }
    ]
    assert (
        body["options"]["cve_page_size"] == 100
        and body["options"]["confirmed_only"] is True
    )
    assert isinstance(result, DeviceResult) and result.cves[0].cve_id == "CVE-2024-9137"


def test_check_device_without_vendor_leaves_it_out(client):
    with patch.object(client, "_post", return_value=RESPONSE) as post:
        client.check_device(None, "EDS-518A", "3.5")
    assert "vendor" not in post.call_args.kwargs["json"]["assets"][0]


def test_bearer_header(client):
    assert client.session_headers["Authorization"] == "Bearer test-key"


def test_check_device_lets_api_errors_go_up(client):
    with patch.object(client, "_post", side_effect=ApiServerError("boom")):
        with pytest.raises(ApiServerError):
            client.check_device("Moxa", "EDS-518A", "3.5")
