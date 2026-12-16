import json
from pathlib import Path
from unittest.mock import patch

import pytest
from connectors_sdk import DataNotFoundError, ProviderApiInvalidResponseError
from pydantic import SecretStr
from rf_client import RFClient

SAMPLE = Path(__file__).parent.parent / "data_samples" / "vulnerability_enrichment.json"


@pytest.fixture(name="client")
def fixture_client() -> RFClient:
    return RFClient(SecretStr("rf-token"))


def test_client_sends_token_and_user_agent(client):
    headers = client._session.headers

    assert headers["X-RFToken"] == "rf-token"
    assert headers["User-Agent"] == "OpenCTI-recordedfuture-enrichment/2.0"


def test_get_observable_enrichment_adds_links(client):
    entity = {"id": "ip:1.2.3.4", "name": "1.2.3.4", "type": "IpAddress"}
    links = {"data": [{"links": [{"id": "x", "name": "Linked", "type": "Malware"}]}]}
    with (
        patch.object(
            client, "get_json", return_value={"data": {"entity": entity}}
        ) as get,
        patch.object(client, "post_json", return_value=links) as post,
    ):
        result = client.get_observable_enrichment("hash", "a/b")

    assert get.call_args.args == ("/v2/hash/a%2Fb",)
    assert get.call_args.kwargs["params"] == {"fields": "entity,risk,hashAlgorithm"}
    assert post.call_args.args == ("/links/search",)
    assert post.call_args.kwargs["json"]["entities"] == ["ip:1.2.3.4"]
    assert result.entity.id == "ip:1.2.3.4"
    assert [link.name for link in result.links] == ["Linked"]


@pytest.mark.parametrize("body", [{"data": None}, ["not", "an", "object"]])
def test_get_observable_enrichment_without_data_is_an_invalid_response(client, body):
    with patch.object(client, "get_json", return_value=body):
        with pytest.raises(ProviderApiInvalidResponseError):
            client.get_observable_enrichment("ip", "1.2.3.4")


def test_get_observable_enrichment_with_invalid_data_is_an_invalid_response(client):
    data = {"entity": {"id": "x", "name": 5}}
    with (
        patch.object(client, "get_json", return_value={"data": data}),
        patch.object(client, "post_json", return_value={"data": [{}]}),
    ):
        with pytest.raises(ProviderApiInvalidResponseError):
            client.get_observable_enrichment("ip", "1.2.3.4")


def test_not_found_is_propagated(client):
    with patch.object(client, "get_json", side_effect=DataNotFoundError("404")):
        with pytest.raises(DataNotFoundError):
            client.get_observable_enrichment("ip", "1.2.3.4")
        with pytest.raises(DataNotFoundError):
            client.get_vulnerability_enrichment("CVE-2025-0001")


def test_get_vulnerability_enrichment(client):
    sample = json.loads(SAMPLE.read_text())
    with patch.object(client, "get_json", return_value=sample) as get:
        result = client.get_vulnerability_enrichment(
            "CVE-2025-0001", optional_fields=["risk"]
        )

    assert get.call_args.args == ("/v2/vulnerability/CVE-2025-0001",)
    assert get.call_args.kwargs["params"]["fields"].endswith(",risk")
    assert result.intelCard == sample["data"]["intelCard"]


def test_get_vulnerability_enrichment_drops_an_empty_description(client):
    sample = json.loads(SAMPLE.read_text())
    sample["data"]["nvdDescription"] = ""
    with patch.object(client, "get_json", return_value=sample):
        result = client.get_vulnerability_enrichment("CVE-2025-0001")

    assert result.nvdDescription is None


def test_get_vulnerability_enrichment_with_warnings_is_an_invalid_response(client):
    with patch.object(client, "get_json", return_value={"warnings": ["oops"]}):
        with pytest.raises(ProviderApiInvalidResponseError) as exc_info:
            client.get_vulnerability_enrichment("CVE-2025-0001")

    assert "oops" in str(exc_info.value)


def test_get_vulnerability_enrichment_with_invalid_data_is_an_invalid_response(client):
    sample = json.loads(SAMPLE.read_text())
    sample["data"]["intelCard"] = 1
    with patch.object(client, "get_json", return_value=sample):
        with pytest.raises(ProviderApiInvalidResponseError):
            client.get_vulnerability_enrichment("CVE-2025-0001")


def test_get_vulnerability_enrichment_refuses_unknown_optional_fields(client):
    with pytest.raises(ValueError):
        client.get_vulnerability_enrichment("CVE-2025-0001", optional_fields=["nope"])
