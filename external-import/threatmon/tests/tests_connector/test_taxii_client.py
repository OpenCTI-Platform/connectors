import base64
from datetime import datetime, timedelta, timezone

import pytest
from connectors_sdk.client.exceptions import ApiClientError, ApiNotFoundError
from mock.mock_taxii import ALL, ip_indicator
from threatmon_client import (
    COLLECTIONS,
    ThreatMonAuthError,
    ThreatMonTaxiiClient,
    from_taxii_time,
    to_taxii_time,
)


def client_for(mock, key="test-ioc-key"):
    return ThreatMonTaxiiClient(api_root=mock.url, api_key=key)


def test_sends_basic_auth_taxii_accept_and_custom_user_agent(mock_taxii):
    client_for(mock_taxii).get_collections()
    headers = mock_taxii.requests[-1]["headers"]
    assert headers["Accept"] == "application/taxii+json;version=2.1"
    assert (
        base64.b64decode(headers["Authorization"].split()[1]).decode()
        == ":test-ioc-key"
    )
    # Cloudflare blocks the default Python user agents.
    assert headers["User-Agent"].startswith("threatmon-opencti/")


def test_server_root_is_accepted_as_api_root(mock_taxii):
    root = mock_taxii.url.rsplit("/taxii/", 1)[0]
    collections = ThreatMonTaxiiClient(
        api_root=root, api_key="test-ioc-key"
    ).get_collections()
    assert {c["id"] for c in collections} == set(COLLECTIONS.values())


def test_wrong_key_raises_an_auth_error_with_a_hint(mock_taxii):
    with pytest.raises(ThreatMonAuthError) as err:
        client_for(mock_taxii, key="wrong").get_collections()
    assert err.value.status_code == 401
    assert "IOC/Feed API Key" in str(err.value)
    assert "wrong" not in str(err.value)


def test_403_and_server_errors_have_cause_specific_codes(mock_taxii):
    from threatmon_client import ThreatMonForbiddenError, ThreatMonServerError

    mock_taxii.fail_collections[ALL] = 403
    with pytest.raises(ThreatMonForbiddenError) as err:
        client_for(mock_taxii).get_objects_page(ALL, None)
    assert isinstance(err.value, ThreatMonAuthError)  # callers catch this
    assert type(err.value).code == "api.authorization"
    mock_taxii.fail_collections[ALL] = 503
    no_retry = ThreatMonTaxiiClient(
        api_root=mock_taxii.url, api_key="test-ioc-key", max_retries=0
    )
    with pytest.raises(ThreatMonServerError) as err:
        no_retry.get_objects_page(ALL, None)
    assert type(err.value).code == "api.server"


def test_wrong_key_is_an_authentication_error(mock_taxii):
    with pytest.raises(ThreatMonAuthError) as err:
        client_for(mock_taxii, key="wrong").get_collections()
    assert type(err.value).code == "api.authentication"


def test_unknown_collection_raises_not_found(mock_taxii):
    with pytest.raises(ApiNotFoundError):
        client_for(mock_taxii).get_objects_page(
            "00000000-0000-0000-0000-000000000000", None
        )


def test_malformed_added_after_is_a_400(mock_taxii):
    with pytest.raises(ApiClientError) as err:
        client_for(mock_taxii).get_objects_page(ALL, "2026-12-22")
    assert err.value.status_code == 400


def test_page_carries_server_time_more_and_next(mock_taxii):
    for i in range(501):
        mock_taxii.add(
            ALL, ip_indicator(f"10.0.{i // 250}.{i % 250 + 1}", mock_taxii.now)
        )
    client = client_for(mock_taxii)
    added_after = to_taxii_time(mock_taxii.now - timedelta(hours=1))
    page = client.get_objects_page(ALL, added_after, limit=1000)
    assert len(page.objects) == 500  # capped by the server
    assert page.more is True and page.next
    assert page.server_time == mock_taxii.now
    last = client.get_objects_page(ALL, added_after, page.next)
    assert len(last.objects) == 1 and last.more is False and last.next is None
    assert mock_taxii.requests[-1]["query"]["added_after"] == added_after


def test_taxii_time_format_round_trip():
    value = datetime(2026, 12, 22, 9, 0, 1, 5, tzinfo=timezone.utc)
    assert to_taxii_time(value) == "2026-12-22T09:00:01.000005Z"
    assert from_taxii_time(to_taxii_time(value)) == value
