from ip2location_client import IPGeolocation
from tests_connector.mock_responses import (
    FREE_PLAN_RESPONSE,
    SECURITY_PLAN_RESPONSE,
    UNKNOWN_RESPONSE,
)


def test_free_plan_response_has_no_paid_fields():
    data = IPGeolocation.model_validate(FREE_PLAN_RESPONSE)

    assert data.country_code == "US"
    assert data.asn == 15169
    assert data.isp is None
    assert data.usage_types == []
    assert data.proxy is None
    assert data.fraud_score is None


def test_unknown_values_are_read_as_none():
    data = IPGeolocation.model_validate(UNKNOWN_RESPONSE)

    assert data.country_code is None
    assert data.city_name is None
    assert data.asn is None
    assert data.as_name is None


def test_security_plan_response_has_the_proxy_object():
    data = IPGeolocation.model_validate(SECURITY_PLAN_RESPONSE)

    assert data.usage_types == ["ISP", "MOB"]
    assert data.fraud_score == 99
    assert data.proxy.is_vpn is True
    assert data.proxy.provider == "Windscribe"
    assert data.proxy.threat is None
