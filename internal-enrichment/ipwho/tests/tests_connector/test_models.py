import pytest
from ipwho_client import Connection, GeoLocation, IPWhoData, IPWhoResponse
from pydantic import ValidationError
from tests_connector.mock_responses import FULL_RESPONSE, US_RESPONSE


def test_a_response_is_read():
    data = IPWhoResponse.model_validate(US_RESPONSE).data

    assert data.ip == "8.8.8.8"
    assert data.geo_location.country == "United States"
    assert data.geo_location.country_code == "US"
    assert data.geo_location.region is None
    assert data.geo_location.city is None
    assert data.geo_location.postal_code is None
    assert data.geo_location.coordinates == (37.751, -97.822)
    assert data.geo_location.accuracy_radius == 1000
    assert data.connection.asn_number == 15169
    assert data.connection.asn_org == "Google LLC"
    assert data.connection.isp == "Google"
    assert data.connection.org == "Google"


def test_mixed_case_postal_code_key_is_read():
    data = IPWhoResponse.model_validate(FULL_RESPONSE).data

    assert data.geo_location.postal_code == "3000"


def test_security_and_connection_type_are_not_read():
    """The models have no field for them, so no code can read them."""
    data = IPWhoResponse.model_validate(US_RESPONSE).data
    dumped = str(data.model_dump()) + str(data.model_dump(by_alias=True))

    for name in ("security", "isThreat", "isVpn", "isTor", "connection_type"):
        assert name not in dumped
    for model in (IPWhoData, GeoLocation, Connection):
        assert not {"security", "connection_type", "is_threat"} & set(
            model.model_fields
        )


def test_a_lookup_without_location_is_valid():
    response = IPWhoResponse.model_validate(
        {"success": True, "data": {"ip": "8.8.8.8", "connection": {"asn_number": 1}}}
    )

    assert response.data.geo_location is None
    assert response.data.connection.asn_number == 1


def test_a_failed_response_has_no_data():
    response = IPWhoResponse.model_validate(
        {"success": False, "message": "Invalid API key"}
    )

    assert response.success is False
    assert response.data is None


@pytest.mark.parametrize("value", ["text", 12, [], True])
def test_a_location_that_is_not_an_object_is_missing(value):
    data = IPWhoData.model_validate(
        {"ip": "8.8.8.8", "geoLocation": value, "connection": value}
    )

    assert data.geo_location is None
    assert data.connection is None


@pytest.mark.parametrize(
    "value", [True, "37.5", None, float("nan"), float("inf"), 91, -90.5, 10**400]
)
def test_an_invalid_latitude_is_missing(value):
    assert GeoLocation.model_validate({"latitude": value}).latitude is None


@pytest.mark.parametrize("value", [True, "1", 181, -180.5, float("-inf")])
def test_an_invalid_longitude_is_missing(value):
    assert GeoLocation.model_validate({"longitude": value}).longitude is None


def test_whole_number_coordinates_are_numbers():
    location = GeoLocation.model_validate({"latitude": -37, "longitude": 145})

    assert location.coordinates == (-37.0, 145.0)
    assert isinstance(location.latitude, float)


def test_one_coordinate_is_not_a_pair():
    assert GeoLocation.model_validate({"latitude": 10}).coordinates is None
    assert GeoLocation.model_validate({"longitude": 10}).coordinates is None


@pytest.mark.parametrize("value", [-1, 20039, 10**400, True, "5", float("nan")])
def test_an_invalid_accuracy_radius_is_missing(value):
    assert (
        GeoLocation.model_validate({"accuracy_radius": value}).accuracy_radius is None
    )


def test_zero_accuracy_radius_is_kept():
    assert GeoLocation.model_validate({"accuracy_radius": 0}).accuracy_radius == 0


@pytest.mark.parametrize(
    "value", [0, -5, 2**32, 10**400, True, "15169", 1.5, None, float("inf")]
)
def test_an_invalid_asn_is_missing(value):
    assert Connection.model_validate({"asn_number": value}).asn_number is None


@pytest.mark.parametrize(
    "value, expected",
    [(1, 1), (15169, 15169), (2**32 - 1, 2**32 - 1), (15169.0, 15169)],
)
def test_a_valid_asn_is_read(value, expected):
    assert Connection.model_validate({"asn_number": value}).asn_number == expected


@pytest.mark.parametrize("value", ["", "   ", 5, True, [], {}, None])
def test_an_empty_or_non_text_value_is_missing(value):
    location = GeoLocation.model_validate({"city": value, "country": value})
    connection = Connection.model_validate({"isp": value, "org": value})

    assert location.city is None and location.country is None
    assert connection.isp is None and connection.org is None


def test_text_is_stripped():
    assert GeoLocation.model_validate({"city": "  Melbourne "}).city == "Melbourne"


@pytest.mark.parametrize("value", ["-", "?", "...", "x" * 256])
def test_a_placeholder_or_absurd_text_is_missing(value):
    assert Connection.model_validate({"org": value}).org is None
    assert GeoLocation.model_validate({"city": value}).city is None


def test_a_long_but_allowed_text_is_kept():
    assert Connection.model_validate({"org": "x" * 255}).org == "x" * 255


@pytest.mark.parametrize("value", ["ß", "USA", "U", "1", "U1", "", None, 5])
def test_a_country_code_must_be_two_ascii_letters(value):
    assert GeoLocation.model_validate({"countryCode": value}).country_code is None


def test_a_country_code_is_kept():
    assert GeoLocation.model_validate({"countryCode": "au"}).country_code == "au"


@pytest.mark.parametrize(
    "payload",
    [
        {"success": True, "data": "key SECRETKEY"},
        {"success": True, "data": {"ip": 5, "security": {"isThreat": "SECRETKEY"}}},
        {"success": "SECRETKEY"},
    ],
)
def test_validation_errors_never_hold_the_input(payload):
    with pytest.raises(ValidationError) as raised:
        IPWhoResponse.model_validate(payload)

    assert "SECRETKEY" not in str(raised.value)
    assert "SECRETKEY" not in repr(raised.value)
    assert "input_value" not in str(raised.value)


@pytest.mark.parametrize("success", ["true", "True", 1, 0, "yes", None, []])
def test_success_must_be_a_json_boolean(success):
    with pytest.raises(ValidationError):
        IPWhoResponse.model_validate({"success": success, "data": {}})
