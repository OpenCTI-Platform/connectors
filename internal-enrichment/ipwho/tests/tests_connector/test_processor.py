import traceback
from copy import deepcopy
from unittest.mock import MagicMock, patch

import pytest
import requests
from conftest import build_message
from connector.enrichment_processors import IPProcessor
from connector.enrichment_processors.ip_processor import (
    number_text,
    public_ip,
    same_ip,
    strictest_tlp,
    table_cell,
)
from connectors_sdk import (
    ApiClientError,
    ApiNotFoundError,
    ApiRateLimitError,
    ApiUnauthorizedError,
    InternalEnrichmentConnector,
)
from connectors_sdk.exceptions.error import DataRetrievalError
from ipwho_client import IPWhoClient, IPWhoResponse, IPWhoTransportError
from pycti import Identity as PyctiIdentity
from pycti import Location as PyctiLocation
from pycti import StixCoreRelationship
from tests_connector.mock_responses import FULL_RESPONSE, US_RESPONSE, with_data


@pytest.fixture
def processor(settings) -> IPProcessor:
    processor = IPProcessor()
    processor.inject_dependencies(settings=settings)
    processor.post_init()
    processor.client = MagicMock()
    return processor


def to_stix(objects) -> list[dict]:
    return [dict(obj.to_stix2_object()) for obj in objects]


def by_type(stix_objects, stix_type) -> list[dict]:
    return [obj for obj in stix_objects if obj["type"] == stix_type]


def relationships(stix_objects, relationship_type) -> list[tuple[str, str]]:
    return [
        (obj["source_ref"], obj["target_ref"])
        for obj in by_type(stix_objects, "relationship")
        if obj["relationship_type"] == relationship_type
    ]


def transform(processor, response, message):
    data = IPWhoResponse.model_validate(response).data
    return to_stix(processor.transform(data, message))


def api_response(response):
    return IPWhoResponse.model_validate(response)


# public_ip()


@pytest.mark.parametrize(
    "value, expected",
    [
        ("8.8.8.8", "8.8.8.8"),
        ("8.8.8.8/32", "8.8.8.8"),
        ("2001:4860:4860::8888", "2001:4860:4860::8888"),
        ("2001:4860:4860::8888/128", "2001:4860:4860::8888"),
        ("::ffff:8.8.8.8", "8.8.8.8"),
        ("::ffff:808:808", "8.8.8.8"),
    ],
)
def test_public_ip_returns_the_address_to_look_up(value, expected):
    assert public_ip(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "10.0.0.1",
        "192.168.1.10",
        "172.16.0.1",
        "127.0.0.1",
        "169.254.1.1",
        "100.64.0.1",
        "192.0.2.1",
        "224.0.0.1",
        "0.0.0.0",
        "255.255.255.255",
        "::1",
        "::",
        "fe80::1",
        "fe80::1%eth0",
        "2606:4700::1111%eth0",
        "2606:4700::1111%1",
        "fec0::1",
        "fd00::1",
        "2001:db8::1",
        "ff02::1",
        "::ffff:10.0.0.1",
        "::ffff:127.0.0.1",
        "::10.0.0.1",
        "::7f00:1",
        "64:ff9b::10.0.0.1",
        "::ffff:0:10.0.0.1",
        "4000::1",
        "8000::1",
        "2002:a00:1::1",
        "8.8.8.0/24",
        "2001:4860::/32",
        "not an ip",
        "",
        "8.8.8.8/abc",
        "8.8.8.8\n",
    ],
)
def test_public_ip_refuses_what_must_not_be_sent(value):
    assert public_ip(value) is None


def test_number_text():
    assert number_text(37.751) == "37.751"
    assert number_text(-122.08385) == "-122.08385"
    assert number_text(1000.0) == "1000"
    assert number_text(0.0) == "0"
    assert number_text(-0.0) == "0"


def test_table_cell_has_no_pipe_or_line_break():
    assert table_cell("A | B\nC\r\n D") == "A / B C D"


def test_table_cell_is_plain_text():
    assert table_cell("foo\\") == "foo\\\\"  # the backslash is escaped
    assert table_cell("![x](http://e/a.png)") == "!\\[x\\](http://e/a.png)"
    assert table_cell("<img src=x>") == "\\<img src=x\\>"
    assert table_cell("a`b") == "a\\`b"
    assert table_cell("Ci\x00ty\u202e") == "Ci ty"


def test_same_ip_ignores_the_textual_form():
    assert same_ip("2001:4860:4860:0:0:0:0:8888", "2001:4860:4860::8888")
    assert same_ip("::ffff:8.8.8.8", "8.8.8.8")
    assert same_ip("8.8.8.8", "8.8.8.8")
    assert not same_ip("8.8.4.4", "8.8.8.8")
    assert not same_ip("nonsense", "8.8.8.8")


# collect()


def test_collect_looks_up_a_public_ip(processor, ipv4_message):
    processor.client.get_ip.return_value = api_response(US_RESPONSE)

    data = processor.collect(ipv4_message)

    processor.client.get_ip.assert_called_once_with("8.8.8.8")
    assert data.ip == "8.8.8.8"


def test_collect_accepts_a_single_ip_cidr(processor):
    processor.client.get_ip.return_value = api_response(US_RESPONSE)

    processor.collect(build_message("8.8.8.8/32"))

    processor.client.get_ip.assert_called_once_with("8.8.8.8")


def test_collect_looks_up_ipv6(processor, ipv6_message):
    processor.client.get_ip.return_value = api_response(
        with_data(US_RESPONSE, ip="2001:4860:4860:0:0:0:0:8888")
    )

    processor.collect(ipv6_message)

    processor.client.get_ip.assert_called_once_with("2001:4860:4860::8888")


def test_collect_looks_up_an_ipv4_mapped_address_as_ipv4(processor):
    processor.client.get_ip.return_value = api_response(US_RESPONSE)

    data = processor.collect(build_message("::ffff:8.8.8.8", "IPv6-Addr"))

    processor.client.get_ip.assert_called_once_with("8.8.8.8")
    assert data is not None


@pytest.mark.parametrize(
    "value, entity_type",
    [
        ("10.0.0.1", "IPv4-Addr"),
        ("127.0.0.1", "IPv4-Addr"),
        ("169.254.1.1", "IPv4-Addr"),
        ("224.0.0.1", "IPv4-Addr"),
        ("::1", "IPv6-Addr"),
        ("fe80::1", "IPv6-Addr"),
        ("fec0::1", "IPv6-Addr"),
        ("ff02::1", "IPv6-Addr"),
        ("8.8.8.0/24", "IPv4-Addr"),
    ],
)
def test_collect_skips_what_must_not_be_sent_without_calling_the_api(
    processor, value, entity_type
):
    assert processor.collect(build_message(value, entity_type)) is None
    processor.client.get_ip.assert_not_called()


def test_collect_returns_nothing_for_an_address_the_api_does_not_know(
    processor, ipv4_message
):
    processor.client.get_ip.side_effect = ApiNotFoundError("Not found")

    assert processor.collect(ipv4_message) is None


@pytest.mark.parametrize(
    "error",
    [
        ApiUnauthorizedError("Invalid key"),
        ApiRateLimitError("Quota exceeded"),
        IPWhoTransportError("ConnectionError"),
        IPWhoTransportError("Timeout"),
    ],
)
def test_collect_raises_a_data_retrieval_error_on_api_failure(
    processor, ipv4_message, error
):
    processor.client.get_ip.side_effect = error

    with pytest.raises(DataRetrievalError):
        processor.collect(ipv4_message)


@pytest.mark.parametrize(
    "response",
    [
        {"success": False, "message": "Invalid API key"},
        {"success": True},
        {"success": True, "data": None},
    ],
)
def test_collect_raises_when_the_lookup_failed(processor, ipv4_message, response):
    processor.client.get_ip.return_value = api_response(response)

    with pytest.raises(DataRetrievalError):
        processor.collect(ipv4_message)


def test_collect_raises_when_the_api_answers_for_another_address(
    processor, ipv4_message
):
    processor.client.get_ip.return_value = api_response(FULL_RESPONSE)

    with pytest.raises(DataRetrievalError):
        processor.collect(ipv4_message)


def test_collect_raises_when_the_returned_address_is_not_an_ip(processor, ipv4_message):
    processor.client.get_ip.return_value = api_response(
        with_data(US_RESPONSE, ip="not an ip")
    )

    with pytest.raises(DataRetrievalError):
        processor.collect(ipv4_message)


def test_errors_never_hold_the_api_key_or_the_response_body(processor, ipv4_message):
    error = ApiUnauthorizedError(
        "Unauthorized (401) on GET /ip/8.8.8.8", response_body="key test-api-key"
    )
    processor.client.get_ip.side_effect = error

    with pytest.raises(DataRetrievalError) as raised:
        processor.collect(ipv4_message)

    assert "test-api-key" not in str(raised.value)


# transform(): the real response of 8.8.8.8 (no city, no region)


def test_transform_returns_nothing_without_data(processor, ipv4_message):
    assert processor.transform(None, ipv4_message) == []


def test_transform_a_real_response(processor, ipv4_message):
    stix = transform(processor, US_RESPONSE, ipv4_message)

    [country] = by_type(stix, "location")  # the city is null: no City
    assert country["x_opencti_location_type"] == "Country"
    assert country["name"] == "United States"
    assert country["x_opencti_aliases"] == ["US"]
    [asys] = by_type(stix, "autonomous-system")
    assert asys["number"] == 15169
    assert asys["name"] == "Google LLC"
    names = [o["name"] for o in by_type(stix, "identity")]
    assert names == ["IPWho.org", "Google"]  # the author, then the organization


def test_transform_ids_are_deterministic_and_match_pycti(processor, ipv4_message):
    response = with_data(FULL_RESPONSE, ip="8.8.8.8")
    first = transform(processor, response, ipv4_message)
    second = transform(processor, response, ipv4_message)

    assert [o["id"] for o in first] == [o["id"] for o in second]
    [country] = [
        o
        for o in by_type(first, "location")
        if o.get("x_opencti_location_type") == "Country"
    ]
    assert country["id"] == PyctiLocation.generate_id("Australia", "Country")
    [city] = [
        o
        for o in by_type(first, "location")
        if o.get("x_opencti_location_type") == "City"
    ]
    assert city["id"] == PyctiLocation.generate_id("Melbourne", "City")
    org = [
        o
        for o in by_type(first, "identity")
        if o["identity_class"] == "organization" and o["name"] == "Example Org"
    ][0]
    assert org["id"] == PyctiIdentity.generate_id("Example Org", "organization")
    for rel in by_type(first, "relationship"):
        assert rel["id"] == StixCoreRelationship.generate_id(
            rel["relationship_type"], rel["source_ref"], rel["target_ref"]
        )


def test_transform_full_response(processor, ipv4_message):
    response = with_data(FULL_RESPONSE, ip="8.8.8.8")
    stix = transform(processor, response, ipv4_message)
    ip_id = ipv4_message.stix_entity.id

    [country] = [
        o
        for o in by_type(stix, "location")
        if o.get("x_opencti_location_type") == "Country"
    ]
    [city] = [
        o
        for o in by_type(stix, "location")
        if o.get("x_opencti_location_type") == "City"
    ]
    [asys] = by_type(stix, "autonomous-system")
    assert country["name"] == "Australia"
    assert city["name"] == "Melbourne"
    # The coordinates are an estimate for this IP: not written on the shared City.
    assert "latitude" not in city and "longitude" not in city
    assert asys["number"] == 64496
    assert asys["name"] == "Example Network Pty Ltd"

    located = relationships(stix, "located-at")
    assert (ip_id, country["id"]) in located
    assert (ip_id, city["id"]) in located
    assert (city["id"], country["id"]) in located
    assert relationships(stix, "belongs-to") == [(ip_id, asys["id"])]
    [(source, target)] = relationships(stix, "related-to")
    assert source == ip_id
    names = {o["id"]: o["name"] for o in by_type(stix, "identity") if "name" in o}
    assert names[target] == "Example Org"


def test_transform_does_not_rebuild_or_return_the_ip(processor, ipv4_message):
    stix = transform(processor, US_RESPONSE, ipv4_message)

    assert by_type(stix, "ipv4-addr") == []
    assert ipv4_message.stix_entity.id not in [o["id"] for o in stix]


def test_transform_returns_the_author_and_the_marking(processor, ipv4_message):
    stix = transform(processor, US_RESPONSE, ipv4_message)

    [author] = [o for o in by_type(stix, "identity") if o["name"] == "IPWho.org"]
    [marking] = by_type(stix, "marking-definition")
    for obj in by_type(stix, "relationship"):
        assert obj["created_by_ref"] == author["id"]
        assert marking["id"] in obj["object_marking_refs"]
    for obj in by_type(stix, "location") + by_type(stix, "autonomous-system"):
        assert "object_marking_refs" not in obj


def test_transform_never_uses_the_security_fields(processor, ipv4_message):
    stix = transform(processor, US_RESPONSE, ipv4_message)
    text = str(stix).lower()

    for word in (
        "vpn",
        "tor",
        "threat",
        "corporate",
        "high",
        "hosting",
        "datacenter",
        "fraud",
    ):
        assert word not in text
    for obj in stix:
        assert not obj.get("labels")
        assert not obj.get("x_opencti_labels")


def test_the_city_never_carries_the_coordinates_of_the_ip(processor, ipv4_message):
    """A City is a shared entity identified by its name: an estimate for one IP
    address must not set, overwrite or move its position."""
    stix = transform(processor, with_data(FULL_RESPONSE, ip="8.8.8.8"), ipv4_message)

    for location in by_type(stix, "location"):
        assert "latitude" not in location
        assert "longitude" not in location
    others = [o for o in stix if o["type"] != "note"]
    assert "-37.8136" not in str(others) and "144.9631" not in str(others)


def test_the_coordinates_and_the_accuracy_radius_stay_in_the_note(
    processor, ipv4_message
):
    stix = transform(processor, with_data(FULL_RESPONSE, ip="8.8.8.8"), ipv4_message)

    [note] = by_type(stix, "note")
    assert "| Coordinates | -37.8136, 144.9631 |" in note["content"]
    assert "| Accuracy radius (km) |" in note["content"]


def test_transform_a_city_without_country_has_no_city_to_country_link(
    processor, ipv4_message
):
    response = deepcopy(with_data(FULL_RESPONSE, ip="8.8.8.8"))
    response["data"]["geoLocation"]["countryCode"] = None
    response["data"]["geoLocation"]["country"] = None

    stix = transform(processor, response, ipv4_message)

    assert len(by_type(stix, "location")) == 1
    assert len(relationships(stix, "located-at")) == 1


def test_transform_a_country_code_that_is_not_iso_uses_the_api_name(
    processor, ipv4_message
):
    response = deepcopy(with_data(US_RESPONSE, ip="8.8.8.8"))
    response["data"]["geoLocation"].update({"countryCode": "XX", "country": "Nowhere"})

    stix = transform(processor, response, ipv4_message)
    [country] = by_type(stix, "location")

    assert country["name"] == "Nowhere"
    assert "x_opencti_aliases" not in country


def test_transform_without_as_number_has_no_autonomous_system(processor, ipv4_message):
    response = deepcopy(US_RESPONSE)
    response["data"]["connection"]["asn_number"] = 0

    stix = transform(processor, response, ipv4_message)

    assert by_type(stix, "autonomous-system") == []
    assert relationships(stix, "belongs-to") == []


def test_transform_uses_the_isp_when_there_is_no_organization(processor, ipv4_message):
    response = deepcopy(US_RESPONSE)
    response["data"]["connection"].update({"org": None, "isp": "Only ISP"})

    stix = transform(processor, response, ipv4_message)

    assert "Only ISP" in [o.get("name") for o in by_type(stix, "identity")]


def test_transform_without_location_still_returns_the_network(processor, ipv4_message):
    response = deepcopy(US_RESPONSE)
    del response["data"]["geoLocation"]

    stix = transform(processor, response, ipv4_message)

    assert by_type(stix, "location") == []
    assert len(by_type(stix, "autonomous-system")) == 1


def test_transform_nothing_at_all_returns_nothing(processor, ipv4_message):
    response = {
        "success": True,
        "data": {"ip": "8.8.8.8", "geoLocation": {}, "connection": {}},
    }

    assert transform(processor, response, ipv4_message) == []


def test_transform_keeps_the_note_when_only_note_details_exist(processor, ipv4_message):
    response = {
        "success": True,
        "data": {
            "ip": "8.8.8.8",
            "geoLocation": {
                "region": "Vic",
                "postal_Code": "3000",
                "latitude": 1,
                "longitude": 2,
            },
        },
    }

    stix = transform(processor, response, ipv4_message)

    [note] = by_type(stix, "note")
    assert "| Region | Vic |" in note["content"]
    assert "| Postal code | 3000 |" in note["content"]
    assert by_type(stix, "location") == []


def test_transform_ignores_a_placeholder_organization(processor, ipv4_message):
    response = deepcopy(US_RESPONSE)
    response["data"]["connection"].update({"org": "-", "isp": "-"})

    stix = transform(processor, response, ipv4_message)

    assert [o["name"] for o in by_type(stix, "identity")] == ["IPWho.org"]


def test_transform_for_an_ipv6_entity(processor, ipv6_message):
    response = with_data(US_RESPONSE, ip="2001:4860:4860::8888")

    stix = transform(processor, response, ipv6_message)

    [(source, _)] = relationships(stix, "belongs-to")
    assert source == ipv6_message.stix_entity.id


# the note


def test_note_of_a_full_response(processor, ipv4_message):
    stix = transform(processor, with_data(FULL_RESPONSE, ip="8.8.8.8"), ipv4_message)

    [note] = by_type(stix, "note")
    assert note["object_refs"] == [ipv4_message.stix_entity.id]
    for row in (
        "| Region | Victoria |",
        "| Postal code | 3000 |",
        "| Coordinates | -37.8136, 144.9631 |",
        "| Accuracy radius (km) | 20 |",
        "| ISP | Example ISP |",
        "| Organization | Example Org |",
    ):
        assert row in note["content"]
    assert "An IP location is an estimate." in note["content"]


def test_note_of_a_real_response_skips_null_fields_and_keeps_the_coordinates(
    processor, ipv4_message
):
    stix = transform(processor, US_RESPONSE, ipv4_message)

    [note] = by_type(stix, "note")
    assert "| Coordinates | 37.751, -97.822 |" in note["content"]
    assert "| Accuracy radius (km) | 1000 |" in note["content"]
    assert "Region" not in note["content"]
    assert "Postal code" not in note["content"]
    assert "None" not in note["content"]


def test_note_id_is_deterministic_and_has_no_date(processor, ipv4_message):
    first = by_type(transform(processor, US_RESPONSE, ipv4_message), "note")
    second = by_type(transform(processor, US_RESPONSE, ipv4_message), "note")

    assert first[0]["id"] == second[0]["id"]


def test_note_escapes_table_characters_of_the_api_values(processor, ipv4_message):
    response = deepcopy(US_RESPONSE)
    response["data"]["geoLocation"]["region"] = "Evil | Region\n| injected | row |"

    [note] = by_type(transform(processor, response, ipv4_message), "note")

    assert "| Region | Evil / Region / injected / row / |" in note["content"]


def test_no_note_when_disabled(processor, ipv4_message):
    processor.create_note = False

    assert by_type(transform(processor, US_RESPONSE, ipv4_message), "note") == []


def test_no_note_without_details(processor, ipv4_message):
    response = {
        "success": True,
        "data": {"ip": "8.8.8.8", "connection": {"asn_number": 15169}},
    }

    assert by_type(transform(processor, response, ipv4_message), "note") == []


# the settings reach the objects (post_init)


def build_processor(settings, **ipwho_changes):
    processor = IPProcessor()
    processor.inject_dependencies(
        settings=settings.model_copy(
            update={"ipwho": settings.ipwho.model_copy(update=ipwho_changes)}
        )
    )
    processor.post_init()
    return processor


def test_the_client_is_built_from_the_settings(settings):
    processor = build_processor(settings)

    assert processor.client._base_url == "https://test.com"
    assert processor.client.session_headers["X-API-Key"] == "test-api-key"


def test_the_tlp_level_setting_marks_the_relationships_and_the_note(
    settings, ipv4_message
):
    processor = build_processor(settings, tlp_level="amber+strict")

    stix = transform(processor, US_RESPONSE, ipv4_message)
    [marking] = by_type(stix, "marking-definition")

    assert marking["x_opencti_definition"] == "TLP:AMBER+STRICT"
    assert by_type(stix, "note")[0]["object_marking_refs"] == [marking["id"]]
    for rel in by_type(stix, "relationship"):
        assert rel["object_marking_refs"] == [marking["id"]]


def test_the_create_note_setting_is_read(settings, ipv4_message):
    processor = build_processor(settings, create_note=False)

    assert by_type(transform(processor, US_RESPONSE, ipv4_message), "note") == []


def test_the_default_tlp_level_is_clear(settings, ipv4_message):
    stix = transform(build_processor(settings), US_RESPONSE, ipv4_message)

    [marking] = by_type(stix, "marking-definition")
    assert marking["x_opencti_definition"] == "TLP:CLEAR"


def test_the_country_is_named_after_iso_not_after_the_api(processor, ipv4_message):
    response = deepcopy(FULL_RESPONSE)
    response["data"]["ip"] = "8.8.8.8"
    response["data"]["geoLocation"].update({"country": "Straya", "countryCode": "au"})

    stix = transform(processor, response, ipv4_message)
    [country] = [
        o
        for o in by_type(stix, "location")
        if o["x_opencti_location_type"] == "Country"
    ]

    assert country["name"] == "Australia"
    assert country["x_opencti_aliases"] == ["AU"]


def test_a_country_code_that_is_not_two_letters_falls_back_to_the_api_name(
    processor, ipv4_message
):
    response = deepcopy(US_RESPONSE)
    response["data"]["geoLocation"]["countryCode"] = "ß"

    stix = transform(processor, response, ipv4_message)

    assert by_type(stix, "location")[0]["name"] == "United States"


def test_every_new_object_has_the_author_and_shared_entities_no_marking(
    processor, ipv4_message
):
    stix = transform(processor, with_data(FULL_RESPONSE, ip="8.8.8.8"), ipv4_message)
    [author] = [o for o in by_type(stix, "identity") if o["name"] == "IPWho.org"]

    for obj in by_type(stix, "location"):
        assert obj["created_by_ref"] == author["id"], obj
    for obj in by_type(stix, "autonomous-system"):  # an observable
        assert obj["x_opencti_created_by_ref"] == author["id"], obj
    for obj in by_type(stix, "identity"):
        if obj["name"] != "IPWho.org":
            assert obj["created_by_ref"] == author["id"]
    assert by_type(stix, "note")[0]["created_by_ref"] == author["id"]


# nothing of the API reply reaches an error or a log


def formatted_chain(error: BaseException) -> str:
    return "".join(traceback.format_exception(error))


def test_an_invalid_response_is_reported_without_its_content(processor, ipv4_message):
    """End to end with the real client: a bad reply gives a short error and no content."""
    reply = MagicMock(status_code=200, ok=True)
    reply.headers = {"Content-Type": "application/json"}
    reply.json.return_value = {"success": True, "data": {"ip": 5, "org": "SECRETKEY"}}
    reply.text = "SECRETKEY"
    processor.client = IPWhoClient(base_url="https://test.com", api_key="test-api-key")

    with patch("requests.Session.request", return_value=reply):
        with pytest.raises(DataRetrievalError, match="unreadable") as raised:
            processor.collect(ipv4_message)

    assert "SECRETKEY" not in formatted_chain(raised.value)
    assert "input_value" not in formatted_chain(raised.value)


@pytest.mark.parametrize(
    "error",
    [
        requests.ConnectionError("CANARY-proxy-said: <html>secret</html>"),
        requests.Timeout("CANARY read timed out (body: CANARY)"),
        requests.exceptions.ChunkedEncodingError("CANARY partial body"),
        requests.exceptions.SSLError("CANARY tls detail"),
    ],
)
def test_a_transport_error_is_reported_by_type_with_no_text_from_the_network(
    processor, ipv4_message, error
):
    """The SDK logs the whole exception chain: the original `requests` error, whose
    text can come from the network or a proxy, must not be in it."""
    processor.client = IPWhoClient(base_url="https://test.com", api_key="test-api-key")

    with patch("requests.Session.request", side_effect=error):
        with pytest.raises(DataRetrievalError) as raised:
            processor.collect(ipv4_message)

    chain = formatted_chain(raised.value)
    assert "CANARY" not in chain
    assert type(error).__name__ in str(raised.value)
    assert "During handling of the above exception" not in chain
    assert "The above exception was the direct cause" in chain  # the clean error only
    cause = raised.value.__cause__
    assert isinstance(cause, IPWhoTransportError)
    assert cause.__cause__ is None and cause.__context__ is None


def redirect_reply(location, request):
    """What the adapter returns for a 302: `requests` parses its `Location`."""
    reply = requests.Response()
    reply.status_code = 302
    reply.headers["Location"] = location
    reply._content = b""
    reply.url = "https://api.ipwho.org/ip/8.8.8.8"
    reply.request = request
    return reply


@pytest.mark.parametrize(
    "location",
    [
        "https://[CANARY]/",
        "https://[CANARY/",
        "https://[::1]CANARY/",
        "https://exa mple\x00CANARY.test/",
        "http://CANARY\x7f.test/",
        "https://CANARY_\u00e9.test:99999/",
        "https://h.test/\u00ff\u00feCANARY",
        "https://\u00e9\u0301CANARY\u2603.test/",
    ],
)
def test_a_malformed_redirect_header_leaks_no_server_text(
    processor, ipv4_message, location
):
    """`requests` parses `Location` even with `allow_redirects=False`: a malformed
    one raises a plain `ValueError` or `UnicodeError`, outside `RequestException`,
    whose text can carry what the server sent. Patching `HTTPAdapter.send` (not
    `Session.request`) keeps that code path."""
    processor.client = IPWhoClient(base_url="https://test.com", api_key="test-api-key")

    with patch(
        "requests.adapters.HTTPAdapter.send",
        side_effect=lambda request, **kwargs: redirect_reply(location, request),
    ):
        with pytest.raises(DataRetrievalError) as raised:
            processor.collect(ipv4_message)

    assert "CANARY" not in formatted_chain(raised.value)


def test_a_malformed_redirect_header_is_reported_by_type(processor, ipv4_message):
    processor.client = IPWhoClient(base_url="https://test.com", api_key="test-api-key")

    with patch(
        "requests.adapters.HTTPAdapter.send",
        side_effect=lambda request, **kwargs: redirect_reply(
            "https://[CANARY]/", request
        ),
    ):
        with pytest.raises(DataRetrievalError, match=r"request failed \(ValueError\)"):
            processor.collect(ipv4_message)


def test_an_unreadable_200_is_not_reported_as_an_http_failure(processor, ipv4_message):
    processor.client.get_ip.side_effect = ApiClientError(
        "Malformed JSON response body", status_code=200
    )

    with pytest.raises(DataRetrievalError, match="unreadable"):
        processor.collect(ipv4_message)


# TLP of the enrichment: the stricter of the setting and the TLP of the IP


def marking_level(marking: dict) -> str:
    """The TLP of a marking-definition: `TLP:GREEN`, `TLP:AMBER+STRICT`..."""
    if "x_opencti_definition" in marking:
        return marking["x_opencti_definition"]
    return f"TLP:{marking['definition']['tlp'].upper()}"


@pytest.mark.parametrize(
    "configured, source, expected",
    [
        ("clear", [], "clear"),
        ("clear", ["TLP:GREEN"], "green"),
        ("clear", ["TLP:CLEAR"], "clear"),
        ("clear", ["TLP:WHITE"], "clear"),
        ("amber", ["TLP:GREEN"], "amber"),
        ("green", ["TLP:AMBER+STRICT"], "amber+strict"),
        ("clear", ["TLP:GREEN", "TLP:AMBER"], "amber"),
        ("green", ["TLP:RED"], "red"),
        ("clear", ["PAP:AMBER", "TLP:NOT-A-LEVEL"], "clear"),
        # Read the way the SDK's TLP gate reads it (`TLPLevel`): any case, with or
        # without the prefix, surrounding white space ignored.
        ("clear", ["tlp:green"], "green"),
        ("clear", [" TLP:Green "], "green"),
        ("clear", ["Tlp:Amber+Strict"], "amber+strict"),
        ("clear", ["\tTLP:RED\n"], "red"),
        ("clear", ["green"], "green"),
        ("clear", ["tlp:white"], "clear"),
        ("amber", [" tlp:green "], "amber"),
        ("clear", ["tlp: green"], "clear"),
        ("amber", ["TLP:AMBER+STRICT"], "amber+strict"),
        ("amber+strict", ["TLP:AMBER"], "amber+strict"),
        ("green", ["TLP:AMBER"], "amber"),
        ("clear", ["TLP:EX:CHEMICAL"], "clear"),
    ],
)
def test_strictest_tlp(configured, source, expected):
    assert strictest_tlp(configured, source) == expected


@pytest.mark.parametrize("marking", ["tlp:green", " TLP:Green ", "TLP:green", "GREEN"])
def test_strictest_tlp_agrees_with_the_sdk_gate(marking):
    """A marking the SDK accepts under a max TLP of green is read as green here:
    the gate and the marking of the note cannot disagree."""
    assert InternalEnrichmentConnector.is_entity_tlp_allowed([marking], "green")
    assert not InternalEnrichmentConnector.is_entity_tlp_allowed([marking], "clear")
    assert strictest_tlp("clear", [marking]) == "green"


@pytest.mark.parametrize("marking", ["tlp:green", " TLP:Green "])
def test_a_green_ip_marked_in_another_case_gets_a_green_note(processor, marking):
    """Passes the green lookup gate, so the note that repeats the IP must be green."""
    message = build_message("8.8.8.8", tlp=marking)

    stix = transform(processor, FULL_RESPONSE, message)

    [tlp_marking] = by_type(stix, "marking-definition")
    assert marking_level(tlp_marking) == "TLP:GREEN"
    assert by_type(stix, "note")[0]["object_marking_refs"] == [tlp_marking["id"]]
    for rel in by_type(stix, "relationship"):
        assert rel["object_marking_refs"] == [tlp_marking["id"]]


def test_a_green_ip_gets_a_green_note_and_relationships_with_the_default_setting(
    processor,
):
    message = build_message("8.8.8.8", tlp="TLP:GREEN")

    stix = transform(processor, FULL_RESPONSE, message)

    [marking] = by_type(stix, "marking-definition")
    assert marking_level(marking) == "TLP:GREEN"
    assert by_type(stix, "note")[0]["object_marking_refs"] == [marking["id"]]
    assert by_type(stix, "relationship")
    for rel in by_type(stix, "relationship"):
        assert rel["object_marking_refs"] == [marking["id"]]


def test_a_stricter_setting_wins_over_the_tlp_of_the_ip(settings):
    processor = build_processor(settings, tlp_level="amber")

    stix = transform(processor, US_RESPONSE, build_message("8.8.8.8", tlp="TLP:GREEN"))

    [marking] = by_type(stix, "marking-definition")
    assert marking_level(marking) == "TLP:AMBER"


def test_an_ip_without_tlp_gets_the_configured_marking(processor):
    stix = transform(processor, US_RESPONSE, build_message("8.8.8.8"))

    [marking] = by_type(stix, "marking-definition")
    assert marking["x_opencti_definition"] == "TLP:CLEAR"


def test_shared_entities_stay_unmarked_for_a_green_ip(processor):
    stix = transform(
        processor, FULL_RESPONSE, build_message("8.8.8.8", tlp="TLP:GREEN")
    )

    for obj in stix:
        if obj["type"] in {"location", "autonomous-system", "identity"}:
            assert "object_marking_refs" not in obj


# An organization named like the author


def test_an_organization_named_like_the_author_is_not_added_a_second_time(
    processor, ipv4_message
):
    response = with_data(
        US_RESPONSE,
        connection={**US_RESPONSE["data"]["connection"], "org": "IPWho.org"},
    )

    stix = transform(processor, response, ipv4_message)

    [author] = by_type(stix, "identity")
    assert author["name"] == "IPWho.org"
    assert "created_by_ref" not in author
    related = [
        rel
        for rel in by_type(stix, "relationship")
        if rel["relationship_type"] == "related-to"
    ]
    assert [rel["target_ref"] for rel in related] == [author["id"]]


def test_an_isp_named_like_the_author_is_not_added_a_second_time(
    processor, ipv4_message
):
    connection = {**US_RESPONSE["data"]["connection"], "org": None, "isp": "IPWho.org"}
    response = with_data(US_RESPONSE, connection=connection)

    stix = transform(processor, response, ipv4_message)

    assert [o["name"] for o in by_type(stix, "identity")] == ["IPWho.org"]
