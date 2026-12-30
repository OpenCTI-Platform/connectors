import json
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

IPV4_ID = "ipv4-addr--11111111-1111-4111-8111-111111111111"
IPV6_ID = "ipv6-addr--22222222-2222-4222-8222-222222222222"


def make_message(ip_type: str = "ipv4-addr", value: str = "1.2.3.4") -> dict:
    ip_id = IPV4_ID if ip_type == "ipv4-addr" else IPV6_ID
    entity = {"type": ip_type, "id": ip_id, "value": value}
    return {
        "enrichment_entity": {
            "observable_value": value,
            "objectMarking": [{"definition_type": "TLP", "definition": "TLP:CLEAR"}],
        },
        "stix_entity": dict(entity),
        "stix_objects": [dict(entity)],
        "event_type": "create",
    }


def report(country, reported_at, categories=(18,)):
    item = {"reportedAt": reported_at, "categories": list(categories)}
    if country is not None:
        item["reporterCountryCode"] = country
    return item


def api_data(reports=(), whitelisted=False, **extra):
    data = {
        "isWhitelisted": whitelisted,
        "abuseConfidenceScore": 80,
        "reports": list(reports),
    }
    data.update(extra)
    return data


def enrich(connector, helper, data, message=None):
    response = MagicMock()
    response.json.return_value = {"data": data}
    with patch(
        "src.connector.abuseipdb.requests.get", return_value=response
    ) as mock_get:
        connector._process_message(message or make_message())
    mock_get.assert_called_once()
    helper.send_stix2_bundle.assert_called_once()
    return list(helper.stix2_create_bundle.call_args[0][0])


def of_type(bundle, stix_type):
    return [obj for obj in bundle if obj["type"] == stix_type]


REPORTS = [
    report("FR", "2024-01-03T10:00:00+00:00"),
    report("FR", "2024-01-01T08:00:00+00:00"),
    report("FR", "2024-01-02T09:00:00+00:00"),
]


def test_sighting_dates_do_not_depend_on_report_order(connector, helper):
    results = []
    for reports in (
        REPORTS,
        list(reversed(REPORTS)),
        [REPORTS[1], REPORTS[0], REPORTS[2]],
    ):
        helper.reset_mock()
        bundle = enrich(connector, helper, api_data(reports))
        (sighting,) = of_type(bundle, "sighting")
        results.append(
            (
                sighting["first_seen"],
                sighting["last_seen"],
                sighting["count"],
                sighting["id"],
            )
        )

    assert len(set(results)) == 1
    first, last, count, _ = results[0]
    assert first == datetime(2024, 1, 1, 8, tzinfo=timezone.utc)
    assert last == datetime(2024, 1, 3, 10, tzinfo=timezone.utc)
    assert count == 3


def test_naive_dates_are_treated_as_utc(connector, helper):
    bundle = enrich(
        connector,
        helper,
        api_data(
            [report("FR", "2024-01-02T00:00:00"), report("FR", "2024-01-01T00:00:00")]
        ),
    )
    (sighting,) = of_type(bundle, "sighting")
    assert sighting["first_seen"] == datetime(2024, 1, 1, tzinfo=timezone.utc)
    assert sighting["last_seen"] == datetime(2024, 1, 2, tzinfo=timezone.utc)


def sighting_of(connector, helper, reports):
    helper.reset_mock()
    bundle = enrich(connector, helper, api_data(reports))
    (sighting,) = of_type(bundle, "sighting")
    return sighting


def test_dates_with_mixed_utc_offsets_are_compared_as_datetimes(connector, helper):
    reports = [
        report("FR", "2024-01-01T23:00:00-05:00"),
        report("FR", "2024-01-02T01:00:00+00:00"),
    ]
    results = []
    for ordered in (reports, list(reversed(reports))):
        sighting = sighting_of(connector, helper, ordered)
        assert sighting["first_seen"] == datetime(2024, 1, 2, 1, tzinfo=timezone.utc)
        assert sighting["last_seen"] == datetime(2024, 1, 2, 4, tzinfo=timezone.utc)
        results.append(sighting["id"])
    assert results[0] == results[1]


def test_same_instant_with_different_offsets_gives_same_sighting_id(connector, helper):
    reports = [
        report("FR", "2024-01-02T04:00:00+00:00"),
        report("FR", "2024-01-01T23:00:00-05:00"),
    ]
    ids = {
        sighting_of(connector, helper, ordered)["id"]
        for ordered in (reports, list(reversed(reports)))
    }
    reference = sighting_of(
        connector, helper, [report("FR", "2024-01-02T04:00:00+00:00")] * 2
    )["id"]
    assert ids == {reference}


def test_several_countries_get_one_sighting_each(connector, helper):
    reports = [
        report("FR", "2024-01-03T10:00:00+00:00"),
        report("US", "2024-02-01T10:00:00+00:00"),
        report("FR", "2024-01-01T10:00:00+00:00"),
        report("DE", "2024-03-01T10:00:00+00:00"),
        report("US", "2024-02-05T10:00:00+00:00"),
        report("US", "2024-02-03T10:00:00+00:00"),
    ]
    bundle = enrich(connector, helper, api_data(reports))

    sightings = of_type(bundle, "sighting")
    locations = {loc["country"]: loc["id"] for loc in of_type(bundle, "location")}
    assert sorted(locations) == ["DE", "FR", "US"]
    counts = {s["where_sighted_refs"][0]: s["count"] for s in sightings}
    assert len(sightings) == 3
    assert counts == {locations["FR"]: 2, locations["US"]: 3, locations["DE"]: 1}
    us = next(s for s in sightings if s["where_sighted_refs"] == [locations["US"]])
    assert us["first_seen"] == datetime(2024, 2, 1, 10, tzinfo=timezone.utc)
    assert us["last_seen"] == datetime(2024, 2, 5, 10, tzinfo=timezone.utc)


def test_report_without_country_is_skipped(connector, helper):
    reports = [
        report(None, "2024-01-01T10:00:00+00:00"),
        report("", "2024-01-02T10:00:00+00:00"),
        report("FR", "2024-01-03T10:00:00+00:00"),
    ]
    bundle = enrich(connector, helper, api_data(reports))

    (sighting,) = of_type(bundle, "sighting")
    assert sighting["count"] == 1
    assert len(of_type(bundle, "location")) == 1


def test_report_without_country_still_contributes_labels(connector, helper):
    reports = [report(None, "2024-01-01T10:00:00+00:00", categories=(14,))]
    message = make_message()
    bundle = enrich(connector, helper, api_data(reports), message)

    assert of_type(bundle, "sighting") == []
    labels = message["stix_entity"]["extensions"]
    assert "Port Scan" in str(labels)


def test_country_code_creates_located_at(connector, helper):
    bundle = enrich(connector, helper, api_data(countryCode="FR"))

    (location,) = of_type(bundle, "location")
    (relationship,) = of_type(bundle, "relationship")
    (author,) = of_type(bundle, "identity")
    assert location["country"] == "FR"
    assert relationship["relationship_type"] == "located-at"
    assert relationship["source_ref"] == IPV4_ID
    assert relationship["target_ref"] == location["id"]
    assert relationship["created_by_ref"] == author["id"]
    assert "confidence" not in relationship
    assert author["name"] == "AbuseIPDB"
    assert author["identity_class"] == "organization"


@pytest.mark.parametrize("extra", [{}, {"countryCode": None}, {"countryCode": ""}])
def test_missing_country_code_adds_no_located_at(connector, helper, extra):
    reports = [report("FR", "2024-01-03T10:00:00+00:00")]
    bundle = enrich(connector, helper, api_data(reports, **extra))

    assert of_type(bundle, "relationship") == []
    assert of_type(bundle, "identity") == []
    assert len(of_type(bundle, "sighting")) == 1


def test_country_code_equal_to_sighting_country_has_one_location(connector, helper):
    reports = [report("FR", "2024-01-03T10:00:00+00:00")]
    bundle = enrich(connector, helper, api_data(reports, countryCode="FR"))

    (location,) = of_type(bundle, "location")
    (sighting,) = of_type(bundle, "sighting")
    (relationship,) = of_type(bundle, "relationship")
    assert sighting["where_sighted_refs"] == [location["id"]]
    assert relationship["target_ref"] == location["id"]


def test_country_code_differs_from_sighting_country(connector, helper):
    reports = [report("US", "2024-01-03T10:00:00+00:00")]
    bundle = enrich(connector, helper, api_data(reports, countryCode="FR"))

    assert sorted(loc["country"] for loc in of_type(bundle, "location")) == ["FR", "US"]
    assert len(of_type(bundle, "relationship")) == 1


def test_whitelisted_ip_gets_located_at_and_keeps_whitelist_behaviour(
    connector, helper
):
    message = make_message()
    bundle = enrich(
        connector,
        helper,
        api_data(whitelisted=True, countryCode="FR"),
        message,
    )

    assert of_type(bundle, "sighting") == []
    assert len(of_type(bundle, "relationship")) == 1
    extension = message["stix_entity"]["extensions"]
    assert "whitelist" in str(extension)
    assert "AbuseIPDB (whitelist)" in str(extension)


def test_no_reports_with_country_code(connector, helper):
    bundle = enrich(connector, helper, api_data(countryCode="DE"))

    assert of_type(bundle, "sighting") == []
    (relationship,) = of_type(bundle, "relationship")
    (location,) = of_type(bundle, "location")
    assert relationship["target_ref"] == location["id"]


def test_ipv6_with_country_code(connector, helper):
    message = make_message("ipv6-addr", "2001:db8::1")
    reports = [report("FR", "2024-01-03T10:00:00+00:00")]
    bundle = enrich(connector, helper, api_data(reports, countryCode="FR"), message)

    (relationship,) = of_type(bundle, "relationship")
    assert relationship["source_ref"] == IPV6_ID
    assert len(of_type(bundle, "location")) == 1


def test_same_input_twice_gives_identical_ids(connector, helper):
    reports = [
        report("FR", "2024-01-03T10:00:00+00:00"),
        report("US", "2024-01-01T10:00:00+00:00"),
    ]
    first = enrich(connector, helper, api_data(reports, countryCode="DE"))
    helper.reset_mock()
    second = enrich(connector, helper, api_data(reports, countryCode="DE"))

    assert sorted(obj["id"] for obj in first) == sorted(obj["id"] for obj in second)


def test_objects_already_in_playbook_bundle_are_not_duplicated(connector, helper):
    reports = [report("US", "2024-01-03T10:00:00+00:00")]
    data = api_data(reports, countryCode="FR")
    first = enrich(connector, helper, data)
    produced = [obj for obj in first if obj["id"] != IPV4_ID]
    assert {obj["type"] for obj in produced} == {
        "location",
        "identity",
        "relationship",
        "sighting",
    }

    helper.reset_mock()
    message = make_message()
    message["event_type"] = None
    message["stix_objects"].extend(json.loads(obj.serialize()) for obj in produced)
    bundle = enrich(connector, helper, data, message)

    ids = [obj["id"] for obj in bundle]
    assert len(ids) == len(set(ids))
    assert {obj["id"] for obj in produced} <= set(ids)
    assert sorted(ids) == sorted(obj["id"] for obj in first)


def test_all_references_resolve(connector, helper):
    reports = [
        report("FR", "2024-01-03T10:00:00+00:00"),
        report("US", "2024-01-01T10:00:00+00:00"),
    ]
    bundle = enrich(connector, helper, api_data(reports, countryCode="DE"))

    ids = {obj["id"] for obj in bundle}
    assert IPV4_ID in ids
    for obj in bundle:
        refs = []
        for key in ("created_by_ref", "source_ref", "target_ref"):
            if key in obj:
                refs.append(obj[key])
        refs.extend(obj.get("where_sighted_refs", []))
        if obj["type"] == "sighting":
            refs.append(obj["x_opencti_sighting_of_ref"])
        for ref in refs:
            assert ref in ids, f"{obj['id']} has dangling reference {ref}"
