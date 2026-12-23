"""Tests of `IPProcessor`, with recorded API answers and a mock OpenCTI API."""

import json
from unittest.mock import patch

import pytest
from conftest import build_message, recorded, settings_with
from connector import IPProcessor
from connector.converter import build_author, without_stale_labels
from connector.enrichment_processors.ip_processor import (
    refusal_reason,
    ssl_verify_option,
)
from connectors_sdk import BaseEnrichmentProcessor
from connectors_sdk.connectors.internal_enrichment.exceptions import (
    UnsupportedEntityError,
)
from connectors_sdk.exceptions.error import DataRetrievalError
from pycti import Identity, Indicator

AUTHOR_ID = build_author().id


def stix(objects):
    """The objects as STIX dicts, as the connector sends them."""
    dicts = []
    for obj in objects:
        if hasattr(obj, "to_stix2_object"):
            obj = obj.to_stix2_object()
        dicts.append(json.loads(obj.serialize()))
    return dicts


def by_type(objects, stix_type):
    return [o for o in objects if o["type"] == stix_type]


def ext(obj):
    """The OpenCTI extension of an observable."""
    return next(iter(obj["extensions"].values()))


def observable(objects, ip):
    return next(o for o in objects if o.get("value") == ip)


def our_indicator(ip, revoked=False, author=AUTHOR_ID, stix_type="ipv4-addr"):
    return {
        "id": "indicator-internal-id",
        "standard_id": Indicator.generate_id(f"[{stix_type}:value = '{ip}']"),
        "revoked": revoked,
        "createdBy": {"standard_id": author},
    }


def enrich(processor, message):
    return stix(processor.process(message))


def test_processor_is_an_enrichment_processor():
    assert issubclass(IPProcessor, BaseEnrichmentProcessor)
    assert IPProcessor.handled_entity_types == {"IPv4-Addr", "IPv6-Addr"}


def test_author_keeps_the_id_earlier_versions_used():
    """Indicators written before stay recognised as the connector's own."""
    assert AUTHOR_ID == Identity.generate_id("whatoblock", "organization")


def test_verdict_labels_are_created_with_their_colors(make_processor, opencti_api):
    make_processor()
    created = {
        c.kwargs["value"]: c.kwargs["color"]
        for c in opencti_api.label.read_or_create_unchecked.call_args_list
    }
    assert created == {
        "whatoblock:malicious": "#d32f2f",
        "whatoblock:suspicious": "#f57c00",
        "whatoblock:known_service": "#4caf50",
    }


def test_malicious_creates_an_indicator_until_valid_until(make_processor, opencti_api):
    processor = make_processor("malicious-203.0.113.96.json")
    message = build_message("203.0.113.96")
    objects = enrich(processor, message)

    ip = observable(objects, "203.0.113.96")
    assert ip["id"] == message.stix_entity.id
    assert ip["x_opencti_score"] == 88
    assert sorted(ip["x_opencti_labels"]) == [
        "whatoblock:c2_server",
        "whatoblock:malicious",
        "whatoblock:malicious_behaviour",
        "whatoblock:scanning",
    ]
    [reference] = ext(ip)["external_references"]
    assert reference["source_name"] == "whatoblock"
    assert reference["url"].endswith("?q=203.0.113.96")
    assert "created_by_ref" not in ip
    assert "object_marking_refs" not in ip

    [indicator] = by_type(objects, "indicator")
    assert indicator["pattern"] == "[ipv4-addr:value = '203.0.113.96']"
    assert indicator["id"] == Indicator.generate_id(indicator["pattern"])
    assert indicator["valid_from"] == "2026-12-07T03:00:00Z"
    assert indicator["valid_until"] == "2027-01-05T02:00:00Z"
    assert indicator["indicator_types"] == ["malicious-activity"]
    assert indicator["confidence"] == 85
    assert indicator["x_opencti_score"] == 88
    assert indicator["x_opencti_detection"] is True
    assert indicator["created_by_ref"] == AUTHOR_ID
    assert (
        "Reasons: c2_server, malicious_behaviour, scanning." in indicator["description"]
    )
    assert "Seen from 2026-12-06T00:00:00Z to 2026-12-07T03:00:00Z" in (
        indicator["description"]
    )

    relationships = {
        r["relationship_type"]: r for r in by_type(objects, "relationship")
    }
    assert relationships["based-on"]["source_ref"] == indicator["id"]
    assert relationships["based-on"]["target_ref"] == ip["id"]
    assert relationships["belongs-to"]["source_ref"] == ip["id"]
    assert relationships["located-at"]["source_ref"] == ip["id"]
    assert relationships["related-to"]["source_ref"] == ip["id"]
    assert by_type(objects, "autonomous-system")[0]["number"] == 64496
    assert by_type(objects, "location")[0]["country"] == "CN"
    assert by_type(objects, "file")[0]["hashes"]["SHA-256"].startswith("01234567")
    assert by_type(objects, "identity")[0]["name"] == "whatoblock"
    opencti_api.stix_domain_object.update_field.assert_not_called()


def test_sample_served_by_two_c2s_becomes_one_file(make_processor):
    processor = make_processor("suspicious-198.51.100.165.json")
    objects = enrich(processor, build_message("198.51.100.165"))
    assert len(by_type(objects, "file")) == 1


def test_markings_of_the_observable_go_on_what_the_connector_links(make_processor):
    processor = make_processor("malicious-203.0.113.96.json")
    message = build_message("203.0.113.96", markings=("TLP:GREEN",))
    objects = enrich(processor, message)
    marking = message.enrichment_entity.objectMarking[0]["standard_id"]
    for obj in by_type(objects, "relationship") + by_type(objects, "indicator"):
        assert obj["object_marking_refs"] == [marking]
    assert "object_marking_refs" not in observable(objects, "203.0.113.96")


def test_verdict_drop_removes_old_labels_and_revokes_our_indicator(
    make_processor, opencti_api
):
    opencti_api.indicator.read.return_value = our_indicator("198.51.100.165")
    processor = make_processor("suspicious-198.51.100.165.json")
    message = build_message(
        "198.51.100.165",
        labels=(
            "whatoblock:malicious",
            "whatoblock:c2_download",
            "whatoblock:scanning",
            "apt-x",
        ),
    )
    objects = enrich(processor, message)

    removed = {
        c.kwargs["label_id"]
        for c in opencti_api.stix_cyber_observable.remove_label.call_args_list
    }
    assert removed == {"label-whatoblock:malicious", "label-whatoblock:c2_download"}
    update = opencti_api.stix_domain_object.update_field.call_args.kwargs
    assert update["id"] == "indicator-internal-id"
    assert {"key": "revoked", "value": [True]} in update["input"]
    assert {"key": "valid_until", "value": ["2026-12-17T10:30:00Z"]} in update["input"]
    assert {"key": "x_opencti_detection", "value": [False]} in update["input"]

    assert by_type(objects, "indicator") == []
    assert sorted(observable(objects, "198.51.100.165")["x_opencti_labels"]) == [
        "whatoblock:malicious_earlier",
        "whatoblock:scanning",
        "whatoblock:suspicious",
    ]


def test_malicious_again_reactivates_and_moves_our_revoked_indicator(
    make_processor, opencti_api
):
    opencti_api.indicator.read.return_value = our_indicator(
        "203.0.113.96", revoked=True
    )
    processor = make_processor("malicious-203.0.113.96.json")
    enrich(processor, build_message("203.0.113.96"))

    update = opencti_api.stix_domain_object.update_field.call_args.kwargs
    assert {"key": "revoked", "value": [False]} in update["input"]
    assert {"key": "valid_until", "value": ["2027-01-05T02:00:00Z"]} in update["input"]
    assert {"key": "x_opencti_score", "value": [88]} in update["input"]
    assert {"key": "x_opencti_detection", "value": [True]} in update["input"]


def test_verdict_change_moves_the_label_of_our_indicator(make_processor, opencti_api):
    indicator = our_indicator("198.51.100.64")
    indicator["objectLabel"] = [
        {"id": "label-whatoblock:malicious", "value": "whatoblock:malicious"},
        {"id": "label-apt-x", "value": "apt-x"},
    ]
    opencti_api.indicator.read.return_value = indicator
    processor = make_processor(
        "suspicious-198.51.100.64.json", suspicious_indicators=True
    )
    objects = enrich(processor, build_message("198.51.100.64"))

    opencti_api.stix_domain_object.remove_label.assert_called_once_with(
        id="indicator-internal-id", label_id="label-whatoblock:malicious"
    )
    [sent] = by_type(objects, "indicator")
    assert sent["labels"] == ["whatoblock:suspicious"]


OTHER_AUTHOR = "identity--00000000-0000-4000-8000-000000000000"


def test_indicator_of_another_author_is_left_alone(make_processor, opencti_api):
    opencti_api.indicator.read.return_value = our_indicator(
        "198.51.100.165", author=OTHER_AUTHOR
    )
    processor = make_processor("suspicious-198.51.100.165.json")
    enrich(processor, build_message("198.51.100.165"))
    opencti_api.stix_domain_object.update_field.assert_not_called()


@pytest.mark.parametrize("update_earlier_results", [True, False])
@pytest.mark.parametrize("author", [OTHER_AUTHOR, None])
def test_malicious_leaves_out_an_indicator_of_another_author(
    make_processor, opencti_api, update_earlier_results, author
):
    indicator = our_indicator("203.0.113.96", author=author)
    if author is None:
        indicator["createdBy"] = None
    opencti_api.indicator.read.return_value = indicator
    processor = make_processor(
        "malicious-203.0.113.96.json",
        update_earlier_results=update_earlier_results,
    )
    objects = enrich(processor, build_message("203.0.113.96"))

    assert by_type(objects, "indicator") == []
    assert "based-on" not in {
        r["relationship_type"] for r in by_type(objects, "relationship")
    }
    assert observable(objects, "203.0.113.96")["x_opencti_score"] == 88
    assert by_type(objects, "autonomous-system")
    opencti_api.stix_domain_object.update_field.assert_not_called()
    opencti_api.stix_domain_object.remove_label.assert_not_called()


def test_suspicious_indicator_leaves_out_an_indicator_of_another_author(
    make_processor, opencti_api
):
    opencti_api.indicator.read.return_value = our_indicator(
        "198.51.100.64", author=OTHER_AUTHOR
    )
    processor = make_processor(
        "suspicious-198.51.100.64.json", suspicious_indicators=True
    )
    objects = enrich(processor, build_message("198.51.100.64"))
    assert by_type(objects, "indicator") == []
    opencti_api.stix_domain_object.update_field.assert_not_called()


def test_earlier_results_off_only_reads_the_indicator(make_processor, opencti_api):
    processor = make_processor(
        "malicious-203.0.113.96.json", update_earlier_results=False
    )
    message = build_message("203.0.113.96", labels=("whatoblock:suspicious",))
    objects = enrich(processor, message)
    assert by_type(objects, "indicator")
    opencti_api.indicator.read.assert_called_once()
    opencti_api.label.read_or_create_unchecked.assert_not_called()
    opencti_api.stix_cyber_observable.remove_label.assert_not_called()
    opencti_api.stix_domain_object.update_field.assert_not_called()


def test_earlier_results_off_without_indicator_uses_no_opencti_api(
    make_processor, opencti_api
):
    processor = make_processor(
        "suspicious-198.51.100.165.json", update_earlier_results=False
    )
    message = build_message("198.51.100.165", labels=("whatoblock:malicious",))
    objects = enrich(processor, message)
    assert by_type(objects, "ipv4-addr")
    opencti_api.label.read_or_create_unchecked.assert_not_called()
    opencti_api.indicator.read.assert_not_called()
    opencti_api.stix_cyber_observable.remove_label.assert_not_called()


def test_set_draft_id_goes_to_the_opencti_api_client(make_processor, opencti_api):
    processor = make_processor()
    processor.set_draft_id("draft-1")
    processor.set_draft_id("")
    assert [c.args for c in opencti_api.set_draft_id.call_args_list] == [
        ("draft-1",),
        ("",),
    ]


def test_without_stale_labels_filters_every_label_location():
    received = {
        "id": "ipv4-addr--x",
        "labels": ["whatoblock:malicious", "apt-x"],
        "x_opencti_labels": ["whatoblock:scanning", "whatoblock:suspicious"],
        "x_opencti_tags": [{"value": "whatoblock:malicious"}, {"value": "apt-x"}],
        "extensions": {
            "ext": {"labels": ["whatoblock:malicious", "apt-y"], "score": 70}
        },
    }
    kept = without_stale_labels(received, keep={"whatoblock:suspicious"})
    assert kept == {
        "id": "ipv4-addr--x",
        "labels": ["apt-x"],
        "x_opencti_labels": ["whatoblock:suspicious"],
        "x_opencti_tags": [{"value": "apt-x"}],
        "extensions": {"ext": {"labels": ["apt-y"], "score": 70}},
    }
    assert received["labels"] == ["whatoblock:malicious", "apt-x"]
    assert received["extensions"]["ext"]["labels"] == ["whatoblock:malicious", "apt-y"]


def test_suspicious_gets_no_indicator_by_default(make_processor):
    processor = make_processor("suspicious-198.51.100.64.json")
    assert by_type(enrich(processor, build_message("198.51.100.64")), "indicator") == []


def test_suspicious_indicator_when_enabled_and_valid_until_ahead(make_processor):
    processor = make_processor(
        "suspicious-198.51.100.64.json", suspicious_indicators=True
    )
    [indicator] = by_type(
        enrich(processor, build_message("198.51.100.64")), "indicator"
    )
    assert indicator["indicator_types"] == ["anomalous-activity"]
    assert indicator["confidence"] == 45
    assert indicator["valid_until"] == "2026-12-24T04:00:00Z"
    assert indicator["x_opencti_detection"] is False


def test_suspicious_with_past_valid_until_is_context_only(make_processor):
    processor = make_processor(
        "suspicious-198.51.100.165.json", suspicious_indicators=True
    )
    objects = enrich(processor, build_message("198.51.100.165"))
    assert by_type(objects, "indicator") == []


def test_known_service_scores_zero_without_indicator(make_processor):
    processor = make_processor("known_service-192.0.2.53.json")
    objects = enrich(processor, build_message("192.0.2.53"))
    ip = observable(objects, "192.0.2.53")
    assert ip["x_opencti_score"] == 0
    assert sorted(ip["x_opencti_labels"]) == [
        "whatoblock:allowlisted",
        "whatoblock:known_service",
    ]
    assert by_type(objects, "indicator") == []


def test_not_seen_writes_nothing_but_takes_our_verdict_off(make_processor, opencti_api):
    opencti_api.indicator.read.return_value = our_indicator("192.0.2.129")
    processor = make_processor("not_seen-192.0.2.129.json")
    message = build_message(
        "192.0.2.129", labels=("whatoblock:suspicious", "whatoblock:scanning")
    )
    # Outside playbooks nothing is sent for not_seen
    assert processor.process(message) == []
    assert opencti_api.stix_cyber_observable.remove_label.call_count == 2
    update = opencti_api.stix_domain_object.update_field.call_args.kwargs
    assert {"key": "revoked", "value": [True]} in update["input"]


def test_ipv6_without_evidence_url(make_processor, opencti_api):
    processor = make_processor("suspicious-2001-db8-2087-4287--1.json")
    message = build_message("2001:db8:2087:4287::1", entity_type="IPv6-Addr")
    ip = observable(enrich(processor, message), "2001:db8:2087:4287::1")
    assert ip["type"] == "ipv6-addr"
    assert ip["id"] == message.stix_entity.id
    assert not ext(ip).get("external_references")
    opencti_api.indicator.read.assert_called_once_with(
        id=Indicator.generate_id("[ipv6-addr:value = '2001:db8:2087:4287::1']")
    )


@pytest.mark.parametrize(
    "answer",
    ["error-401.json", "error-429-quota_exhausted.json", "error-503-unavailable.json"],
)
def test_failed_lookup_fails_and_changes_nothing(make_processor, opencti_api, answer):
    processor = make_processor(answer, answer)
    message = build_message("203.0.113.96", labels=("whatoblock:malicious",))
    with pytest.raises(DataRetrievalError, match="whatoblock API answered"):
        processor.process(message)
    opencti_api.stix_cyber_observable.remove_label.assert_not_called()
    opencti_api.stix_domain_object.update_field.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        lambda body: body["c2"]["samples"][0].update(sha256=["x"]),
        lambda body: body["c2"]["samples"][0].update(sha256="not-a-hash"),
        lambda body: body.update(
            last_seen="2099-01-01T00:00:00Z", valid_until="2098-01-01T00:00:00Z"
        ),
    ],
    ids=["sha256 a list", "sha256 not hex", "last_seen after valid_until"],
)
@pytest.mark.parametrize(
    "fixture", ["malicious-203.0.113.96.json", "suspicious-198.51.100.165.json"]
)
def test_answer_the_bundle_cannot_be_built_from_changes_nothing(
    make_processor, opencti_api, change, fixture
):
    answer = recorded(fixture)
    change(answer["body"])
    ip = answer["body"]["ip"]
    opencti_api.indicator.read.return_value = our_indicator(ip)
    processor = make_processor(answer)
    message = build_message(
        ip, labels=("whatoblock:suspicious", "whatoblock:malicious")
    )
    with pytest.raises(DataRetrievalError, match="unexpected values in"):
        processor.process(message)
    opencti_api.stix_cyber_observable.remove_label.assert_not_called()
    opencti_api.stix_domain_object.update_field.assert_not_called()
    opencti_api.stix_domain_object.remove_label.assert_not_called()


@pytest.mark.parametrize(
    "step", ["build_observable", "context_objects", "indicator_objects"]
)
@pytest.mark.parametrize("revoked", [True, False])
def test_conversion_failure_changes_nothing_in_opencti(
    make_processor, opencti_api, step, revoked
):
    def refuse(*args, **kwargs):
        raise ValueError("cannot convert")

    indicator = our_indicator("203.0.113.96", revoked=revoked)
    indicator["objectLabel"] = [
        {"id": "label-whatoblock:suspicious", "value": "whatoblock:suspicious"}
    ]
    opencti_api.indicator.read.return_value = indicator
    processor = make_processor("malicious-203.0.113.96.json")
    message = build_message("203.0.113.96", labels=("whatoblock:suspicious",))
    with patch(f"connector.enrichment_processors.ip_processor.{step}", refuse):
        with pytest.raises(ValueError, match="cannot convert"):
            processor.process(message)
    opencti_api.stix_cyber_observable.remove_label.assert_not_called()
    opencti_api.stix_domain_object.update_field.assert_not_called()
    opencti_api.stix_domain_object.remove_label.assert_not_called()


def test_conversion_failure_on_a_lower_verdict_keeps_our_indicator(
    make_processor, opencti_api
):
    def refuse(*args, **kwargs):
        raise ValueError("cannot convert")

    opencti_api.indicator.read.return_value = our_indicator("198.51.100.165")
    processor = make_processor("suspicious-198.51.100.165.json")
    message = build_message("198.51.100.165", labels=("whatoblock:malicious",))
    with patch("connector.enrichment_processors.ip_processor.context_objects", refuse):
        with pytest.raises(ValueError):
            processor.process(message)
    opencti_api.stix_cyber_observable.remove_label.assert_not_called()
    opencti_api.stix_domain_object.update_field.assert_not_called()


def test_network_value_is_not_looked_up(make_processor):
    processor = make_processor()
    with pytest.raises(UnsupportedEntityError, match="not a single IP address"):
        processor.process(build_message("198.51.100.0/24"))


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (None, None),
        ("false", False),
        ("True", True),
        ("/etc/ssl/ca.pem", "/etc/ssl/ca.pem"),
        (True, True),
    ],
)
def test_ssl_verify_option_reads_like_pycti(value, expected):
    assert ssl_verify_option(value) == expected


def test_opencti_api_client_gets_the_helper_connection_options(opencti_api):
    processor = IPProcessor()
    processor.inject_dependencies(settings=settings_with({}))
    with patch(
        "connector.enrichment_processors.ip_processor.OpenCTIApiClient",
        return_value=opencti_api,
    ) as api_client:
        processor.post_init()
    kwargs = api_client.call_args.kwargs
    assert kwargs["url"] == "http://localhost:8080/"
    assert kwargs["token"] == "test-token"
    assert kwargs["perform_health_check"] is False


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        ("fe80::1%eth0", "has an IPv6 zone id, which the API does not accept"),
        ("2001:db8::1%1", "has an IPv6 zone id, which the API does not accept"),
        (" 192.0.2.1", "is not a single IP address"),
        ("192.0.2.1 ", "is not a single IP address"),
        ("192.0.2.0/24", "is not a single IP address"),
        ("192.0.2.01", "is not a single IP address"),
        ("0000:0000:0000:0000:0000:ffff:192.000.002.001", "is not a single IP address"),
        ("example.org", "is not a single IP address"),
        ("192.0.2.1", None),
        ("2001:db8::1", None),
        ("::ffff:192.0.2.1", None),
    ],
)
def test_refusal_reason_matches_what_the_api_refuses(value, reason):
    assert refusal_reason(value) == reason


def test_ipv6_zone_id_is_refused_without_a_lookup(make_processor):
    processor = make_processor()
    with pytest.raises(
        UnsupportedEntityError,
        match="'fe80::1%eth0' has an IPv6 zone id, which the API does not accept, "
        "nothing sent",
    ):
        processor.process(build_message("fe80::1%eth0", entity_type="IPv6-Addr"))


def test_refused_key_fails_the_next_message_without_a_request(make_processor):
    processor = make_processor("error-401.json")
    with pytest.raises(DataRetrievalError, match="401 unauthorized"):
        processor.process(build_message("192.0.2.1"))
    # No answer left: a request would fail the test with IndexError
    with pytest.raises(DataRetrievalError, match="no request sent"):
        processor.process(build_message("192.0.2.2"))


@pytest.mark.parametrize(
    ("answer", "ip", "logged"),
    [
        (
            "not_seen-192.0.2.129.json",
            "192.0.2.129",
            "Earlier results left as they are: no update through the API while "
            "validation is on",
        ),
        (
            "suspicious-198.51.100.165.json",
            "198.51.100.165",
            "Earlier results not updated: the bundle goes to validation",
        ),
    ],
)
def test_validation_is_logged_by_what_happens(make_processor, answer, ip, logged):
    processor = make_processor(answer)
    processor.allow_direct_updates(False)
    with patch.object(processor.earlier_results, "logger") as logger:
        processor.process(build_message(ip))
    assert logged in [c.args[0] for c in logger.info.call_args_list]
