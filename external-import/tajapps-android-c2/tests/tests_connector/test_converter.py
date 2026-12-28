"""Tests of the conversion to STIX."""

from datetime import datetime, timezone
from typing import Any

import pytest
from conftest import APK, OTHER_APK, free_row, real_time_row
from connector.converter import StixConverter, compute_score, stix_pattern
from connector.countries import country_name
from connectors_sdk.models import (
    Country,
    DomainName,
    File,
    Indicator,
    IPV4Address,
    Malware,
    Relationship,
)
from tajapps_client import FeedIndicator


def convert(indicator: FeedIndicator, **options: Any) -> list[Any]:
    return StixConverter(**options).convert(indicator)


def only(objects: list[Any], kind: type) -> Any:
    (found,) = [o for o in objects if isinstance(o, kind)]
    return found


def links(objects: list[Any]) -> set[tuple[str, str, str]]:
    names = {
        o.id: getattr(o, "name", None) or getattr(o, "value", None) or "apk"
        for o in objects
    }
    return {
        (names[o.source.id], o.type.value, names[o.target.id])
        for o in objects
        if isinstance(o, Relationship)
    }


def test_live_c2_server():
    objects = convert(FeedIndicator.from_free_feed(free_row()))

    indicator = only(objects, Indicator)
    assert indicator.pattern == "[domain-name:value = 'c2.example.com']"
    assert indicator.score == 95
    assert indicator.valid_until is None
    assert indicator.platforms == ["android"]
    assert indicator.kill_chain_phases[0].phase_name == "command-and-control"
    assert indicator.markings[0].level == "clear"
    assert "GhostBat RAT" in indicator.description
    assert only(objects, Malware).is_family
    assert only(objects, Country).name == "India"
    assert links(objects) == {
        ("c2.example.com", "based-on", "c2.example.com"),
        ("c2.example.com", "indicates", "GhostBat RAT"),
        ("GhostBat RAT", "targets", "India"),
        ("apk", "related-to", "c2.example.com"),
    }


def test_delivery_site_is_linked_to_the_apks_it_delivers():
    row = free_row(**{"class": "delivery", "delivers": [APK, OTHER_APK]})
    objects = convert(FeedIndicator.from_free_feed(row))

    assert only(objects, Indicator).labels == ["malware-delivery"]
    site = only(objects, DomainName)
    delivered = {
        o.target.id
        for o in objects
        if isinstance(o, Relationship)
        and o.source.id == site.id
        and o.type.value == "related-to"
    }
    assert delivered == {o.id for o in objects if isinstance(o, File)}
    assert len(delivered) == 2


def test_apk():
    row = free_row(APK, type="sha256", **{"class": "payload"})
    objects = convert(FeedIndicator.from_free_feed(row))

    assert only(objects, Indicator).pattern == f"[file:hashes.'SHA-256' = '{APK}']"
    assert only(objects, Indicator).kill_chain_phases is None
    assert only(objects, File).hashes["SHA-256"] == APK


def test_a_dead_server_is_expired_and_scores_low():
    row = free_row(status="historical")
    indicator = only(convert(FeedIndicator.from_free_feed(row)), Indicator)

    assert indicator.valid_until == datetime(2026, 12, 5, 10, tzinfo=timezone.utc)
    assert indicator.score == 27
    assert "not for blocking" in indicator.description


def test_an_expired_indicator_always_ends_after_it_starts():
    row = free_row(status="historical", last_seen="2026-12-01T10:00:00Z")
    indicator = only(convert(FeedIndicator.from_free_feed(row)), Indicator)

    assert indicator.valid_from < indicator.valid_until < datetime.now(timezone.utc)


def test_every_step_of_a_revival_has_its_own_score():
    live, dead = (
        [
            compute_score(FeedIndicator.from_free_feed(row))
            for row in (free_row(status=status, revivals=n) for n in range(6))
        ]
        for status in ("live", "historical")
    )

    assert len(set(live + dead)) == 12
    assert min(live) > max(dead)


def test_a_feed_without_the_number_of_revivals_still_works():
    row = free_row(revived=True)

    assert FeedIndicator.from_free_feed(row).revivals == 1
    assert (
        "active again"
        in only(convert(FeedIndicator.from_free_feed(row)), Indicator).description
    )


@pytest.mark.parametrize(
    "indicator",
    [
        FeedIndicator.from_free_feed_withdrawal(
            {
                "value": "c2.example.com",
                "type": "domain",
                "class": "c2",
                "withdrawn_at": "2026-12-20T10:00:00Z",
            }
        ),
        FeedIndicator.from_real_time(real_time_row(revoked=True, state="revoked")),
    ],
)
def test_a_withdrawn_indicator_is_expired_with_a_score_of_zero(indicator):
    objects = convert(indicator)

    stix_indicator = only(objects, Indicator)
    assert stix_indicator.valid_until < datetime.now(timezone.utc)
    assert stix_indicator.valid_from < stix_indicator.valid_until
    assert stix_indicator.score == 0
    assert stix_indicator.indicator_types == ["unknown"]
    assert only(objects, DomainName).score == 0
    assert not [o for o in objects if isinstance(o, Malware)]


def test_real_time_indicator():
    row = real_time_row(
        "192.0.2.7:4444",
        value_type="ipv4_port",
        links=[
            {"kind": "communicates-with", "indicator_class": "payload", "value": APK},
            {"kind": "sister-of", "indicator_class": "delivery", "value": "s.example"},
        ],
    )
    objects = convert(FeedIndicator.from_real_time(row))

    indicator = only(objects, Indicator)
    assert indicator.markings[0].level == "amber"
    assert indicator.valid_until.year == 2099
    assert only(objects, IPV4Address).value == "192.0.2.7"
    assert len([o for o in objects if isinstance(o, File)]) == 1


def test_free_and_real_time_give_the_same_objects():
    """Adding an API key updates the objects of the free feed, without duplicates."""
    free = convert(FeedIndicator.from_free_feed(free_row()))
    paid = convert(FeedIndicator.from_real_time(real_time_row()))

    assert [o.id for o in free] == [o.id for o in paid]


def test_without_observables():
    objects = convert(
        FeedIndicator.from_free_feed(free_row()), create_observables=False
    )

    assert {type(o) for o in objects} == {Indicator, Malware, Country, Relationship}


def test_unknown_family_or_country_is_left_out():
    row = free_row(family="Unknown", countries=["IN"])
    assert not [
        o
        for o in convert(FeedIndicator.from_free_feed(row))
        if isinstance(o, (Malware, Country))
    ]

    row = free_row(countries=["ZZ"])
    assert not [
        o for o in convert(FeedIndicator.from_free_feed(row)) if isinstance(o, Country)
    ]


@pytest.mark.parametrize(
    ("code", "name"),
    [("IN", "India"), ("TR", "Turkey"), ("TW", "Taiwan"), ("ZZ", None)],
)
def test_country_names_are_those_of_opencti(code, name):
    assert country_name(code) == name


def test_a_country_already_in_the_platform_is_not_changed():
    country = only(convert(FeedIndicator.from_free_feed(free_row())), Country)

    assert country.author is None and country.aliases is None


def test_every_object_has_an_author_and_a_marking_and_can_be_serialized():
    converter = StixConverter()
    common = {o.id for o in converter.common_objects}
    for stix_object in converter.convert(FeedIndicator.from_free_feed(free_row())):
        if isinstance(stix_object, Country):
            continue
        assert stix_object.author.id in common
        assert {marking.id for marking in stix_object.markings} <= common
        assert stix_object.to_stix2_object().serialize()


@pytest.mark.parametrize(
    ("value_type", "value", "expected"),
    [
        ("ipv4", "192.0.2.1", "[ipv4-addr:value = '192.0.2.1']"),
        ("ipv6", "2001:db8::1", "[ipv6-addr:value = '2001:db8::1']"),
        ("url", "https://e.com/it's", "[url:value = 'https://e.com/it\\'s']"),
        (
            "ipv6_port",
            "[2001:db8::1]:443",
            "[network-traffic:dst_ref.type = 'ipv6-addr' AND "
            "network-traffic:dst_ref.value = '2001:db8::1' AND "
            "network-traffic:dst_port = 443]",
        ),
    ],
)
def test_patterns(value_type, value, expected):
    assert stix_pattern(value_type, value) == expected


def test_a_bad_port_or_type_is_refused():
    with pytest.raises(ValueError):
        stix_pattern("ipv4_port", "192.0.2.1:http")
    with pytest.raises(ValueError):
        stix_pattern("asn", "AS1")
