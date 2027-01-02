"""Tests of the conversion to STIX."""

from datetime import datetime, timedelta, timezone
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
    assert indicator.score == 20
    assert "not for blocking" in indicator.description


def test_an_expired_indicator_always_ends_after_it_starts():
    row = free_row(status="historical", last_seen="2026-12-01T10:00:00Z")
    indicator = only(convert(FeedIndicator.from_free_feed(row)), Indicator)

    assert indicator.valid_from < indicator.valid_until < datetime.now(timezone.utc)


def score(status: str, confidence: int, revivals: int) -> int:
    row = free_row(status=status, confidence=confidence, revivals=revivals)
    return compute_score(FeedIndicator.from_free_feed(row))


@pytest.mark.parametrize("confidence", [0, 15, 20, 21, 50, 95, 100])
def test_a_live_score_is_never_one_that_opencti_revokes(confidence):
    live = [score("live", confidence, n) for n in range(200)]
    dead = [score("historical", confidence, n) for n in range(200)]

    assert live[0] == max(confidence, 21)
    assert min(live) > 20 and max(live) <= 100
    assert max(dead) <= 20
    assert len(set(live[:80])) == 80


@pytest.mark.parametrize("confidence", [15, 50, 95, 100])
def test_eighty_offline_and_online_cycles(confidence):
    """The rules of OpenCTI for an update of an indicator that has a decay rule.

    See `buildUpdatePatchForUpsert` in upsert-utils.js: the update is ignored when the
    score is the current one, or is in the decay history for the same source. Only an
    indicator that is not revoked adds its score to the history.
    """
    first = score("live", confidence, 0)
    current, revoked, history = first, False, [first]
    for revivals in range(80):
        for status in ("historical", "live"):
            count = revivals + (status == "live")
            if count == 80:
                break
            new = score(status, confidence, count)
            if new != current and new not in history:
                current, revoked = new, status == "historical"
                if not revoked:
                    history.append(new)
            assert revoked == (status == "historical"), (revivals, status)


@pytest.mark.parametrize("changes", [{}, {"revivals": 1}])
@pytest.mark.parametrize("indicator_class", ["c2", "delivery"])
def test_a_live_server_seen_long_ago_is_valid_from_now(indicator_class, changes):
    row = free_row(
        first_seen="2020-01-01T10:00:00Z",
        last_seen="2020-01-02T10:00:00Z",
        **{"class": indicator_class, **changes},
    )
    indicator = only(convert(FeedIndicator.from_free_feed(row)), Indicator)

    age = datetime.now(timezone.utc) - indicator.valid_from
    assert timedelta(0) <= age < timedelta(minutes=1)
    assert indicator.valid_until is None
    assert "First seen on 2020-01-01" in indicator.description


def test_an_apk_is_valid_from_its_first_sighting():
    row = free_row(APK, type="sha256", **{"class": "payload"})
    indicator = only(convert(FeedIndicator.from_free_feed(row)), Indicator)

    assert indicator.valid_from == datetime(2026, 12, 1, 10, tzinfo=timezone.utc)


@pytest.mark.parametrize("status", ["live", "historical"])
def test_dates_without_a_time_zone_are_in_utc(status):
    row = free_row(
        status=status, first_seen="2026-12-01T10:00:00", last_seen="2026-12-05T10:00:00"
    )
    feed_indicator = FeedIndicator.from_free_feed(row)

    assert feed_indicator.last_seen == datetime(2026, 12, 5, 10, tzinfo=timezone.utc)
    assert only(convert(feed_indicator), Indicator)


def test_real_time_dates_without_a_time_zone_are_in_utc():
    row = real_time_row(valid_until="2099-01-19T10:00:00", last_seen=None)

    assert only(convert(FeedIndicator.from_real_time(row)), Indicator).valid_until == (
        datetime(2099, 1, 19, 10, tzinfo=timezone.utc)
    )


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


COPEC = {"slug": "copec", "name": "Copec", "country": "CL", "sector": "energy"}
WALLET = {"slug": "trust-wallet", "name": "Trust Wallet", "country": ""}
EVIDENCE = "https://tajapps.com/research/samples/" + APK + ".html"


@pytest.mark.parametrize("source", ["free", "real-time"])
def test_the_brand_a_fake_app_copies_is_named_with_its_proof(source):
    changes = {"impersonates": [COPEC, WALLET], "evidence_url": EVIDENCE}
    if source == "free":
        indicator = FeedIndicator.from_free_feed(free_row(**changes))
    else:
        indicator = FeedIndicator.from_real_time(real_time_row(**changes))
    converted = only(convert(indicator), Indicator)

    assert "pretends to be Copec (Chile), Trust Wallet." in converted.description
    (reference,) = converted.external_references
    assert reference.url == EVIDENCE
    assert "Copec (Chile)" in reference.description
    assert converted.to_stix2_object()


@pytest.mark.parametrize("brands", [None, [], [{"slug": "x"}], ["copec"]])
def test_a_row_without_a_proven_brand_is_unchanged(brands):
    row = free_row(impersonates=brands, evidence_url=None)
    converted = only(convert(FeedIndicator.from_free_feed(row)), Indicator)
    before = only(convert(FeedIndicator.from_free_feed(free_row())), Indicator)

    assert converted.description == before.description
    assert not converted.external_references


def test_a_withdrawn_indicator_names_no_brand():
    row = real_time_row(revoked=True, impersonates=[COPEC], evidence_url=EVIDENCE)
    converted = only(convert(FeedIndicator.from_real_time(row)), Indicator)

    assert "Copec" not in converted.description
    assert not converted.external_references


BAZAAR = "https://bazaar.abuse.ch/sample/" + APK + "/"


@pytest.mark.parametrize("source", ["free", "real-time"])
def test_an_apk_links_to_its_file_on_malwarebazaar(source):
    changes = {"value": APK, "malwarebazaar": BAZAAR}
    if source == "free":
        row = free_row(**{**changes, "type": "sha256", "class": "payload"})
        indicator = FeedIndicator.from_free_feed(row)
    else:
        changes |= {"value_type": "sha256", "indicator_class": "payload"}
        indicator = FeedIndicator.from_real_time(real_time_row(**changes))
    converted = only(convert(indicator), Indicator)

    (reference,) = converted.external_references
    assert reference.url == BAZAAR
    assert converted.to_stix2_object()


def test_a_server_gets_no_malwarebazaar_link():
    indicator = FeedIndicator.from_free_feed(free_row(malwarebazaar=BAZAAR))

    assert not only(convert(indicator), Indicator).external_references
