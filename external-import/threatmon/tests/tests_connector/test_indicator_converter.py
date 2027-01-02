"""The ThreatMon -> OpenCTI mapping (the value of this connector over generic TAXII)."""

import json
from datetime import datetime, timedelta, timezone

import pytest
from connector.converters import (
    ConversionOptions,
    IndicatorConverter,
    UnsupportedIndicatorError,
)
from connector.converters.indicators import classify, parse_time
from connector.data_processors.indicators_processor import threatmon_author
from connectors_sdk.models.enums import TLPLevel
from mock.mock_taxii import (
    GREEN,
    domain_indicator,
    hash_indicator,
    indicator,
    ip_indicator,
)
from pycti import Indicator as PyctiIndicator
from pycti import Location as PyctiLocation

NOW = datetime.now(timezone.utc).replace(microsecond=0)
CREATED = NOW - timedelta(hours=1)
SHA256 = "7a39cf85164b4f3f25913113839b1a61633f0bc9bd45d6d9301a8753ea160afa"


def convert(stix_object, **options):
    converter = IndicatorConverter(threatmon_author(), ConversionOptions(**options))
    return converter.convert(stix_object, NOW)


def stix(result, stix_type):
    """The STIX dicts of one type, as sent to OpenCTI."""
    return [
        json.loads(obj.to_stix2_object().serialize())
        for obj in result.objects
        if json.loads(obj.to_stix2_object().serialize())["type"] == stix_type
    ]


def one(result, stix_type):
    objects = stix(result, stix_type)
    assert len(objects) == 1, f"expected one {stix_type}, got {len(objects)}"
    return objects[0]


def test_ip_indicator_maps_every_threatmon_detail():
    result = convert(
        ip_indicator(
            "124.29.251.58",
            CREATED,
            score=31,
            severity="medium",
            confidence_level="weak",
            categories=["Blocklist"],
            source=["ThreatMon ThreatVisor"],
            geo_location="PK",
            isp="Example ISP",
            labels=["Bad Reputation"],
        )
    )
    ind = one(result, "indicator")
    assert ind["pattern"] == "[ipv4-addr:value = '124.29.251.58']"
    assert ind["id"] == PyctiIndicator.generate_id(pattern=ind["pattern"])
    assert ind["x_opencti_score"] == 31
    assert ind["x_opencti_main_observable_type"] == "IPv4-Addr"
    assert ind["x_opencti_create_observables"] is False
    assert set(ind["labels"]) == {
        "Bad Reputation",
        "Blocklist",
        "severity:medium",
        "confidence:weak",
        "source:ThreatMon ThreatVisor",
    }
    assert "Example ISP" in ind["description"]
    assert "Confidence level: Weak" in ind["description"]
    # VC504: no STIX confidence is ever set.
    assert "confidence" not in ind
    assert ind["created_by_ref"].startswith("identity--")
    assert "revoked" not in ind

    obs = one(result, "ipv4-addr")
    assert obs["value"] == "124.29.251.58"
    assert obs["x_opencti_score"] == 31
    assert set(obs["x_opencti_labels"]) == set(ind["labels"])

    based_on = [
        r for r in stix(result, "relationship") if r["relationship_type"] == "based-on"
    ]
    assert (
        based_on[0]["source_ref"] == ind["id"]
        and based_on[0]["target_ref"] == obs["id"]
    )

    country = one(result, "location")
    assert country["name"] == "Pakistan"
    located = [
        r
        for r in stix(result, "relationship")
        if r["relationship_type"] == "located-at"
    ]
    assert (
        located[0]["source_ref"] == obs["id"]
        and located[0]["target_ref"] == country["id"]
    )
    # The shared Country gets no ThreatMon TLP marking.
    assert not country.get("object_marking_refs")


def test_score_falls_back_to_severity_then_default():
    assert (
        one(
            convert(ip_indicator("1.2.3.4", CREATED, score=None, severity="high")),
            "indicator",
        )["x_opencti_score"]
        == 75
    )
    assert (
        one(
            convert(ip_indicator("1.2.3.4", CREATED, score=None, severity=None)),
            "indicator",
        )["x_opencti_score"]
        == 50
    )
    assert (
        one(
            convert(ip_indicator("1.2.3.4", CREATED, score="abc", severity="critical")),
            "indicator",
        )["x_opencti_score"]
        == 90
    )


def test_min_score_skips_low_score_indicators():
    result = convert(ip_indicator("1.2.3.4", CREATED, score=31), min_score=40)
    assert result.skipped == "below the minimum score" and not result.objects


def test_inactive_indicator_below_min_score_is_still_revoked():
    # The indicator imported while the IOC scored high must still be revoked
    # when its score drops below the minimum as it is deactivated.
    result = convert(
        ip_indicator("1.2.3.4", CREATED, status="inactive", score=10), min_score=40
    )
    assert result.skipped is None
    assert one(result, "indicator")["revoked"] is True


def test_result_carries_the_indicator_id_and_the_taxii_revision():
    raw = ip_indicator("1.2.3.4", CREATED)
    raw["modified"] = "2026-12-20T10:00:00.000000Z"
    result = convert(raw)
    assert result.key == one(result, "indicator")["id"]
    assert result.revision == datetime(2026, 12, 20, 10, tzinfo=timezone.utc)


def test_inactive_indicator_is_revoked_and_expires_now():
    result = convert(ip_indicator("1.2.3.4", CREATED, status="inactive", score=48))
    ind = one(result, "indicator")
    assert ind["revoked"] is True
    # Score 0: OpenCTI only applies a revoke to an existing indicator when the
    # score changes. The ThreatMon score stays in the description.
    assert ind["x_opencti_score"] == 0
    assert one(result, "ipv4-addr")["x_opencti_score"] == 0
    assert "ThreatMon score: 48" in ind["description"]
    assert parse_time(ind["valid_until"]) <= NOW + timedelta(seconds=1)


def test_future_dates_are_clamped_to_now():
    # ThreatMon dates can be ~2.5 h ahead of its clock.
    ind = one(convert(ip_indicator("1.2.3.4", NOW + timedelta(hours=2))), "indicator")
    assert parse_time(ind["created"]) <= NOW
    assert parse_time(ind["modified"]) >= parse_time(ind["created"])
    assert parse_time(ind["valid_from"]) <= NOW


def test_revoked_indicator_with_a_future_valid_from_is_not_valid():
    raw = ip_indicator("1.2.3.4", NOW + timedelta(hours=2), status="inactive")
    ind = one(convert(raw), "indicator")
    assert ind["revoked"] is True
    assert parse_time(ind["valid_until"]) <= NOW + timedelta(seconds=1)


def test_revoked_indicator_without_dates_is_still_revoked():
    raw = ip_indicator("1.2.3.4", CREATED, status="inactive")
    del raw["valid_from"], raw["created"]
    ind = one(convert(raw), "indicator")
    assert ind["revoked"] is True


def test_revoked_fingerprint_does_not_change_with_the_clock():
    raw = ip_indicator("1.2.3.4", CREATED, status="inactive")
    converter = IndicatorConverter(threatmon_author(), ConversionOptions())
    first = converter.convert(raw, NOW).fingerprint
    later = converter.convert(raw, NOW + timedelta(minutes=10)).fingerprint
    assert first == later


def test_hash_without_valid_until_gets_last_seen_plus_180_days():
    last_seen = CREATED - timedelta(days=2)
    ind = one(
        convert(hash_indicator(SHA256, CREATED, last_seen=last_seen.isoformat())),
        "indicator",
    )
    assert parse_time(ind["valid_until"]) == last_seen + timedelta(days=180)
    assert ind["pattern"] == f"[file:hashes.'SHA-256' = '{SHA256}']"
    assert ind["x_opencti_score"] == 100
    assert one(convert(hash_indicator(SHA256, CREATED)), "file")["hashes"] == {
        "SHA-256": SHA256
    }


def test_server_valid_until_is_kept():
    valid_until = CREATED + timedelta(days=30)
    ind = one(
        convert(ip_indicator("1.2.3.4", CREATED, valid_until=valid_until)), "indicator"
    )
    assert parse_time(ind["valid_until"]) == valid_until


def test_expired_active_indicator_is_skipped():
    result = convert(
        ip_indicator(
            "1.2.3.4",
            CREATED - timedelta(days=60),
            valid_until=CREATED - timedelta(days=30),
        )
    )
    assert result.skipped == "expired"


def test_ip_port_keeps_the_ip_in_the_pattern_and_the_port_as_a_label():
    ind = one(
        convert(
            indicator(
                "[ipv4-addr:value = '43.92.83.202']",
                "43.92.83.202:443",
                CREATED,
                port=443,
            )
        ),
        "indicator",
    )
    assert ind["pattern"] == "[ipv4-addr:value = '43.92.83.202']"
    assert ind["name"] == "43.92.83.202"
    assert "port:443" in ind["labels"]


@pytest.mark.parametrize(
    "value, observable_type, stix_type, pattern",
    [
        (
            "0x252a8bd2319d8a555b872990601221b3a2053bce",
            "Cryptocurrency-Wallet",
            "cryptocurrency-wallet",
            "[cryptocurrency-wallet:value = '0x252a8bd2319d8a555b872990601221b3a2053bce']",
        ),
        (
            "ws://162.208.126.225:443",
            "Url",
            "url",
            "[url:value = 'ws://162.208.126.225:443']",
        ),
        (
            "162.208.126.225:8080",
            "IPv4-Addr",
            "ipv4-addr",
            "[ipv4-addr:value = '162.208.126.225']",
        ),
        (
            "2606:4700::6812:d0f",
            "IPv6-Addr",
            "ipv6-addr",
            "[ipv6-addr:value = '2606:4700::6812:d0f']",
        ),
        (
            "Evil-Example.COM.",
            "Domain-Name",
            "domain-name",
            "[domain-name:value = 'evil-example.com']",
        ),
        (
            "evil.example.com:8443",
            "Domain-Name",
            "domain-name",
            "[domain-name:value = 'evil.example.com']",
        ),
    ],
)
def test_domain_name_values_are_reclassified(
    value, observable_type, stix_type, pattern
):
    result = convert(domain_indicator(value, CREATED))
    ind = one(result, "indicator")
    assert ind["x_opencti_main_observable_type"] == observable_type
    assert ind["pattern"] == pattern
    assert len(stix(result, stix_type)) == 1


@pytest.mark.parametrize(
    "pattern",
    [
        "[file:hashes.'SHA-256' = 'not-a-hash']",
        "[file:hashes.'TLSH' = 'abcd']",
        "[domain-name:value = 'eGQfG1Ah2LBHoksjmXz30w==']",
        "[ipv4-addr:value = '999.1.1.1']",
        "[url:value = 'example.com/no-scheme']",
        "[ipv4-addr:value = '1.2.3.4'] AND [ipv4-addr:value = '5.6.7.8']",
        "[x-custom:value = 'a']",
        "",
    ],
)
def test_unsupported_patterns_raise(pattern):
    with pytest.raises(UnsupportedIndicatorError):
        convert(indicator(pattern, "x", CREATED, valid_until=NOW + timedelta(days=1)))


def test_non_indicator_objects_are_skipped():
    assert (
        convert({"type": "malware", "id": "malware--1"}).skipped == "not an indicator"
    )


def test_tlp_is_the_most_restrictive_marking_and_can_be_overridden():
    obj = ip_indicator("1.2.3.4", CREATED, marking=GREEN)
    assert convert(obj).objects[0].level == TLPLevel.GREEN
    obj["object_marking_refs"].append(
        "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"
    )
    assert convert(obj).objects[0].level == TLPLevel.AMBER
    obj["object_marking_refs"] = []
    assert convert(obj).objects[0].level == TLPLevel.AMBER  # unknown -> AMBER
    assert convert(obj, tlp_level=TLPLevel.RED).objects[0].level == TLPLevel.RED


def test_observables_and_locations_can_be_disabled():
    obj = ip_indicator("1.2.3.4", CREATED, geo_location="US")
    assert not stix(convert(obj, create_locations=False), "location")
    result = convert(obj, create_observables=False)
    assert not stix(result, "ipv4-addr") and not stix(result, "relationship")


@pytest.mark.parametrize(
    "code, name",
    [("TR", "Turkey"), ("tw", "Taiwan"), ("US", "United States of America")],
)
def test_country_names_are_the_opencti_dataset_names(code, name):
    # Other names ("Türkiye", "Taiwan, Province of China") would create a
    # second country next to the one the OpenCTI datasets connector loads.
    result = convert(ip_indicator("1.2.3.4", CREATED, geo_location=code))
    location = one(result, "location")
    assert location["name"] == name
    assert location["id"] == PyctiLocation.generate_id(name, "Country")


def test_unknown_country_code_creates_no_location():
    assert not stix(
        convert(ip_indicator("1.2.3.4", CREATED, geo_location="XX")), "location"
    )


def test_fingerprint_ignores_the_collection_and_changes_with_the_details():
    base = ip_indicator("1.2.3.4", CREATED)
    same_ioc_other_collection = ip_indicator(
        "1.2.3.4", CREATED, uid="00000000-0000-5000-8000-000000000099"
    )
    assert convert(base).fingerprint == convert(same_ioc_other_collection).fingerprint
    assert (
        convert(base).fingerprint
        != convert(ip_indicator("1.2.3.4", CREATED, score=90)).fingerprint
    )
    assert (
        convert(base).fingerprint
        != convert(ip_indicator("1.2.3.4", CREATED, status="inactive")).fingerprint
    )


def test_same_ioc_from_another_vendor_pattern_gets_the_same_id():
    # A pattern written with other spacing still maps to the canonical pattern.
    ind = one(
        convert(
            indicator(
                "[ipv4-addr:value='1.2.3.4']",
                "1.2.3.4",
                CREATED,
                valid_until=NOW + timedelta(days=1),
            )
        ),
        "indicator",
    )
    assert ind["id"] == PyctiIndicator.generate_id(
        pattern="[ipv4-addr:value = '1.2.3.4']"
    )


def test_classify_escaped_quotes():
    item = classify("url", "value", "http://example.com/it\\'s")
    assert item.value == "http://example.com/it's"


@pytest.mark.parametrize(
    "value, expected",
    [
        (
            "2026-12-22T15:56:08.55349+00:00",
            datetime(2026, 12, 22, 15, 56, 8, 553490, tzinfo=timezone.utc),
        ),
        (
            "2026-12-22T12:26:47Z",
            datetime(2026, 12, 22, 12, 26, 47, tzinfo=timezone.utc),
        ),
        (
            "2026-12-22T12:26:47.1",
            datetime(2026, 12, 22, 12, 26, 47, 100000, tzinfo=timezone.utc),
        ),
        ("not a date", None),
        (None, None),
    ],
)
def test_parse_time(value, expected):
    assert parse_time(value) == expected
