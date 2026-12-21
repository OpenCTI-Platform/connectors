"""Tests of the Rogue22 IP processors. The API client is a mock."""

from unittest.mock import MagicMock

import pytest
from connector.enrichment_processors import IPv4Processor, IPv6Processor
from connectors_sdk import ApiNotFoundError, BaseEnrichmentProcessor
from connectors_sdk.models import (
    AttackPattern,
    AutonomousSystem,
    Country,
    Indicator,
    IPV4Address,
    IPV6Address,
    Note,
    OrganizationAuthor,
    Relationship,
    Sighting,
    TLPMarking,
)
from rogue22_client import IPProfile

PROFILE = {
    "ip": "1.2.3.4",
    "threat": True,
    "confidence": 99,
    "attempts": 87745,
    "weighted_attempts": 87745,
    "sensors": 3,
    "days_active": 5,
    "first_seen": "2026-12-13",
    "last_seen": "2026-12-17T10:42:47Z",
    "window_days": 90,
    "external": {"lists": ["AbuseIPDB"]},
    "network_info": {
        "asn": 3356,
        "org": "Level 3 Communications, Inc.",
        "country": "US",
        "country_name": "United States",
    },
    "seen_from": [{"region": "Europe", "sensors": 1, "attempts": 87745}],
}


def build(processor_class, settings):
    """A processor with a mock client."""
    processor = processor_class()
    processor.inject_dependencies(settings=settings)
    processor.post_init()
    processor.client = MagicMock()
    return processor


@pytest.fixture
def processor(connector_settings) -> IPv4Processor:
    """An `IPv4Processor` with a mock client."""
    return build(IPv4Processor, connector_settings)


def test_processors_should_be_enrichment_processors():
    """Test that both processors implement the `BaseEnrichmentProcessor` contract."""
    for cls in (IPv4Processor, IPv6Processor):
        assert issubclass(cls, BaseEnrichmentProcessor)
        cls()


def test_each_processor_should_handle_one_address_family():
    """Test that exactly one processor accepts each entity type."""
    assert IPv4Processor.handled_entity_types == {"IPv4-Addr"}
    assert IPv6Processor.handled_entity_types == {"IPv6-Addr"}


def test_collect_should_return_the_profile(processor, ipv4_message):
    """Test that `collect()` asks the API about the entity value."""
    processor.client.get_ip_profile.return_value = IPProfile(**PROFILE)
    data = processor.collect(ipv4_message)
    processor.client.get_ip_profile.assert_called_once_with("1.2.3.4")
    assert data.confidence == 99


def test_collect_should_return_none_when_not_seen(processor, ipv4_message):
    """Test that an address Rogue22 has not seen is not an error."""
    processor.client.get_ip_profile.return_value = IPProfile(ip="1.2.3.4", threat=False)
    assert processor.collect(ipv4_message) is None


def test_collect_should_return_none_on_404(processor, ipv4_message):
    """Test that an HTTP 404 is treated like an unknown address."""
    processor.client.get_ip_profile.side_effect = ApiNotFoundError("nope")
    assert processor.collect(ipv4_message) is None


def test_transform_should_return_nothing_without_data(processor, ipv4_message):
    """Test that `transform()` adds nothing when there is no data."""
    assert processor.transform(data=None, message=ipv4_message) == []


def test_transform_should_build_the_evidence_around_the_address(
    processor, ipv4_message
):
    """Test the objects created for a listed address and how they link to it."""
    stix = processor.transform(IPProfile(**PROFILE), ipv4_message)
    of = lambda cls: [o for o in stix if isinstance(o, cls)]  # noqa: E731

    # the author and the marking are returned, the marking is amber+strict
    assert of(OrganizationAuthor) and of(TLPMarking)
    assert of(TLPMarking)[0].level == "amber+strict"

    # the address keeps its id, gets the score and label, and no author/marking
    [ip] = of(IPV4Address)
    assert ip.id == ipv4_message.stix_entity.id
    assert ip.score == 99 and ip.labels == ["ssh-bruteforce"]
    assert ip.author is None and ip.markings is None

    # the indicator and the sighting
    [indicator] = of(Indicator)
    assert indicator.pattern == "[ipv4-addr:value = '1.2.3.4']"
    assert indicator.main_observable_type == "IPv4-Addr"
    assert (
        indicator.valid_from.year == 2026
        and indicator.valid_until > indicator.valid_from
    )
    [sighting] = of(Sighting)
    assert sighting.count == 87745 and sighting.sighting_of.id == indicator.id
    assert sighting.first_seen < sighting.last_seen

    # network, country, technique and the note
    assert of(AutonomousSystem)[0].number == 3356
    assert of(Country)[0].name == "United States"
    assert of(AttackPattern)[0].mitre_id == "T1110"
    [note] = of(Note)
    assert "AbuseIPDB" in note.content and "DB-IP" in note.content

    # relationships: based-on, sighting excluded, belongs-to, located-at, indicates
    kinds = sorted(r.type for r in of(Relationship))
    assert kinds == ["based-on", "belongs-to", "indicates", "located-at"]
    based_on = [r for r in of(Relationship) if r.type == "based-on"][0]
    assert based_on.source.id == indicator.id
    assert based_on.target.id == ipv4_message.stix_entity.id


def test_transform_should_respect_the_options(connector_settings, ipv4_message):
    """Test that each `create_*` option can be turned off."""
    rogue22 = connector_settings.rogue22.model_copy(
        update={
            "create_autonomous_system": False,
            "create_country": False,
            "create_attack_pattern": False,
            "create_note": False,
        }
    )
    settings = connector_settings.model_copy(update={"rogue22": rogue22})
    stix = build(IPv4Processor, settings).transform(IPProfile(**PROFILE), ipv4_message)
    types = {type(o) for o in stix}
    assert not types & {AutonomousSystem, Country, AttackPattern, Note}
    assert Indicator in types and Sighting in types


def test_transform_should_skip_missing_network_data(processor, ipv4_message):
    """Test that an address with no network information creates no AS or country."""
    profile = IPProfile(ip="1.2.3.4", threat=True, confidence=60, attempts=3, sensors=1)
    stix = processor.transform(profile, ipv4_message)
    assert not [o for o in stix if isinstance(o, (AutonomousSystem, Country))]
    assert [o for o in stix if isinstance(o, Indicator)]


def test_ipv6_processor_should_use_ipv6_patterns(connector_settings, ipv6_message):
    """Test that an IPv6 address gets an ipv6-addr pattern and observable."""
    stix = build(IPv6Processor, connector_settings).transform(
        IPProfile(**{**PROFILE, "ip": "2001:db8::5"}), ipv6_message
    )
    [indicator] = [o for o in stix if isinstance(o, Indicator)]
    assert indicator.pattern == "[ipv6-addr:value = '2001:db8::5']"
    assert indicator.main_observable_type == "IPv6-Addr"
    [ip] = [o for o in stix if isinstance(o, IPV6Address)]
    assert ip.id == ipv6_message.stix_entity.id
