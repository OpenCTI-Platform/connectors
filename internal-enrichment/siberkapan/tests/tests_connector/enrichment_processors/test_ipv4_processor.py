"""Tests of `IPv4Processor`. The API client is a mock."""

from unittest.mock import MagicMock

import pytest
from connector.enrichment_processors import IPv4Processor
from connector.enrichment_processors.ipv4_processor import parse_asn
from connectors_sdk import ApiNotFoundError, BaseEnrichmentProcessor
from connectors_sdk.models import (
    AutonomousSystem,
    IPV4Address,
    OrganizationAuthor,
    Relationship,
    TLPMarking,
)
from siberkapan_client import IPRecord

RECORD = IPRecord.model_validate(
    {
        "ip": "198.51.100.7",
        "score": 90,
        "attack_types": ["honeypot_ssh", "fail2ban_ban", "honeypot_ssh"],
        "asn": "AS64500",
        "asn_org": "Example Networks",
        "noise": {"noise_score": 60, "noise_class": "mass"},
        "siberkapan_url": "https://siberkapan.org/ip/198.51.100.7",
    }
)


@pytest.fixture
def processor(connector_settings) -> IPv4Processor:
    processor = IPv4Processor()
    processor.inject_dependencies(settings=connector_settings)
    processor.post_init()
    processor.client = MagicMock()
    return processor


def test_ipv4_processor_should_be_an_enrichment_processor():
    assert issubclass(IPv4Processor, BaseEnrichmentProcessor)
    assert IPv4Processor.handled_entity_types == {"IPv4-Addr"}


@pytest.mark.parametrize(
    "value, expected",
    [
        ("AS64500", 64500),
        ("as64500", 64500),
        (64500, 64500),
        ("64500", 64500),
        ("n/a", None),
        (None, None),
    ],
)
def test_parse_asn(value, expected):
    assert parse_asn(value) == expected


def test_collect_should_return_the_record(processor, ipv4_message):
    processor.client.get_ip.return_value = RECORD
    assert processor.collect(ipv4_message) == RECORD
    processor.client.get_ip.assert_called_once_with("198.51.100.7")


def test_collect_should_return_none_when_the_ip_is_not_listed(processor, ipv4_message):
    processor.client.get_ip.side_effect = ApiNotFoundError("Not found")
    assert processor.collect(ipv4_message) is None


def test_transform_should_return_nothing_without_data(processor, ipv4_message):
    assert processor.transform(None, ipv4_message) == []


def test_transform_should_enrich_the_ip_and_create_its_autonomous_system(
    processor, ipv4_message
):
    objects = processor.transform(RECORD, ipv4_message)

    assert isinstance(objects[0], OrganizationAuthor)
    assert isinstance(objects[1], TLPMarking)

    enriched_ip = objects[2]
    assert isinstance(enriched_ip, IPV4Address)
    assert enriched_ip.id == ipv4_message.stix_entity.id
    assert enriched_ip.score == 90
    assert enriched_ip.labels == ["fail2ban_ban", "honeypot_ssh", "noise-mass-scanning"]
    assert enriched_ip.external_references[0].url == RECORD.siberkapan_url
    assert enriched_ip.author is None
    assert enriched_ip.markings is None

    autonomous_system, relationship = objects[3], objects[4]
    assert isinstance(autonomous_system, AutonomousSystem)
    assert autonomous_system.number == 64500
    assert isinstance(relationship, Relationship)
    assert relationship.type == "belongs-to"
    assert relationship.source.id == ipv4_message.stix_entity.id
    for obj in objects:
        obj.to_stix2_object()


def test_transform_should_not_create_the_autonomous_system_when_disabled(
    processor, ipv4_message
):
    settings = processor.settings
    processor.settings = settings.model_copy(
        update={
            "siberkapan": settings.siberkapan.model_copy(
                update={"create_autonomous_system": False}
            )
        }
    )
    objects = processor.transform(RECORD, ipv4_message)
    assert len(objects) == 3


def test_transform_should_handle_a_minimal_record(processor, ipv4_message):
    record = IPRecord.model_validate({"ip": "198.51.100.7", "score": 40})
    objects = processor.transform(record, ipv4_message)
    assert len(objects) == 3
    assert objects[2].score == 40
    assert objects[2].labels is None
    assert objects[2].external_references is None
