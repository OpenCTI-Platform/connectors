"""Tests of `DomainProcessor`. The API client is a mock."""

from unittest.mock import MagicMock

import pytest
from conftest import build_message
from connector.enrichment_processors import DomainProcessor
from connector.enrichment_processors.domain_processor import (
    criticality_to_score,
    match_labels,
    url_hostname,
)
from connectors_sdk import BaseEnrichmentProcessor
from connectors_sdk.models import (
    URL,
    DomainName,
    Hostname,
    OrganizationAuthor,
    Relationship,
    TLPMarking,
)
from siberkapan_client import DomainLookup, DomainMatch

PARENT = {
    "indicator": "bad-example.test",
    "match": "parent",
    "category": "PH",
    "category_desc": "Phishing",
    "criticality_level": 9,
    "source": "siberkapan",
}
EXACT = {
    "indicator": "login.bad-example.test",
    "match": "exact",
    "category": "BP",
    "category_desc": "Financial Phishing",
    "criticality_level": 7,
    "source": "usom",
}


def lookup(*matches) -> DomainLookup:
    return DomainLookup.model_validate(
        {
            "host": "login.bad-example.test",
            "listed": bool(matches),
            "matches": list(matches),
            "reference": "https://siberkapan.org/phishing-feed",
        }
    )


@pytest.fixture
def processor(connector_settings) -> DomainProcessor:
    processor = DomainProcessor()
    processor.inject_dependencies(settings=connector_settings)
    processor.post_init()
    processor.client = MagicMock()
    return processor


def test_domain_processor_should_be_an_enrichment_processor():
    assert issubclass(DomainProcessor, BaseEnrichmentProcessor)
    assert DomainProcessor.handled_entity_types == {"Domain-Name", "Hostname", "Url"}


@pytest.mark.parametrize(
    "level, score", [(1, 10), (5, 50), (10, 100), (12, 100), (None, None)]
)
def test_criticality_to_score(level, score):
    assert criticality_to_score(level) == score


def test_match_labels():
    matches = [DomainMatch.model_validate(PARENT), DomainMatch.model_validate(EXACT)]
    assert match_labels(matches) == [
        "financial-phishing",
        "phishing",
        "siberkapan-detection",
        "usom",
    ]


@pytest.mark.parametrize(
    "url, hostname",
    [
        ("https://login.bad-example.test/signin", "login.bad-example.test"),
        (
            "https://user:secret@Login.Bad-Example.test:8443/a?token=abc#frag",
            "login.bad-example.test",
        ),
        ("login.bad-example.test/signin?x=1", "login.bad-example.test"),
        ("https:///no-host", None),
        ("http://[::1", None),
    ],
)
def test_url_hostname(url, hostname):
    assert url_hostname(url) == hostname


def test_collect_should_send_the_domain_value(processor, domain_message):
    processor.client.lookup_domain.return_value = lookup(PARENT)
    assert processor.collect(domain_message) == lookup(PARENT)
    processor.client.lookup_domain.assert_called_once_with("login.bad-example.test")


def test_collect_should_send_only_the_hostname_of_a_url(processor, url_message):
    processor.client.lookup_domain.return_value = lookup(PARENT)
    assert processor.collect(url_message) == lookup(PARENT)
    processor.client.lookup_domain.assert_called_once_with("login.bad-example.test")


def test_collect_should_skip_a_url_without_hostname(processor):
    message = build_message(URL(value="https:///no-host"), "Url")
    assert processor.collect(message) is None
    processor.client.lookup_domain.assert_not_called()


def test_collect_should_return_none_when_nothing_is_listed(processor, domain_message):
    processor.client.lookup_domain.return_value = lookup()
    assert processor.collect(domain_message) is None


def test_transform_should_return_nothing_without_data(processor, domain_message):
    assert processor.transform(None, domain_message) == []


@pytest.mark.parametrize(
    "message_fixture, model",
    [
        ("domain_message", DomainName),
        ("hostname_message", Hostname),
        ("url_message", URL),
    ],
)
def test_transform_should_enrich_the_entity_on_an_exact_match(
    processor, request, message_fixture, model
):
    message = request.getfixturevalue(message_fixture)
    objects = processor.transform(lookup(EXACT), message)

    assert isinstance(objects[0], OrganizationAuthor)
    assert isinstance(objects[1], TLPMarking)
    assert len(objects) == 3
    enriched = objects[2]
    assert isinstance(enriched, model)
    assert enriched.id == message.stix_entity.id
    assert enriched.score == 70
    assert enriched.labels == ["financial-phishing", "usom"]
    assert enriched.author is None
    for obj in objects:
        obj.to_stix2_object()


def test_transform_should_link_the_entity_to_a_listed_parent_domain(
    processor, hostname_message
):
    objects = processor.transform(lookup(PARENT), hostname_message)

    assert len(objects) == 4
    parent, relationship = objects[2], objects[3]
    assert isinstance(parent, DomainName)
    assert parent.value == "bad-example.test"
    assert parent.score == 90
    assert parent.labels == ["phishing", "siberkapan-detection"]
    assert isinstance(relationship, Relationship)
    assert relationship.type == "related-to"
    assert relationship.source.id == hostname_message.stix_entity.id
    assert relationship.target.id == parent.id
    for obj in objects:
        obj.to_stix2_object()


def test_transform_should_handle_exact_and_parent_matches(processor, domain_message):
    objects = processor.transform(lookup(PARENT, EXACT), domain_message)
    assert [type(o) for o in objects] == [
        OrganizationAuthor,
        TLPMarking,
        DomainName,
        DomainName,
        Relationship,
    ]


def test_transform_should_skip_parent_domains_when_disabled(processor, domain_message):
    settings = processor.settings
    processor.settings = settings.model_copy(
        update={
            "siberkapan": settings.siberkapan.model_copy(
                update={"create_parent_domain": False}
            )
        }
    )
    assert processor.transform(lookup(PARENT), domain_message) == []
