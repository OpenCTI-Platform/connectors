"""Tests of `HostsProcessor` and `DomainsProcessor`, with the API client faked."""

from datetime import date
from unittest.mock import MagicMock

import pytest
from connector.data_processors import DomainsProcessor, HostsProcessor
from connector.state import ConnectorState
from connectors_sdk import BaseDataProcessor
from offensive_agency_client.models import Agent, Domain, Host, Page
from tests_connector.fixtures import (
    AGENTS_ANSWER,
    DOMAIN_DIRECT,
    HOST_CDN,
    HOST_IPV6,
    HOST_WITH_C2,
    page,
)


class FakeClient:
    """Return fixed pages and record the arguments it was called with."""

    def __init__(self, host_pages=(), domain_pages=()):
        self.host_pages = [Page[Host].model_validate(p) for p in host_pages]
        self.domain_pages = [Page[Domain].model_validate(p) for p in domain_pages]
        self.calls: list[tuple] = []

    def get_agents(self):
        return [Agent.model_validate(agent) for agent in AGENTS_ANSWER["data"]]

    def iter_hosts(self, last_seen_from, level):
        self.calls.append(("hosts", last_seen_from, level))
        yield from self.host_pages

    def iter_domains(self, last_seen_from, level):
        self.calls.append(("domains", last_seen_from, level))
        yield from self.domain_pages


def make_processor(processor_class, connector_settings, client, state=None):
    processor = processor_class()
    processor.settings = connector_settings
    processor.state = state or ConnectorState()
    processor.work_manager = MagicMock()
    processor.post_init()
    processor.client = client
    return processor


def stix_types(objects) -> list[str]:
    return [obj.to_stix2_object()["type"] for obj in objects]


@pytest.mark.parametrize("processor_class", [HostsProcessor, DomainsProcessor])
def test_processors_implement_base_data_processor(processor_class):
    assert issubclass(processor_class, BaseDataProcessor)
    processor_class()


def test_hosts_processor_should_start_from_the_start_date_on_first_run(
    connector_settings,
):
    client = FakeClient(host_pages=[page([HOST_WITH_C2])])
    processor = make_processor(HostsProcessor, connector_settings, client)

    list(processor.transform(processor.collect()))

    assert client.calls == [("hosts", date(2026, 12, 1), "confirmed")]


def test_hosts_processor_should_resume_from_the_checkpoint(connector_settings):
    client = FakeClient(host_pages=[page([HOST_WITH_C2])])
    state = ConnectorState(hosts_ref_day="2026-12-05")
    processor = make_processor(HostsProcessor, connector_settings, client, state)

    list(processor.transform(processor.collect()))

    assert client.calls == [("hosts", date(2026, 12, 5), "confirmed")]


def test_hosts_processor_should_yield_one_bundle_per_page_and_checkpoint(
    connector_settings,
):
    client = FakeClient(host_pages=[page([HOST_WITH_C2]), page([HOST_IPV6])])
    processor = make_processor(HostsProcessor, connector_settings, client)

    bundles = list(processor.transform(processor.collect()))

    assert len(bundles) == 2
    for bundle in bundles:
        types = stix_types(bundle)
        assert types[:2] == ["identity", "marking-definition"]
        assert "tool" in types
    assert processor.state.hosts_ref_day == "2026-12-06"


def test_hosts_processor_should_skip_cdn_fronts(connector_settings):
    client = FakeClient(host_pages=[page([HOST_CDN])])
    processor = make_processor(HostsProcessor, connector_settings, client)

    bundles = list(processor.transform(processor.collect()))

    assert bundles == []
    assert processor.state.hosts_ref_day == "2026-12-06"


def test_hosts_processor_should_skip_a_host_that_fails_to_convert(connector_settings):
    client = FakeClient(
        host_pages=[page([{**HOST_WITH_C2, "ip": "not-an-ip"}, HOST_IPV6])]
    )
    processor = make_processor(HostsProcessor, connector_settings, client)

    [bundle] = list(processor.transform(processor.collect()))

    assert "ipv6-addr" in stix_types(bundle)
    assert "ipv4-addr" not in stix_types(bundle)
    # The checkpoint stops at the last observation of the failed host (2026-12-05),
    # so that the next run fetches it again.
    assert processor.state.hosts_ref_day == "2026-12-05"


def test_hosts_processor_should_not_checkpoint_without_answer(connector_settings):
    processor = make_processor(HostsProcessor, connector_settings, FakeClient())

    assert list(processor.transform(processor.collect())) == []
    assert processor.state.hosts_ref_day is None


def test_domains_processor_should_import_domains_and_checkpoint(connector_settings):
    client = FakeClient(domain_pages=[page([DOMAIN_DIRECT])])
    state = ConnectorState(domains_ref_day="2026-12-04")
    processor = make_processor(DomainsProcessor, connector_settings, client, state)

    [bundle] = list(processor.transform(processor.collect()))

    assert client.calls == [("domains", date(2026, 12, 4), "confirmed")]
    assert "domain-name" in stix_types(bundle)
    assert processor.state.domains_ref_day == "2026-12-06"
    # The hosts checkpoint is left alone.
    assert processor.state.hosts_ref_day is None


def test_domains_processor_should_skip_a_domain_that_fails_to_convert(
    connector_settings,
):
    client = FakeClient(domain_pages=[page([{**DOMAIN_DIRECT, "ips": ["not-an-ip"]}])])
    processor = make_processor(DomainsProcessor, connector_settings, client)

    assert list(processor.transform(processor.collect())) == []
    # Seen on the data day itself: the checkpoint cannot go further back.
    assert processor.state.domains_ref_day == "2026-12-06"


def test_probable_minimum_level_should_not_filter_on_level(connector_settings):
    settings = connector_settings.model_copy(
        update={
            "offensive_agency": connector_settings.offensive_agency.model_copy(
                update={"min_level": "probable"}
            )
        }
    )
    client = FakeClient(domain_pages=[page([DOMAIN_DIRECT])])
    processor = make_processor(DomainsProcessor, settings, client)

    list(processor.transform(processor.collect()))

    assert client.calls[0][2] is None


def test_bundle_should_add_author_and_marking_once(connector_settings):
    """Two hosts running the same agent share a single tool in the bundle."""
    client = FakeClient(host_pages=[page([HOST_WITH_C2, HOST_IPV6])])
    processor = make_processor(HostsProcessor, connector_settings, client)

    [bundle] = list(processor.transform(processor.collect()))

    stix_objects = [obj.to_stix2_object() for obj in bundle]
    ids = [obj["id"] for obj in stix_objects]
    assert len(ids) == len(set(ids))
    assert [obj["type"] for obj in stix_objects].count("tool") == 1
    assert stix_objects[0]["name"] == "offensive.agency"
    assert stix_objects[1]["type"] == "marking-definition"


def test_post_init_should_build_author_and_marking_once(connector_settings):
    processor = make_processor(HostsProcessor, connector_settings, FakeClient())

    converter = processor._converter([])

    assert converter.author is processor.author
    assert converter.marking is processor.marking
