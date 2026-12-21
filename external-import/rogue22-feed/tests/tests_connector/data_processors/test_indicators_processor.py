"""Tests of `IndicatorsProcessor`. The API client is a mock."""

from unittest.mock import MagicMock

import pytest
from connector.data_processors import IndicatorsProcessor
from connector.data_processors.indicators_processor import PAGE_SIZE
from connector.state import ConnectorState
from connectors_sdk import BaseDataProcessor
from connectors_sdk.models import (
    Indicator,
    IPV4Address,
    IPV6Address,
    OrganizationAuthor,
    Relationship,
    TLPMarking,
)
from rogue22_feed_client import FeedIndicator


def item(ip="1.2.3.4", confidence=95, sensors=3, attempts=100, version=4):
    """A feed indicator."""
    return FeedIndicator(
        ip=ip,
        version=version,
        score=confidence,
        sensors=sensors,
        attempts=attempts,
        description="Seen attacking SSH",
        valid_from="2026-12-21T00:00:00Z",
        valid_until="2026-12-22T20:00:00Z",
    )


def build(settings) -> IndicatorsProcessor:
    """A processor with a mock client."""
    processor = IndicatorsProcessor()
    processor.inject_dependencies(
        settings=settings, helper=MagicMock(), state=ConnectorState()
    )
    processor.post_init()
    processor.client = MagicMock()
    return processor


@pytest.fixture
def processor(connector_settings) -> IndicatorsProcessor:
    """A processor with the default settings."""
    return build(connector_settings)


def with_options(connector_settings, **options):
    """A processor whose `rogue22_feed` options are changed."""
    feed = connector_settings.rogue22_feed.model_copy(update=options)
    return build(connector_settings.model_copy(update={"rogue22_feed": feed}))


def test_processor_should_be_a_data_processor():
    """Test that the class follows the `BaseDataProcessor` contract."""
    assert issubclass(IndicatorsProcessor, BaseDataProcessor)
    IndicatorsProcessor()


def test_collect_should_apply_the_filters(processor):
    """Test that low confidence and too few sensors are dropped."""
    processor.client.get_indicators.return_value = [
        item("1.1.1.1", confidence=95, sensors=5),
        item("2.2.2.2", confidence=79, sensors=5),  # below min_confidence 80
        item("3.3.3.3", confidence=95, sensors=2),  # below min_sensors 3
        item("4.4.4.4", confidence=80, sensors=3),  # exactly on both limits
    ]
    kept = processor.collect()
    assert sorted(i.ip for i in kept) == ["1.1.1.1", "4.4.4.4"]
    processor.client.get_indicators.assert_called_once_with(
        days=1, min_attempts=3, min_sensors=3, ttl_hours=48
    )


def test_collect_should_order_by_confidence_then_attempts_and_cap(connector_settings):
    """Test that `max_indicators` keeps the strongest addresses."""
    processor = with_options(connector_settings, max_indicators=2)
    processor.client.get_indicators.return_value = [
        item("1.1.1.1", confidence=88, attempts=500),
        item("2.2.2.2", confidence=95, attempts=2000),
        item("3.3.3.3", confidence=95, attempts=9000),
    ]
    assert [i.ip for i in processor.collect()] == ["3.3.3.3", "2.2.2.2"]


def test_the_options_should_change_what_is_asked(connector_settings):
    """Test that the window and the minimums are passed to the API."""
    processor = with_options(
        connector_settings, window_days=7, min_attempts=20, min_sensors=5
    )
    processor.client.get_indicators.return_value = []
    processor.collect()
    processor.client.get_indicators.assert_called_once_with(
        days=7, min_attempts=20, min_sensors=5, ttl_hours=48
    )


def test_transform_should_build_observable_indicator_and_relationship(processor):
    """Test the objects created for one address."""
    [page] = list(processor.transform([item("1.2.3.4")]))
    of = lambda cls: [o for o in page if isinstance(o, cls)]  # noqa: E731

    assert len(of(OrganizationAuthor)) == 1 and len(of(TLPMarking)) == 1
    assert of(TLPMarking)[0].level == "amber+strict"
    [ip] = of(IPV4Address)
    assert ip.score == 95 and ip.labels == ["ssh-bruteforce"]
    [indicator] = of(Indicator)
    assert indicator.pattern == "[ipv4-addr:value = '1.2.3.4']"
    assert indicator.main_observable_type == "IPv4-Addr"
    assert indicator.score == 95 and indicator.valid_until > indicator.valid_from
    [relationship] = of(Relationship)
    assert relationship.type == "based-on"
    assert relationship.source.id == indicator.id and relationship.target.id == ip.id
    assert ip.markings and indicator.markings  # marked


def test_transform_should_handle_ipv6(processor):
    """Test that an IPv6 address gets an ipv6-addr pattern and observable."""
    [page] = list(processor.transform([item("2001:db8::5", version=6)]))
    [ip] = [o for o in page if isinstance(o, IPV6Address)]
    [indicator] = [o for o in page if isinstance(o, Indicator)]
    assert indicator.pattern == "[ipv6-addr:value = '2001:db8::5']"
    assert indicator.main_observable_type == "IPv6-Addr"
    assert ip.value == "2001:db8::5"


def test_transform_should_send_nothing_for_an_empty_list(processor):
    """Test that an empty list produces no bundle."""
    assert list(processor.transform([])) == []


def test_transform_should_split_large_lists_into_pages(processor):
    """Test that a big list is sent in several bundles under 10,000 objects."""
    items = [item(f"10.{i // 250}.{i % 250}.1") for i in range(PAGE_SIZE + 5)]
    pages = list(processor.transform(items))
    assert len(pages) == 2
    assert all(len(p) < 10_000 for p in pages)
    # every page carries the author and the marking
    assert all(isinstance(p[0], OrganizationAuthor) for p in pages)


def test_transform_should_skip_an_address_that_fails(processor):
    """Test that one bad address does not stop the run."""
    items = [item("1.1.1.1"), item("not-an-ip"), item("2.2.2.2")]
    [page] = list(processor.transform(items))
    values = {o.value for o in page if isinstance(o, IPV4Address)}
    assert "1.1.1.1" in values and "2.2.2.2" in values


def test_transform_should_leave_the_description_unset_when_the_feed_has_none(processor):
    """Test that a missing description is not sent as an empty value."""
    no_description = item("5.5.5.5")
    no_description.description = None
    [page] = list(processor.transform([no_description]))
    [indicator] = [o for o in page if isinstance(o, Indicator)]
    assert indicator.description is None
    assert '"description"' not in indicator.to_stix2_object().serialize()
