from unittest.mock import MagicMock

import pytest
from collectors.builder import _parse, build_collectors
from settings import ConnectorSettings
from zerofox.app.endpoints import CTIEndpoint


def _default_collectors() -> list[str]:
    """The `collectors` default declared in the settings (a `ListFromString`, so a `list`)."""
    zerofox_settings = ConnectorSettings.model_fields["zerofox"].annotation
    return zerofox_settings.model_fields["collectors"].default


@pytest.mark.parametrize(
    "feeds",
    [
        pytest.param(["malware", "ransomware"], id="list"),
        pytest.param(["malware ", " ransomware"], id="list_with_spaces"),
        pytest.param(["malware", "", "ransomware"], id="list_with_empty_item"),
        pytest.param("malware,ransomware", id="comma_separated_string"),
        pytest.param("malware, ransomware", id="comma_separated_string_with_spaces"),
    ],
)
def test_parse_returns_the_requested_endpoints(feeds):
    assert _parse(feeds) == [CTIEndpoint.Malware, CTIEndpoint.Ransomware]


@pytest.mark.parametrize(
    "feed, endpoint",
    [pytest.param(e.value, e, id=e.value) for e in CTIEndpoint],
)
def test_parse_finds_every_feed_by_its_name(feed, endpoint):
    assert _parse([feed]) == [endpoint]


def test_parse_ignores_names_that_are_not_a_feed():
    # `scanned_after` is a date filter key, not a feed: it is dropped, not raised.
    assert _parse(["malware", "scanned_after", "typo"]) == [CTIEndpoint.Malware]


def test_parse_handles_the_default_collectors_of_the_settings():
    """Regression: the default value is a list, which `.split(",")` used to reject."""
    default = _default_collectors()
    assert isinstance(default, list)

    endpoints = _parse(default)

    assert set(endpoints) == set(CTIEndpoint)


def test_default_collectors_only_list_real_feeds():
    """Every name of the default is a feed: none is dropped by `_parse`."""
    default = _default_collectors()

    assert sorted(default) == sorted(e.value for e in CTIEndpoint)
    assert len(_parse(default)) == len(default)


def test_build_collectors_with_a_list_of_feeds():
    collectors = build_collectors(MagicMock(), feeds=["malware", "ransomware"])

    assert list(collectors) == ["malware", "ransomware"]
    assert [c.endpoint for c in collectors.values()] == [
        CTIEndpoint.Malware,
        CTIEndpoint.Ransomware,
    ]


def test_build_collectors_collects_every_feed_when_none_is_requested():
    collectors = build_collectors(MagicMock(), feeds=[])

    assert set(collectors) == {e.value for e in CTIEndpoint}
