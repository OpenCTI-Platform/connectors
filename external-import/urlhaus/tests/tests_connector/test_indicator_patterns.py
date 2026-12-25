"""Tests for the STIX patterns of the indicators built from URLhaus rows."""

from unittest.mock import MagicMock

import pytest
import stix2
from external_import_connector import converter_to_stix as converter_module
from external_import_connector.connector import ConnectorURLhaus
from pycti import Indicator

MALWARE_ID = "malware--2a6f1e0b-3c4d-4e6f-8a9b-0c1d2e3f4a5b"


def make_row(url: str) -> list:
    return [
        "4047624",
        "2026-10-30 14:53:12",
        url,
        "online",
        "2026-10-30 14:53:12",
        "malware_download",
        "Mozi",
        "https://urlhaus.abuse.ch/url/4047624/",
        "reporter",
    ]


@pytest.fixture
def connector():
    config = MagicMock()
    config.urlhaus.default_x_opencti_score = 80
    config.urlhaus.threats_from_labels = True
    helper = MagicMock()
    helper.api.stix_domain_object.list.return_value = [{"standard_id": MALWARE_ID}]
    connector = ConnectorURLhaus(config=config, helper=helper)
    # Forget the warnings about the mocked configuration.
    helper.connector_logger.reset_mock()
    return connector


def collect(connector: ConnectorURLhaus, *urls: str) -> list:
    """Return the objects the connector builds for these URLs."""
    connector.client = MagicMock()
    connector.client.get_entities.return_value = iter([[make_row(u) for u in urls]])
    return [obj for objects in connector._collect_intelligence() for obj in objects]


def of_type(objects: list, object_type: str) -> list:
    return [obj for obj in objects if obj["type"] == object_type]


@pytest.mark.parametrize(
    ("url", "expected_pattern"),
    [
        pytest.param(
            r"https://esempio/a'b\c",
            r"[url:value = 'https://esempio/a\'b\\c']",
            id="quote_and_backslash",
        ),
        pytest.param(
            r"https://esempio/a\'b",
            r"[url:value = 'https://esempio/a\\\'b']",
            id="backslash_before_quote",
        ),
        pytest.param(
            "http://42.234.72.133:38558/bin.sh?a=1&b=%27",
            "[url:value = 'http://42.234.72.133:38558/bin.sh?a=1&b=%27']",
            id="plain",
        ),
    ],
)
def test_url_is_escaped_in_the_pattern(connector, url, expected_pattern):
    objects = collect(connector, url)

    (indicator,) = of_type(objects, "indicator")
    assert isinstance(indicator, stix2.Indicator)
    assert indicator["pattern"] == expected_pattern
    assert indicator["id"] == Indicator.generate_id(expected_pattern)
    # The name and the observable keep the raw value.
    assert indicator["name"] == url
    assert of_type(objects, "url")[0]["value"] == url
    connector.helper.connector_logger.warning.assert_not_called()


def test_rejected_pattern_skips_only_the_indicator(connector, monkeypatch):
    build_pattern = converter_module._url_pattern
    monkeypatch.setattr(
        converter_module,
        "_url_pattern",
        lambda url: "[invalid" if "bad" in url else build_pattern(url),
    )

    objects = collect(connector, "http://bad.example/", "http://good.example/")

    assert [o["value"] for o in of_type(objects, "url")] == [
        "http://bad.example/",
        "http://good.example/",
    ]
    (indicator,) = of_type(objects, "indicator")
    assert indicator["name"] == "http://good.example/"
    # bad: observable -> threat. good: based-on, indicator and observable -> threat.
    relationships = of_type(objects, "relationship")
    assert [r["relationship_type"] for r in relationships] == [
        "related-to",
        "based-on",
        "indicates",
        "related-to",
    ]
    known_ids = {o["id"] for o in objects} | {MALWARE_ID}
    assert all({r["source_ref"], r["target_ref"]} <= known_ids for r in relationships)
    connector.helper.connector_logger.warning.assert_called_once()


def test_error_on_another_property_is_raised(connector):
    connector.converter_to_stix.author = "not-an-identity"

    with pytest.raises(stix2.exceptions.InvalidValueError, match="created_by_ref"):
        connector.converter_to_stix.create_indicator(make_row("http://a.example/"), {})
