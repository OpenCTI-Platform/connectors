"""Tests for the STIX patterns of the indicators built from Silobreaker entities."""

import json
from unittest.mock import MagicMock

import pytest
import stix2
from connector import Silobreaker
from connector import connector as connector_module
from pycti import Indicator


def make_connector() -> Silobreaker:
    connector = Silobreaker(config=MagicMock(), helper=MagicMock())
    # The enrichment lookup of each entity returns no risk score.
    connector._query = MagicMock(return_value={})
    return connector


def make_data(entities: list[dict]) -> dict:
    return {
        "Items": [
            {
                "Type": "Report",
                "Description": "Report",
                "PublicationDate": "2026-01-01T00:00:00Z",
                "SilobreakerUrl": "https://my.silobreaker.com/5_1",
                "Extras": {
                    "RelatedEntities": {"Items": entities},
                    "DocumentTeasers": {"HtmlSnippet": "<p>Teaser</p>"},
                },
            }
        ]
    }


def process(connector: Silobreaker, entities: list[dict]) -> list[dict]:
    """Return the objects of the bundle sent for a report with these entities."""
    connector._process_items(make_data(entities), "work-id")
    connector.helper.send_stix2_bundle.assert_called_once()
    bundle = connector.helper.send_stix2_bundle.call_args.args[0]
    return json.loads(bundle)["objects"]


def of_type(objects: list[dict], object_type: str) -> list[dict]:
    return [obj for obj in objects if obj["type"] == object_type]


@pytest.mark.parametrize(
    ("entity_type", "value", "observable_type", "expected_pattern"),
    [
        pytest.param(
            "Domain",
            r"bad'exa\mple.com",
            "domain-name",
            r"[domain-name:value = 'bad\'exa\\mple.com']",
            id="domain",
        ),
        pytest.param(
            "IPv4",
            r"1.2.3.4'\x",
            "ipv4-addr",
            r"[ipv4-addr:value = '1.2.3.4\'\\x']",
            id="ipv4",
        ),
        pytest.param(
            "Subdomain",
            r"sub'do\main.example.com",
            "hostname",
            r"[hostname:value = 'sub\'do\\main.example.com']",
            id="hostname",
        ),
        pytest.param(
            "Email",
            r"o'ne\il@example.com",
            "email-addr",
            r"[email-address:value = 'o\'ne\\il@example.com']",
            id="email",
        ),
        pytest.param(
            "Domain",
            r"example.com/a\'b",
            "domain-name",
            r"[domain-name:value = 'example.com/a\\\'b']",
            id="backslash-before-quote",
        ),
    ],
)
def test_indicator_pattern_escapes_quotes_and_backslashes(
    entity_type, value, observable_type, expected_pattern
):
    connector = make_connector()

    objects = process(connector, [{"Type": entity_type, "Description": value}])

    (observable,) = of_type(objects, observable_type)
    (indicator,) = of_type(objects, "indicator")
    (based_on,) = of_type(objects, "relationship")
    assert observable["value"] == value
    assert indicator["name"] == value
    assert indicator["pattern"] == expected_pattern
    # The deterministic ID is computed from the pattern stored on the indicator.
    assert indicator["id"] == Indicator.generate_id(expected_pattern)
    assert based_on["source_ref"] == indicator["id"]
    assert based_on["target_ref"] == observable["id"]
    # stix2 parses the pattern and raises InvalidValueError when it is invalid.
    assert (
        stix2.Indicator(
            id=indicator["id"], pattern=indicator["pattern"], pattern_type="stix"
        ).pattern
        == expected_pattern
    )


@pytest.mark.parametrize(
    ("entity_type", "value", "expected_pattern"),
    [
        ("Domain", "example.com", "[domain-name:value = 'example.com']"),
        ("IPv4", "1.2.3.4", "[ipv4-addr:value = '1.2.3.4']"),
        ("Subdomain", "sub.example.com", "[hostname:value = 'sub.example.com']"),
        ("Email", "user@example.com", "[email-address:value = 'user@example.com']"),
    ],
)
def test_plain_value_keeps_its_pattern(entity_type, value, expected_pattern):
    """The pattern, and so the indicator ID, of a plain value is unchanged."""
    connector = make_connector()

    objects = process(connector, [{"Type": entity_type, "Description": value}])

    (indicator,) = of_type(objects, "indicator")
    assert indicator["pattern"] == expected_pattern
    assert indicator["id"] == Indicator.generate_id(expected_pattern)


def test_invalid_pattern_skips_only_that_indicator(monkeypatch):
    original = connector_module._value_pattern

    def invalid_pattern_for_bad_domain(object_path: str, value: str) -> str:
        if value == "bad.example":
            return "[domain-name:value = 'unterminated]"
        return original(object_path, value)

    monkeypatch.setattr(
        connector_module, "_value_pattern", invalid_pattern_for_bad_domain
    )
    connector = make_connector()

    # stix2 raises InvalidValueError, which is not a ValueError.
    invalid_pattern = "[domain-name:value = 'unterminated]"
    with pytest.raises(stix2.exceptions.InvalidValueError):
        stix2.Indicator(
            id=Indicator.generate_id(invalid_pattern),
            pattern=invalid_pattern,
            pattern_type="stix",
        )

    objects = process(
        connector,
        [
            {"Type": "Domain", "Description": "bad.example"},
            {"Type": "Domain", "Description": "good.example"},
        ],
    )

    # Both observables are kept, the report is sent, one indicator is skipped.
    assert [obj["value"] for obj in of_type(objects, "domain-name")] == [
        "bad.example",
        "good.example",
    ]
    assert [obj["name"] for obj in of_type(objects, "indicator")] == ["good.example"]
    assert len(of_type(objects, "relationship")) == 1
    assert len(of_type(objects, "report")) == 1
    connector.helper.connector_logger.warning.assert_called_once()
