from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from mwdb import MWDB
from pycti import Identity, Indicator

SHA256 = "a" * 64


@pytest.fixture
def connector():
    """Build the connector without its constructor, which calls OpenCTI and MWDB."""
    connector = MWDB.__new__(MWDB)
    connector.helper = MagicMock()
    connector.helper.api.external_reference.create.return_value = {
        "source_name": "MWDB url ref",
        "url": "https://mwdb.example/config/" + SHA256,
    }
    connector.identity = {
        "standard_id": Identity.generate_id("MWDB", "organization"),
    }
    connector.org_name = "MWDB"
    connector.mwdb_url = "https://mwdb.example/"
    connector.score = 50
    connector.create_indicators = True
    connector.create_observables = True
    return connector


def make_virus(indicator=None, observable=None):
    return {
        "mal_tag": {"yara": [], "family": [], "runnable": [], "extra": []},
        "malware_entity": None,
        "indicator": indicator,
        "observable": observable,
        "malware": {"sha256": SHA256, "upload_time": "2026-01-02T03:04:05+00:00"},
    }


@pytest.mark.parametrize(
    ("config_type", "value", "expected_labels"),
    [
        ("c2-url", "https://c2.example/gate.php", ["C2"]),
        ("c2-url-ref", "https://c2.example/list.txt", ["C2 LIST"]),
    ],
)
def test_c2_url_creates_the_observable_with_its_value(
    connector, config_type, value, expected_labels
):
    indicator, observable, relationship = connector.process_c2(
        value, make_virus(), config_type
    )

    assert indicator["type"] == "indicator"
    assert indicator["pattern"] == "[url:value = '" + value + "']"
    assert observable["type"] == "url"
    assert observable["value"] == value
    assert observable["labels"] == expected_labels
    assert relationship["relationship_type"] == "related-to"
    assert relationship["source_ref"] == indicator["id"]
    assert relationship["target_ref"] == observable["id"]


def test_c2_url_observable_without_indicator(connector):
    connector.create_indicators = False

    objects = connector.process_c2(
        "https://c2.example/gate.php", make_virus(), "c2-url"
    )

    assert [obj["type"] for obj in objects] == ["url"]
    assert objects[0]["value"] == "https://c2.example/gate.php"


def test_c2_url_is_related_to_the_sample(connector):
    sample_pattern = "[file:hashes.'SHA-256' = '" + SHA256 + "']"
    sample_indicator = {"id": Indicator.generate_id(sample_pattern)}
    sample_observable = {"id": "file--11111111-1111-4111-8111-111111111111"}

    objects = connector.process_c2(
        "https://c2.example/gate.php",
        make_virus(indicator=sample_indicator, observable=sample_observable),
        "c2-url",
    )

    indicator, observable = objects[0], objects[1]
    relationships = [
        (obj["source_ref"], obj["target_ref"])
        for obj in objects
        if obj["type"] == "relationship"
    ]
    assert relationships == [
        (indicator["id"], observable["id"]),
        (sample_indicator["id"], indicator["id"]),
        (sample_observable["id"], observable["id"]),
    ]


def test_process_config_keeps_the_c2_urls(connector):
    config = SimpleNamespace(
        cfg={
            "c2": ["https://c2.example/gate.php", "10.0.0.1:443"],
            "attr": {"url4cnc": ["https://c2.example/list.txt"]},
        }
    )

    objects = connector.process_config(config, make_virus())

    assert [obj["type"] for obj in objects] == [
        "indicator",
        "url",
        "relationship",
        "indicator",
        "ipv4-addr",
        "relationship",
        "indicator",
        "url",
        "relationship",
    ]
    assert [obj["value"] for obj in objects if obj["type"] == "url"] == [
        "https://c2.example/gate.php",
        "https://c2.example/list.txt",
    ]
    # No C2 was dropped by the per-item handler of process_config.
    connector.helper.log_error.assert_not_called()
