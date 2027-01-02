from unittest.mock import MagicMock

import pytest
from connector.opencti_reader import NAMES_PER_QUERY, OpenCTIReader
from connector.reconcile import OpenCTIEntity


@pytest.fixture
def helper():
    return MagicMock()


def test_find_converts_and_deduplicates(helper):
    node = {
        "id": "1",
        "name": "A",
        "aliases": ["B"],
        "confidence": 80,
        "objectLabel": [{"value": "x"}],
        "createdBy": {"standard_id": "identity--1"},
    }
    helper.api.stix_domain_object.list.return_value = [node, dict(node)]

    found = OpenCTIReader(helper).find("intrusion-sets", ["A", "B", "A"])

    assert found == [
        OpenCTIEntity("1", "A", ("B",), 80, frozenset({"x"}), "identity--1")
    ]
    kwargs = helper.api.stix_domain_object.list.call_args.kwargs
    assert kwargs["types"] == ["Intrusion-Set"]
    assert kwargs["filters"]["filters"] == [
        {"key": ["name", "aliases"], "values": ["A", "B"]}
    ]


def test_find_accepts_missing_values(helper):
    helper.api.stix_domain_object.list.return_value = [
        {"id": "1", "name": "A", "aliases": None, "confidence": None, "createdBy": None}
    ]

    assert OpenCTIReader(helper).find("tools", ["A"]) == [OpenCTIEntity("1", "A")]


def test_find_reads_in_batches(helper):
    helper.api.stix_domain_object.list.return_value = []

    OpenCTIReader(helper).find("malware", [f"m{i}" for i in range(NAMES_PER_QUERY + 1)])

    assert helper.api.stix_domain_object.list.call_count == 2


def test_find_does_not_hide_errors(helper):
    helper.api.stix_domain_object.list.side_effect = ValueError("down")

    with pytest.raises(ValueError):
        OpenCTIReader(helper).find("malware", ["a"])


@pytest.mark.parametrize(
    "level, expected",
    [
        ({"max_confidence": 75, "overrides": []}, 75),
        (
            {
                "max_confidence": 75,
                "overrides": [{"entity_type": "Malware", "max_confidence": 20}],
            },
            20,
        ),
        (None, 0),
    ],
)
def test_max_confidence(helper, level, expected):
    helper.api.query.return_value = {
        "data": {"me": {"effective_confidence_level": level}}
    }

    assert OpenCTIReader(helper).max_confidence("malware") == expected


def test_query_asks_the_fields_that_pycti_needs(helper):
    """pycti reads ``createdBy.id`` on each result, and fails without it."""
    helper.api.stix_domain_object.list.return_value = []

    OpenCTIReader(helper).find("malware", ["a"])

    attributes = helper.api.stix_domain_object.list.call_args.kwargs["customAttributes"]
    assert "createdBy { ... on Identity { id standard_id } }" in attributes
