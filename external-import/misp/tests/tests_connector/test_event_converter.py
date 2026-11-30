from unittest.mock import MagicMock

import pytest
import stix2
from api_client.models import EventRestSearchListItem
from connector.use_cases import convert_event
from connector.use_cases.convert_event import (
    DEFAULT_THREAT_LEVEL_SCORE_MAPPING,
    EventConverter,
    event_threat_level_to_opencti_score,
)


@pytest.mark.parametrize(
    "threat_level, expected",
    [
        ("1", 90),
        ("2", 60),
        ("3", 30),
        ("4", 50),
    ],
)
def test_event_threat_level_to_opencti_score_default_mapping(threat_level, expected):
    """When called without an explicit mapping, the function reproduces the
    legacy hard-coded behavior (1=90, 2=60, 3=30, 4=50) so upgrading users
    who do not configure ``MISP_THREAT_LEVEL_SCORE_MAPPING`` keep getting
    identical scores.
    """
    assert event_threat_level_to_opencti_score(threat_level) == expected


def test_event_threat_level_to_opencti_score_unknown_value_falls_back_to_level_4():
    """MISP can return a ``threat_level_id`` outside ``[1, 4]`` (older
    instances, custom forks). Such values must resolve to the score
    associated with level ``"4"`` (Undefined) rather than raising.
    """
    assert event_threat_level_to_opencti_score("5") == 50
    assert event_threat_level_to_opencti_score("99") == 50


def test_event_threat_level_to_opencti_score_uses_custom_mapping():
    """The function honors the mapping provided by the caller, both for
    known levels and for the fallback (level ``"4"``).
    """
    mapping = {"1": 100, "2": 70, "3": 40, "4": 10}
    assert event_threat_level_to_opencti_score("1", mapping) == 100
    assert event_threat_level_to_opencti_score("2", mapping) == 70
    assert event_threat_level_to_opencti_score("3", mapping) == 40
    assert event_threat_level_to_opencti_score("4", mapping) == 10
    # Unknown threat-level resolves to the "Undefined" score.
    assert event_threat_level_to_opencti_score("foo", mapping) == 10


def test_default_threat_level_score_mapping_matches_legacy_behavior():
    """The module-level default mapping must mirror the historic
    hard-coded values so the behavior is preserved when no override
    is supplied at runtime.
    """
    assert DEFAULT_THREAT_LEVEL_SCORE_MAPPING == {
        "1": 90,
        "2": 60,
        "3": 30,
        "4": 50,
    }


def _make_event_with_object_reference() -> EventRestSearchListItem:
    """Build an event with an Object containing an ObjectReference, which is
    the payload that used to crash `EventConverter.process` with a
    `TypeError: 'ObjectItemObjectReference' object is not subscriptable`.
    """
    return EventRestSearchListItem.model_validate(
        {
            "Event": {
                "id": "1",
                "uuid": "00000000-0000-0000-0000-000000000001",
                "info": "Test event",
                "date": "2026-01-15",
                "timestamp": "1768521600",
                "threat_level_id": "2",
                "Orgc": {"name": "TestOrg"},
                "Object": [
                    {
                        "id": "10",
                        "uuid": "10000000-0000-0000-0000-000000000000",
                        "name": "source-object",
                        "meta-category": "misc",
                        "ObjectReference": [
                            {
                                "source_uuid": "10000000-0000-0000-0000-000000000000",
                                "referenced_uuid": "20000000-0000-0000-0000-000000000000",
                                "relationship_type": "related-to",
                                "comment": "Test comment",
                            }
                        ],
                    },
                    {
                        "id": "20",
                        "uuid": "20000000-0000-0000-0000-000000000000",
                        "name": "target-object",
                        "meta-category": "misc",
                    },
                ],
            }
        }
    )


def test_process_object_reference_uses_attribute_access(monkeypatch):
    """Regression test for issue #7261: `EventConverter.process` must read
    `relationship_type`/`comment` from `ObjectItemObjectReference` using
    attribute access, not dictionary-style subscript access, since it is a
    typed (pydantic) object, not a dict.
    """
    # Given an event with an Object Reference between two objects that
    # resolve to STIX entities
    event = _make_event_with_object_reference()

    logger = MagicMock()
    converter = EventConverter(
        logger=logger,
        external_reference_base_url="http://test.com",
    )

    fake_source = {
        "entity": {"id": "identity--10000000-0000-4000-8000-000000000000"},
        "type": "identity",
    }
    fake_target = {
        "entity": {"id": "identity--20000000-0000-4000-8000-000000000000"},
        "type": "identity",
    }

    def fake_find_type_by_uuid(uuid, stix_objects):
        if uuid == "10000000-0000-0000-0000-000000000000":
            return fake_source
        if uuid == "20000000-0000-0000-0000-000000000000":
            return fake_target
        return None

    monkeypatch.setattr(convert_event, "find_type_by_uuid", fake_find_type_by_uuid)

    # When processing the event
    _, _, stix_objects = converter.process(event)

    # Then a relationship is created with the relationship_type/comment
    # correctly read via attribute access, and no exception is raised
    relationships = [
        obj
        for obj in stix_objects
        if obj.get("type") == "relationship"
        and obj["source_ref"] == fake_source["entity"]["id"]
        and obj["target_ref"] == fake_target["entity"]["id"]
    ]
    assert len(relationships) == 1
    assert "Original Relationship: related-to" in relationships[0]["description"]
    assert "Comment: Test comment" in relationships[0]["description"]


def test_process_object_reference_error_is_caught_and_logged(monkeypatch):
    """A malformed/unexpected object reference must not interrupt the whole
    event processing: the error is logged and the event conversion
    continues instead of raising.
    """
    # Given an event with an object reference, but `find_type_by_uuid`
    # raising an unexpected error while resolving it
    event = _make_event_with_object_reference()

    logger = MagicMock()
    converter = EventConverter(
        logger=logger,
        external_reference_base_url="http://test.com",
    )

    def broken_find_type_by_uuid(uuid, stix_objects):
        raise RuntimeError("boom")

    monkeypatch.setattr(convert_event, "find_type_by_uuid", broken_find_type_by_uuid)

    # When processing the event
    # Then no exception propagates and the error is logged as a warning
    converter.process(event)

    assert logger.warning.called


def _make_event_with_every_item_kind() -> EventRestSearchListItem:
    """An event with two attributes, an object, a galaxy, a tag and an event report."""
    return EventRestSearchListItem.model_validate(
        {
            "Event": {
                "id": "1",
                "uuid": "00000000-0000-0000-0000-000000000001",
                "info": "Test event",
                "date": "2026-01-15",
                "timestamp": "1768521600",
                "threat_level_id": "2",
                "Orgc": {"name": "TestOrg"},
                "Attribute": [
                    {"id": "100", "uuid": "a-100", "type": "ip-dst"},
                    {"id": "101", "uuid": "a-101", "type": "domain"},
                ],
                "Object": [{"id": "10", "uuid": "o-10", "name": "domain-ip"}],
                "Galaxy": [{"id": "5", "uuid": "g-5", "name": "Threat Actor"}],
                "Tag": [{"id": "7", "name": "my-tag"}],
                "EventReport": [{"id": "3", "uuid": "r-3", "name": "Report"}],
            }
        }
    )


def _converter_with_mocked_items() -> EventConverter:
    """A converter whose item converters return no STIX object."""
    converter = EventConverter(
        logger=MagicMock(), external_reference_base_url="http://test.com"
    )
    for item_converter in (
        converter.attribute_converter,
        converter.object_converter,
        converter.galaxy_converter,
        converter.tag_converter,
        converter.event_report_converter,
    ):
        item_converter.process = MagicMock(return_value=[])
    return converter


@pytest.mark.parametrize(
    ("item_converter_name", "item_type", "item_id"),
    [
        ("attribute_converter", "attribute", "a-100"),
        ("object_converter", "object", "o-10"),
        ("galaxy_converter", "galaxy", "g-5"),
        ("tag_converter", "tag", "my-tag"),
        ("event_report_converter", "event report", "r-3"),
    ],
)
def test_item_that_cannot_be_converted_is_skipped_and_recorded(
    item_converter_name, item_type, item_id, error_store
):
    """One item failing to convert no longer fails the whole event: it is
    skipped, logged as a warning and recorded as a data.conversion error."""
    event = _make_event_with_every_item_kind()
    converter = _converter_with_mocked_items()
    failing = getattr(converter, item_converter_name)
    # Only the first item of its kind fails (the event has two attributes)
    failing.process.side_effect = [KeyError("value"), []]

    author, markings, bundle_objects = converter.process(event)

    # The other items are still converted and the report is still created
    for name in (
        "attribute_converter",
        "object_converter",
        "galaxy_converter",
        "tag_converter",
        "event_report_converter",
    ):
        assert getattr(converter, name).process.called, name
    assert [obj["type"] for obj in bundle_objects] == ["report"]

    errors = error_store.get_errors()
    assert len(errors) == 1
    assert errors[0].code == "data.conversion"
    assert f"MISP event 1: {item_type} {item_id} could not be converted" in str(
        errors[0]
    )
    converter.logger.warning.assert_called_once()
    meta = converter.logger.warning.call_args.args[1]
    assert meta["item_type"] == item_type
    assert meta["item_id"] == item_id


def test_attribute_after_a_failing_one_is_still_converted(error_store):
    event = _make_event_with_every_item_kind()
    converter = _converter_with_mocked_items()
    converted = stix2.IPv4Address(value="1.2.3.4")
    converter.attribute_converter.process.side_effect = [
        ValueError("bad value"),
        [converted],
    ]

    _, _, bundle_objects = converter.process(event)

    assert converted in bundle_objects
    report = next(obj for obj in bundle_objects if obj["type"] == "report")
    assert report["object_refs"] == [converted.id]
    assert len(error_store.get_errors()) == 1


def test_event_without_conversion_error_records_nothing(error_store):
    converter = _converter_with_mocked_items()

    converter.process(_make_event_with_every_item_kind())

    assert error_store.get_errors() == []
    converter.logger.warning.assert_not_called()
