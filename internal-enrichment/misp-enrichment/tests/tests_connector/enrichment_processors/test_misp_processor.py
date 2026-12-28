from typing import Any
from unittest.mock import MagicMock

import pytest
from conftest import build_message, build_settings
from connector.enrichment_processors import MispProcessor
from connector.misp_client import MispMatch
from connectors_sdk.exceptions.error import DataRetrievalError
from connectors_sdk.models import (
    File,
    Indicator,
    IPV4Address,
    Note,
    OrganizationAuthor,
    Report,
    TLPMarking,
)

MARKING_ID = "marking-definition--613f2e26-407d-48c7-9eca-b8e91df99dc9"
TLP_GREEN = TLPMarking(level="green")
TLP_RED = TLPMarking(level="red")
PAP_ID = "marking-definition--4a3b2c1d-0e9f-5a8b-9c7d-6e5f4a3b2c1d"
IPV4 = IPV4Address(value="1.2.3.4")


def _ipv4(**extra: Any) -> dict[str, Any]:
    return {"id": IPV4.id, "type": "ipv4-addr", "value": "1.2.3.4", **extra}


def _match(
    event_id: str, value: str, org: str = "CIRCL", event_tags: tuple[str, ...] = ()
) -> MispMatch:
    return MispMatch(
        event={
            "id": event_id,
            "info": f"Event {event_id}",
            "date": "2026-03-01",
            "threat_level_id": "2",
            "Orgc": {"name": org},
            "Org": {"name": org},
            "Tag": [{"name": f"event-tag-{event_id}"}]
            + [{"name": tag} for tag in event_tags],
        },
        attributes=[
            {
                "id": f"{event_id}01",
                "event_id": event_id,
                "category": "Network activity",
                "type": "ip-dst",
                "value": value,
                "Tag": [{"name": f"attribute-tag-{event_id}"}],
            }
        ],
    )


def _processor(matches: list[MispMatch], **misp: Any) -> MispProcessor:
    processor = MispProcessor()
    processor.inject_dependencies(settings=build_settings(**misp))
    processor.post_init()
    processor.client = MagicMock()
    processor.client.search.return_value = matches
    return processor


def _process(processor: MispProcessor, message) -> list:
    return processor.transform(data=processor.collect(message), message=message)


def _of_type(objects: list, model: type) -> list:
    return [obj for obj in objects if isinstance(obj, model)]


def test_observable_is_enriched():
    processor = _processor([_match("10", "1.2.3.4"), _match("20", "1.2.3.4")])
    message = build_message(_ipv4(object_marking_refs=[MARKING_ID]), "IPv4-Addr")

    objects = _process(processor, message)

    processor.client.search.assert_called_once_with(["1.2.3.4"])
    assert _of_type(objects, OrganizationAuthor) == [processor.converter_to_stix.author]
    [entity] = _of_type(objects, IPV4Address)
    assert entity.id == IPV4.id
    assert entity.author is None
    assert entity.markings is None
    assert [reference.url for reference in entity.external_references] == [
        "https://misp.example.com/events/view/10",
        "https://misp.example.com/events/view/20",
    ]
    assert entity.labels == ["attribute-tag-10", "attribute-tag-20"]
    notes = _of_type(objects, Note)
    assert [note.abstract for note in notes] == [
        'MISP match: 1.2.3.4 in "Event 10"',
        'MISP match: 1.2.3.4 in "Event 20"',
    ]
    for note in notes:
        assert [obj.id for obj in note.objects] == [IPV4.id]
        assert [marking.id for marking in note.markings] == [MARKING_ID]
    assert _of_type(objects, Report) == []


@pytest.mark.parametrize(
    "attribute_tags, event_tags, expected",
    [
        pytest.param(False, False, None, id="no_labels"),
        pytest.param(False, True, ["event-tag-10"], id="event_tags_only"),
        pytest.param(True, True, ["attribute-tag-10", "event-tag-10"], id="both"),
    ],
)
def test_labels_follow_configuration(attribute_tags, event_tags, expected):
    processor = _processor(
        [_match("10", "1.2.3.4")],
        import_attribute_tags_as_labels=attribute_tags,
        import_associated_events_tags_as_labels=event_tags,
    )

    objects = _process(processor, build_message(_ipv4(), "IPv4-Addr"))

    [entity] = _of_type(objects, IPV4Address)
    assert entity.labels == expected


def test_reports_are_created_when_import_events_is_enabled():
    processor = _processor([_match("10", "1.2.3.4")], import_events=True)

    objects = _process(processor, build_message(_ipv4(), "IPv4-Addr"))

    [report] = _of_type(objects, Report)
    assert [obj.id for obj in report.objects] == [IPV4.id]


def test_filtered_out_events_produce_nothing():
    processor = _processor(
        [_match("10", "1.2.3.4", org="CIRCL"), _match("20", "1.2.3.4", org="Other")],
        event_filter_creator_orgs="CIRCL",
    )

    objects = _process(processor, build_message(_ipv4(), "IPv4-Addr"))

    [entity] = _of_type(objects, IPV4Address)
    assert [reference.source_name for reference in entity.external_references] == [
        "MISP Event #10"
    ]
    assert entity.labels == ["attribute-tag-10"]
    assert len(_of_type(objects, Note)) == 1


def test_every_event_filtered_out_produces_nothing():
    processor = _processor(
        [_match("10", "1.2.3.4", org="Other")], event_filter_creator_orgs="CIRCL"
    )

    assert _process(processor, build_message(_ipv4(), "IPv4-Addr")) == []


def test_file_looks_up_every_hash():
    processor = _processor([_match("10", "d41d8cd98f00b204e9800998ecf8427e")])
    hashes = {
        "MD5": "d41d8cd98f00b204e9800998ecf8427e",
        "SHA-256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    }
    stix_file = {"id": File(hashes=hashes).id, "type": "file", "hashes": hashes}

    objects = _process(processor, build_message(stix_file, "StixFile"))

    processor.client.search.assert_called_once_with(
        [
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "d41d8cd98f00b204e9800998ecf8427e",
        ]
    )
    [entity] = _of_type(objects, File)
    assert entity.id == stix_file["id"]
    [note] = _of_type(objects, Note)
    assert note.abstract == 'MISP match: d41d8cd98f00b204e9800998ecf8427e in "Event 10"'


def test_indicator_keeps_the_enrichment_of_every_pattern_value():
    processor = _processor([_match("10", "1.2.3.4"), _match("20", "evil.com")])
    pattern = "[ipv4-addr:value = '1.2.3.4'] OR [domain-name:value = 'evil.com']"
    indicator = Indicator(name="Indicator", pattern=pattern, pattern_type="stix")
    stix_indicator = {
        "id": indicator.id,
        "type": "indicator",
        "name": "Indicator",
        "pattern_type": "stix",
        "pattern": pattern,
        "valid_from": "2026-01-02T03:04:05Z",
    }

    objects = _process(processor, build_message(stix_indicator, "Indicator"))

    processor.client.search.assert_called_once_with(["1.2.3.4", "evil.com"])
    [entity] = _of_type(objects, Indicator)
    assert entity.id == indicator.id
    assert entity.valid_from.isoformat() == "2026-01-02T03:04:05+00:00"
    assert len(entity.external_references) == 2
    assert entity.labels == ["attribute-tag-10", "attribute-tag-20"]
    assert [note.abstract for note in _of_type(objects, Note)] == [
        'MISP match: 1.2.3.4 in "Event 10"',
        'MISP match: evil.com in "Event 20"',
    ]


def test_non_stix_indicator_is_not_looked_up():
    processor = _processor([])
    indicator = {
        "id": "indicator--0e9f8a7b-6c5d-4e3f-a2b1-c0d9e8f7a6b5",
        "type": "indicator",
        "name": "Yara rule",
        "pattern_type": "yara",
        "pattern": "rule a { condition: true }",
    }

    assert _process(processor, build_message(indicator, "Indicator")) == []
    processor.client.search.assert_not_called()


def test_no_match_produces_nothing():
    processor = _processor([])

    assert _process(processor, build_message(_ipv4(), "IPv4-Addr")) == []


def test_misp_error_fails_the_enrichment():
    processor = _processor([])
    processor.client.search.side_effect = DataRetrievalError("MISP down")

    with pytest.raises(DataRetrievalError):
        processor.collect(build_message(_ipv4(), "IPv4-Addr"))


def _tlp(level: str) -> dict:
    return {"definition_type": "TLP", "definition": f"TLP:{level.upper()}"}


def test_tlp_tags_are_never_labels():
    processor = _processor(
        [_match("10", "1.2.3.4", event_tags=("tlp:clear", "pap:green"))],
        import_associated_events_tags_as_labels=True,
    )

    objects = _process(processor, build_message(_ipv4(), "IPv4-Addr"))

    [entity] = _of_type(objects, IPV4Address)
    assert entity.labels == ["attribute-tag-10", "event-tag-10"]
    [note] = _of_type(objects, Note)
    assert note.markings is None


def test_event_more_restricted_than_the_entity_is_marked_and_stripped():
    processor = _processor(
        [_match("10", "1.2.3.4", event_tags=("tlp:amber",))],
        import_associated_events_tags_as_labels=True,
        import_events=True,
    )

    objects = _process(processor, build_message(_ipv4(), "IPv4-Addr"))

    [entity] = _of_type(objects, IPV4Address)
    assert entity.labels is None
    [reference] = entity.external_references
    assert reference.description == "MISP event 10"
    [tlp_amber] = _of_type(objects, TLPMarking)
    assert tlp_amber.level == "amber"
    for note_or_report in _of_type(objects, Note) + _of_type(objects, Report):
        assert note_or_report.markings == [tlp_amber]


def test_event_tlp_replaces_only_the_tlp_of_the_entity():
    processor = _processor([_match("10", "1.2.3.4", event_tags=("tlp:red",))])
    message = build_message(
        _ipv4(object_marking_refs=[TLP_GREEN.id, PAP_ID]),
        "IPv4-Addr",
        object_marking=[_tlp("green"), {"definition_type": "PAP"}],
    )

    objects = _process(processor, message)

    [note] = _of_type(objects, Note)
    assert [marking.id for marking in note.markings] == [PAP_ID, TLP_RED.id]


def test_event_less_restricted_than_the_entity_keeps_the_entity_markings():
    processor = _processor([_match("10", "1.2.3.4", event_tags=("tlp:amber",))])
    message = build_message(
        _ipv4(object_marking_refs=[TLP_RED.id]),
        "IPv4-Addr",
        object_marking=[_tlp("red")],
    )

    objects = _process(processor, message)

    [entity] = _of_type(objects, IPV4Address)
    assert entity.labels == ["attribute-tag-10"]
    assert entity.external_references[0].description == "Event 10"
    assert _of_type(objects, TLPMarking) == []
    [note] = _of_type(objects, Note)
    assert [marking.id for marking in note.markings] == [TLP_RED.id]
