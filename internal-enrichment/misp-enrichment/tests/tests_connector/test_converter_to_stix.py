import pytest
from conftest import build_message
from connector.converter_to_stix import ConverterToStix, label_names, misp_tlp
from connector.misp_client import MispMatch
from connectors_sdk.models import File, IPV4Address, Reference

ENTITY = Reference(id=IPV4Address(value="1.2.3.4").id)
MARKING = Reference(id="marking-definition--f88d31f6-486f-44da-b317-01333bde0b82")


def _match(comment: str = "Seen in phishing campaign") -> MispMatch:
    return MispMatch(
        event={
            "id": "42",
            "info": "Emotet campaign",
            "date": "2026-03-01",
            "threat_level_id": "1",
            "Tag": [{"name": "tlp:green"}, {"name": "malware:emotet"}],
            "Attribute": [
                {
                    "category": "External analysis",
                    "type": "comment",
                    "value": "Analyst view",
                },
                {"category": "Network activity", "type": "ip-dst", "value": "1.2.3.4"},
            ],
            "Object": [
                {
                    "Attribute": [
                        {
                            "category": "External analysis",
                            "type": "comment",
                            "value": "Object comment",
                        }
                    ]
                }
            ],
        },
        attributes=[
            {
                "id": "1001",
                "category": "Network activity",
                "type": "ip-dst",
                "value": "1.2.3.4",
                "first_seen": None,
                "last_seen": "2026-03-02T00:00:00+00:00",
                "to_ids": True,
                "object_id": "0",
                "comment": comment,
                "Tag": [{"name": "kill-chain:c2"}],
            }
        ],
    )


def test_enrich_entity_adds_only_the_new_external_references_and_labels():
    converter = ConverterToStix("https://misp.example.com/")
    entity = {"id": ENTITY.id, "type": "ipv4-addr", "value": "1.2.3.4"}
    other_match = MispMatch(event={"id": "43", "info": "Other"})

    enriched = converter.enrich_entity(
        "IPv4-Addr",
        build_message(entity, "IPv4-Addr").stix_entity,
        [
            converter.create_external_reference(_match()),
            converter.create_external_reference(other_match),
            converter.create_external_reference(_match()),
        ],
        ["new"],
    )

    assert enriched.id == ENTITY.id
    assert enriched.labels == ["new"]
    assert enriched.author is None
    assert enriched.markings is None
    assert [
        (reference.source_name, reference.url, reference.description)
        for reference in enriched.external_references
    ] == [
        (
            "MISP Event #42",
            "https://misp.example.com/events/view/42",
            "Emotet campaign",
        ),
        ("MISP Event #43", "https://misp.example.com/events/view/43", "Other"),
    ]


def test_enrich_entity_ignores_an_unknown_entity_type():
    converter = ConverterToStix("https://misp.example.com")

    assert converter.enrich_entity("Malware", None, [], []) is None


def test_enrich_file_keeps_its_name_and_id():
    converter = ConverterToStix("https://misp.example.com")
    file = File(hashes={"MD5": "d41d8cd98f00b204e9800998ecf8427e"}, name="evil.exe")
    stix_file = {
        "id": file.id,
        "type": "file",
        "name": "evil.exe",
        "hashes": {"MD5": "d41d8cd98f00b204e9800998ecf8427e"},
    }

    enriched = converter.enrich_entity(
        "StixFile", build_message(stix_file, "StixFile").stix_entity, [], []
    )

    assert enriched.id == file.id


def test_restricted_external_reference_leaves_out_the_event_name():
    converter = ConverterToStix("https://misp.example.com")

    reference = converter.create_external_reference(_match(), restricted=True)

    assert reference.url == "https://misp.example.com/events/view/42"
    assert reference.description == "MISP event 42"


def test_label_names_leave_out_the_markings():
    tags = [{"name": "TLP:Amber"}, {"name": "pap:red"}, {"name": "malware:emotet"}]

    assert label_names(tags) == ["malware:emotet"]


@pytest.mark.parametrize(
    "event_tags, attribute_tags, expected",
    [
        pytest.param([], [], None, id="no_tlp"),
        pytest.param(["tlp:white"], [], "clear", id="white_is_clear"),
        pytest.param(["tlp:green"], ["TLP:AMBER+STRICT"], "amber+strict", id="max"),
        pytest.param(["tlp:red", "tlp:green"], [], "red", id="red"),
        pytest.param(["tlp:ex:chemical"], [], None, id="custom_ignored"),
    ],
)
def test_misp_tlp_is_the_most_restrictive_tag(event_tags, attribute_tags, expected):
    match = MispMatch(
        event={"id": "1", "Tag": [{"name": tag} for tag in event_tags]},
        attributes=[{"Tag": [{"name": tag} for tag in attribute_tags]}],
    )

    assert misp_tlp(match) == expected


def test_create_report_id_is_the_one_of_the_misp_import_connector():
    from pycti import Report as PyctiReport

    report = ConverterToStix("https://misp.example.com").create_report(
        _match(), ENTITY, []
    )

    assert report.id == PyctiReport.generate_id(
        name="Emotet campaign", published=report.publication_date
    )


def test_create_note():
    converter = ConverterToStix("https://misp.example.com")

    note = converter.create_note(_match(), ["1.2.3.4"], ENTITY, [MARKING])

    assert note.abstract == 'MISP match: 1.2.3.4 in "Emotet campaign"'
    assert note.objects == [ENTITY]
    assert note.markings == [MARKING]
    assert note.author == converter.author
    assert note.content == "\n".join(
        [
            "#### Attribute #1001\n",
            "- **Category**: Network activity",
            "- **Type**: ip-dst",
            "- **Value**: `1.2.3.4`",
            "- **First Seen**: N/A",
            "- **Last Seen**: 2026-03-02T00:00:00+00:00",
            "- **To IDS**: Yes",
            "- **Comment**: Seen in phishing campaign",
            "- **Tags**: kill-chain:c2",
            "",
            "### Event: Emotet campaign\n",
            "- **Threat level**: High",
            "- **Tags**: tlp:green, malware:emotet",
            "- **URL**: [https://misp.example.com/events/view/42](https://misp.example.com/events/view/42)",
            "- **Analysis comments**:",
            "  - Analyst view",
            "  - Object comment",
        ]
    )


def test_note_id_is_deterministic():
    converter = ConverterToStix("https://misp.example.com")

    first = converter.create_note(_match(), ["1.2.3.4"], ENTITY, [])
    second = converter.create_note(_match(), ["1.2.3.4"], ENTITY, [])

    assert first.id == second.id


def test_comment_regex_keeps_matching_comment():
    converter = ConverterToStix("https://misp.example.com", "(?i)phishing")

    note = converter.create_note(_match(), ["1.2.3.4"], ENTITY, [])

    assert "- **Comment**: Seen in phishing campaign" in note.content


def test_comment_regex_drops_only_the_comment_line():
    converter = ConverterToStix("https://misp.example.com", "^SOC:")

    note = converter.create_note(_match(), ["1.2.3.4"], ENTITY, [])

    assert "**Comment**" not in note.content
    assert "- **Tags**: kill-chain:c2" in note.content
    assert "  - Analyst view" in note.content


def test_create_report():
    converter = ConverterToStix("https://misp.example.com")

    report = converter.create_report(_match(), ENTITY, [MARKING])

    assert report.name == "Emotet campaign"
    assert report.objects == [ENTITY]
    assert report.markings == [MARKING]
    assert report.labels == ["malware:emotet"]
    assert report.publication_date.isoformat().startswith("2026-03-01")
    assert (
        report.external_references[0].url == "https://misp.example.com/events/view/42"
    )
    assert report.id == converter.create_report(_match(), ENTITY, []).id
