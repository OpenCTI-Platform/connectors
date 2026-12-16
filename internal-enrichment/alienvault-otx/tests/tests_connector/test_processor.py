import json
import logging
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, call

import pytest
from connector import AlienVaultOtxProcessor
from connector.processor import OtxLookup
from connector.summary_note import NOTE_TITLE, render_summary
from connectors_sdk import EnrichmentMessage
from connectors_sdk.exceptions.error import DataRetrievalError
from connectors_sdk.models import (
    URL,
    City,
    Country,
    DomainName,
    IPV4Address,
    Note,
    Relationship,
    TLPMarking,
)
from otx_client import OtxClient, OtxGeneral
from pycti import Identity, Location
from pycti import Note as PyctiNote
from pycti import StixCoreRelationship

RESOURCES = Path(__file__).parent.parent / "resources"
OCTI_ID = "0b7e1c5a-3f2d-4e6a-9b8c-1d2e3f4a5b6c"
SUBDOMAIN = "www.malicious.example"

# Entity type, SDK model, observable value, OTX section, OTX page URL of the value, fixture
CASES = {
    "IPv4-Addr": (
        IPV4Address,
        "192.0.2.10",
        "IPv4",
        "https://otx.alienvault.com/indicator/ip/192.0.2.10",
        "general_ipv4_known.json",
    ),
    "Domain-Name": (
        DomainName,
        "malicious.example",
        "domain",
        "https://otx.alienvault.com/indicator/domain/malicious.example",
        "general_domain_known.json",
    ),
    "Url": (
        URL,
        "http://malicious.example/payload.bin?id=1",
        "url",
        "https://otx.alienvault.com/indicator/url/"
        "http%3A%2F%2Fmalicious.example%2Fpayload.bin%3Fid%3D1",
        "general_url_known.json",
    ),
}


def load_general(name: str) -> OtxGeneral:
    return OtxGeneral.model_validate_json((RESOURCES / name).read_text())


@pytest.fixture
def processor(make_settings) -> AlienVaultOtxProcessor:
    """A processor wired as the connector does, with a mocked OTX client."""
    processor = AlienVaultOtxProcessor()
    processor.inject_dependencies(settings=make_settings())
    processor.post_init()
    processor.client = MagicMock(spec=OtxClient)
    return processor


def _make_message(
    entity_type: str = "IPv4-Addr",
    value: str | None = None,
    tlp_levels: tuple[str, ...] = (),
) -> EnrichmentMessage:
    model, default_value, *_ = CASES[entity_type]
    value = value or default_value
    stix_entity = {
        "type": entity_type.lower(),
        "id": model(value=value).to_stix2_object().id,
        "value": value,
    }
    return EnrichmentMessage.model_validate(
        {
            "enrichment_entity": {
                "id": OCTI_ID,
                "entity_type": entity_type,
                "objectMarking": [
                    {"definition_type": "TLP", "definition": tlp} for tlp in tlp_levels
                ],
            },
            "stix_entity": stix_entity,
            "stix_objects": [stix_entity],
            "from_playbook": False,
        }
    )


def _stix(objects: list[Any]) -> list[dict[str, Any]]:
    return [json.loads(obj.to_stix2_object().serialize()) for obj in objects]


def test_processor_declares_the_handled_entity_types():
    assert AlienVaultOtxProcessor.handled_entity_types == frozenset(
        {"IPv4-Addr", "Domain-Name", "Url"}
    )


@pytest.mark.parametrize(
    "entity_type, expected",
    [
        ("IPv4-Addr", True),
        ("ipv4-addr", True),
        ("Domain-Name", True),
        ("Url", True),
        ("IPv6-Addr", False),
        ("StixFile", False),
    ],
)
def test_processor_can_process_only_handled_entity_types(entity_type, expected):
    processor = AlienVaultOtxProcessor()

    assert processor.can_process(_make_message_of_type(entity_type)) is expected


def _make_message_of_type(entity_type: str) -> EnrichmentMessage:
    stix_entity = {"type": entity_type.lower(), "id": f"{entity_type.lower()}--x"}
    return EnrichmentMessage.model_validate(
        {
            "enrichment_entity": {"id": OCTI_ID, "entity_type": entity_type},
            "stix_entity": stix_entity,
            "stix_objects": [stix_entity],
            "from_playbook": False,
        }
    )


class TestPostInit:
    def test_builds_the_client_from_the_settings(self, make_settings):
        processor = AlienVaultOtxProcessor()
        processor.inject_dependencies(settings=make_settings())

        processor.post_init()

        assert isinstance(processor.client, OtxClient)
        assert processor.client.session_headers == {"X-OTX-API-KEY": "test-api-key"}

    def test_author_is_the_one_of_the_alienvault_external_import(self, processor):
        author = processor.author.to_stix2_object()

        assert author.name == "AlienVault"
        assert author.identity_class == "organization"
        assert author.id == Identity.generate_id("AlienVault", "organization")

    def test_marking_is_tlp_clear(self, processor):
        marking = processor.tlp_marking.to_stix2_object()

        assert marking["x_opencti_definition"] == "TLP:CLEAR"


class TestCollect:
    @pytest.mark.parametrize("entity_type", list(CASES))
    def test_fetches_the_general_section_of_the_entity_value(
        self, processor, entity_type
    ):
        _, value, section, _, fixture = CASES[entity_type]
        general = load_general(fixture)
        processor.client.get_general.return_value = general

        result = processor.collect(_make_message(entity_type))

        assert isinstance(result, OtxLookup)
        assert result.section == section
        assert result.general is general
        processor.client.get_general.assert_called_once_with(section, value)

    @pytest.mark.parametrize("entity_type", list(CASES))
    def test_returns_none_when_otx_does_not_have_the_indicator(
        self, processor, entity_type
    ):
        processor.client.get_general.return_value = None

        assert processor.collect(_make_message(entity_type)) is None
        # No fallback after a 400 or a 404
        processor.client.get_general.assert_called_once()

    @pytest.mark.parametrize("entity_type", ["IPv4-Addr", "Url"])
    def test_no_fallback_for_an_unknown_ipv4_or_url(self, processor, entity_type):
        processor.client.get_general.return_value = load_general(
            "general_ipv4_unknown.json"
        )

        result = processor.collect(_make_message(entity_type))

        assert result.general.pulse_info.count == 0
        processor.client.get_general.assert_called_once()

    def test_known_domain_does_not_query_hostname(self, processor):
        general = load_general("general_domain_known.json")
        processor.client.get_general.return_value = general

        result = processor.collect(_make_message("Domain-Name"))

        assert result == OtxLookup("domain", general)
        assert result.section == "domain"
        processor.client.get_general.assert_called_once_with(
            "domain", "malicious.example"
        )

    def test_domain_without_pulse_falls_back_on_hostname(self, processor):
        domain = load_general("general_domain_unknown.json")
        hostname = load_general("general_hostname_known.json")
        processor.client.get_general.side_effect = [domain, hostname]

        result = processor.collect(_make_message("Domain-Name", SUBDOMAIN))

        assert result == OtxLookup("hostname", hostname)
        assert result.section == "hostname"
        assert processor.client.get_general.call_args_list == [
            call("domain", SUBDOMAIN),
            call("hostname", SUBDOMAIN),
        ]

    def test_domain_without_pulse_in_both_sections_gives_no_pulse(self, processor):
        domain = load_general("general_domain_unknown.json")
        processor.client.get_general.side_effect = [domain, domain]

        result = processor.collect(_make_message("Domain-Name", SUBDOMAIN))

        assert result.general.pulse_info.count == 0
        assert processor.client.get_general.call_count == 2

    def test_hostname_rejected_by_otx_keeps_the_domain_answer(self, processor):
        domain = load_general("general_domain_unknown.json")
        processor.client.get_general.side_effect = [domain, None]

        result = processor.collect(_make_message("Domain-Name", SUBDOMAIN))

        assert result == OtxLookup("domain", domain)
        assert result.section == "domain"

    def test_domain_rejected_by_otx_does_not_query_hostname(self, processor):
        processor.client.get_general.return_value = None

        assert processor.collect(_make_message("Domain-Name", SUBDOMAIN)) is None
        processor.client.get_general.assert_called_once_with("domain", SUBDOMAIN)

    def test_lets_the_fallback_error_through_unwrapped(self, processor):
        error = DataRetrievalError("Failed to fetch the OTX hostname")
        processor.client.get_general.side_effect = [
            load_general("general_domain_unknown.json"),
            error,
        ]

        with pytest.raises(DataRetrievalError) as err:
            processor.collect(_make_message("Domain-Name", SUBDOMAIN))

        assert err.value is error

    def test_lets_the_client_error_through_unwrapped(self, processor):
        error = DataRetrievalError("Failed to fetch the OTX IPv4 192.0.2.10")
        processor.client.get_general.side_effect = error

        with pytest.raises(DataRetrievalError) as err:
            processor.collect(_make_message())

        assert err.value is error

    def test_logs_the_lookup_at_debug_with_the_message_context(
        self, processor, caplog: pytest.LogCaptureFixture
    ):
        caplog.set_level(logging.DEBUG)
        processor.client.get_general.return_value = None

        processor.collect(_make_message())

        assert [
            getattr(record, "attributes", None)
            for record in caplog.records
            if record.levelno == logging.DEBUG
            and record.getMessage() == "Fetching the OTX general section"
        ] == [
            {
                "octi_id": OCTI_ID,
                "octi_entity_type": "IPv4-Addr",
                "from_playbook": False,
                "section": "IPv4",
            }
        ]

    def test_logs_the_hostname_fallback_at_debug_with_its_section(
        self, processor, caplog: pytest.LogCaptureFixture
    ):
        caplog.set_level(logging.DEBUG)
        processor.client.get_general.side_effect = [
            load_general("general_domain_unknown.json"),
            load_general("general_hostname_known.json"),
        ]

        processor.collect(_make_message("Domain-Name", SUBDOMAIN))

        assert [
            getattr(record, "attributes", None)
            for record in caplog.records
            if record.levelno == logging.DEBUG
            and record.getMessage()
            == "Domain unknown to OTX, looking it up as a hostname"
        ] == [
            {
                "octi_id": OCTI_ID,
                "octi_entity_type": "Domain-Name",
                "from_playbook": False,
                "section": "hostname",
            }
        ]

    def test_negative_pulse_count_is_unknown_and_falls_back_on_hostname(
        self, processor
    ):
        domain = OtxGeneral.model_validate({"pulse_info": {"count": -1}})
        hostname = load_general("general_hostname_known.json")
        processor.client.get_general.side_effect = [domain, hostname]

        result = processor.collect(_make_message("Domain-Name", SUBDOMAIN))

        assert result == OtxLookup("hostname", hostname)
        assert result.section == "hostname"
        assert processor.client.get_general.call_count == 2


def _lookup(fixture: str, entity_type: str | None = None) -> OtxLookup:
    """The lookup of a fixture, on the section of the entity type.

    Without an entity type, the lookup is the one of the `hostname` section.
    """
    section = CASES[entity_type][2] if entity_type else "hostname"
    return OtxLookup(section, load_general(fixture))


def _pulses_with_tlps(*tlps: str | None) -> OtxLookup:
    """A lookup of the `url` section with one pulse per TLP given."""
    return OtxLookup(
        "url",
        OtxGeneral.model_validate(
            {
                "pulse_info": {
                    "count": len(tlps),
                    "pulses": [
                        {"id": str(i), "TLP": tlp} for i, tlp in enumerate(tlps)
                    ],
                }
            }
        ),
    )


class TestTransform:
    @pytest.mark.parametrize("entity_type", list(CASES))
    def test_known_indicator_gives_author_marking_observable_and_note(
        self, processor, entity_type
    ):
        model, _, _, _, fixture = CASES[entity_type]

        result = processor.transform(
            _lookup(fixture, entity_type), _make_message(entity_type)
        )

        # The IPv4 fixture holds a TLP:GREEN pulse, so its note marking comes after the
        # note, and an IPv4 address also gets the country of its fixture and the link
        assert len(result) == (7 if entity_type == "IPv4-Addr" else 4)
        assert result[0] is processor.author
        assert result[1] is processor.tlp_marking
        assert isinstance(result[2], model)
        assert isinstance(result[3], Note)
        if entity_type == "IPv4-Addr":
            assert result[3].markings == [GREEN] == [result[4]]
        else:
            assert result[3].markings == [processor.tlp_marking]

    @pytest.mark.parametrize("entity_type", list(CASES))
    def test_observable_has_the_id_of_the_entity_and_the_otx_reference(
        self, processor, entity_type
    ):
        _, value, _, page_url, fixture = CASES[entity_type]
        message = _make_message(entity_type)

        observable = processor.transform(_lookup(fixture, entity_type), message)[2]

        stix = json.loads(observable.to_stix2_object().serialize())
        assert stix["id"] == message.stix_entity.id
        assert stix["value"] == value
        assert stix["extensions"][next(iter(stix["extensions"]))][
            "external_references"
        ] == [{"source_name": "AlienVault OTX", "url": page_url}]

    def test_domain_known_through_hostname_links_to_the_hostname_page(self, processor):
        message = _make_message("Domain-Name", SUBDOMAIN)

        observable = processor.transform(
            _lookup("general_hostname_known.json"), message
        )[2]

        stix = json.loads(observable.to_stix2_object().serialize())
        assert stix["value"] == SUBDOMAIN
        assert stix["extensions"][next(iter(stix["extensions"]))][
            "external_references"
        ] == [
            {
                "source_name": "AlienVault OTX",
                "url": f"https://otx.alienvault.com/indicator/hostname/{SUBDOMAIN}",
            }
        ]

    def test_hostname_answer_without_pulse_gives_nothing(self, processor):
        lookup = OtxLookup("hostname", load_general("general_domain_unknown.json"))

        assert processor.transform(lookup, _make_message("Domain-Name")) == []

    def test_transform_makes_no_network_call(self, processor):
        processor.transform(_lookup("general_hostname_known.json"), _make_message())

        assert processor.client.mock_calls == []

    def test_observable_leaves_the_author_and_markings_of_the_entity_untouched(
        self, processor
    ):
        observable = processor.transform(
            _lookup("general_ipv4_known.json", "IPv4-Addr"), _make_message()
        )[2]

        stix = json.loads(observable.to_stix2_object().serialize())
        assert "object_marking_refs" not in stix
        assert "created_by_ref" not in json.dumps(stix)

    def test_unknown_indicator_gives_nothing(self, processor):
        lookup = _lookup("general_ipv4_unknown.json", "IPv4-Addr")
        assert lookup.general.pulse_info.count == 0

        assert processor.transform(lookup, _make_message()) == []

    def test_negative_pulse_count_gives_nothing(self, processor):
        lookup = OtxLookup(
            "IPv4", OtxGeneral.model_validate({"pulse_info": {"count": -1}})
        )

        assert processor.transform(lookup, _make_message()) == []

    def test_no_data_gives_nothing(self, processor):
        assert processor.transform(None, _make_message()) == []

    @pytest.mark.parametrize("entity_type", list(CASES))
    def test_note_is_attached_to_the_observable_with_the_summary(
        self, processor, entity_type
    ):
        _, value, _, _, fixture = CASES[entity_type]
        lookup = _lookup(fixture, entity_type)
        message = _make_message(entity_type)

        observable, note = processor.transform(lookup, message)[2:4]

        stix = json.loads(note.to_stix2_object().serialize())
        assert stix["type"] == "note"
        assert stix["abstract"] == NOTE_TITLE == "AlienVault OTX Enrichment Results"
        assert stix["content"] == render_summary(
            lookup.section, lookup.general, indicator=value
        )
        assert stix["object_refs"] == [message.stix_entity.id] == [observable.id]
        assert stix["created_by_ref"] == Identity.generate_id(
            "AlienVault", "organization"
        )
        assert stix["object_marking_refs"] == [note.markings[0].id]

    def test_note_has_no_created_date_of_its_own(self, processor):
        note = processor.transform(
            _lookup("general_ipv4_known.json", "IPv4-Addr"), _make_message()
        )[3]

        assert note.created is None

    def test_note_uses_the_section_that_answered(self, processor):
        note = processor.transform(
            _lookup("general_hostname_known.json"),
            _make_message("Domain-Name", SUBDOMAIN),
        )[3]

        assert "- **Type**: hostname" in note.content
        assert "Geolocation" not in note.content

    def test_note_id_is_the_pycti_one_of_its_content(self, processor):
        lookup = _lookup("general_ipv4_known.json", "IPv4-Addr")

        first = processor.transform(lookup, _make_message())[3]
        second = processor.transform(lookup, _make_message())[3]

        expected = PyctiNote.generate_id(
            content=render_summary(
                lookup.section, lookup.general, indicator="192.0.2.10"
            ),
            created=None,
            abstract=NOTE_TITLE,
        )
        assert first.id == second.id == expected
        assert first.to_stix2_object().id == second.to_stix2_object().id == expected

    def test_two_observables_with_the_same_summary_get_different_notes(self, processor):
        lookup = _lookup("general_domain_known.json", "Domain-Name")
        # A summary with nothing but its `General` section, shared by many domains
        bare = OtxLookup(
            lookup.section,
            OtxGeneral.model_validate({"pulse_info": {"count": 1}}),
        )

        first = processor.transform(bare, _make_message("Domain-Name"))[3]
        second = processor.transform(
            bare, _make_message("Domain-Name", "other.example")
        )[3]

        assert first.content == (
            "## General\n\n- **Indicator**: malicious.example\n- **Type**: domain"
        )
        assert second.content == (
            "## General\n\n- **Indicator**: other.example\n- **Type**: domain"
        )
        assert first.id != second.id

    def test_note_id_does_not_depend_on_the_order_of_the_pulses(self, processor):
        lookup = _lookup("general_ipv4_known.json", "IPv4-Addr")
        pulses = lookup.general.pulse_info.pulses
        reordered = OtxLookup(
            lookup.section,
            lookup.general.model_copy(
                update={
                    "pulse_info": lookup.general.pulse_info.model_copy(
                        update={"pulses": list(reversed(pulses))}
                    )
                }
            ),
        )

        first = processor.transform(lookup, _make_message())[3]
        second = processor.transform(reordered, _make_message())[3]

        assert first.id == second.id

    def test_note_id_changes_when_the_otx_data_changes(self, processor):
        lookup = _lookup("general_ipv4_known.json", "IPv4-Addr")
        changed = OtxLookup(
            lookup.section,
            lookup.general.model_copy(update={"reputation": 5}),
        )

        first = processor.transform(lookup, _make_message())[3]
        second = processor.transform(changed, _make_message())[3]

        assert first.content != second.content
        assert first.id != second.id

    @pytest.mark.parametrize("entity_type", list(CASES))
    def test_every_reference_of_the_result_resolves_in_the_bundle(
        self, processor, entity_type
    ):
        _, _, _, _, fixture = CASES[entity_type]
        message = _make_message(entity_type)

        result = processor.transform(_lookup(fixture, entity_type), message)

        objects = _stix(result)
        ids = {obj["id"] for obj in objects}
        assert len(ids) == len(objects)
        assert objects[0]["id"] == Identity.generate_id("AlienVault", "organization")
        refs = [
            ref
            for obj in objects
            for key, value in obj.items()
            if key.endswith(("_ref", "_refs"))
            for ref in (value if isinstance(value, list) else [value])
        ]
        assert all(ref in ids for ref in refs)


def _ipv4_lookup(**update: Any) -> OtxLookup:
    """The IPv4 lookup of the fixture (country `Netherlands`, no city), updated."""
    lookup = _lookup("general_ipv4_known.json", "IPv4-Addr")
    return OtxLookup(
        lookup.section,
        lookup.general.model_copy(update=update),
    )


# The marking of the note of the IPv4 fixture, which holds a TLP:GREEN pulse. It
# follows the note in the result.
GREEN = TLPMarking(level="green")


def _located(result: list[Any]) -> tuple[list[Any], list[Any]]:
    """The locations and the relationships that follow the note of a result."""
    extra = result[4:]
    return (
        [obj for obj in extra if isinstance(obj, (Country, City))],
        [obj for obj in extra if isinstance(obj, Relationship)],
    )


class TestGeolocation:
    def test_country_has_the_pycti_id_of_its_name(self, processor):
        result = processor.transform(_ipv4_lookup(), _make_message())

        countries = [obj for obj in result if isinstance(obj, Country)]
        assert len(countries) == 1
        assert countries[0].to_stix2_object().id == Location.generate_id(
            "Netherlands", "Country"
        )

    def test_city_has_the_pycti_id_of_its_name_without_coordinates(self, processor):
        result = processor.transform(
            _ipv4_lookup(city="Amsterdam"),
            _make_message(),
        )

        cities = [obj for obj in result if isinstance(obj, City)]
        assert len(cities) == 1
        assert cities[0].to_stix2_object().id == Location.generate_id(
            "Amsterdam", "City"
        )

    def test_gives_three_located_at_relationships_with_pycti_ids(self, processor):
        message = _make_message()

        result = processor.transform(_ipv4_lookup(city="Amsterdam"), message)

        ip_id = message.stix_entity.id
        country_id = Location.generate_id("Netherlands", "Country")
        city_id = Location.generate_id("Amsterdam", "City")
        relationships = [obj for obj in _stix(result) if obj["type"] == "relationship"]
        assert [(rel["source_ref"], rel["target_ref"]) for rel in relationships] == [
            (ip_id, country_id),
            (ip_id, city_id),
            (city_id, country_id),
        ]
        for rel in relationships:
            assert rel["relationship_type"] == "located-at"
            assert rel["id"] == StixCoreRelationship.generate_id(
                "located-at", rel["source_ref"], rel["target_ref"]
            )

    def test_new_objects_come_after_the_note(self, processor):
        result = processor.transform(_ipv4_lookup(city="Amsterdam"), _make_message())

        assert isinstance(result[3], Note)
        locations, relationships = _located(result)
        assert len(locations) == 2
        assert len(relationships) == 3
        assert result[4] == GREEN
        assert len(result) == 4 + 1 + 2 + 3

    def test_locations_and_relationships_carry_the_author_and_marking(self, processor):
        marking_id = processor.tlp_marking.to_stix2_object()["id"]

        result = processor.transform(_ipv4_lookup(city="Amsterdam"), _make_message())

        locations, relationships = _located(result)
        for obj in _stix([*locations, *relationships]):
            assert obj["created_by_ref"] == Identity.generate_id(
                "AlienVault", "organization"
            )
            assert obj["object_marking_refs"] == [marking_id]

    def test_relationships_have_no_times_and_no_description(self, processor):
        result = processor.transform(_ipv4_lookup(city="Amsterdam"), _make_message())

        for rel in (obj for obj in _stix(result) if obj["type"] == "relationship"):
            assert "start_time" not in rel
            assert "stop_time" not in rel
            assert "description" not in rel

    def test_without_city_only_the_ip_is_linked_to_the_country(self, processor):
        message = _make_message()

        result = processor.transform(_ipv4_lookup(city=None), message)

        locations, relationships = _located(result)
        assert [type(obj) for obj in locations] == [Country]
        stix = _stix(relationships)
        assert [(rel["source_ref"], rel["target_ref"]) for rel in stix] == [
            (message.stix_entity.id, Location.generate_id("Netherlands", "Country"))
        ]

    def test_without_country_the_ip_is_linked_to_the_city_only(self, processor):
        message = _make_message()

        result = processor.transform(
            _ipv4_lookup(city="Amsterdam", country_name=None), message
        )

        locations, relationships = _located(result)
        assert [type(obj) for obj in locations] == [City]
        stix = _stix(relationships)
        assert [(rel["source_ref"], rel["target_ref"]) for rel in stix] == [
            (message.stix_entity.id, Location.generate_id("Amsterdam", "City"))
        ]

    def test_without_country_nor_city_the_result_is_the_base_objects(self, processor):
        result = processor.transform(
            _ipv4_lookup(city=None, country_name=None), _make_message()
        )

        assert len(result) == 5
        assert result[:2] == [processor.author, processor.tlp_marking]
        assert isinstance(result[3], Note)
        assert result[4] == GREEN

    def test_region_alone_adds_nothing(self, processor):
        result = processor.transform(
            _ipv4_lookup(city=None, country_name=None, region="Noord-Holland"),
            _make_message(),
        )

        assert len(result) == 5

    @pytest.mark.parametrize("entity_type", ["Domain-Name", "Url"])
    def test_other_types_get_no_location_even_with_geolocation_data(
        self, processor, entity_type
    ):
        lookup = _lookup("general_ipv4_known.json", entity_type)
        assert lookup.general.country_name == "Netherlands"
        lookup = OtxLookup(
            lookup.section,
            lookup.general.model_copy(update={"city": "Amsterdam"}),
        )

        result = processor.transform(lookup, _make_message(entity_type))

        assert len(result) == 5
        assert not [o for o in result if isinstance(o, (Country, City, Relationship))]

    def test_hostname_section_gets_no_location_even_with_geolocation_data(
        self, processor
    ):
        lookup = _lookup("general_ipv4_known.json")
        assert lookup.section == "hostname"

        result = processor.transform(lookup, _make_message("Domain-Name", SUBDOMAIN))

        assert len(result) == 5
        assert not [o for o in result if isinstance(o, (Country, City, Relationship))]

    def test_ids_are_the_same_across_two_transforms(self, processor):
        lookup = _ipv4_lookup(city="Amsterdam")

        first = _stix(processor.transform(lookup, _make_message()))
        second = _stix(processor.transform(lookup, _make_message()))

        assert [obj["id"] for obj in first] == [obj["id"] for obj in second]
        assert len(first) == 10

    def test_every_reference_of_the_city_variant_resolves_in_the_bundle(
        self, processor
    ):
        objects = _stix(
            processor.transform(_ipv4_lookup(city="Amsterdam"), _make_message())
        )

        ids = {obj["id"] for obj in objects}
        assert len(ids) == len(objects)
        refs = [
            ref
            for obj in objects
            for key, value in obj.items()
            if key.endswith(("_ref", "_refs"))
            for ref in (value if isinstance(value, list) else [value])
        ]
        assert refs
        assert all(ref in ids for ref in refs)

    def test_transform_makes_no_client_call(self, processor):
        processor.transform(_ipv4_lookup(city="Amsterdam"), _make_message())

        assert processor.client.mock_calls == []


class TestNoteMarking:
    @pytest.mark.parametrize(
        "entity_tlps, pulse_tlps, expected",
        [
            ((), (None,), "clear"),
            ((), ("white", None), "clear"),
            ((), ("white", "green"), "green"),
            (("TLP:CLEAR",), ("green", "white"), "green"),
            (("TLP:AMBER",), ("white", "green"), "amber"),
            (("TLP:GREEN",), ("amber+strict",), "amber+strict"),
            (("TLP:AMBER+STRICT",), ("red",), "red"),
            (("TLP:RED", "TLP:GREEN"), ("white",), "red"),
            ((), ("AMBER",), "amber"),
        ],
    )
    def test_note_gets_the_most_restrictive_tlp_of_the_entity_and_the_pulses(
        self, processor, entity_tlps, pulse_tlps, expected
    ):
        result = processor.transform(
            _pulses_with_tlps(*pulse_tlps), _make_message("Url", tlp_levels=entity_tlps)
        )

        note = result[3]
        assert note.markings == [TLPMarking(level=expected)]
        markings = [obj for obj in result if isinstance(obj, TLPMarking)]
        if expected == "clear":
            assert markings == [processor.tlp_marking]
        else:
            # The TLP:CLEAR marking of the connector, then the one of the note
            assert markings == [processor.tlp_marking, note.markings[0]]
            assert result[4] is note.markings[0]

    def test_clear_note_reuses_the_marking_of_the_connector(self, processor):
        result = processor.transform(_pulses_with_tlps("white"), _make_message("Url"))

        assert result[3].markings[0] is processor.tlp_marking
        assert len(result) == 4

    @pytest.mark.parametrize("tlp", ["unknown", "TLP:EX:CHEMICAL"])
    def test_unknown_tlp_counts_as_clear(self, processor, tlp):
        result = processor.transform(
            _pulses_with_tlps(tlp, "green"), _make_message("Url", tlp_levels=(tlp,))
        )

        assert result[3].markings == [TLPMarking(level="green")]

    def test_warns_about_an_unknown_tlp(
        self, processor, caplog: pytest.LogCaptureFixture
    ):
        caplog.set_level(logging.WARNING)

        processor.transform(_pulses_with_tlps("TLP:EX:CHEMICAL"), _make_message("Url"))

        assert [
            getattr(record, "attributes", None)
            for record in caplog.records
            if record.levelno == logging.WARNING
            and record.getMessage() == "Unknown TLP, counted as TLP:CLEAR"
        ] == [{"tlp": "TLP:EX:CHEMICAL"}]

    def test_observable_keeps_its_own_markings(self, processor):
        observable = processor.transform(
            _pulses_with_tlps("red"), _make_message("Url", tlp_levels=("TLP:AMBER",))
        )[2]

        assert "object_marking_refs" not in json.loads(
            observable.to_stix2_object().serialize()
        )


class TestProcess:
    def test_known_indicator_gives_author_marking_and_observable(self, processor):
        processor.client.get_general.return_value = load_general(
            "general_ipv4_known.json"
        )

        result = processor.process(_make_message())

        assert result[:2] == [processor.author, processor.tlp_marking]
        # The fixture holds a TLP:GREEN pulse and the country of the address
        assert result[4] == TLPMarking(level="green")
        assert len(result) == 7
        assert isinstance(result[3], Note)

    def test_subdomain_known_only_in_hostname_gives_the_enriched_observable(
        self, processor
    ):
        processor.client.get_general.side_effect = [
            load_general("general_domain_unknown.json"),
            load_general("general_hostname_known.json"),
        ]

        result = processor.process(_make_message("Domain-Name", SUBDOMAIN))

        assert len(result) == 4
        assert isinstance(result[2], DomainName)
        assert isinstance(result[3], Note)
        assert "- **Type**: hostname" in result[3].content

    def test_subdomain_unknown_in_both_sections_gives_nothing(self, processor):
        processor.client.get_general.return_value = load_general(
            "general_domain_unknown.json"
        )

        assert processor.process(_make_message("Domain-Name", SUBDOMAIN)) == []
        assert processor.client.get_general.call_count == 2

    @pytest.mark.parametrize(
        "general", [None, load_general("general_ipv4_unknown.json")]
    )
    def test_unknown_indicator_gives_nothing(self, processor, general):
        processor.client.get_general.return_value = general

        assert processor.process(_make_message()) == []
