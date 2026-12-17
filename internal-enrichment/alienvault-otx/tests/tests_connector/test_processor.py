import json
import logging
from datetime import datetime, timedelta, timezone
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
from otx_client import OtxClient, OtxGeneral, OtxPulseInfo
from pycti import Identity, Location
from pycti import Note as PyctiNote
from pycti import Report as PyctiReport
from pycti import StixCoreRelationship
from stix2.v21 import TLP_GREEN

RESOURCES = Path(__file__).parent.parent / "resources"
OCTI_ID = "0b7e1c5a-3f2d-4e6a-9b8c-1d2e3f4a5b6c"
SUBDOMAIN = "www.malicious.example"
# Lookup times: the pulses of the fixtures were modified in 2018 and 2019. At OLD they
# are all older than the default maximum age (365 days), at RECENT they are all recent
OLD = datetime(2021, 1, 1, tzinfo=timezone.utc)
RECENT = datetime(2018, 6, 1, tzinfo=timezone.utc)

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
    marking_refs: tuple[str, ...] = (),
) -> EnrichmentMessage:
    model, default_value, *_ = CASES[entity_type]
    value = value or default_value
    stix_entity = {
        "type": entity_type.lower(),
        "id": model(value=value).to_stix2_object().id,
        "value": value,
    }
    if marking_refs:
        stix_entity["object_marking_refs"] = list(marking_refs)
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

        assert (result.section, result.general) == ("domain", general)
        processor.client.get_general.assert_called_once_with(
            "domain", "malicious.example"
        )

    def test_domain_without_pulse_falls_back_on_hostname(self, processor):
        domain = load_general("general_domain_unknown.json")
        hostname = load_general("general_hostname_known.json")
        processor.client.get_general.side_effect = [domain, hostname]

        result = processor.collect(_make_message("Domain-Name", SUBDOMAIN))

        assert (result.section, result.general) == ("hostname", hostname)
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

        assert (result.section, result.general) == ("domain", domain)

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

        assert (result.section, result.general) == ("hostname", hostname)
        assert processor.client.get_general.call_count == 2

    @pytest.mark.parametrize("entity_type", list(CASES))
    def test_the_lookup_holds_the_time_of_the_answer_in_utc(
        self, processor, entity_type
    ):
        processor.client.get_general.return_value = load_general(CASES[entity_type][4])
        before = datetime.now(timezone.utc)

        result = processor.collect(_make_message(entity_type))

        assert result.fetched_at.utcoffset() == timedelta(0)
        assert before <= result.fetched_at <= datetime.now(timezone.utc)

    def test_the_hostname_fallback_lookup_holds_the_time_of_the_answer(self, processor):
        processor.client.get_general.side_effect = [
            load_general("general_domain_unknown.json"),
            load_general("general_hostname_known.json"),
        ]
        before = datetime.now(timezone.utc)

        result = processor.collect(_make_message("Domain-Name", SUBDOMAIN))

        assert before <= result.fetched_at <= datetime.now(timezone.utc)


def _lookup(
    fixture: str, entity_type: str | None = None, fetched_at: datetime = OLD
) -> OtxLookup:
    """The lookup of a fixture, on the section of the entity type.

    Without an entity type, the lookup is the one of the `hostname` section.
    """
    section = CASES[entity_type][2] if entity_type else "hostname"
    return OtxLookup(section, load_general(fixture), fetched_at)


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
        OLD,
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
        lookup = OtxLookup("hostname", load_general("general_domain_unknown.json"), OLD)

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
            "IPv4",
            OtxGeneral.model_validate({"pulse_info": {"count": -1}}),
            OLD,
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

        result = processor.transform(lookup, message)
        observable, note = result[2:4]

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
        markings = [obj for obj in result if isinstance(obj, TLPMarking)]
        assert stix["object_marking_refs"] == [note.markings[0].id]
        assert note.markings[0] in markings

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
            OLD,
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
            OLD,
        )

        first = processor.transform(lookup, _make_message())[3]
        second = processor.transform(reordered, _make_message())[3]

        assert first.id == second.id

    def test_note_id_changes_when_the_otx_data_changes(self, processor):
        lookup = _lookup("general_ipv4_known.json", "IPv4-Addr")
        changed = OtxLookup(
            lookup.section,
            lookup.general.model_copy(update={"reputation": 5}),
            OLD,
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


def _ipv4_lookup(fetched_at: datetime = OLD, **update: Any) -> OtxLookup:
    """The IPv4 lookup of the fixture (country `Netherlands`, no city), updated."""
    lookup = _lookup("general_ipv4_known.json", "IPv4-Addr", fetched_at)
    return OtxLookup(
        lookup.section,
        lookup.general.model_copy(update=update),
        fetched_at,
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
        assert result[4] == GREEN
        locations, relationships = _located(result)
        assert len(locations) == 2
        assert len(relationships) == 3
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
            OLD,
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

        assert result[3].markings == [GREEN]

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

    def test_note_keeps_the_non_tlp_markings_of_the_observable(self, processor):
        # A custom (access-control) marking and the TLP:AMBER marking of the observable
        custom = "marking-definition--5e2a6b0e-7c1d-4f3a-9b8e-2d4c6f8a0b1c"
        message = _make_message(
            "Url",
            tlp_levels=("TLP:AMBER",),
            marking_refs=(custom, TLPMarking(level="amber").id),
        )

        result = processor.transform(_pulses_with_tlps("green"), message)

        # The TLP is recomputed, the custom marking is kept as it is
        note = _stix([result[3]])[0]
        assert note["object_marking_refs"] == [TLPMarking(level="amber").id, custom]
        # It already exists in OpenCTI: no marking definition is sent for it
        assert custom not in {obj.id for obj in result}

    def test_note_has_only_its_tlp_when_the_observable_has_only_tlp_markings(
        self, processor
    ):
        message = _make_message(
            "Url",
            tlp_levels=("TLP:WHITE",),
            marking_refs=(TLPMarking(level="white").id,),
        )

        result = processor.transform(_pulses_with_tlps("green"), message)

        assert result[3].markings == [GREEN]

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
        assert len(result) == 7
        assert isinstance(result[3], Note)
        assert result[4] == GREEN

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


TANZANIA = "Tanzania, United Republic of"


def _pulse(**update: Any) -> dict[str, Any]:
    """A pulse as OTX sends it: modified in March 2018, so recent at `RECENT`."""
    pulse: dict[str, Any] = {
        "id": "6a00000000000000000000aa",
        "name": "Pulse A",
        "description": "About pulse A.",
        "created": "2018-02-10T00:36:00.396000",
        "modified": "2018-03-12T10:15:30.000000",
        "TLP": "white",
        "tags": ["ssh", "bruteforce, web"],
        "author": {"username": "example-analyst"},
        "targeted_countries": [TANZANIA, "Netherlands"],
    }
    pulse.update(update)
    return pulse


def _pulses_lookup(
    pulses: list[dict[str, Any]],
    entity_type: str = "IPv4-Addr",
    fetched_at: datetime = RECENT,
    **general_update: Any,
) -> OtxLookup:
    """The lookup of a fixture of the entity type, with these pulses."""
    lookup = _lookup(CASES[entity_type][4], entity_type, fetched_at)
    pulse_info = OtxPulseInfo.model_validate({"count": len(pulses), "pulses": pulses})
    return OtxLookup(
        lookup.section,
        lookup.general.model_copy(update={"pulse_info": pulse_info, **general_update}),
        fetched_at,
    )


def _unresolved_references(objects: list[dict[str, Any]]) -> list[str]:
    ids = {obj["id"] for obj in objects}
    return [
        ref
        for obj in objects
        for key, value in obj.items()
        if key.endswith(("_ref", "_refs"))
        for ref in (value if isinstance(value, list) else [value])
        if ref not in ids
    ]


def _of_type(objects: list[dict[str, Any]], stix_type: str) -> list[dict[str, Any]]:
    return [obj for obj in objects if obj["type"] == stix_type]


class TestTargetedCountries:
    def test_country_has_the_pycti_id_of_its_whole_name(self, processor):
        result = processor.transform(_ipv4_lookup(RECENT), _make_message())

        countries = _of_type(_stix(result), "location")
        assert [(c["name"], c["id"]) for c in countries] == [
            ("Netherlands", Location.generate_id("Netherlands", "Country")),
            (TANZANIA, Location.generate_id(TANZANIA, "Country")),
        ]

    def test_country_both_geolocated_and_targeted_is_one_object(self, processor):
        result = processor.transform(_ipv4_lookup(RECENT), _make_message())

        netherlands = [
            obj
            for obj in result
            if isinstance(obj, Country) and obj.name == "Netherlands"
        ]
        assert len(netherlands) == 1
        ids = [obj["id"] for obj in _stix(result)]
        assert len(ids) == len(set(ids))

    def test_result_order_puts_new_countries_after_the_geolocation(self, processor):
        result = processor.transform(_ipv4_lookup(RECENT), _make_message())

        assert result[:2] == [processor.author, processor.tlp_marking]
        assert isinstance(result[3], Note)
        assert result[4] == GREEN
        # Geolocation: country, located-at. Then the new country, then related-to
        assert [type(obj) for obj in result[5:]] == [
            Country,
            Relationship,
            Country,
            Relationship,
            Relationship,
        ]
        assert result[7].name == TANZANIA

    def test_countries_carry_the_author_and_the_marking(self, processor):
        result = processor.transform(_ipv4_lookup(RECENT), _make_message())

        for country in _of_type(_stix(result), "location"):
            assert country["created_by_ref"] == processor.author.id
            assert country["object_marking_refs"] == [processor.tlp_marking.id]

    def test_related_to_links_the_observable_to_each_country(self, processor):
        message = _make_message()

        result = processor.transform(_ipv4_lookup(RECENT), message)

        related = [
            rel
            for rel in _of_type(_stix(result), "relationship")
            if rel["relationship_type"] == "related-to"
        ]
        assert [(rel["source_ref"], rel["target_ref"]) for rel in related] == [
            (message.stix_entity.id, Location.generate_id(TANZANIA, "Country")),
            (message.stix_entity.id, Location.generate_id("Netherlands", "Country")),
        ]
        for rel in related:
            assert rel["id"] == StixCoreRelationship.generate_id(
                "related-to", rel["source_ref"], rel["target_ref"]
            )
            assert rel["created_by_ref"] == processor.author.id
            assert rel["object_marking_refs"] == [processor.tlp_marking.id]
            assert "start_time" not in rel
            assert "stop_time" not in rel

    def test_ids_are_the_same_across_two_transforms(self, processor):
        lookup = _ipv4_lookup(RECENT)

        first = _stix(processor.transform(lookup, _make_message()))
        second = _stix(processor.transform(lookup, _make_message()))

        assert [o["id"] for o in first] == [o["id"] for o in second]
        assert len(first) == 10

    def test_no_sighting_is_made(self, processor):
        result = processor.transform(_ipv4_lookup(RECENT), _make_message())

        assert _of_type(_stix(result), "sighting") == []
        assert _of_type(_stix(result), "report") == []

    def test_pulses_without_countries_add_nothing(self, processor):
        lookup = _pulses_lookup([_pulse(targeted_countries=[])], country_name=None)

        result = processor.transform(lookup, _make_message())

        assert len(result) == 4

    def test_a_country_targeted_by_two_pulses_is_made_once(self, processor):
        lookup = _pulses_lookup(
            [
                _pulse(targeted_countries=["France", "Spain"]),
                _pulse(id="2", targeted_countries=["Spain", "France", "Italy"]),
            ],
            country_name=None,
        )

        result = processor.transform(lookup, _make_message())

        countries = [obj.name for obj in result if isinstance(obj, Country)]
        assert countries == ["France", "Spain", "Italy"]
        assert len([o for o in result if isinstance(o, Relationship)]) == 3

    def test_old_pulse_gives_no_country_and_no_relationship(self, processor):
        result = processor.transform(_ipv4_lookup(OLD), _make_message())

        names = [obj.name for obj in result if isinstance(obj, Country)]
        assert names == ["Netherlands"]
        assert [o for o in result if isinstance(o, Relationship)] != []
        related = [
            rel
            for rel in _of_type(_stix(result), "relationship")
            if rel["relationship_type"] == "related-to"
        ]
        assert related == []

    def test_pulse_modified_at_the_limit_is_kept_and_one_second_older_is_not(
        self, processor
    ):
        limit = RECENT - timedelta(days=365)
        kept = _pulse(
            modified=limit.strftime("%Y-%m-%dT%H:%M:%S"), targeted_countries=["Kept"]
        )
        older = _pulse(
            id="2",
            modified=(limit - timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%S"),
            targeted_countries=["Dropped"],
        )

        result = processor.transform(
            _pulses_lookup([kept, older], country_name=None), _make_message()
        )

        assert [o.name for o in result if isinstance(o, Country)] == ["Kept"]

    def test_the_maximum_age_is_a_setting(self, make_settings):
        processor = AlienVaultOtxProcessor()
        processor.inject_dependencies(
            settings=make_settings(alienvault_otx={"pulse_max_age": "P1D"})
        )
        processor.post_init()

        result = processor.transform(_ipv4_lookup(RECENT), _make_message())

        # Pulse modified on 2018-03-12, lookup on 2018-06-01: older than one day
        assert [o.name for o in result if isinstance(o, Country)] == ["Netherlands"]

    def test_a_huge_maximum_age_keeps_every_pulse_with_a_modified_date(
        self, make_settings
    ):
        processor = AlienVaultOtxProcessor()
        processor.inject_dependencies(
            settings=make_settings(alienvault_otx={"pulse_max_age": "P1000000D"})
        )
        processor.post_init()

        result = processor.transform(_ipv4_lookup(RECENT), _make_message())

        assert [o.name for o in result if isinstance(o, Country)] == [
            "Netherlands",
            TANZANIA,
        ]

    def test_pulse_without_modified_date_is_ignored(self, processor):
        lookup = _pulses_lookup([_pulse(modified=None)], country_name=None)

        assert len(processor.transform(lookup, _make_message())) == 4

    @pytest.mark.parametrize("entity_type", ["Domain-Name", "Url"])
    def test_domain_and_url_get_the_countries_too(self, processor, entity_type):
        message = _make_message(entity_type)
        lookup = _pulses_lookup([_pulse()], entity_type)

        result = processor.transform(lookup, message)

        stix = _stix(result)
        assert [c["name"] for c in _of_type(stix, "location")] == [
            TANZANIA,
            "Netherlands",
        ]
        assert [r["source_ref"] for r in _of_type(stix, "relationship")] == [
            message.stix_entity.id
        ] * 2
        assert _of_type(stix, "sighting") == []

    def test_unknown_indicator_gives_nothing(self, processor):
        lookup = _lookup("general_ipv4_unknown.json", "IPv4-Addr", RECENT)

        assert processor.transform(lookup, _make_message()) == []

    def test_every_reference_resolves_and_ids_are_unique(self, processor):
        stix = _stix(processor.transform(_ipv4_lookup(RECENT), _make_message()))

        assert _unresolved_references(stix) == []
        assert len({obj["id"] for obj in stix}) == len(stix)


@pytest.fixture
def report_processor(make_settings) -> AlienVaultOtxProcessor:
    """A processor that imports the pulses as reports."""
    processor = AlienVaultOtxProcessor()
    processor.inject_dependencies(
        settings=make_settings(alienvault_otx={"import_pulses_as_reports": True})
    )
    processor.post_init()
    processor.client = MagicMock(spec=OtxClient)
    return processor


class TestPulseReports:
    def test_gives_no_related_to_but_one_report_per_recent_pulse(
        self, report_processor
    ):
        result = report_processor.transform(_ipv4_lookup(RECENT), _make_message())

        stix = _stix(result)
        assert [r["relationship_type"] for r in _of_type(stix, "relationship")] == [
            "located-at"
        ]
        assert len(_of_type(stix, "report")) == 2

    def test_report_has_the_pycti_id_of_its_name_and_aware_publication_date(
        self, report_processor
    ):
        result = report_processor.transform(_pulses_lookup([_pulse()]), _make_message())

        report = _of_type(_stix(result), "report")[0]
        assert report["id"] == PyctiReport.generate_id(
            "Pulse A", datetime(2018, 2, 10, 0, 36, 0, 396000, tzinfo=timezone.utc)
        )

    def test_report_objects_are_the_observable_and_the_countries_of_its_pulse(
        self, report_processor
    ):
        message = _make_message()
        lookup = _pulses_lookup(
            [
                _pulse(targeted_countries=["France"]),
                _pulse(id="2", name="Pulse B", targeted_countries=["Spain"]),
            ],
            country_name=None,
        )

        stix = _stix(report_processor.transform(lookup, message))

        reports = {r["name"]: r for r in _of_type(stix, "report")}
        assert reports["Pulse A"]["object_refs"] == [
            message.stix_entity.id,
            Location.generate_id("France", "Country"),
        ]
        assert reports["Pulse B"]["object_refs"] == [
            message.stix_entity.id,
            Location.generate_id("Spain", "Country"),
        ]

    def test_report_of_a_pulse_without_countries_holds_the_indicator_only(
        self, report_processor
    ):
        message = _make_message()
        lookup = _pulses_lookup([_pulse(targeted_countries=[])], country_name=None)

        result = report_processor.transform(lookup, message)

        report = _of_type(_stix(result), "report")[0]
        assert report["object_refs"] == [message.stix_entity.id]
        assert _of_type(_stix(result), "location") == []

    def test_geolocated_country_is_in_the_report_when_the_pulse_targets_it(
        self, report_processor
    ):
        result = report_processor.transform(_ipv4_lookup(RECENT), _make_message())

        stix = _stix(result)
        netherlands = Location.generate_id("Netherlands", "Country")
        first = _of_type(stix, "report")[0]
        assert netherlands in first["object_refs"]
        assert len([o for o in stix if o["id"] == netherlands]) == 1

    def test_report_properties_come_from_the_pulse(self, report_processor):
        result = report_processor.transform(_pulses_lookup([_pulse()]), _make_message())

        report = _of_type(_stix(result), "report")[0]
        assert report["name"] == "Pulse A"
        assert report["description"] == "About pulse A."
        assert report["published"] == "2018-02-10T00:36:00.396Z"
        assert report["labels"] == ["ssh", "bruteforce", "web"]
        assert report["external_references"] == [
            {
                "source_name": "AlienVault",
                "url": "https://otx.alienvault.com/pulse/6a00000000000000000000aa",
                "external_id": "6a00000000000000000000aa",
            }
        ]

    def test_report_without_tags_nor_pulse_id_has_no_labels_nor_reference(
        self, report_processor
    ):
        lookup = _pulses_lookup([_pulse(tags=[], id=None)])

        report = _of_type(
            _stix(report_processor.transform(lookup, _make_message())), "report"
        )[0]

        assert "labels" not in report
        assert "external_references" not in report

    def test_pulse_author_is_an_organization_created_by_alienvault(
        self, report_processor
    ):
        result = report_processor.transform(_pulses_lookup([_pulse()]), _make_message())

        stix = _stix(result)
        author_id = Identity.generate_id("example-analyst", "organization")
        author = next(o for o in stix if o["id"] == author_id)
        assert author["name"] == "example-analyst"
        assert author["created_by_ref"] == Identity.generate_id(
            "AlienVault", "organization"
        )
        assert _of_type(stix, "report")[0]["created_by_ref"] == author_id

    @pytest.mark.parametrize("author", [None, "", "  ", "AlienVault"])
    def test_pulse_without_author_or_by_alienvault_uses_the_alienvault_author(
        self, report_processor, author
    ):
        lookup = _pulses_lookup([_pulse(author=author)])

        stix = _stix(report_processor.transform(lookup, _make_message()))

        alienvault = Identity.generate_id("AlienVault", "organization")
        assert _of_type(stix, "report")[0]["created_by_ref"] == alienvault
        assert [o["id"] for o in _of_type(stix, "identity")] == [alienvault]

    def test_author_with_the_id_of_alienvault_is_not_a_second_object(
        self, report_processor
    ):
        lookup = _pulses_lookup([_pulse(author="alienvault")])

        stix = _stix(report_processor.transform(lookup, _make_message()))

        alienvault = Identity.generate_id("AlienVault", "organization")
        assert Identity.generate_id("alienvault", "organization") == alienvault
        identities = _of_type(stix, "identity")
        assert [o["id"] for o in identities] == [alienvault]
        assert "created_by_ref" not in identities[0]
        assert _of_type(stix, "report")[0]["created_by_ref"] == alienvault

    def test_two_pulses_of_the_same_author_give_one_author_object(
        self, report_processor
    ):
        lookup = _pulses_lookup([_pulse(), _pulse(id="2", name="Pulse B")])

        stix = _stix(report_processor.transform(lookup, _make_message()))

        assert len(_of_type(stix, "report")) == 2
        assert len(_of_type(stix, "identity")) == 2

    def test_white_tlp_is_the_single_clear_marking_object(self, report_processor):
        result = report_processor.transform(
            _pulses_lookup([_pulse(TLP=" White ")]), _make_message()
        )

        stix = _stix(result)
        clear = report_processor.tlp_marking.id
        assert _of_type(stix, "report")[0]["object_marking_refs"] == [clear]
        assert [o["id"] for o in _of_type(stix, "marking-definition")] == [clear]

    def test_green_tlp_is_added_as_a_marking_object(self, report_processor):
        result = report_processor.transform(
            _pulses_lookup([_pulse(TLP="green")]), _make_message()
        )

        stix = _stix(result)
        assert _of_type(stix, "report")[0]["object_marking_refs"] == [TLP_GREEN.id]
        assert {o["id"] for o in _of_type(stix, "marking-definition")} == {
            TLP_GREEN.id,
            report_processor.tlp_marking.id,
        }

    @pytest.mark.parametrize("tlp", [None, "unknown", ""])
    def test_missing_or_unknown_tlp_falls_back_on_clear(self, report_processor, tlp):
        lookup = _pulses_lookup([_pulse(TLP=tlp)])

        stix = _stix(report_processor.transform(lookup, _make_message()))

        clear = report_processor.tlp_marking.id
        assert _of_type(stix, "report")[0]["object_marking_refs"] == [clear]
        assert [o["id"] for o in _of_type(stix, "marking-definition")] == [clear]

    @pytest.mark.parametrize("tlp", [None, ""])
    def test_report_of_a_pulse_without_tlp_logs_no_warning(
        self, report_processor, tlp, caplog: pytest.LogCaptureFixture
    ):
        caplog.set_level(logging.WARNING)

        report_processor.transform(_pulses_lookup([_pulse(TLP=tlp)]), _make_message())

        assert not [
            record
            for record in caplog.records
            if record.getMessage() == "Unknown TLP, counted as TLP:CLEAR"
        ]

    @pytest.mark.parametrize(
        "tlp, level",
        [("amber+strict", "amber+strict"), (" Amber+Strict ", "amber+strict")],
    )
    def test_report_reads_the_tlp_as_the_note_does(self, report_processor, tlp, level):
        lookup = _pulses_lookup([_pulse(TLP=tlp)])

        stix = _stix(report_processor.transform(lookup, _make_message()))

        marking = TLPMarking(level=level).id
        assert _of_type(stix, "report")[0]["object_marking_refs"] == [marking]
        assert [n["object_marking_refs"] for n in _of_type(stix, "note")] == [[marking]]
        # The note and the report share one marking object
        assert [o["id"] for o in _of_type(stix, "marking-definition")] == [
            report_processor.tlp_marking.id,
            marking,
        ]

    def test_two_pulses_of_the_same_tlp_give_one_marking_object(self, report_processor):
        lookup = _pulses_lookup(
            [_pulse(TLP="red"), _pulse(id="2", name="Pulse B", TLP="red")]
        )

        stix = _stix(report_processor.transform(lookup, _make_message()))

        assert len(_of_type(stix, "marking-definition")) == 2

    def test_authors_and_markings_come_before_the_reports(self, report_processor):
        result = report_processor.transform(
            _pulses_lookup([_pulse(TLP="amber")], country_name=None), _make_message()
        )

        # The TLP:AMBER marking of the note is also the one of the report: sent once
        assert [type(obj).__name__ for obj in result[4:]] == [
            "TLPMarking",
            "Country",
            "Country",
            "OrganizationAuthor",
            "Report",
        ]
        assert result[3].markings == [result[4]] == [TLPMarking(level="amber")]

    def test_old_pulse_gives_no_report_and_no_country(self, report_processor):
        result = report_processor.transform(_ipv4_lookup(OLD), _make_message())

        stix = _stix(result)
        assert _of_type(stix, "report") == []
        assert [c["name"] for c in _of_type(stix, "location")] == ["Netherlands"]

    def test_pulse_without_modified_date_gives_no_report(self, report_processor):
        lookup = _pulses_lookup([_pulse(modified=None)], country_name=None)

        assert len(report_processor.transform(lookup, _make_message())) == 4

    @pytest.mark.parametrize(
        "update", [{"name": None}, {"created": None}, {"name": "", "created": "x"}]
    )
    def test_pulse_without_name_or_created_is_skipped_with_a_warning(
        self, report_processor, caplog: pytest.LogCaptureFixture, update
    ):
        caplog.set_level(logging.WARNING)
        lookup = _pulses_lookup(
            [_pulse(id="bad", **update), _pulse(id="good", name="Good")],
            country_name=None,
        )

        stix = _stix(report_processor.transform(lookup, _make_message()))

        assert [r["name"] for r in _of_type(stix, "report")] == ["Good"]
        attributes = [
            getattr(record, "attributes", None)
            for record in caplog.records
            if record.levelno == logging.WARNING
            and record.getMessage()
            == "Pulse without a name or a creation date, no report made"
        ]
        assert len(attributes) == 1
        assert attributes[0]["pulse_id"] == "bad"
        assert attributes[0].items() >= _make_message().to_log_metadata().items()

    def test_skipped_pulse_gives_no_country(self, report_processor):
        lookup = _pulses_lookup(
            [
                _pulse(id="bad", name=None, targeted_countries=["Orphanland"]),
                _pulse(id="good", name="Good", targeted_countries=["Kept"]),
            ],
            country_name=None,
        )

        stix = _stix(report_processor.transform(lookup, _make_message()))

        assert [c["name"] for c in _of_type(stix, "location")] == ["Kept"]
        assert [r["name"] for r in _of_type(stix, "report")] == ["Good"]

    def test_ids_are_the_same_across_two_transforms(self, report_processor):
        lookup = _pulses_lookup([_pulse(TLP="green")])

        first = _stix(report_processor.transform(lookup, _make_message()))
        second = _stix(report_processor.transform(lookup, _make_message()))

        assert [o["id"] for o in first] == [o["id"] for o in second]
        assert len(first) > 4

    def test_every_reference_resolves_and_ids_are_unique(self, report_processor):
        lookup = _pulses_lookup(
            [
                _pulse(TLP="green"),
                _pulse(id="2", name="Pulse B", author={"username": "other"}),
            ]
        )

        stix = _stix(report_processor.transform(lookup, _make_message()))

        assert _unresolved_references(stix) == []
        assert len({obj["id"] for obj in stix}) == len(stix)
