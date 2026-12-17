"""Flow tests: the SDK `InternalEnrichmentConnector` driving `AlienVaultOtxProcessor`.

Everything is mocked: the helper (no OpenCTI) and the OTX client (no network). The
entities have real deterministic STIX ids, so that the replacement of the entity by
the enriched observable is really tested.
"""

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from connector import AlienVaultOtxProcessor, ConnectorSettings
from connectors_sdk import ConfigValidationError, InternalEnrichmentConnector
from connectors_sdk.exceptions.error import DataRetrievalError
from connectors_sdk.models import URL, DomainName, IPV4Address, TLPMarking
from otx_client import OtxClient, OtxGeneral
from pycti import Identity, Location

PATCH_HELPER = "connectors_sdk.connectors.internal_enrichment.internal_enrichment_connector.OpenCTIConnectorHelper"

RESOURCES = Path(__file__).parent.parent / "resources"
KNOWN = OtxGeneral.model_validate_json(
    (RESOURCES / "general_ipv4_known.json").read_text()
)
KNOWN_WITH_CITY = KNOWN.model_copy(update={"city": "Amsterdam"})
UNKNOWN = OtxGeneral.model_validate_json(
    (RESOURCES / "general_ipv4_unknown.json").read_text()
)
DOMAIN_UNKNOWN = OtxGeneral.model_validate_json(
    (RESOURCES / "general_domain_unknown.json").read_text()
)
HOSTNAME_KNOWN = OtxGeneral.model_validate_json(
    (RESOURCES / "general_hostname_known.json").read_text()
)
DOMAIN_SCOPE = {"scope": "Domain-Name"}
HOSTNAME_REFERENCE_URL = (
    "https://otx.alienvault.com/indicator/hostname/malicious.example"
)

OCTI_ID = "0b7e1c5a-3f2d-4e6a-9b8c-1d2e3f4a5b6c"
RELATED_ID = "x-opencti-text--0a2c6d1e-3f5b-5d7a-9c1e-4b6d8f0a2c4e"
AUTHOR_ID = Identity.generate_id("AlienVault", "organization")
OTX_REFERENCE_URLS = {
    "IPv4-Addr": "https://otx.alienvault.com/indicator/ip/192.0.2.10",
    "Domain-Name": "https://otx.alienvault.com/indicator/domain/malicious.example",
    "Url": "https://otx.alienvault.com/indicator/url/"
    "http%3A%2F%2Fmalicious.example%2Fpayload.bin%3Fid%3D1",
}


def _entity(model: Any, stix_type: str, value: str) -> dict[str, str]:
    """An entity as sent by OpenCTI, with the deterministic id of its value."""
    return {
        "type": stix_type,
        "id": model(value=value).to_stix2_object().id,
        "value": value,
    }


ENTITIES = {
    "IPv4-Addr": _entity(IPV4Address, "ipv4-addr", "192.0.2.10"),
    "Domain-Name": _entity(DomainName, "domain-name", "malicious.example"),
    "Url": _entity(URL, "url", "http://malicious.example/payload.bin?id=1"),
    # Not handled by the connector: only its id matters
    "IPv6-Addr": {
        "type": "ipv6-addr",
        "id": "ipv6-addr--2a9e1b2e-1c3b-5b5e-8f4a-2b8f0f9e8d7d",
        "value": "2001:db8::1",
    },
}


@pytest.fixture
def make_connector(make_settings):
    """Return a factory of started connectors, wired to a mocked helper and OTX client."""

    def _make_connector(
        helper: MagicMock,
        settings: ConnectorSettings | None = None,
        general: OtxGeneral | None = KNOWN,
    ) -> tuple[InternalEnrichmentConnector, AlienVaultOtxProcessor]:
        processor = AlienVaultOtxProcessor()
        connector = InternalEnrichmentConnector(
            settings=settings or make_settings(),
            enrichment_processors=[processor],
        )
        with patch(PATCH_HELPER, return_value=helper):
            connector.start()
        # Replace the OTX client built in `post_init()`: no network
        processor.client = MagicMock(spec=OtxClient)
        processor.client.get_general.return_value = general
        return connector, processor

    return _make_connector


# A custom (non-TLP) marking of the entity. OpenCTI sends its definition in the
# bundle of the enrichment, next to the entity
CUSTOM_MARKING = {
    "type": "marking-definition",
    "spec_version": "2.1",
    "id": "marking-definition--5e2a6b0e-7c1d-4f3a-9b8e-2d4c6f8a0b1c",
    "created": "2020-01-01T00:00:00.000Z",
    "definition_type": "statement",
    "definition": {"statement": "Internal use only"},
}


def _make_data(
    entity_type: str = "IPv4-Addr", tlp: str | None = None, playbook: bool = False
) -> dict[str, Any]:
    stix_entity = {
        **ENTITIES[entity_type],
        "spec_version": "2.1",
        "object_marking_refs": [CUSTOM_MARKING["id"]],
    }
    related = {"type": "x-opencti-text", "id": RELATED_ID, "value": "t"}
    object_marking = (
        [{"definition_type": "TLP", "definition": tlp}] if tlp is not None else []
    )
    data = {
        "entity_id": stix_entity["id"],
        "enrichment_entity": {
            "id": OCTI_ID,
            "entity_type": entity_type,
            "objectMarking": object_marking,
        },
        "stix_entity": stix_entity,
        "stix_objects": [dict(stix_entity), related, dict(CUSTOM_MARKING)],
    }
    if not playbook:
        data["event_type"] = "INTERNAL_ENRICHMENT"
        data["entity_type"] = entity_type
    return data


def _sent_objects(helper: MagicMock) -> list[dict[str, Any]]:
    bundle = helper.send_stix2_bundle.call_args_list[0].args[0]
    return json.loads(bundle)["objects"]


def _dangling_references(objects: list[dict[str, Any]]) -> list[str]:
    """The `*_ref` and `*_refs` values of the objects that point outside the bundle."""
    ids = {obj["id"] for obj in objects}
    return [
        ref
        for obj in objects
        for key, value in obj.items()
        if key.endswith(("_ref", "_refs"))
        for ref in (value if isinstance(value, list) else [value])
        if ref not in ids
    ]


def _assert_enriched_bundle(
    helper: MagicMock,
    entity_type: str,
    original: list[dict[str, Any]],
    reference_url: str | None = None,
    tlp: str = "green",
) -> None:
    """The bundle sent holds the author, the marking, the observable and its note.

    `tlp` is the level expected on the note: the IPv4 fixture holds a TLP:GREEN pulse.
    """
    objects = _sent_objects(helper)
    by_id = {obj["id"]: obj for obj in objects}
    entity_id = ENTITIES[entity_type]["id"]

    assert len(by_id) == len(objects)
    # The entity is replaced in place by the observable rebuilt from its value
    assert [obj["id"] for obj in objects[:2]] == [entity_id, RELATED_ID]
    assert by_id[RELATED_ID] == original[1]
    assert by_id[entity_id] != original[0]
    assert by_id[entity_id]["value"] == ENTITIES[entity_type]["value"]
    extension = next(iter(by_id[entity_id]["extensions"].values()))
    assert extension["external_references"] == [
        {
            "source_name": "AlienVault OTX",
            "url": reference_url or OTX_REFERENCE_URLS[entity_type],
        }
    ]
    # The author, the TLP:CLEAR marking and the marking of the note come with it
    assert by_id[AUTHOR_ID]["name"] == "AlienVault"
    note_marking_id = TLPMarking(level=tlp).to_stix2_object()["id"]
    clear_id = TLPMarking(level="clear").to_stix2_object()["id"]
    markings = [obj["id"] for obj in objects if obj["type"] == "marking-definition"]
    assert sorted(markings) == sorted({clear_id, note_marking_id, CUSTOM_MARKING["id"]})
    # The note summarises the OTX answer and is attached to the entity only
    notes = [obj for obj in objects if obj["type"] == "note"]
    assert len(notes) == 1
    assert notes[0]["abstract"] == "AlienVault OTX Enrichment Results"
    assert notes[0]["content"].startswith(
        f"## General\n\n- **Indicator**: {ENTITIES[entity_type]['value']}\n"
        "- **Type**: "
    )
    # Reputation only for IPv4, even though these tests answer every type with the
    # IPv4 fixture, and no geolocation at all
    is_ipv4 = entity_type == "IPv4-Addr"
    assert ("- **OTX reputation**: 0" in notes[0]["content"]) is is_ipv4
    assert "## Geolocation" not in notes[0]["content"]
    assert notes[0]["object_refs"] == [entity_id]
    assert notes[0]["created_by_ref"] == AUTHOR_ID
    # The TLP of the note is recomputed, the custom marking of the entity is kept
    assert notes[0]["object_marking_refs"] == [note_marking_id, CUSTOM_MARKING["id"]]
    # The entity, the related object, the custom marking, the author, the TLP
    # marking(s) and the note, and for
    # IPv4 the country of the fixture with its located-at relationship: no more
    assert len(objects) == (7 if is_ipv4 else 5) + len(markings) - 1
    assert _dangling_references(objects) == []


class TestBuild:
    def test_builds_with_the_processor(self, make_helper, make_connector):
        connector, processor = make_connector(make_helper())

        assert connector.enrichment_processors == [processor]

    def test_creates_a_playbook_compatible_helper(self, make_settings, make_helper):
        connector = InternalEnrichmentConnector(
            settings=make_settings(), enrichment_processors=[AlienVaultOtxProcessor()]
        )

        with patch(PATCH_HELPER, return_value=make_helper()) as helper_cls:
            connector.start()

        assert helper_cls.call_args.kwargs["playbook_compatible"] is True

    def test_injects_the_settings_into_the_processor(
        self, make_settings, make_helper, make_connector
    ):
        settings = make_settings()

        _, processor = make_connector(make_helper(), settings=settings)

        assert processor.settings is settings

    def test_rejects_a_scope_type_the_processor_does_not_handle(self, make_settings):
        settings = make_settings({"scope": "IPv4-Addr,StixFile"})

        with pytest.raises(ConfigValidationError, match="StixFile"):
            InternalEnrichmentConnector(
                settings=settings, enrichment_processors=[AlienVaultOtxProcessor()]
            )

    def test_start_listens_with_the_callback(self, make_settings, make_helper):
        helper = make_helper()
        connector = InternalEnrichmentConnector(
            settings=make_settings(), enrichment_processors=[AlienVaultOtxProcessor()]
        )

        with patch(PATCH_HELPER, return_value=helper):
            connector.start()

        helper.listen.assert_called_once_with(message_callback=connector.callback)


class TestInScope:
    @pytest.mark.parametrize("entity_type", ["IPv4-Addr", "Domain-Name", "Url"])
    def test_manual_known_indicator_sends_the_enriched_bundle_once(
        self, make_settings, make_helper, make_connector, entity_type
    ):
        helper = make_helper()
        connector, processor = make_connector(
            helper, make_settings({"scope": "IPv4-Addr,Domain-Name,Url"})
        )
        data = _make_data(entity_type)
        original = [dict(obj) for obj in data["stix_objects"]]

        result = connector.callback(data)

        # The TLP:GREEN marking of the note comes on top of the TLP:CLEAR one
        expected_count = 7 if entity_type == "IPv4-Addr" else 5
        assert result == f"Entity enriched with {expected_count} objects"
        processor.client.get_general.assert_called_once()
        helper.send_stix2_bundle.assert_called_once()
        _assert_enriched_bundle(helper, entity_type, original)

    @pytest.mark.parametrize("entity_type", ["IPv4-Addr", "Domain-Name", "Url"])
    def test_playbook_known_indicator_sends_the_enriched_bundle_once(
        self, make_settings, make_helper, make_connector, entity_type
    ):
        helper = make_helper(playbook=True)
        connector, processor = make_connector(
            helper, make_settings({"scope": "IPv4-Addr,Domain-Name,Url"})
        )
        data = _make_data(entity_type, playbook=True)
        original = [dict(obj) for obj in data["stix_objects"]]

        connector.callback(data)

        processor.client.get_general.assert_called_once()
        helper.send_stix2_bundle.assert_called_once()
        _assert_enriched_bundle(helper, entity_type, original)

    def test_note_of_an_amber_entity_is_marked_amber(self, make_helper, make_connector):
        helper = make_helper()
        connector, _ = make_connector(helper)
        data = _make_data(tlp="TLP:AMBER")
        original = [dict(obj) for obj in data["stix_objects"]]

        connector.callback(data)

        _assert_enriched_bundle(helper, "IPv4-Addr", original, tlp="amber")

    @pytest.mark.parametrize("general", [None, UNKNOWN])
    def test_manual_without_data_sends_nothing(
        self, make_helper, make_connector, general
    ):
        helper = make_helper()
        connector, processor = make_connector(helper, general=general)

        result = connector.callback(_make_data())

        assert result == "No enrichment data found"
        processor.client.get_general.assert_called_once()
        helper.send_stix2_bundle.assert_not_called()

    @pytest.mark.parametrize("general", [None, UNKNOWN])
    def test_playbook_without_data_sends_the_original_bundle_once(
        self, make_helper, make_connector, general
    ):
        helper = make_helper(playbook=True)
        connector, processor = make_connector(helper, general=general)
        data = _make_data(playbook=True)
        original = [dict(obj) for obj in data["stix_objects"]]

        connector.callback(data)

        processor.client.get_general.assert_called_once()
        helper.send_stix2_bundle.assert_called_once()
        assert _sent_objects(helper) == original

    def test_manual_failure_is_raised_and_sends_nothing(
        self, make_helper, make_connector
    ):
        helper = make_helper()
        connector, processor = make_connector(helper)
        processor.client.get_general.side_effect = DataRetrievalError("OTX is down")

        with pytest.raises(DataRetrievalError, match="OTX is down"):
            connector.callback(_make_data())

        helper.send_stix2_bundle.assert_not_called()

    def test_playbook_failure_is_raised_and_sends_the_original_bundle_once(
        self, make_helper, make_connector
    ):
        helper = make_helper(playbook=True)
        connector, processor = make_connector(helper)
        processor.client.get_general.side_effect = DataRetrievalError("OTX is down")
        data = _make_data(playbook=True)
        original = [dict(obj) for obj in data["stix_objects"]]

        with pytest.raises(DataRetrievalError, match="OTX is down"):
            connector.callback(data)

        helper.send_stix2_bundle.assert_called_once()
        assert _sent_objects(helper) == original

    @pytest.mark.parametrize("tlp", [None, "TLP:CLEAR", "TLP:GREEN", "TLP:AMBER"])
    def test_entities_up_to_max_tlp_reach_the_processor(
        self, make_helper, make_connector, tlp
    ):
        helper = make_helper()
        connector, processor = make_connector(helper)

        connector.callback(_make_data(tlp=tlp))

        processor.client.get_general.assert_called_once()

    def test_entity_without_tlp_reaches_the_processor_after_a_marked_one(
        self, make_helper, make_connector
    ):
        helper = make_helper()
        connector, processor = make_connector(helper)

        connector.callback(_make_data(tlp="TLP:AMBER"))
        connector.callback(_make_data(tlp=None))

        assert processor.client.get_general.call_count == 2


class TestGeolocation:
    @staticmethod
    def _assert_geolocation(helper: MagicMock) -> list[str]:
        """Country, city and the three located-at links, all authored and marked."""
        objects = _sent_objects(helper)
        by_id = {obj["id"]: obj for obj in objects}
        ip_id = ENTITIES["IPv4-Addr"]["id"]
        country_id = Location.generate_id(KNOWN.country_name, "Country")
        city_id = Location.generate_id("Amsterdam", "City")
        marking_id = TLPMarking(level="clear").id

        locations = [obj for obj in objects if obj["type"] == "location"]
        assert {loc["id"] for loc in locations} == {country_id, city_id}
        assert by_id[country_id]["country"] == KNOWN.country_name
        assert by_id[city_id]["name"] == "Amsterdam"

        relationships = [obj for obj in objects if obj["type"] == "relationship"]
        assert sorted((r["source_ref"], r["target_ref"]) for r in relationships) == (
            sorted([(ip_id, country_id), (ip_id, city_id), (city_id, country_id)])
        )
        for relationship in relationships:
            assert relationship["relationship_type"] == "located-at"
            assert relationship["created_by_ref"] == AUTHOR_ID
            assert relationship["object_marking_refs"] == [marking_id]
            assert "start_time" not in relationship
            assert "stop_time" not in relationship
        assert _dangling_references(objects) == []
        return sorted(obj["id"] for obj in locations + relationships)

    def test_manual_ipv4_bundle_holds_the_locations_and_links(
        self, make_helper, make_connector
    ):
        helper = make_helper()
        connector, _ = make_connector(helper, general=KNOWN_WITH_CITY)

        connector.callback(_make_data())

        helper.send_stix2_bundle.assert_called_once()
        self._assert_geolocation(helper)

    def test_playbook_ipv4_bundle_holds_the_locations_and_links(
        self, make_helper, make_connector
    ):
        helper = make_helper(playbook=True)
        connector, _ = make_connector(helper, general=KNOWN_WITH_CITY)

        connector.callback(_make_data(playbook=True))

        helper.send_stix2_bundle.assert_called_once()
        self._assert_geolocation(helper)

    @pytest.mark.parametrize("entity_type", ["Domain-Name", "Url"])
    @pytest.mark.parametrize("playbook", [False, True])
    def test_other_types_get_no_location_nor_relationship(
        self, make_settings, make_helper, make_connector, entity_type, playbook
    ):
        helper = make_helper(playbook=playbook)
        connector, _ = make_connector(
            helper,
            make_settings({"scope": "IPv4-Addr,Domain-Name,Url"}),
            general=KNOWN_WITH_CITY,
        )

        connector.callback(_make_data(entity_type, playbook=playbook))

        types = {obj["type"] for obj in _sent_objects(helper)}
        assert "location" not in types
        assert "relationship" not in types

    def test_enriching_twice_gives_the_same_ids(self, make_helper, make_connector):
        ids = []
        for _ in range(2):
            helper = make_helper()
            connector, _ = make_connector(helper, general=KNOWN_WITH_CITY)
            connector.callback(_make_data())
            ids.append(self._assert_geolocation(helper))

        assert ids[0] == ids[1]
        assert len(ids[0]) == 5


class TestHostnameFallback:
    def test_manual_domain_known_through_hostname_links_to_the_hostname_page(
        self, make_settings, make_helper, make_connector
    ):
        helper = make_helper()
        connector, processor = make_connector(helper, make_settings(DOMAIN_SCOPE))
        processor.client.get_general.side_effect = [DOMAIN_UNKNOWN, HOSTNAME_KNOWN]
        data = _make_data("Domain-Name")
        original = [dict(obj) for obj in data["stix_objects"]]

        result = connector.callback(data)

        assert result == "Entity enriched with 4 objects"
        assert [c.args for c in processor.client.get_general.call_args_list] == [
            ("domain", "malicious.example"),
            ("hostname", "malicious.example"),
        ]
        helper.send_stix2_bundle.assert_called_once()
        _assert_enriched_bundle(
            helper,
            "Domain-Name",
            original,
            reference_url=HOSTNAME_REFERENCE_URL,
            tlp="clear",
        )

    def test_playbook_domain_known_through_hostname_sends_the_enriched_bundle_once(
        self, make_settings, make_helper, make_connector
    ):
        helper = make_helper(playbook=True)
        connector, processor = make_connector(helper, make_settings(DOMAIN_SCOPE))
        processor.client.get_general.side_effect = [DOMAIN_UNKNOWN, HOSTNAME_KNOWN]
        data = _make_data("Domain-Name", playbook=True)
        original = [dict(obj) for obj in data["stix_objects"]]

        connector.callback(data)

        helper.send_stix2_bundle.assert_called_once()
        _assert_enriched_bundle(
            helper,
            "Domain-Name",
            original,
            reference_url=HOSTNAME_REFERENCE_URL,
            tlp="clear",
        )

    def test_known_domain_never_queries_hostname_and_links_to_the_domain_page(
        self, make_settings, make_helper, make_connector
    ):
        helper = make_helper()
        connector, processor = make_connector(
            helper, make_settings(DOMAIN_SCOPE), general=KNOWN
        )
        data = _make_data("Domain-Name")
        original = [dict(obj) for obj in data["stix_objects"]]

        connector.callback(data)

        processor.client.get_general.assert_called_once()
        _assert_enriched_bundle(helper, "Domain-Name", original)

    def test_manual_domain_unknown_in_both_sections_sends_nothing(
        self, make_settings, make_helper, make_connector
    ):
        helper = make_helper()
        connector, processor = make_connector(
            helper, make_settings(DOMAIN_SCOPE), general=DOMAIN_UNKNOWN
        )

        result = connector.callback(_make_data("Domain-Name"))

        assert result == "No enrichment data found"
        assert processor.client.get_general.call_count == 2
        helper.send_stix2_bundle.assert_not_called()

    def test_playbook_domain_unknown_in_both_sections_sends_the_original_once(
        self, make_settings, make_helper, make_connector
    ):
        helper = make_helper(playbook=True)
        connector, processor = make_connector(
            helper, make_settings(DOMAIN_SCOPE), general=DOMAIN_UNKNOWN
        )
        data = _make_data("Domain-Name", playbook=True)
        original = [dict(obj) for obj in data["stix_objects"]]

        connector.callback(data)

        assert processor.client.get_general.call_count == 2
        helper.send_stix2_bundle.assert_called_once()
        assert _sent_objects(helper) == original

    def test_domain_rejected_by_otx_never_queries_hostname(
        self, make_settings, make_helper, make_connector
    ):
        helper = make_helper()
        connector, processor = make_connector(
            helper, make_settings(DOMAIN_SCOPE), general=None
        )

        result = connector.callback(_make_data("Domain-Name"))

        assert result == "No enrichment data found"
        processor.client.get_general.assert_called_once()
        helper.send_stix2_bundle.assert_not_called()

    def test_manual_hostname_failure_is_raised_and_sends_nothing(
        self, make_settings, make_helper, make_connector
    ):
        helper = make_helper()
        connector, processor = make_connector(helper, make_settings(DOMAIN_SCOPE))
        processor.client.get_general.side_effect = [
            DOMAIN_UNKNOWN,
            DataRetrievalError("OTX hostname is down"),
        ]

        with pytest.raises(DataRetrievalError, match="OTX hostname is down"):
            connector.callback(_make_data("Domain-Name"))

        helper.send_stix2_bundle.assert_not_called()

    def test_playbook_hostname_failure_is_raised_and_sends_the_original_once(
        self, make_settings, make_helper, make_connector
    ):
        helper = make_helper(playbook=True)
        connector, processor = make_connector(helper, make_settings(DOMAIN_SCOPE))
        processor.client.get_general.side_effect = [
            DOMAIN_UNKNOWN,
            DataRetrievalError("OTX hostname is down"),
        ]
        data = _make_data("Domain-Name", playbook=True)
        original = [dict(obj) for obj in data["stix_objects"]]

        with pytest.raises(DataRetrievalError, match="OTX hostname is down"):
            connector.callback(data)

        helper.send_stix2_bundle.assert_called_once()
        assert _sent_objects(helper) == original


class TestOutOfScope:
    @pytest.mark.parametrize("entity_type", ["Domain-Name", "Url", "IPv6-Addr"])
    def test_manual_out_of_scope_never_calls_otx(
        self, make_helper, make_connector, entity_type
    ):
        helper = make_helper()
        connector, processor = make_connector(helper)

        result = connector.callback(_make_data(entity_type))

        assert result == f"Entity type {entity_type} is out of scope"
        processor.client.get_general.assert_not_called()
        helper.send_stix2_bundle.assert_not_called()

    @pytest.mark.parametrize("entity_type", ["Domain-Name", "Url", "IPv6-Addr"])
    def test_playbook_out_of_scope_sends_the_original_bundle_unchanged(
        self, make_helper, make_connector, entity_type
    ):
        helper = make_helper(playbook=True)
        connector, processor = make_connector(helper)
        data = _make_data(entity_type, playbook=True)
        original = [dict(obj) for obj in data["stix_objects"]]

        connector.callback(data)

        processor.client.get_general.assert_not_called()
        helper.send_stix2_bundle.assert_called_once()
        assert _sent_objects(helper) == original

    def test_scope_is_checked_before_tlp(self, make_helper, make_connector):
        helper = make_helper(playbook=True)
        connector, processor = make_connector(helper)

        result = connector.callback(
            _make_data("IPv6-Addr", tlp="TLP:RED", playbook=True)
        )

        assert result == "Entity type IPv6-Addr is out of scope"
        processor.client.get_general.assert_not_called()


class TestMaxTlp:
    @pytest.mark.parametrize("tlp", ["TLP:RED", "TLP:AMBER+STRICT"])
    def test_manual_entity_above_max_tlp_never_calls_otx(
        self, make_helper, make_connector, tlp
    ):
        helper = make_helper()
        connector, processor = make_connector(helper)

        result = connector.callback(_make_data(tlp=tlp))

        assert result == "Entity TLP is not allowed (max TLP: amber)"
        processor.client.get_general.assert_not_called()
        helper.send_stix2_bundle.assert_not_called()

    def test_playbook_entity_above_max_tlp_sends_the_original_bundle(
        self, make_helper, make_connector
    ):
        helper = make_helper(playbook=True)
        connector, processor = make_connector(helper)
        data = _make_data(tlp="TLP:RED", playbook=True)
        original = [dict(obj) for obj in data["stix_objects"]]

        connector.callback(data)

        processor.client.get_general.assert_not_called()
        helper.send_stix2_bundle.assert_called_once()
        assert _sent_objects(helper) == original

    def test_a_lower_max_tlp_from_the_settings_is_applied(
        self, make_settings, make_helper, make_connector
    ):
        helper = make_helper()
        connector, processor = make_connector(
            helper, make_settings({"max_tlp": "TLP:GREEN"})
        )

        connector.callback(_make_data(tlp="TLP:AMBER"))

        processor.client.get_general.assert_not_called()

    def test_a_higher_max_tlp_from_the_settings_is_applied(
        self, make_settings, make_helper, make_connector
    ):
        helper = make_helper()
        connector, processor = make_connector(
            helper, make_settings({"max_tlp": "TLP:RED"})
        )

        connector.callback(_make_data(tlp="TLP:RED"))

        processor.client.get_general.assert_called_once()


class TestTargetedCountries:
    """The countries targeted by the pulses of the fixture, with the option on and off.

    The pulses of the fixture date from 2018 and 2019: `pulse_max_age` is set high
    enough for them to be recent with the real clock.
    """

    @staticmethod
    def _settings(make_settings, import_pulses_as_reports: bool):
        return make_settings(
            alienvault_otx={
                "pulse_max_age": "P9999D",
                "import_pulses_as_reports": import_pulses_as_reports,
            }
        )

    @staticmethod
    def _assert_common(helper: MagicMock) -> list[dict[str, Any]]:
        """One bundle, unique ids, no dangling reference, no sighting."""
        helper.send_stix2_bundle.assert_called_once()
        objects = _sent_objects(helper)
        ids = [obj["id"] for obj in objects]
        assert len(set(ids)) == len(ids)
        assert _dangling_references(objects) == []
        assert not [obj for obj in objects if obj["type"] == "sighting"]
        return objects

    @staticmethod
    def _relationships(objects: list[dict[str, Any]], kind: str) -> list[dict]:
        return [
            obj
            for obj in objects
            if obj["type"] == "relationship" and obj["relationship_type"] == kind
        ]

    @pytest.mark.parametrize("playbook", [False, True])
    def test_option_off_links_the_observable_to_the_targeted_countries(
        self, make_settings, make_helper, make_connector, playbook
    ):
        helper = make_helper(playbook=playbook)
        connector, _ = make_connector(
            helper, self._settings(make_settings, False), general=KNOWN
        )

        connector.callback(_make_data(playbook=playbook))

        objects = self._assert_common(helper)
        ip_id = ENTITIES["IPv4-Addr"]["id"]
        netherlands = Location.generate_id("Netherlands", "Country")
        tanzania = Location.generate_id("Tanzania, United Republic of", "Country")
        countries = [obj for obj in objects if obj["type"] == "location"]
        assert sorted(obj["id"] for obj in countries) == sorted([netherlands, tanzania])
        related = self._relationships(objects, "related-to")
        assert sorted((r["source_ref"], r["target_ref"]) for r in related) == sorted(
            [(ip_id, netherlands), (ip_id, tanzania)]
        )
        assert len(self._relationships(objects, "located-at")) == 1
        assert not [obj for obj in objects if obj["type"] == "report"]

    @pytest.mark.parametrize("playbook", [False, True])
    def test_option_on_imports_the_pulses_as_reports(
        self, make_settings, make_helper, make_connector, playbook
    ):
        helper = make_helper(playbook=playbook)
        connector, _ = make_connector(
            helper, self._settings(make_settings, True), general=KNOWN
        )

        connector.callback(_make_data(playbook=playbook))

        objects = self._assert_common(helper)
        by_id = {obj["id"]: obj for obj in objects}
        ip_id = ENTITIES["IPv4-Addr"]["id"]
        netherlands = Location.generate_id("Netherlands", "Country")
        tanzania = Location.generate_id("Tanzania, United Republic of", "Country")
        assert len([obj for obj in objects if obj["type"] == "location"]) == 2
        reports = {obj["name"]: obj for obj in objects if obj["type"] == "report"}
        assert set(reports) == {
            "Example Scanner Campaign",
            "Example Intrusion Set Activity",
        }
        assert set(reports["Example Scanner Campaign"]["object_refs"]) == {
            ip_id,
            netherlands,
            tanzania,
        }
        assert reports["Example Intrusion Set Activity"]["object_refs"] == [ip_id]
        authors = {
            name: by_id[report["created_by_ref"]]["name"]
            for name, report in reports.items()
        }
        assert authors == {
            "Example Scanner Campaign": "example-analyst",
            "Example Intrusion Set Activity": "example-researcher",
        }
        # white is the TLP:CLEAR of the connector, green is a second marking
        definitions = sorted(
            obj.get("x_opencti_definition") or obj["name"]
            for obj in objects
            if obj["type"] == "marking-definition" and obj["id"] != CUSTOM_MARKING["id"]
        )
        assert definitions == ["TLP:CLEAR", "TLP:GREEN"]
        assert not self._relationships(objects, "related-to")

    @pytest.mark.parametrize("import_pulses_as_reports", [False, True])
    def test_enriching_twice_gives_the_same_ids(
        self, make_settings, make_helper, make_connector, import_pulses_as_reports
    ):
        ids = []
        for _ in range(2):
            helper = make_helper()
            connector, _ = make_connector(
                helper,
                self._settings(make_settings, import_pulses_as_reports),
                general=KNOWN,
            )
            connector.callback(_make_data())
            ids.append(sorted(obj["id"] for obj in self._assert_common(helper)))

        assert ids[0] == ids[1]
