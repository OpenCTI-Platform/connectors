"""Tests for the malware families and intrusion sets a GTI IOC's data names."""

from typing import Any
from uuid import uuid4

import pycti  # type: ignore[import-untyped]
from connector.src.custom.mappers.gti_iocs.base_ioc_mapper import BaseIOCMapper
from connector.src.custom.mappers.gti_iocs.gti_file_to_stix_file import (
    GTIFileToSTIXFile,
)
from connector.src.custom.mappers.gti_iocs.ioc_attribution import (
    attributed_threats,
    malware_config_section,
)
from connector.src.custom.mappers.relationship_reasons import (
    set_relationship_descriptions,
)
from connector.src.custom.models.gti.gti_file_model import FileModel, GTIFileData
from stix2.v21 import Identity, MarkingDefinition  # type: ignore

SHA256 = "10cb24967bfc8e5a4f88b03dc6c63f4706a362efb48f16072ef6e1837e2c1f0a"
PADODOR_ID = "malware--23c58e47-74e4-5815-8cc1-7091eac309a6"
# Malware configuration of the file above, as GTI returns it (net_info trimmed).
MALWARE_CONFIG = {
    "families": [
        {
            "family": "padodor",
            "configs": [
                {
                    "implant_info": {
                        "version": "KingKarton_10",
                        "campaign_ids": ["KingKarton"],
                    },
                    "tool": "MANDIANT_BACKSCATTER",
                    "net_info": {"connections": [{"host": "crutop.nu"}]},
                }
            ],
        }
    ]
}


def _card(collection_type: str, influence: str, title: str = "PADODOR") -> Any:
    return {
        "influence": influence,
        "title": "Attributed to Mandiant Malware Family",
        "collection_type": collection_type,
        "related_links": [
            {"title": title, "url": {"object_type": "collection", "id": PADODOR_ID}}
        ],
    }


def _attributes(cards: list[Any] | None = None, config: Any = None) -> FileModel:
    return FileModel(
        sha256=SHA256,
        malware_config=config,
        gti_assessment={
            "gti_description_cards": {"HIGHEST_IMPACT_FACTOR": cards or []}
        },
    )


def _mapper(attributes: FileModel, **options: Any) -> GTIFileToSTIXFile:
    organization = Identity(  # pylint: disable=W9101  # it's a test no real ingest
        name="Test Organization", identity_class="organization"
    )
    marking = MarkingDefinition(
        id=f"marking-definition--{uuid4()}",
        definition_type="statement",
        definition={"statement": "Internal Use Only"},
    )
    file = GTIFileData(id=SHA256, type="file", attributes=attributes)
    return GTIFileToSTIXFile(file, organization, marking, **options)


def _threats(attributes: Any) -> list[tuple[str, str, list[str]]]:
    return [(t.stix_type, t.name, t.evidence) for t in attributed_threats(attributes)]


def test_card_and_config_name_one_malware_family() -> None:
    """A card link and a malware config naming the same family give one entry."""
    # Given a file with a high influence malware family card and its config
    attributes = _attributes([_card("malware-family", "high")], MALWARE_CONFIG)

    # When the attributed threats are read
    # Then PADODOR is listed once, with both pieces of evidence
    assert _threats(attributes) == [  # noqa: S101
        (
            "malware",
            "PADODOR",
            [
                "GTI explanation card 'Attributed to Mandiant Malware Family' "
                "(high influence)",
                "malware configuration extracted by MANDIANT_BACKSCATTER "
                "(implant version KingKarton_10; campaign IDs KingKarton)",
            ],
        )
    ]


def test_threat_actor_card_names_an_intrusion_set() -> None:
    """A threat actor card attributes the IOC to an intrusion set, GTI name kept."""
    attributes = _attributes([_card("threat-actor", "medium", "ShinyHunters")])
    assert _threats(attributes) == [  # noqa: S101
        (
            "intrusion-set",
            "ShinyHunters",
            [
                "GTI explanation card 'Attributed to Mandiant Malware Family' "
                "(medium influence)"
            ],
        )
    ]


def test_benign_and_other_cards_are_ignored() -> None:
    """Benign cards and cards on other collection types attribute nothing."""
    attributes = _attributes(
        [_card("malware-family", "benign"), _card("campaign", "high", "C1")]
    )
    assert attributed_threats(attributes) == []  # noqa: S101
    assert attributed_threats(None) == []  # noqa: S101


def test_malware_config_section() -> None:
    """Each configuration is described with its version, campaign IDs and tool."""
    section = malware_config_section(_attributes(config=MALWARE_CONFIG))
    assert section == (  # noqa: S101
        "**GTI malware configuration**\n\n"
        "- PADODOR, version KingKarton_10, campaign IDs KingKarton, "
        "extracted by MANDIANT_BACKSCATTER"
    )
    assert malware_config_section(_attributes()) is None  # noqa: S101


def test_file_is_linked_to_its_attributed_malware() -> None:
    """The indicator 'indicates' and the observable is 'related-to' the malware."""
    # Given a file with a malware configuration, relationship descriptions on
    set_relationship_descriptions(True)
    try:
        objects = _mapper(_attributes(config=MALWARE_CONFIG)).to_stix()
    finally:
        set_relationship_descriptions(False)

    # Then a PADODOR malware family is created with the GTI malware family's ID
    observable, indicator = objects[0], objects[1]
    malware = next(obj for obj in objects if obj.type == "malware")
    assert malware.id == pycti.Malware.generate_id("PADODOR")  # noqa: S101
    assert malware.name == "PADODOR" and malware.is_family  # noqa: S101

    # And both IOC objects are linked to it, described as stated by GTI
    links = {
        (rel.relationship_type, rel.source_ref): rel.description
        for rel in objects
        if getattr(rel, "target_ref", None) == malware.id
    }
    assert set(links) == {  # noqa: S101
        ("indicates", indicator.id),
        ("related-to", observable.id),
    }
    assert all(  # noqa: S101
        "Stated by GTI" in description and "KingKarton_10" in description
        for description in links.values()
    )


def test_observable_only_file_is_still_linked() -> None:
    """Below the indicator verdict, the observable alone is linked to the malware."""
    objects = _mapper(
        _attributes(config=MALWARE_CONFIG), indicator_min_verdict="malicious"
    ).to_stix()
    assert [obj.type for obj in objects] == [  # noqa: S101
        "file",
        "malware",
        "relationship",
    ]
    assert objects[2].relationship_type == "related-to"  # noqa: S101


def test_file_is_linked_to_its_attributed_intrusion_set() -> None:
    """A threat actor card links the IOC to the GTI threat actor's intrusion set."""
    # Given a file with a threat actor card
    objects = _mapper(_attributes([_card("threat-actor", "high", "UNC6240")])).to_stix()

    # Then an UNC6240 intrusion set is created with the GTI threat actor's ID
    observable, indicator = objects[0], objects[1]
    intrusion_set = next(obj for obj in objects if obj.type == "intrusion-set")
    assert intrusion_set.id == pycti.IntrusionSet.generate_id("UNC6240")  # noqa: S101
    # And the indicator indicates it, the observable is related to it
    assert {  # noqa: S101
        (rel.relationship_type, rel.source_ref)
        for rel in objects
        if getattr(rel, "target_ref", None) == intrusion_set.id
    } == {("indicates", indicator.id), ("related-to", observable.id)}


def test_attributed_threats_are_not_linked_to_the_container() -> None:
    """The report or campaign of the IOC gets no relationship to its threats."""
    attributes = _attributes([_card("threat-actor", "high", "UNC6240")], MALWARE_CONFIG)
    objects = _mapper(attributes).to_stix()
    threats = [obj for obj in objects if obj.type in ("malware", "intrusion-set")]
    campaign = Identity(  # pylint: disable=W9101  # it's a test no real ingest
        name="Stand-in container", identity_class="organization"
    )
    assert len(threats) == 2  # noqa: S101
    assert all(  # noqa: S101
        BaseIOCMapper.create_relationship(campaign, "related-to", threat) is None
        for threat in threats
    )


def test_extended_description_lists_the_malware_config() -> None:
    """With extended descriptions, the indicator describes the implant version."""
    objects = _mapper(
        _attributes(config=MALWARE_CONFIG), extended_descriptions=True
    ).to_stix()
    assert "version KingKarton_10" in objects[1].description  # noqa: S101
