import pytest
from connector.converter_to_stix import ConversionError, ConverterToStix, present_date
from connectors_sdk.models import OrganizationAuthor, TLPMarking
from pycti import Campaign, IntrusionSet, Malware, Tool
from rst_threat_library_client.models import (
    RstCampaign,
    RstIntrusionSet,
    RstMalware,
    RstThreatObject,
    RstTool,
)

BASE = {
    "name": "Snarky Spider",
    "modified": "2026-05-05T12:47:08.272Z",
    "created": "2026-05-02T14:49:18.256Z",
    "standard_id": "intrusion-set--00000000-0000-4000-8000-000000000000",
}


@pytest.fixture
def converter() -> ConverterToStix:
    return ConverterToStix(
        author=OrganizationAuthor(name="RST Cloud"),
        marking=TLPMarking(level="amber"),
    )


def test_intrusion_set_uses_deterministic_id_not_rst_id(converter):
    item = RstIntrusionSet.model_validate(BASE)

    stix = converter.to_sdk_model(item).to_stix2_object()

    assert stix.id == IntrusionSet.generate_id(name="Snarky Spider")
    assert stix.id != BASE["standard_id"]


def test_author_and_marking_are_set(converter):
    item = RstIntrusionSet.model_validate(BASE)

    model = converter.to_sdk_model(item)
    stix = model.to_stix2_object()

    assert stix.created_by_ref == converter.author.id
    assert stix.object_marking_refs == [converter.marking.id]


def test_intrusion_set_fields(converter):
    item = RstIntrusionSet.model_validate(
        {
            **BASE,
            "aliases": ["UNC6661"],
            "description": "text",
            "objectLabel": ["label-a"],
            "goals": ["steal data"],
            "primary_motivation": "personal-gain",
            "secondary_motivations": ["coercion"],
            "resource_level": "organization",
        }
    )

    stix = converter.to_sdk_model(item).to_stix2_object()

    assert stix.aliases == ["UNC6661"]
    assert stix.description == "text"
    assert stix.labels == ["label-a"]
    assert stix.goals == ["steal data"]
    assert stix.primary_motivation == "personal-gain"
    assert stix.secondary_motivations == ["coercion"]
    assert stix.resource_level == "organization"


def test_unset_dates_are_dropped(converter):
    item = RstIntrusionSet.model_validate(
        {
            **BASE,
            "first_seen": "1970-01-01T00:00:00.000Z",
            "last_seen": "5138-11-16T09:46:40.000Z",
        }
    )

    stix = converter.to_sdk_model(item).to_stix2_object()

    assert not hasattr(stix, "first_seen")
    assert not hasattr(stix, "last_seen")


def test_real_dates_are_kept(converter):
    item = RstIntrusionSet.model_validate(
        {
            **BASE,
            "first_seen": "2025-10-01T00:00:00Z",
            "last_seen": "2026-04-01T00:00:00Z",
        }
    )

    stix = converter.to_sdk_model(item).to_stix2_object()

    assert stix.first_seen.year == 2025
    assert stix.last_seen.year == 2026


def test_present_date_none():
    assert present_date(None) is None


def test_external_reference_without_source_name_is_skipped(converter):
    item = RstIntrusionSet.model_validate(
        {
            **BASE,
            "externalReferences": [
                {"url": "https://example.com/no-source"},
                {
                    "source_name": "vendor",
                    "url": "https://example.com/a",
                    "external_id": "X1",
                },
            ],
        }
    )

    stix = converter.to_sdk_model(item).to_stix2_object()

    assert len(stix.external_references) == 1
    assert stix.external_references[0].source_name == "vendor"
    assert stix.external_references[0].external_id == "X1"


def test_malware(converter):
    item = RstMalware.model_validate(
        {
            **BASE,
            "name": "Emotet",
            "is_family": False,
            "malware_types": ["trojan"],
            "capabilities": ["steals-authentication-credentials"],
            "architecture_execution_envs": ["x86-64"],
            "implementation_languages": ["c"],
        }
    )

    stix = converter.to_sdk_model(item).to_stix2_object()

    assert stix.id == Malware.generate_id(name="Emotet")
    assert stix.is_family is False
    assert stix.malware_types == ["trojan"]
    assert stix.capabilities == ["steals-authentication-credentials"]
    assert stix.architecture_execution_envs == ["x86-64"]
    assert stix.implementation_languages == ["c"]


def test_tool(converter):
    item = RstTool.model_validate(
        {
            **BASE,
            "name": "Mimikatz",
            "tool_types": ["credential-exploitation"],
            "tool_version": "2.2",
        }
    )

    stix = converter.to_sdk_model(item).to_stix2_object()

    assert stix.id == Tool.generate_id(name="Mimikatz")
    assert stix.tool_types == ["credential-exploitation"]
    assert stix.tool_version == "2.2"


def test_campaign(converter):
    item = RstCampaign.model_validate(
        {**BASE, "name": "Operation X", "objective": "steal", "aliases": ["opx"]}
    )

    stix = converter.to_sdk_model(item).to_stix2_object()

    assert stix.id == Campaign.generate_id(name="Operation X")
    assert stix.objective == "steal"
    assert stix.aliases == ["opx"]


def test_unknown_vocabulary_value_is_accepted(converter):
    item = RstMalware.model_validate({**BASE, "malware_types": ["brand-new-type"]})

    stix = converter.to_sdk_model(item).to_stix2_object()

    assert stix.malware_types == ["brand-new-type"]


def test_unsupported_type_raises_conversion_error(converter):
    item = RstThreatObject.model_validate(BASE)

    with pytest.raises(ConversionError):
        converter.to_sdk_model(item)
