import pytest
from pydantic import ValidationError
from rst_threat_library_client.models import (
    RstIntrusionSet,
    RstThreatObjectsResponse,
)

# Shortened sample of the RST API documentation (GET /threat-objects/intrusion-sets).
DOC_SAMPLE = {
    "aliases": ["snarky_spider_group", "UNC6661", "O-UNC-025"],
    "confidence": 95,
    "created": "2026-05-02T14:49:18.256Z",
    "createdBy": {"name": "RST Cloud", "entity_type": "Organization"},
    "description": "Snarky Spider is a financially motivated intrusion set.",
    "entity_type": "Intrusion-Set",
    "externalReferences": [
        {"source_name": "crowdstrike.com", "url": "https://example.com/a"}
    ],
    "first_seen": "1970-01-01T00:00:00.000Z",
    "goals": None,
    "last_seen": "5138-11-16T09:46:40.000Z",
    "modified": "2026-05-05T12:47:08.272Z",
    "name": "Snarky Spider",
    "objectLabel": ["snarky_spider_group"],
    "primary_motivation": None,
    "resource_level": None,
    "secondary_motivations": None,
    "revoked": False,
    "updated_at": "2026-05-05T12:47:08.272Z",
}


def test_doc_sample_is_valid():
    item = RstIntrusionSet.model_validate(DOC_SAMPLE)

    assert item.name == "Snarky Spider"
    assert item.modified.year == 2026
    assert item.aliases == ["snarky_spider_group", "UNC6661", "O-UNC-025"]
    assert item.externalReferences[0].source_name == "crowdstrike.com"


@pytest.mark.parametrize("missing", ["name", "modified"])
def test_required_field_is_rejected_when_missing(missing):
    data = {k: v for k, v in DOC_SAMPLE.items() if k != missing}

    with pytest.raises(ValidationError):
        RstIntrusionSet.model_validate(data)


def test_empty_name_is_rejected():
    with pytest.raises(ValidationError):
        RstIntrusionSet.model_validate({**DOC_SAMPLE, "name": ""})


def test_date_without_timezone_is_rejected():
    with pytest.raises(ValidationError):
        RstIntrusionSet.model_validate(
            {**DOC_SAMPLE, "modified": "2026-05-05T12:47:08"}
        )


def test_unknown_fields_are_ignored():
    item = RstIntrusionSet.model_validate({**DOC_SAMPLE, "new_field": {"a": 1}})

    assert not hasattr(item, "new_field")


def test_envelope_requires_data_list():
    with pytest.raises(ValidationError):
        RstThreatObjectsResponse.model_validate({"count": 1})
    with pytest.raises(ValidationError):
        RstThreatObjectsResponse.model_validate({"data": "nope"})
