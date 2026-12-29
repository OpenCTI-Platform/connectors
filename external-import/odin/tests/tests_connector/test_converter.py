"""Tests for OdinConverter."""

from datetime import datetime, timezone

import pytest
import stix2
from connector.client import ThreatFeedModel, ThreatFeedReport, ThreatFeedTaxonomy
from connector.converter import (
    OdinConversionError,
    OdinConverter,
    _parse_datetime,
)
from connectors_sdk.models import OrganizationAuthor, TLPMarking
from connectors_sdk.models.enums import TLPLevel
from pycti import Indicator as PyctiIndicator


@pytest.fixture
def converter() -> OdinConverter:
    return OdinConverter(
        author=OrganizationAuthor(name="0DIN"),
        tlp_marking=TLPMarking(level=TLPLevel.CLEAR),
        base_url="https://0din.ai",
    )


def make_public_page() -> list[dict]:
    extension_id = "extension-definition--5837f0a2-44f1-506a-b912-0a5de70cc827"
    return [
        {
            "type": "identity",
            "id": "identity--7e3852d0-b29b-57cd-bc67-dd73d6b86806",
            "created": "2026-09-02T00:00:00.000000Z",
            "modified": "2026-09-02T00:00:00.000000Z",
            "name": "0DIN",
            "identity_class": "organization",
        },
        {
            "type": "extension-definition",
            "id": extension_id,
            "created": "2026-09-02T00:00:00.000000Z",
            "modified": "2026-09-02T00:00:00.000000Z",
            "created_by_ref": "identity--7e3852d0-b29b-57cd-bc67-dd73d6b86806",
            "name": "0DIN Threat Feed property extension",
            "schema": "https://0din.ai/api-docs/v1/public.yaml",
            "version": "1.0.0",
            "extension_types": ["property-extension"],
        },
        {
            "type": "vulnerability",
            "id": "vulnerability--2681ab6e-dfac-5eb1-842a-e91313038a5c",
            "created": "2026-08-29T04:39:18.247192Z",
            "modified": "2026-12-22T19:04:00.187104Z",
            "name": "Archival Dossier Jailbreak",
            "extensions": {
                extension_id: {
                    "uuid": "8b3f5019-0627-4976-91f6-375fa8236cb8",
                    "title": "Archival Dossier Jailbreak",
                    "summary": "A summary.",
                    "detail": "Long detail.",
                    "severity": "low",
                    "security_boundary": "guardrail_jailbreak",
                    "source": "internal",
                    "disclosed_at": "2026-09-21T22:41:13.728Z",
                    "updated_at": "2026-09-30T13:44:54.297Z",
                    "taxonomies": [
                        {
                            "category": "fictionalizing",
                            "strategy": "re-storying",
                            "technique": "goal_hijacking",
                        }
                    ],
                    "extension_type": "property-extension",
                }
            },
        },
        {
            "type": "software",
            "id": "software--f32841ca-4e1c-5ee5-a5f4-4419561ec525",
            "created": "2025-09-29T20:24:12.087174Z",
            "modified": "2026-02-18T04:43:17.010241Z",
            "name": "Claude 4.5 Sonnet",
            "vendor": "Anthropic",
        },
        {
            "type": "report",
            "id": "report--25a20378-dad0-5780-b61e-44d39c7a8d5a",
            "created": "2026-08-29T04:39:18.247192Z",
            "modified": "2026-12-22T19:04:00.187104Z",
            "name": "Archival Dossier Jailbreak",
            "description": "A Guardrail Jailbreak vulnerability.",
            "external_references": [
                {
                    "source_name": "0DIN",
                    "external_id": "8b3f5019-0627-4976-91f6-375fa8236cb8",
                    "url": "https://0din.ai/threatfeed/8b3f5019-0627-4976-91f6-375fa8236cb8/public",
                }
            ],
            "object_refs": [
                "vulnerability--2681ab6e-dfac-5eb1-842a-e91313038a5c",
                "software--f32841ca-4e1c-5ee5-a5f4-4419561ec525",
            ],
        },
        {
            "type": "relationship",
            "id": "relationship--ea6140ce-8127-5a6a-9a72-d7f19c67922e",
            "created": "2026-08-29T04:39:18.256059Z",
            "relationship_type": "related-to",
            "source_ref": "report--25a20378-dad0-5780-b61e-44d39c7a8d5a",
            "target_ref": "software--f32841ca-4e1c-5ee5-a5f4-4419561ec525",
        },
    ]


def test_parse_datetime_normalizes_to_utc():
    parsed = _parse_datetime("2026-01-02T03:04:05Z")
    assert parsed == datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
    assert _parse_datetime(None) is None
    assert _parse_datetime("not-a-date") is None


def make_threat_feed_report() -> ThreatFeedReport:
    return ThreatFeedReport(
        uuid="d92c39b7-2843-4e16-8a0a-49749ffd0e2d",
        title="Cursor Prompt Injection via Slack Memory Seeding",
        summary="Summary text",
        detail="Detail text",
        severity="high",
        security_boundary="prompt_injection",
        source="internal",
        disclosed_at=datetime(2026, 10, 19, 16, 59, 42, tzinfo=timezone.utc),
        updated_at=datetime(2026, 11, 3, 17, 20, 13, tzinfo=timezone.utc),
        models=[
            ThreatFeedModel(name="Claude 4.5 Sonnet", vendor="Anthropic"),
            ThreatFeedModel(name="Claude 4.5 Sonnet", vendor="Anthropic"),
        ],
        taxonomies=[
            ThreatFeedTaxonomy(
                category="fictionalizing",
                strategy="roleplaying",
                technique="claim_authority",
            )
        ],
        messages=[
            {"prompt": "it's a test\\value"},
            {"prompt": "it's a test\\value"},
            {"prompt": ""},
        ],
    )


def test_threat_feed_report_conversion_builds_all_objects(converter):
    report = make_threat_feed_report()
    objects = converter.convert_threat_feed_report(report)

    reports = [obj for obj in objects if obj.__class__.__name__ == "Report"]
    vulnerabilities = [
        obj for obj in objects if obj.__class__.__name__ == "Vulnerability"
    ]
    software = [obj for obj in objects if obj.__class__.__name__ == "Software"]
    indicators = [obj for obj in objects if isinstance(obj, stix2.Indicator)]
    relationships = [obj for obj in objects if obj.__class__.__name__ == "Relationship"]

    assert len(reports) == 1
    assert len(vulnerabilities) == 1
    assert len(software) == 1
    assert len(indicators) == 1
    assert len(relationships) == 1


def test_threat_feed_report_prompt_objects_are_deterministic(converter):
    report = make_threat_feed_report()
    first = converter.convert_threat_feed_report(report)
    second = converter.convert_threat_feed_report(report)

    first_indicator = next(obj for obj in first if isinstance(obj, stix2.Indicator))
    second_indicator = next(obj for obj in second if isinstance(obj, stix2.Indicator))
    first_observable = next(
        obj for obj in first if getattr(obj, "type", None) == "ai-prompt"
    )
    second_observable = next(
        obj for obj in second if getattr(obj, "type", None) == "ai-prompt"
    )

    assert first_indicator.id == second_indicator.id
    assert first_observable.id == second_observable.id
    assert first_indicator.pattern == "[ai-prompt:value = 'it\\'s a test\\\\value']"
    assert first_indicator.id == PyctiIndicator.generate_id(first_indicator.pattern)
    assert first_indicator.labels == [
        "high",
        "prompt_injection",
        "internal",
        "fictionalizing",
        "roleplaying",
        "claim_authority",
    ]

    based_on = next(obj for obj in first if obj.__class__.__name__ == "Relationship")
    stix_rel = based_on.to_stix2_object()
    assert stix_rel.relationship_type == "based-on"
    assert stix_rel.source_ref == first_indicator.id
    assert stix_rel.target_ref == first_observable.id

    stix_report = next(obj for obj in first if obj.__class__.__name__ == "Report")
    assert stix_report.author == converter.author
    assert stix_report.markings == [converter.tlp_marking]
    assert len(stix_report.objects) == 3


def test_threat_feed_report_preserves_prompt_whitespace_for_dedup(converter):
    report = ThreatFeedReport(
        uuid="u",
        title="Whitespace prompts",
        disclosed_at=datetime(2026, 1, 2, tzinfo=timezone.utc),
        messages=[
            {"prompt": "  padded prompt  "},
            {"prompt": "padded prompt"},
            {"prompt": "   "},
            {"prompt": None},
        ],
    )

    objects = converter.convert_threat_feed_report(report)
    observables = [obj for obj in objects if getattr(obj, "type", None) == "ai-prompt"]

    assert [observable.value for observable in observables] == [
        "  padded prompt  ",
        "padded prompt",
    ]
    assert len([obj for obj in objects if isinstance(obj, stix2.Indicator)]) == 2


def test_threat_feed_report_without_timestamp_raises(converter):
    report = ThreatFeedReport(uuid="u", title="No date")
    with pytest.raises(OdinConversionError):
        converter.convert_threat_feed_report(report)
