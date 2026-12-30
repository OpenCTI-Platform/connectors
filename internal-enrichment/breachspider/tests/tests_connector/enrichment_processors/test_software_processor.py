"""Tests of `SoftwareProcessor`. The client is a mock; `collect()` and `transform()` are called directly."""

import copy
from unittest.mock import MagicMock

import pytest
from breachspider_client import DeviceResult
from connector.enrichment_processors import SoftwareProcessor
from connectors_sdk import BaseEnrichmentProcessor
from connectors_sdk.models import (
    Note,
    OrganizationAuthor,
    Relationship,
    TLPMarking,
    Vulnerability,
)
from fixtures_response import RESPONSE


def _result(**changes) -> DeviceResult:
    raw = copy.deepcopy(RESPONSE["data"]["results"][0])
    raw.update(changes)
    return DeviceResult.model_validate(raw)


def _processor(settings) -> SoftwareProcessor:
    p = SoftwareProcessor()
    p.inject_dependencies(settings=settings)
    p.post_init()
    p.client = MagicMock()
    return p


@pytest.fixture
def processor(connector_settings) -> SoftwareProcessor:
    return _processor(connector_settings)


def _with(settings, **changes):
    cfg = settings.breachspider.model_copy(update=changes)
    return settings.model_copy(update={"breachspider": cfg})


def test_is_an_enrichment_processor():
    assert issubclass(SoftwareProcessor, BaseEnrichmentProcessor)
    assert SoftwareProcessor.handled_entity_types == frozenset({"Software"})


def test_collect_sends_vendor_name_version(processor, software_message):
    processor.client.check_device.return_value = _result()
    processor.collect(software_message)
    kw = processor.client.check_device.call_args.kwargs
    assert (kw["vendor"], kw["product"], kw["version"]) == ("Moxa", "EDS-518A", "3.5")
    assert kw["confirmed_only"] is True and kw["page_size"] == 250


def test_collect_without_version_calls_nothing(
    processor, software_without_version_message
):
    assert processor.collect(software_without_version_message) is None
    processor.client.check_device.assert_not_called()


def test_transform_links_confirmed_cves_only_by_default(processor, software_message):
    objs = processor.transform(_result(), software_message)
    assert any(isinstance(o, OrganizationAuthor) for o in objs) and any(
        isinstance(o, TLPMarking) for o in objs
    )
    vulns = [o for o in objs if isinstance(o, Vulnerability)]
    rels = [o for o in objs if isinstance(o, Relationship)]
    assert [v.name for v in vulns] == ["CVE-2024-9137"]
    v = vulns[0]
    assert v.cvss_v3_base_score == 9.4 and v.cvss_v3_vector_string.startswith(
        "CVSS:3.1"
    )
    assert (
        v.epss_score == 0.0085 and v.is_cisa_kev is False and v.cwe_ids == ["CWE-306"]
    )
    [rel] = rels
    assert (
        rel.type == "has"
        and rel.source.id == software_message.stix_entity.id
        and rel.target.id == v.id
    )
    assert "confirmed (affected 1.0 to 3.11)" in rel.description
    assert (
        "upgrade to security patch 3.11.2" in rel.description
        and "MPSA-241156" in rel.description
    )
    assert not any(isinstance(o, Note) for o in objs)


def test_transform_includes_unconfirmed_when_enabled(
    connector_settings, software_message
):
    processor = _processor(_with(connector_settings, include_unconfirmed=True))
    objs = processor.transform(_result(), software_message)
    rels = {r.target.name: r for r in objs if isinstance(r, Relationship)}
    assert set(rels) == {"CVE-2024-9137", "CVE-2020-0001"}
    assert "Not confirmed for this exact version" in rels["CVE-2020-0001"].description


def test_unresolved_result_gives_a_review_note_not_a_clean_result(
    processor, software_message
):
    objs = processor.transform(
        _result(resolution={"status": "unresolved"}, cves=[]), software_message
    )
    [note] = [o for o in objs if isinstance(o, Note)]
    assert "not a clean result" in note.content
    assert note.objects[0].id == software_message.stix_entity.id
    assert not any(isinstance(o, Vulnerability) for o in objs)


def test_needs_review_adds_a_note_beside_the_findings(processor, software_message):
    objs = processor.transform(_result(needs_review=True), software_message)
    assert any(isinstance(o, Vulnerability) for o in objs)
    [note] = [o for o in objs if isinstance(o, Note)]
    assert "needing review" in note.content


def test_no_note_when_disabled(connector_settings, software_message):
    processor = _processor(_with(connector_settings, create_review_note=False))
    assert (
        processor.transform(
            _result(resolution={"status": "ambiguous"}, cves=[]), software_message
        )
        == []
    )


def test_nothing_sent_when_no_cve_is_confirmed(processor, software_message):
    raw = _result()
    raw.cves = [c for c in raw.cves if c.applicability != "CONFIRMED_AFFECTED"]
    assert processor.transform(raw, software_message) == []


def test_transform_without_data_returns_nothing(processor, software_message):
    assert processor.transform(None, software_message) == []


# ---- review fixes: markings, severity, ranges, note ids -------------------------------------------------------------


def _marked_message(message, marking_ids):
    data = message.model_dump()
    data["stix_entity"] = {**data["stix_entity"], "object_marking_refs": marking_ids}
    return type(message).model_validate(data)


AMBER = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82"
PAP = "marking-definition--00000000-0000-4000-8000-000000000001"


def test_subject_objects_keep_the_software_markings(processor, software_message):
    message = _marked_message(software_message, [AMBER, PAP])
    objs = processor.transform(_result(needs_review=True), message)
    [rel] = [o for o in objs if isinstance(o, Relationship)]
    [note] = [o for o in objs if isinstance(o, Note)]
    assert [m.id for m in rel.markings] == [AMBER, PAP]
    assert [m.id for m in note.markings] == [AMBER, PAP]
    assert rel.to_stix2_object()["object_marking_refs"] == [AMBER, PAP]
    # The CVE record itself is public data and stays CLEAR.
    [vuln] = [o for o in objs if isinstance(o, Vulnerability)]
    assert [m.level for m in vuln.markings] == ["clear"]


def test_unresolved_note_keeps_the_software_markings(processor, software_message):
    message = _marked_message(software_message, [AMBER])
    objs = processor.transform(
        _result(resolution={"status": "unresolved"}, cves=[]), message
    )
    [note] = [o for o in objs if isinstance(o, Note)]
    assert [m.id for m in note.markings] == [AMBER]


def test_unmarked_software_gives_clear(processor, software_message):
    objs = processor.transform(_result(), software_message)
    [rel] = [o for o in objs if isinstance(o, Relationship)]
    assert [m.level for m in rel.markings] == ["clear"]


@pytest.mark.parametrize(
    "severity,expected",
    [("Unknown", "Unknown"), ("UNKNOWN", "Unknown"), ("high", "HIGH"), ("weird", None)],
)
def test_severity_by_name_never_fails(processor, software_message, severity, expected):
    raw = _result()
    raw.cves[0].scoring.cvss.severity = severity
    objs = processor.transform(raw, software_message)
    [vuln] = [o for o in objs if isinstance(o, Vulnerability)]
    assert vuln.cvss_v3_base_severity == expected


def test_one_bad_finding_does_not_discard_the_others(
    connector_settings, software_message
):
    processor = _processor(_with(connector_settings, include_unconfirmed=True))
    original = processor._vulnerability

    def flaky(f):
        if f.cve_id == "CVE-2020-0001":
            raise ValueError("bad")
        return original(f)

    processor._vulnerability = flaky
    objs = processor.transform(_result(), software_message)
    assert [o.name for o in objs if isinstance(o, Vulnerability)] == ["CVE-2024-9137"]


def test_relationship_always_shows_the_structured_range(processor, software_message):
    raw = _result()
    raw.cves[0].applicability_reason = None
    raw.cves[0].affected_range.version_end_inclusive = False
    objs = processor.transform(raw, software_message)
    [rel] = [o for o in objs if isinstance(o, Relationship)]
    assert (
        "Affected versions: from 1.0 (inclusive) up to 3.11 (exclusive)."
        in rel.description
    )


def test_review_notes_are_distinct_per_software(processor, software_message):
    other = _marked_message(software_message, [])
    data = other.model_dump()
    data["stix_entity"] = {
        **data["stix_entity"],
        "id": "software--11111111-1111-4111-8111-111111111111",
    }
    other = type(software_message).model_validate(data)
    unresolved = dict(resolution={"status": "unresolved"}, cves=[])
    [n1] = [
        o
        for o in processor.transform(_result(**unresolved), software_message)
        if isinstance(o, Note)
    ]
    [n2] = [
        o
        for o in processor.transform(_result(**unresolved), other)
        if isinstance(o, Note)
    ]
    assert n1.id != n2.id
    # Deterministic: the same Software gives the same note id.
    [n1b] = [
        o
        for o in processor.transform(_result(**unresolved), software_message)
        if isinstance(o, Note)
    ]
    assert n1.id == n1b.id
