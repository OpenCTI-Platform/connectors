"""Tests for merging GTI IOC descriptions with the ones stored in OpenCTI."""

from unittest.mock import MagicMock

import pycti
import pytest
import stix2
from connector.src.octi.description_sections import (
    merge_section,
    merge_stored_descriptions,
)
from connector.src.octi.work_manager import WorkManager

HEADING = "### Google Threat Intelligence"


def _api(indicators: list | None = None, observables: list | None = None) -> MagicMock:
    api = MagicMock()
    api.indicator.list.return_value = indicators or []
    api.stix_cyber_observable.list.return_value = observables or []
    return api


def _domain(description: str | None = None) -> stix2.DomainName:
    properties = {"x_opencti_description": description} if description else {}
    return stix2.DomainName(
        value="evil.example.com", custom_properties=properties, allow_custom=True
    )


@pytest.mark.parametrize("stored", [None, "", f"{HEADING}\n\nOld text."])
def test_merge_section_alone(stored) -> None:
    assert merge_section(stored, "New text.") == f"{HEADING}\n\nNew text."


def test_merge_section_keeps_other_sections_and_moves_gti_last() -> None:
    stored = f"Analyst note.\n\n{HEADING}\n\n**GTI assessment**\n\n- old\n\n### CSIS\n\nCSIS text."

    assert merge_section(stored, "**GTI assessment**\n\n- new") == (
        f"Analyst note.\n\n### CSIS\n\nCSIS text.\n\n{HEADING}\n\n**GTI assessment**\n\n- new"
    )


def test_merge_stored_descriptions_merges_observables_and_indicators() -> None:
    domain = _domain("**GTI assessment**\n\n- verdict: malicious")
    indicator = stix2.Indicator(
        id=pycti.Indicator.generate_id("[domain-name:value = 'evil.example.com']"),
        name="evil.example.com",
        pattern="[domain-name:value = 'evil.example.com']",
        pattern_type="stix",
        description="**GTI assessment**",
    )
    api = _api(
        indicators=[{"standard_id": indicator.id, "description": "Analyst note."}],
        observables=[
            {
                "standard_id": domain.id,
                "x_opencti_description": "### CSIS\n\nCSIS text.",
            }
        ],
    )

    merged = {
        obj["id"]: obj for obj in merge_stored_descriptions(api, [domain, indicator])
    }

    assert merged[domain.id]["x_opencti_description"] == (
        f"### CSIS\n\nCSIS text.\n\n{HEADING}\n\n**GTI assessment**\n\n- verdict: malicious"
    )
    assert merged[indicator.id]["description"] == (
        f"Analyst note.\n\n{HEADING}\n\n**GTI assessment**"
    )
    filters = api.stix_cyber_observable.list.call_args.kwargs["filters"]
    assert filters["filters"][0]["values"] == [domain.id]


def test_merge_stored_descriptions_skips_undescribed_and_gti_only_types() -> None:
    report = stix2.Report(
        id=pycti.Report.generate_id("GTI report", "2026-12-01T00:00:00Z"),
        name="GTI report",
        published="2026-12-01T00:00:00Z",
        object_refs=["malware--d8d6e3b2-2b4a-4b0e-9a3b-0d1c8a5f7e21"],
        description="GTI summary.",
    )
    api = _api()

    merged = merge_stored_descriptions(api, [_domain(), report])

    assert merged[1]["description"] == "GTI summary."
    assert not api.mock_calls


def test_merge_stored_descriptions_keeps_other_sources_on_shared_entities() -> None:
    malware = stix2.Malware(
        id=pycti.Malware.generate_id("Emotet"),
        name="Emotet",
        is_family=True,
        description="GTI text.",
    )
    api = _api()
    api.malware.list.return_value = [
        {"standard_id": malware.id, "description": "MITRE ATT&CK text."}
    ]

    (merged,) = merge_stored_descriptions(api, [malware])

    assert merged["description"] == f"MITRE ATT&CK text.\n\n{HEADING}\n\nGTI text."


def test_merge_section_drops_gti_text_stored_without_heading() -> None:
    stored = "MITRE ATT&CK text.\n\nGTI text."

    assert merge_section(stored, "GTI text.\n\n**GTI malware details**\n\n- os") == (
        f"MITRE ATT&CK text.\n\n{HEADING}\n\nGTI text.\n\n**GTI malware details**\n\n- os"
    )


def test_send_bundle_sends_merged_descriptions() -> None:
    helper = MagicMock()
    helper.api = _api(
        observables=[
            {"standard_id": _domain().id, "x_opencti_description": "Analyst note."}
        ]
    )
    manager = WorkManager(config=MagicMock(), helper=helper, logger=MagicMock())

    manager.send_bundle(work_id="work-1", bundle=[_domain("GTI text.")])

    (sent,) = helper.stix2_create_bundle.call_args.args[0]
    assert sent["x_opencti_description"] == f"Analyst note.\n\n{HEADING}\n\nGTI text."
