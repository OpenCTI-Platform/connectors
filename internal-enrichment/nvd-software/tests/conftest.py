"""Fixtures shared by all the tests. No test calls the real NVD API."""

import os
import re
import sys
from typing import Any
from unittest.mock import MagicMock

import pytest

sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from connector import ConnectorSettings  # noqa: E402
from connector.enrichment_processors import SoftwareProcessor  # noqa: E402
from connectors_sdk import EnrichmentMessage  # noqa: E402
from connectors_sdk.models import Software  # noqa: E402
from nvd_client import CpeRecord, Cve, NvdClient  # noqa: E402


def build_cpe(cpe: str) -> str:
    """Build a full CPE from its first attributes, e.g. `vendor:product:version`."""
    attributes = re.split(r"(?<!\\):", cpe)
    return ":".join(["cpe:2.3:a", *attributes, *["*"] * (10 - len(attributes))])


def build_settings(
    nvd: dict[str, Any] | None = None, connector: dict[str, Any] | None = None
) -> ConnectorSettings:
    """Build settings without environment variables or `config.yml`."""

    class FakeConnectorSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _: Any, handler: Any) -> dict[str, Any]:
            return handler(
                {
                    "opencti": {"url": "http://localhost:8080", "token": "test"},
                    "connector": connector or {},
                    "nvd_software": nvd or {},
                }
            )

    return FakeConnectorSettings()


def build_message(**software: Any) -> EnrichmentMessage:
    """Build the enrichment message of a software."""
    stix_entity = dict(Software(**software).to_stix2_object())
    return EnrichmentMessage.model_validate(
        {
            "enrichment_entity": {
                "id": "opencti-internal-id",
                "entity_type": "Software",
                "objectMarking": [],
            },
            "stix_entity": stix_entity,
            "stix_objects": [stix_entity],
            "from_playbook": False,
        }
    )


def build_record(cpe: str, title: str = "A title", **fields: Any) -> CpeRecord:
    """Build a CPE dictionary entry. `cpe` stops at the version."""
    return CpeRecord.model_validate(
        {
            "cpeName": build_cpe(cpe),
            "cpeNameId": f"id-{cpe}",
            "titles": [{"title": title, "lang": "en"}],
            **fields,
        }
    )


def build_match(cpe: str, vulnerable: bool = True, **fields: Any) -> dict[str, Any]:
    """Build a CPE criteria. `cpe` stops at the version."""
    return {
        "vulnerable": vulnerable,
        "criteria": build_cpe(cpe),
        "matchCriteriaId": "some-id",
        **fields,
    }


def build_cve(
    cve_id: str = "CVE-2024-0001",
    *matches: dict[str, Any],
    score: float | None = None,
    **fields: Any,
) -> Cve:
    """Build a CVE, with one configuration that holds all the criteria."""
    raw: dict[str, Any] = {
        "id": cve_id,
        "published": "2024-01-02T03:04:05.678",
        "lastModified": "2024-01-02T03:04:05.678",
        "descriptions": [{"lang": "en", "value": "A description."}],
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": list(matches)}]}],
        "references": [],
    }
    if score is not None:
        raw["metrics"] = {
            "cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score}}]
        }
    return Cve.model_validate({**raw, **fields})


def build_processor(**nvd: Any) -> SoftwareProcessor:
    """Build a processor with a mock client, and without period by default."""
    nvd = {"modified_within_days": 0, **nvd}
    processor = SoftwareProcessor()
    processor.inject_dependencies(settings=build_settings(nvd))
    processor.post_init()
    processor.client = MagicMock(spec=NvdClient)
    processor.client.get_cpes.return_value = []
    processor.client.search_cpes.return_value = []
    processor.client.get_cves_by_product.return_value = []
    processor.client.get_cves_by_version.return_value = []
    return processor


@pytest.fixture
def sharepoint_records() -> list[CpeRecord]:
    """What NVD returns for the keywords `microsoft sharepoint` (extract)."""
    return [
        build_record("microsoft:sharepoint_server:2016"),
        build_record("microsoft:sharepoint_server:2019"),
        build_record("microsoft:sharepoint_foundation:2013"),
        build_record("microsoft:office_sharepoint_server:2007"),
        build_record("microsoft:word_automation_services:-"),
        build_record("mcafee:portalshield_for_microsoft_sharepoint_server:1.0"),
        build_record("hp:sizer_for_microsoft_sharepoint_2010:-"),
    ]
