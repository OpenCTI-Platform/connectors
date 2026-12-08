from typing import Any

import pytest
from pydantic import ValidationError

from cvelistv5_cve.models import CveRecord
from tests.fakes import record

RECORD = {**record("CVE-2024-12345"), "x_generator": {"engine": "Vulnogram 0.2"}}

DESCRIPTION = {
    "lang": "en",
    "value": "A flaw.",
    "supportingMedia": [{"type": "text/html", "base64": False, "value": "<p>A flaw.</p>"}],
}
REFERENCE = {"url": "https://example.com/advisory", "name": "advisory", "tags": ["vendor-advisory"]}
CVSS_V3 = {
    "version": "3.1",
    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "baseScore": 9.8,
    "baseSeverity": "CRITICAL",
    "attackVector": "NETWORK",
    "attackComplexity": "LOW",
    "privilegesRequired": "NONE",
    "userInteraction": "NONE",
    "scope": "UNCHANGED",
    "confidentialityImpact": "HIGH",
    "integrityImpact": "HIGH",
    "availabilityImpact": "HIGH",
    "exploitCodeMaturity": "PROOF_OF_CONCEPT",
    "remediationLevel": "OFFICIAL_FIX",
    "reportConfidence": "CONFIRMED",
    "temporalScore": 8.8,
    "temporalSeverity": "HIGH",
    "confidentialityRequirement": "HIGH",
    "integrityRequirement": "MEDIUM",
    "availabilityRequirement": "LOW",
    "modifiedAttackVector": "NETWORK",
    "modifiedAttackComplexity": "LOW",
    "modifiedPrivilegesRequired": "NONE",
    "modifiedUserInteraction": "NONE",
    "modifiedScope": "UNCHANGED",
    "modifiedConfidentialityImpact": "HIGH",
    "modifiedIntegrityImpact": "HIGH",
    "modifiedAvailabilityImpact": "HIGH",
    "environmentalScore": 8.1,
    "environmentalSeverity": "HIGH",
}
CVSS_V4 = {
    "version": "4.0",
    "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
    "baseScore": 9.3,
    "baseSeverity": "CRITICAL",
    "attackVector": "NETWORK",
    "attackComplexity": "LOW",
    "attackRequirements": "NONE",
    "privilegesRequired": "NONE",
    "userInteraction": "NONE",
    "vulnConfidentialityImpact": "HIGH",
    "vulnIntegrityImpact": "HIGH",
    "vulnAvailabilityImpact": "HIGH",
    "subConfidentialityImpact": "NONE",
    "subIntegrityImpact": "NONE",
    "subAvailabilityImpact": "NONE",
    "exploitMaturity": "ATTACKED",
    "confidentialityRequirement": "HIGH",
    "integrityRequirement": "HIGH",
    "availabilityRequirement": "HIGH",
    "modifiedAttackVector": "NETWORK",
    "modifiedAttackComplexity": "LOW",
    "modifiedAttackRequirements": "NONE",
    "modifiedPrivilegesRequired": "NONE",
    "modifiedUserInteraction": "NONE",
    "modifiedVulnConfidentialityImpact": "HIGH",
    "modifiedVulnIntegrityImpact": "HIGH",
    "modifiedVulnAvailabilityImpact": "HIGH",
    "modifiedSubConfidentialityImpact": "NEGLIGIBLE",
    "modifiedSubIntegrityImpact": "NEGLIGIBLE",
    "modifiedSubAvailabilityImpact": "NEGLIGIBLE",
    "Safety": "NOT_DEFINED",
    "Automatable": "YES",
    "Recovery": "AUTOMATIC",
    "valueDensity": "DIFFUSE",
    "vulnerabilityResponseEffort": "LOW",
    "providerUrgency": "RED",
}
CVSS_V2 = {
    "version": "2.0",
    "vectorString": "AV:N/AC:L/Au:N/C:P/I:P/A:P",
    "baseScore": 7.5,
    "accessVector": "NETWORK",
    "accessComplexity": "LOW",
    "authentication": "NONE",
    "confidentialityImpact": "PARTIAL",
    "integrityImpact": "PARTIAL",
    "availabilityImpact": "PARTIAL",
    "exploitability": "HIGH",
    "remediationLevel": "OFFICIAL_FIX",
    "reportConfidence": "CONFIRMED",
    "temporalScore": 6.5,
    "collateralDamagePotential": "LOW",
    "targetDistribution": "HIGH",
    "confidentialityRequirement": "HIGH",
    "integrityRequirement": "HIGH",
    "availabilityRequirement": "HIGH",
    "environmentalScore": 7.0,
}
CONTAINER: dict[str, Any] = {
    "providerMetadata": {
        "orgId": "8254265b-2729-46b6-b9e3-3dfca2d5bfca",
        "shortName": "mitre",
        "dateUpdated": "2026-12-01T10:00:00.000Z",
    },
    "title": "Remote code execution in Widget",
    "datePublic": "2026-11-30T00:00:00.000Z",
    "descriptions": [DESCRIPTION],
    "affected": [
        {
            "vendor": "Acme",
            "product": "Widget",
            "packageName": "widget",
            "cpes": ["cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"],
            "defaultStatus": "unaffected",
            "collectionURL": "https://pypi.org",
            "packageURL": "pkg:pypi/widget",
            "modules": ["core"],
            "programFiles": ["widget/core.py"],
            "programRoutines": [{"name": "parse"}],
            "platforms": ["Linux"],
            "repo": "https://github.com/acme/widget",
            "versions": [
                {
                    "version": "1.0",
                    "status": "affected",
                    "versionType": "semver",
                    "lessThan": "1.5",
                    "lessThanOrEqual": None,
                    "changes": [{"at": "1.2", "status": "unaffected"}],
                }
            ],
        }
    ],
    "cpeApplicability": [
        {
            "operator": "OR",
            "negate": False,
            "nodes": [
                {
                    "operator": "OR",
                    "negate": False,
                    "cpeMatch": [
                        {
                            "vulnerable": True,
                            "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*",
                            "matchCriteriaId": "36fbccfc-8c0c-4b0b-9e5b-1d0c0f3f0b8a",
                            "versionStartIncluding": "1.0",
                            "versionStartExcluding": None,
                            "versionEndExcluding": "1.5",
                            "versionEndIncluding": None,
                        }
                    ],
                }
            ],
        }
    ],
    "problemTypes": [
        {
            "descriptions": [
                {
                    "lang": "en",
                    "description": "CWE-79 Cross-site Scripting",
                    "cweId": "CWE-79",
                    "type": "CWE",
                    "references": [REFERENCE],
                }
            ]
        }
    ],
    "references": [REFERENCE],
    "impacts": [{"capecId": "CAPEC-63", "descriptions": [DESCRIPTION]}],
    "metrics": [
        {
            "format": "CVSS",
            "scenarios": [{"lang": "en", "value": "GENERAL"}],
            "cvssV4_0": CVSS_V4,
            "cvssV3_1": CVSS_V3,
            "cvssV3_0": CVSS_V3,
            "cvssV2_0": CVSS_V2,
        },
        {"other": {"type": "ssvc", "content": {"id": "CVE-2024-12345"}}},
    ],
    "configurations": [DESCRIPTION],
    "workarounds": [DESCRIPTION],
    "solutions": [DESCRIPTION],
    "exploits": [DESCRIPTION],
    "timeline": [{"time": "2026-11-01T00:00:00.000Z", "lang": "en", "value": "Reported"}],
    "credits": [{"lang": "en", "value": "Alice", "user": "alice", "type": "finder"}],
    "source": {"discovery": "EXTERNAL"},
    "tags": ["unsupported-when-assigned"],
    "taxonomyMappings": [
        {
            "taxonomyName": "ATT&CK",
            "taxonomyVersion": "v13",
            "taxonomyRelations": [
                {
                    "taxonomyId": "T1190",
                    "relationshipName": "mitigated by",
                    "relationshipValue": "M1050",
                }
            ],
        }
    ],
}
FULL_RECORD: dict[str, Any] = {
    "dataType": "CVE_RECORD",
    "dataVersion": "5.1",
    "cveMetadata": {
        "cveId": "CVE-2024-12345",
        "state": "PUBLISHED",
        "assignerOrgId": "8254265b-2729-46b6-b9e3-3dfca2d5bfca",
        "assignerShortName": "mitre",
        "requesterUserId": "a2b5f5a4-0b0a-4b8f-9d1a-2a7a1c0f0b8a",
        "serial": 1,
        "dateReserved": "2026-11-01T00:00:00.000Z",
        "datePublished": "2026-11-30T00:00:00.000Z",
        "dateUpdated": "2026-12-01T10:00:00.000Z",
        "dateRejected": None,
    },
    "containers": {
        "cna": {
            **CONTAINER,
            "dateAssigned": "2026-11-01T00:00:00.000Z",
            "rejectedReasons": [DESCRIPTION],
            "replacedBy": ["CVE-2024-99999"],
        },
        "adp": [CONTAINER],
    },
}


def test_valid_record() -> None:
    cve = CveRecord.model_validate(RECORD)

    assert cve.id == "CVE-2024-12345"
    assert cve.cve_metadata.state == "PUBLISHED"
    assert cve.cve_metadata.date_updated is not None
    assert cve.cve_metadata.date_updated.year == 2026
    assert cve.containers.cna is not None
    assert cve.containers.cna.descriptions[0].value == "A flaw."


def test_record_with_every_typed_field() -> None:
    cve = CveRecord.model_validate(FULL_RECORD)

    metadata = cve.cve_metadata
    assert metadata.assigner_short_name == "mitre"
    assert metadata.serial == 1
    assert metadata.date_published is not None and metadata.date_reserved is not None
    cna = cve.containers.cna
    assert cna is not None
    assert cna.provider_metadata is not None and cna.provider_metadata.short_name == "mitre"
    assert cna.date_assigned is not None and cna.date_public is not None
    assert cna.title == "Remote code execution in Widget"
    assert cna.descriptions[0].supporting_media[0].type == "text/html"
    product = cna.affected[0]
    assert (product.vendor, product.product, product.package_name) == ("Acme", "Widget", "widget")
    assert product.cpes and product.modules and product.program_files and product.platforms
    assert product.program_routines[0].name == "parse"
    assert product.default_status == "unaffected"
    assert product.collection_url and product.package_url and product.repo
    version = product.versions[0]
    assert (version.version, version.status, version.version_type) == ("1.0", "affected", "semver")
    assert version.less_than == "1.5" and version.less_than_or_equal is None
    assert version.changes[0].at == "1.2" and version.changes[0].status == "unaffected"
    match = cna.cpe_applicability[0].nodes[0].cpe_match[0]
    assert match.vulnerable is True and match.version_end_excluding == "1.5"
    weakness = cna.problem_types[0].descriptions[0]
    assert weakness.cwe_id == "CWE-79" and weakness.references[0].tags == ["vendor-advisory"]
    assert cna.references[0].url == "https://example.com/advisory"
    assert cna.references[0].name == "advisory"
    assert cna.impacts[0].capec_id == "CAPEC-63"
    metric = cna.metrics[0]
    assert metric.format == "CVSS" and metric.scenarios[0].value == "GENERAL"
    assert metric.cvss_v3_1 is not None and metric.cvss_v3_1.base_score == 9.8
    assert metric.cvss_v3_1.attack_vector == "NETWORK" and metric.cvss_v3_1.scope == "UNCHANGED"
    assert metric.cvss_v3_0 is not None and metric.cvss_v3_0.vector_string
    assert metric.cvss_v4_0 is not None and metric.cvss_v4_0.attack_requirements == "NONE"
    assert metric.cvss_v4_0.sub_availability_impact == "NONE"
    assert metric.cvss_v3_1.temporal_score == 8.8 and metric.cvss_v3_1.modified_scope == "UNCHANGED"
    assert metric.cvss_v3_1.environmental_severity == "HIGH"
    assert metric.cvss_v4_0.exploit_maturity == "ATTACKED" and metric.cvss_v4_0.safety
    assert metric.cvss_v4_0.automatable == "YES" and metric.cvss_v4_0.provider_urgency == "RED"
    assert metric.cvss_v4_0.modified_sub_availability_impact == "NEGLIGIBLE"
    assert metric.cvss_v2_0 is not None and metric.cvss_v2_0.authentication == "NONE"
    assert metric.cvss_v2_0.target_distribution == "HIGH" and metric.cvss_v2_0.environmental_score
    for cvss in (metric.cvss_v3_1, metric.cvss_v4_0, metric.cvss_v2_0):
        assert cvss.model_extra == {}
    other = cna.metrics[1].other
    assert other is not None and other.type == "ssvc" and other.content["id"]
    assert cna.configurations and cna.workarounds and cna.solutions and cna.exploits
    assert cna.timeline[0].time is not None and cna.timeline[0].value == "Reported"
    assert cna.credits[0].type == "finder"
    assert cna.source == {"discovery": "EXTERNAL"}
    assert cna.tags == ["unsupported-when-assigned"]
    relation = cna.taxonomy_mappings[0].taxonomy_relations[0]
    assert cna.taxonomy_mappings[0].taxonomy_name == "ATT&CK" and relation.taxonomy_id == "T1190"
    assert cna.rejected_reasons[0].value == "A flaw."
    assert cna.replaced_by == ["CVE-2024-99999"]
    adp = cve.containers.adp[0]
    assert adp.metrics[0].cvss_v3_1 is not None and adp.affected[0].vendor == "Acme"
    assert cve.model_extra == {}


def test_record_with_only_required_fields() -> None:
    cve = CveRecord.model_validate(
        {"cveMetadata": {"cveId": "CVE-2024-12345", "state": "RESERVED"}}
    )

    assert cve.id == "CVE-2024-12345"
    assert cve.data_type is None and cve.data_version is None
    assert cve.cve_metadata.date_updated is None and cve.cve_metadata.serial is None
    assert cve.containers.cna is None
    assert cve.containers.adp == []


def test_empty_containers_default() -> None:
    cve = CveRecord.model_validate(
        {
            "cveMetadata": {"cveId": "CVE-2024-12345", "state": "PUBLISHED"},
            "containers": {"cna": {}, "adp": [{}]},
        }
    )

    cna = cve.containers.cna
    assert cna is not None
    assert cna.descriptions == [] and cna.affected == [] and cna.metrics == []
    assert cna.provider_metadata is None and cna.title is None
    assert cve.containers.adp[0].references == []


def test_missing_cve_id_raises() -> None:
    metadata = {key: value for key, value in RECORD["cveMetadata"].items() if key != "cveId"}

    with pytest.raises(ValidationError):
        CveRecord.model_validate({**RECORD, "cveMetadata": metadata})


def test_missing_metadata_raises() -> None:
    with pytest.raises(ValidationError):
        CveRecord.model_validate({"containers": {}})


def test_unknown_field_is_kept() -> None:
    cve = CveRecord.model_validate(RECORD)

    assert cve.model_extra is not None
    assert cve.model_extra["x_generator"]["engine"] == "Vulnogram 0.2"


def test_unknown_nested_field_is_kept() -> None:
    payload = {
        **RECORD,
        "containers": {"cna": {"x_legacyV4Record": {"data_type": "CVE"}, "affected": []}},
    }

    cve = CveRecord.model_validate(payload)

    assert cve.containers.cna is not None
    assert cve.containers.cna.model_extra == {"x_legacyV4Record": {"data_type": "CVE"}}
