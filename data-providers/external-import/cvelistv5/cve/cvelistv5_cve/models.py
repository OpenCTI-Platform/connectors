"""Native data model: a CVE JSON 5.x record as stored in cvelistV5.

Fields are typed from two sources, in this order:

- the connector, which reads them to build the STIX bundle
  (``external-import/cvelistv5/src/cve_processor.py``, "connector: <line>"
  in the comments below);
- the CVE JSON 5 record schema
  (doc: https://cveproject.github.io/cve-schema/schema/CVE_Record_Format.json,
  and the FIRST CVSS schemas it references for ``cvssV2_0``, ``cvssV3_x`` and
  ``cvssV4_0``: https://www.first.org/cvss/data-representations).

Only ``cveMetadata.cveId`` and ``cveMetadata.state`` are required: every other
field is optional, as the connector reads them with ``.get()``. Unknown fields
(the ``x_*`` extensions of the CNAs and ADPs: ``x_generator``,
``x_legacyV4Record``, ``x_adpType``...) are kept as received (``extra="allow"``).
"""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

_CONFIG = ConfigDict(extra="allow", populate_by_name=True)


class CveMetadata(BaseModel):
    """``cveMetadata`` of a record (published or rejected)."""

    model_config = _CONFIG

    cve_id: str = Field(alias="cveId")  # connector: 48, 79
    state: str  # PUBLISHED, REJECTED (RESERVED in older records); connector: 55
    date_updated: datetime | None = Field(default=None, alias="dateUpdated")  # connector: 82
    date_published: datetime | None = Field(default=None, alias="datePublished")  # connector: 80
    date_reserved: datetime | None = Field(default=None, alias="dateReserved")  # connector: 82
    # doc: cveMetadataPublished / cveMetadataRejected
    assigner_org_id: str | None = Field(default=None, alias="assignerOrgId")
    assigner_short_name: str | None = Field(default=None, alias="assignerShortName")
    requester_user_id: str | None = Field(default=None, alias="requesterUserId")
    serial: int | None = None
    date_rejected: datetime | None = Field(default=None, alias="dateRejected")


class ProviderMetadata(BaseModel):
    """``providerMetadata`` of a container: the CNA or ADP organization."""

    model_config = _CONFIG

    org_id: str | None = Field(default=None, alias="orgId")
    short_name: str | None = Field(default=None, alias="shortName")
    date_updated: datetime | None = Field(default=None, alias="dateUpdated")


class SupportingMedia(BaseModel):
    """Rich version of a description (markdown, HTML...)."""

    model_config = _CONFIG

    type: str | None = None
    base64: bool | None = None
    value: str | None = None


class Description(BaseModel):
    """A ``{lang, value}`` text: descriptions, workarounds, solutions, exploits,
    configurations, rejected reasons, scenarios, impact descriptions."""

    model_config = _CONFIG

    lang: str | None = None  # connector: 351
    value: str | None = None  # connector: 320, 352
    supporting_media: list[SupportingMedia] = Field(default_factory=list, alias="supportingMedia")


class Reference(BaseModel):
    """A reference URL of the record or of a problem type."""

    model_config = _CONFIG

    url: str | None = None  # connector: 365
    name: str | None = None  # connector: 368
    tags: list[str] = Field(default_factory=list)  # connector: 370


class ProblemTypeDescription(BaseModel):
    """One weakness of a problem type: a CWE id and its title, or free text."""

    model_config = _CONFIG

    lang: str | None = None
    description: str | None = None  # connector: 382
    cwe_id: str | None = Field(default=None, alias="cweId")  # connector: 381
    type: str | None = None
    references: list[Reference] = Field(default_factory=list)


class ProblemType(BaseModel):
    """``problemTypes`` entry; the connector turns its CWE ids into labels."""

    model_config = _CONFIG

    descriptions: list[ProblemTypeDescription] = Field(default_factory=list)  # connector: 380


class VersionChange(BaseModel):
    """A status change inside a version range."""

    model_config = _CONFIG

    at: str | None = None  # connector: 229
    status: str | None = None  # connector: 228


class Version(BaseModel):
    """A version or a range of versions of an affected product, with its status."""

    model_config = _CONFIG

    version: str | None = None  # connector: 167, 231, 533
    status: str | None = None  # affected, unaffected, unknown; connector: 162, 223
    version_type: str | None = Field(default=None, alias="versionType")  # connector: 221
    less_than: str | None = Field(default=None, alias="lessThan")  # connector: 226, 530
    less_than_or_equal: str | None = Field(default=None, alias="lessThanOrEqual")  # connector: 532
    changes: list[VersionChange] = Field(default_factory=list)  # connector: 227


class ProgramRoutine(BaseModel):
    """An affected function, method or procedure."""

    model_config = _CONFIG

    name: str | None = None


class Product(BaseModel):
    """An ``affected`` entry: a product (or package) and its versions."""

    model_config = _CONFIG

    vendor: str | None = None  # connector: 130
    product: str | None = None  # connector: 126
    package_name: str | None = Field(default=None, alias="packageName")  # connector: 126
    cpes: list[str] = Field(default_factory=list)  # connector: 143
    versions: list[Version] = Field(default_factory=list)  # connector: 161, 220
    default_status: str | None = Field(default=None, alias="defaultStatus")
    collection_url: str | None = Field(default=None, alias="collectionURL")
    package_url: str | None = Field(default=None, alias="packageURL")
    modules: list[str] = Field(default_factory=list)
    program_files: list[str] = Field(default_factory=list, alias="programFiles")
    program_routines: list[ProgramRoutine] = Field(default_factory=list, alias="programRoutines")
    platforms: list[str] = Field(default_factory=list)
    repo: str | None = None


class CpeMatch(BaseModel):
    """A CPE match string or range of a ``cpeApplicability`` node."""

    model_config = _CONFIG

    vulnerable: bool | None = None
    criteria: str | None = None
    match_criteria_id: str | None = Field(default=None, alias="matchCriteriaId")
    version_start_excluding: str | None = Field(default=None, alias="versionStartExcluding")
    version_start_including: str | None = Field(default=None, alias="versionStartIncluding")
    version_end_excluding: str | None = Field(default=None, alias="versionEndExcluding")
    version_end_including: str | None = Field(default=None, alias="versionEndIncluding")


class CpeNode(BaseModel):
    """A node of a ``cpeApplicability`` statement."""

    model_config = _CONFIG

    operator: str | None = None  # AND, OR
    negate: bool | None = None
    cpe_match: list[CpeMatch] = Field(default_factory=list, alias="cpeMatch")


class CpeApplicability(BaseModel):
    """Affected products as a CPE applicability statement (NVD style)."""

    model_config = _CONFIG

    operator: str | None = None
    negate: bool | None = None
    nodes: list[CpeNode] = Field(default_factory=list)


class CvssV3(BaseModel):
    """CVSS v3.0 or v3.1 base metrics; temporal and environmental ones are kept
    as received. The connector copies every typed field (connector: 417-445)."""

    model_config = _CONFIG

    version: str | None = None
    vector_string: str | None = Field(default=None, alias="vectorString")
    base_score: float | None = Field(default=None, alias="baseScore")
    base_severity: str | None = Field(default=None, alias="baseSeverity")
    attack_vector: str | None = Field(default=None, alias="attackVector")
    attack_complexity: str | None = Field(default=None, alias="attackComplexity")
    privileges_required: str | None = Field(default=None, alias="privilegesRequired")
    user_interaction: str | None = Field(default=None, alias="userInteraction")
    scope: str | None = None
    confidentiality_impact: str | None = Field(default=None, alias="confidentialityImpact")
    integrity_impact: str | None = Field(default=None, alias="integrityImpact")
    availability_impact: str | None = Field(default=None, alias="availabilityImpact")
    # doc: https://www.first.org/cvss/cvss-v3.1.json (temporal and environmental)
    exploit_code_maturity: str | None = Field(default=None, alias="exploitCodeMaturity")
    remediation_level: str | None = Field(default=None, alias="remediationLevel")
    report_confidence: str | None = Field(default=None, alias="reportConfidence")
    temporal_score: float | None = Field(default=None, alias="temporalScore")
    temporal_severity: str | None = Field(default=None, alias="temporalSeverity")
    confidentiality_requirement: str | None = Field(
        default=None, alias="confidentialityRequirement"
    )
    integrity_requirement: str | None = Field(default=None, alias="integrityRequirement")
    availability_requirement: str | None = Field(default=None, alias="availabilityRequirement")
    modified_attack_vector: str | None = Field(default=None, alias="modifiedAttackVector")
    modified_attack_complexity: str | None = Field(default=None, alias="modifiedAttackComplexity")
    modified_privileges_required: str | None = Field(
        default=None, alias="modifiedPrivilegesRequired"
    )
    modified_user_interaction: str | None = Field(default=None, alias="modifiedUserInteraction")
    modified_scope: str | None = Field(default=None, alias="modifiedScope")
    modified_confidentiality_impact: str | None = Field(
        default=None, alias="modifiedConfidentialityImpact"
    )
    modified_integrity_impact: str | None = Field(default=None, alias="modifiedIntegrityImpact")
    modified_availability_impact: str | None = Field(
        default=None, alias="modifiedAvailabilityImpact"
    )
    environmental_score: float | None = Field(default=None, alias="environmentalScore")
    environmental_severity: str | None = Field(default=None, alias="environmentalSeverity")


class CvssV4(BaseModel):
    """CVSS v4.0 metrics; the connector copies the base metrics (connector: 447-492)."""

    model_config = _CONFIG

    version: str | None = None
    vector_string: str | None = Field(default=None, alias="vectorString")
    base_score: float | None = Field(default=None, alias="baseScore")
    base_severity: str | None = Field(default=None, alias="baseSeverity")
    attack_vector: str | None = Field(default=None, alias="attackVector")
    attack_complexity: str | None = Field(default=None, alias="attackComplexity")
    attack_requirements: str | None = Field(default=None, alias="attackRequirements")
    privileges_required: str | None = Field(default=None, alias="privilegesRequired")
    user_interaction: str | None = Field(default=None, alias="userInteraction")
    vuln_confidentiality_impact: str | None = Field(default=None, alias="vulnConfidentialityImpact")
    vuln_integrity_impact: str | None = Field(default=None, alias="vulnIntegrityImpact")
    vuln_availability_impact: str | None = Field(default=None, alias="vulnAvailabilityImpact")
    sub_confidentiality_impact: str | None = Field(default=None, alias="subConfidentialityImpact")
    sub_integrity_impact: str | None = Field(default=None, alias="subIntegrityImpact")
    sub_availability_impact: str | None = Field(default=None, alias="subAvailabilityImpact")
    # doc: https://www.first.org/cvss/cvss-v4.0.json (threat, environmental, supplemental)
    exploit_maturity: str | None = Field(default=None, alias="exploitMaturity")
    confidentiality_requirement: str | None = Field(
        default=None, alias="confidentialityRequirement"
    )
    integrity_requirement: str | None = Field(default=None, alias="integrityRequirement")
    availability_requirement: str | None = Field(default=None, alias="availabilityRequirement")
    modified_attack_vector: str | None = Field(default=None, alias="modifiedAttackVector")
    modified_attack_complexity: str | None = Field(default=None, alias="modifiedAttackComplexity")
    modified_attack_requirements: str | None = Field(
        default=None, alias="modifiedAttackRequirements"
    )
    modified_privileges_required: str | None = Field(
        default=None, alias="modifiedPrivilegesRequired"
    )
    modified_user_interaction: str | None = Field(default=None, alias="modifiedUserInteraction")
    modified_vuln_confidentiality_impact: str | None = Field(
        default=None, alias="modifiedVulnConfidentialityImpact"
    )
    modified_vuln_integrity_impact: str | None = Field(
        default=None, alias="modifiedVulnIntegrityImpact"
    )
    modified_vuln_availability_impact: str | None = Field(
        default=None, alias="modifiedVulnAvailabilityImpact"
    )
    modified_sub_confidentiality_impact: str | None = Field(
        default=None, alias="modifiedSubConfidentialityImpact"
    )
    modified_sub_integrity_impact: str | None = Field(
        default=None, alias="modifiedSubIntegrityImpact"
    )
    modified_sub_availability_impact: str | None = Field(
        default=None, alias="modifiedSubAvailabilityImpact"
    )
    safety: str | None = Field(default=None, alias="Safety")
    automatable: str | None = Field(default=None, alias="Automatable")
    recovery: str | None = Field(default=None, alias="Recovery")
    value_density: str | None = Field(default=None, alias="valueDensity")
    vulnerability_response_effort: str | None = Field(
        default=None, alias="vulnerabilityResponseEffort"
    )
    provider_urgency: str | None = Field(default=None, alias="providerUrgency")


class CvssV2(BaseModel):
    """CVSS v2.0 metrics (doc only: the connector ignores v2)."""

    model_config = _CONFIG

    version: str | None = None
    vector_string: str | None = Field(default=None, alias="vectorString")
    base_score: float | None = Field(default=None, alias="baseScore")
    access_vector: str | None = Field(default=None, alias="accessVector")
    access_complexity: str | None = Field(default=None, alias="accessComplexity")
    authentication: str | None = None
    confidentiality_impact: str | None = Field(default=None, alias="confidentialityImpact")
    integrity_impact: str | None = Field(default=None, alias="integrityImpact")
    availability_impact: str | None = Field(default=None, alias="availabilityImpact")
    # doc: https://www.first.org/cvss/cvss-v2.0.json (temporal and environmental)
    exploitability: str | None = None
    remediation_level: str | None = Field(default=None, alias="remediationLevel")
    report_confidence: str | None = Field(default=None, alias="reportConfidence")
    temporal_score: float | None = Field(default=None, alias="temporalScore")
    collateral_damage_potential: str | None = Field(
        default=None, alias="collateralDamagePotential"
    )
    target_distribution: str | None = Field(default=None, alias="targetDistribution")
    confidentiality_requirement: str | None = Field(
        default=None, alias="confidentialityRequirement"
    )
    integrity_requirement: str | None = Field(default=None, alias="integrityRequirement")
    availability_requirement: str | None = Field(default=None, alias="availabilityRequirement")
    environmental_score: float | None = Field(default=None, alias="environmentalScore")


class OtherMetric(BaseModel):
    """A non-standard impact metric (ADP SSVC, KEV...): a type and free JSON."""

    model_config = _CONFIG

    type: str | None = None
    content: dict[str, Any] = Field(default_factory=dict)


class Metric(BaseModel):
    """A ``metrics`` entry: one scoring format; the connector looks up
    ``cvssV3_1``, ``cvssV3_0`` then ``cvssV4_0`` (connector: 503-511)."""

    model_config = _CONFIG

    format: str | None = None
    scenarios: list[Description] = Field(default_factory=list)
    cvss_v4_0: CvssV4 | None = Field(default=None, alias="cvssV4_0")
    cvss_v3_1: CvssV3 | None = Field(default=None, alias="cvssV3_1")
    cvss_v3_0: CvssV3 | None = Field(default=None, alias="cvssV3_0")
    cvss_v2_0: CvssV2 | None = Field(default=None, alias="cvssV2_0")
    other: OtherMetric | None = None


class Impact(BaseModel):
    """An ``impacts`` entry, optionally a CAPEC id."""

    model_config = _CONFIG

    capec_id: str | None = Field(default=None, alias="capecId")
    descriptions: list[Description] = Field(default_factory=list)


class TimelineEvent(BaseModel):
    """A dated event of the vulnerability's life."""

    model_config = _CONFIG

    time: datetime | None = None
    lang: str | None = None
    value: str | None = None


class Credit(BaseModel):
    """Who found, reported or fixed the vulnerability."""

    model_config = _CONFIG

    lang: str | None = None
    value: str | None = None
    user: str | None = None
    type: str | None = None  # finder, reporter, analyst...


class TaxonomyRelation(BaseModel):
    """A relationship between a taxonomy item and the CVE."""

    model_config = _CONFIG

    taxonomy_id: str | None = Field(default=None, alias="taxonomyId")
    relationship_name: str | None = Field(default=None, alias="relationshipName")
    relationship_value: str | None = Field(default=None, alias="relationshipValue")


class TaxonomyMapping(BaseModel):
    """A mapping of the vulnerability to an external taxonomy (ATT&CK...)."""

    model_config = _CONFIG

    taxonomy_name: str | None = Field(default=None, alias="taxonomyName")
    taxonomy_version: str | None = Field(default=None, alias="taxonomyVersion")
    taxonomy_relations: list[TaxonomyRelation] = Field(
        default_factory=list, alias="taxonomyRelations"
    )


class Container(BaseModel):
    """Fields shared by the CNA container and the ADP containers.

    ``adpContainer`` in the schema; the connector reads ``metrics`` of an ADP
    container when the CNA gives no CVSS v3 or v4 metric (connector: 403-410).
    """

    model_config = _CONFIG

    provider_metadata: ProviderMetadata | None = Field(default=None, alias="providerMetadata")
    title: str | None = None
    date_public: datetime | None = Field(default=None, alias="datePublic")
    descriptions: list[Description] = Field(default_factory=list)  # connector: 349
    affected: list[Product] = Field(default_factory=list)  # connector: 110
    cpe_applicability: list[CpeApplicability] = Field(
        default_factory=list, alias="cpeApplicability"
    )
    problem_types: list[ProblemType] = Field(default_factory=list, alias="problemTypes")  # connector: 379
    references: list[Reference] = Field(default_factory=list)  # connector: 364
    impacts: list[Impact] = Field(default_factory=list)
    metrics: list[Metric] = Field(default_factory=list)  # connector: 403, 407
    configurations: list[Description] = Field(default_factory=list)  # connector: 113-119
    workarounds: list[Description] = Field(default_factory=list)  # connector: 113-119
    solutions: list[Description] = Field(default_factory=list)  # connector: 113-119
    exploits: list[Description] = Field(default_factory=list)  # connector: 113-119
    timeline: list[TimelineEvent] = Field(default_factory=list)
    credits: list[Credit] = Field(default_factory=list)
    source: dict[str, Any] = Field(default_factory=dict)  # free object in the schema
    tags: list[str] = Field(default_factory=list)
    taxonomy_mappings: list[TaxonomyMapping] = Field(default_factory=list, alias="taxonomyMappings")


class CnaContainer(Container):
    """The CNA container (``cnaPublishedContainer`` or ``cnaRejectedContainer``)."""

    date_assigned: datetime | None = Field(default=None, alias="dateAssigned")
    rejected_reasons: list[Description] = Field(default_factory=list, alias="rejectedReasons")
    replaced_by: list[str] = Field(default_factory=list, alias="replacedBy")


class Containers(BaseModel):
    """``containers``: the CNA's and the ADPs' data about the CVE."""

    model_config = _CONFIG

    cna: CnaContainer | None = None  # connector: 76
    adp: list[Container] = Field(default_factory=list)  # connector: 77


class CveRecord(BaseModel):
    """Full CVE record (file ``cves/<year>/<NNxxx>/<CVE id>.json``)."""

    model_config = _CONFIG

    data_type: str | None = Field(default=None, alias="dataType")
    data_version: str | None = Field(default=None, alias="dataVersion")
    cve_metadata: CveMetadata = Field(alias="cveMetadata")  # connector: 47, 74
    containers: Containers = Field(default_factory=Containers)  # connector: 75

    @property
    def id(self) -> str:
        """The CVE id, the natural id of the record."""
        return self.cve_metadata.cve_id
