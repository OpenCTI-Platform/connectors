"""Property extensions: properties STIX 2.1 objects lack.

Use one on an object as ``extensions={EXT.id: EXT_CLASS(prop=...)}``, e.g.
``Indicator(..., extensions={SCORE.id: ScoreExtension(score=80)})``.
"""

from collections import OrderedDict
from typing import Any

from stix2 import properties as p
from stix2.v21 import CustomExtension, ExternalReference
from stix2.v21.base import _STIXBase21

from shared.stix_extensions._framework import (
    ExtensionType,
    PropertySpec,
    SharedExtension,
)


def _register(extension: SharedExtension, class_name: str) -> Any:
    """Register ``extension`` with ``stix2`` and return its class."""
    cls = type(class_name, (), {"extension_type": extension.extension_type.value})
    return CustomExtension(extension.id, list(extension.properties))(cls)


def _property_extension(
    id: str,
    name: str,
    description: str,
    properties: PropertySpec,
    replaces: tuple[str, ...],
) -> SharedExtension:
    return SharedExtension(
        id=id,
        name=name,
        description=description,
        extension_type=ExtensionType.PROPERTY_EXTENSION,
        properties=properties,
        replaces=replaces,
    )


# --- observable-common -------------------------------------------------------

OBSERVABLE_COMMON = _property_extension(
    id="extension-definition--5bf8acc7-6522-45bf-8f13-6d1a77892054",
    name="observable-common",
    description=(
        "Description, labels and external references of a cyber observable,"
        " which STIX 2.1 gives to domain objects only."
    ),
    properties=[
        ("description", p.StringProperty()),
        ("labels", p.ListProperty(p.StringProperty)),
        ("external_references", p.ListProperty(ExternalReference)),
    ],
    replaces=("x_opencti_description", "x_opencti_labels", "x_opencti_external_references"),
)
ObservableCommonExtension = _register(OBSERVABLE_COMMON, "ObservableCommonExtension")

# --- score -------------------------------------------------------------------

SCORE = _property_extension(
    id="extension-definition--fca70092-11fe-4916-9960-a5f84f7fabc2",
    name="score",
    description=(
        "How malicious or severe the source rates an object, from 0 (benign)"
        " to 100 (certainly malicious), on indicators, observables and"
        " vulnerabilities."
    ),
    properties=[("score", p.IntegerProperty(min=0, max=100, required=True))],
    replaces=("x_opencti_score",),
)
ScoreExtension = _register(SCORE, "ScoreExtension")

# --- indicator-detection -----------------------------------------------------

INDICATOR_DETECTION = _property_extension(
    id="extension-definition--442a9e76-1bb4-4fa7-853c-e70a2b757cff",
    name="indicator-detection",
    description=(
        "Detection details of an indicator: the STIX type of the observable"
        " its pattern mainly matches, and whether it is meant for detection."
    ),
    properties=[
        ("main_observable_type", p.StringProperty()),
        ("detection", p.BooleanProperty()),
    ],
    replaces=("x_opencti_main_observable_type", "x_opencti_detection"),
)
IndicatorDetectionExtension = _register(INDICATOR_DETECTION, "IndicatorDetectionExtension")

# --- vulnerability-assessment ------------------------------------------------

_CVSS_V2 = [
    "vector", "base_score", "access_vector", "access_complexity",
    "authentication", "confidentiality_impact", "integrity_impact",
    "availability_impact", "exploitability", "temporal_score",
    "remediation_level", "report_confidence",
]  # fmt: skip
_CVSS_V3 = [
    "vector", "base_score", "base_severity", "attack_vector",
    "attack_complexity", "privileges_required", "user_interaction", "scope",
    "confidentiality_impact", "integrity_impact", "availability_impact",
    "exploit_code_maturity", "temporal_score", "remediation_level",
    "report_confidence",
]  # fmt: skip
_CVSS_V4 = [
    "vector", "base_score", "base_severity", "attack_vector",
    "attack_complexity", "attack_requirements", "privileges_required",
    "user_interaction", "vuln_confidentiality_impact",
    "vuln_integrity_impact", "vuln_availability_impact",
    "sub_confidentiality_impact", "sub_integrity_impact",
    "sub_availability_impact", "exploit_maturity",
]  # fmt: skip


def _cvss(version: str, metrics: list[str]) -> PropertySpec:
    """CVSS properties of one version: scores are numbers, the rest strings."""
    return [
        (
            f"cvss_{version}_{metric}",
            p.FloatProperty(min=0, max=10) if metric.endswith("score") else p.StringProperty(),
        )
        for metric in metrics
    ]


VULNERABILITY_ASSESSMENT = _property_extension(
    id="extension-definition--86ebd9ba-6bd6-4464-a305-aae6d98f596d",
    name="vulnerability-assessment",
    description=(
        "Assessment of a vulnerability: CVSS v2, v3 and v4 vectors, scores and"
        " metrics, EPSS, known exploitation (KEV), CWE, SSVC decision points"
        " and affected products."
    ),
    properties=[
        *_cvss("v2", _CVSS_V2),
        *_cvss("v3", _CVSS_V3),
        *_cvss("v4", _CVSS_V4),
        ("epss_score", p.FloatProperty(min=0, max=1)),
        ("epss_percentile", p.FloatProperty(min=0, max=1)),
        ("known_exploited", p.BooleanProperty()),
        ("cwe", p.ListProperty(p.StringProperty)),
        ("ssvc_exploitation", p.StringProperty()),
        ("ssvc_automatable", p.StringProperty()),
        ("ssvc_technical_impact", p.StringProperty()),
        ("affected_products", p.ListProperty(p.StringProperty)),
    ],
    replaces=(
        "x_opencti_cvss_*",
        "x_opencti_cvss_v2_*",
        "x_opencti_cvss_v4_*",
        "x_opencti_base_score",
        "x_opencti_base_severity",
        "x_opencti_epss_score",
        "x_opencti_epss_percentile",
        "x_opencti_cisa_kev",
        "x_opencti_cwe",
        "x_opencti_ssvc_*",
        "x_opencti_product",
    ),
)
VulnerabilityAssessmentExtension = _register(
    VULNERABILITY_ASSESSMENT, "VulnerabilityAssessmentExtension"
)

# --- aliases -----------------------------------------------------------------

ALIASES = _property_extension(
    id="extension-definition--9cc311cb-ddba-42f2-8faf-af0d63aa35c7",
    name="aliases",
    description=(
        "Other names of an object whose STIX 2.1 type has no aliases property:"
        " identity, location, course of action, vulnerability."
    ),
    properties=[("aliases", p.ListProperty(p.StringProperty, required=True))],
    replaces=("x_opencti_aliases",),
)
AliasesExtension = _register(ALIASES, "AliasesExtension")

# --- organization-profile ----------------------------------------------------

ORGANIZATION_PROFILE = _property_extension(
    id="extension-definition--20ae21d6-35c9-4c18-9041-b49ce991c08b",
    name="organization-profile",
    description=(
        "Profile of an identity: the kind of organization (vendor, CSIRT,"
        " partner...) and how reliable the source considers it."
    ),
    properties=[
        ("organization_type", p.StringProperty()),
        ("reliability", p.StringProperty()),
    ],
    replaces=("x_opencti_organization_type", "x_opencti_reliability"),
)
OrganizationProfileExtension = _register(ORGANIZATION_PROFILE, "OrganizationProfileExtension")

# --- file-names --------------------------------------------------------------

FILE_NAMES = _property_extension(
    id="extension-definition--8feb0c4d-220f-4e42-9929-2cc04d02b74b",
    name="file-names",
    description="Other names a File observable is known by, besides its name.",
    properties=[("additional_names", p.ListProperty(p.StringProperty, required=True))],
    replaces=("x_opencti_additional_names",),
)
FileNamesExtension = _register(FILE_NAMES, "FileNamesExtension")

# --- attached-content --------------------------------------------------------


class AttachedFile(_STIXBase21):  # type: ignore[misc]
    """A file attached to an object, its content base64-encoded."""

    _properties = OrderedDict(
        [
            ("name", p.StringProperty(required=True)),
            ("mime_type", p.StringProperty()),
            ("data", p.BinaryProperty(required=True)),
        ]
    )


ATTACHED_CONTENT = _property_extension(
    id="extension-definition--e335c464-657a-4f4f-ad12-99b8a6d904fc",
    name="attached-content",
    description=(
        "Content attached to a domain object: its rich content (an HTML body,"
        " for instance) and attached files."
    ),
    properties=[
        ("content", p.StringProperty()),
        ("content_mime_type", p.StringProperty()),
        ("files", p.ListProperty(AttachedFile)),
    ],
    replaces=("x_opencti_content", "x_opencti_files"),
)
AttachedContentExtension = _register(ATTACHED_CONTENT, "AttachedContentExtension")

PROPERTY_EXTENSIONS = (
    OBSERVABLE_COMMON,
    SCORE,
    INDICATOR_DETECTION,
    VULNERABILITY_ASSESSMENT,
    ALIASES,
    ORGANIZATION_PROFILE,
    FILE_NAMES,
    ATTACHED_CONTENT,
)
