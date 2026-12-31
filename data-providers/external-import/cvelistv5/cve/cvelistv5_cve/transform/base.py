"""Helpers shared by the object creators and the link functions of the CVE stream.

Skipped records: the connector builds nothing for a record whose state is
``REJECTED`` or ``RESERVED`` (cve_processor.py:17,59) nor for one without a
description (cve_processor.py:88-92). ``is_imported`` says so and every creator
returns nothing for such a record.

Dates: the CVE is created on ``datePublished`` and modified on ``dateUpdated``
(else ``dateReserved``) (cve_processor.py:80-83). Every object built from the
record, and every relationship, takes these two dates.

The link functions find the objects they link in the bundle by STIX type and
properties, re-deriving the values the creators set from the native ones
through the helpers below, which both sides call.
"""

import re
from datetime import UTC, datetime
from typing import Any, NamedTuple

from stix2 import Bundle, ExternalReference
from stix2.v21 import Relationship
from stix2.v21.base import _STIXBase21

from cvelistv5_cve.models import (
    Container,
    CveRecord,
    CvssV3,
    CvssV4,
    Description,
    Metric,
    Product,
    Reference,
)

SKIPPED_STATES = {"REJECTED", "RESERVED"}  # cve_processor.py:17
CWE_PATTERN = re.compile(r"\bCWE-\d+\b")  # cve_processor.py:18
SECTIONS_TO_NOTES = {  # cve_processor.py:19-24
    "workarounds": "workaround",
    "solutions": "solution",
    "exploits": "exploit",
    "configurations": "configuration",
}
NON_VERSION_VALUES = {"", "0", "*", "-", "n/a", "unspecified", "unknown"}  # :26
NON_RELEASE_VERSION_TYPES = {"git"}  # :28
VENDOR_DESCRIPTION = "Software Vendor"  # :148
VENDOR_RELATIONSHIP_DESCRIPTION = "This software is maintained by"  # :207
# Placeholder reference of a note until link_notes_to_vulnerability points it at
# the vulnerability: a note requires ``object_refs`` and a creator knows no
# other creator's ids.
UNLINKED_REF = "vulnerability--00000000-0000-4000-8000-000000000000"


# --- record state, dates, description


def description_of(record: CveRecord) -> str | None:
    """First English description of the CNA, else the first one (cve_processor.py:344)."""
    cna = record.containers.cna
    descriptions = cna.descriptions if cna else []
    for description in descriptions:
        if (description.lang or "").lower().startswith("en") and description.value:
            return description.value
    if descriptions:
        return descriptions[0].value
    return None


def is_imported(record: CveRecord) -> bool:
    """Whether the connector builds anything for the record (cve_processor.py:59,88)."""
    return record.cve_metadata.state not in SKIPPED_STATES and description_of(record) is not None


def _utc(moment: datetime) -> datetime:
    """A date without time zone is taken as UTC (cve_processor.py:318)."""
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment


def record_dates(record: CveRecord) -> dict[str, datetime]:
    """``created`` and ``modified`` of every object built from the record.

    ``created`` is ``datePublished`` (``dateReserved`` or ``dateUpdated`` when the
    record has none: the connector then lets ``stix2`` read the clock),
    ``modified`` is ``dateUpdated`` else ``dateReserved``, never before ``created``.
    """
    meta = record.cve_metadata
    created_source = meta.date_published or meta.date_reserved or meta.date_updated
    if created_source is None:
        raise ValueError(f"{meta.cve_id} carries no date")
    created = _utc(created_source)
    modified = _utc(meta.date_updated or meta.date_reserved or created_source)
    return {"created": created, "modified": max(created, modified)}


# --- vulnerability


def external_references(record: CveRecord) -> list[ExternalReference]:
    """References of the CNA: ``source_name`` is the name, else the first tag,
    else the url; a reference without url is skipped (cve_processor.py:360)."""
    cna = record.containers.cna
    references: list[Reference] = cna.references if cna else []
    return [
        ExternalReference(source_name=ref.name or (ref.tags[0] if ref.tags else ref.url), url=ref.url)
        for ref in references
        if ref.url
    ]


def labels(record: CveRecord) -> list[str]:
    """CWE ids and weakness titles of the problem types, once each (cve_processor.py:373)."""
    cna = record.containers.cna
    found: list[str] = []
    for problem_type in cna.problem_types if cna else []:
        for entry in problem_type.descriptions:
            description = entry.description or ""
            cwe_id = entry.cwe_id
            if not cwe_id:
                match = CWE_PATTERN.search(description)
                cwe_id = match.group(0) if match else None
            if cwe_id and cwe_id not in found:
                found.append(cwe_id)
            if description:
                clean = CWE_PATTERN.sub("", description).strip(" :-")
                if clean and clean not in found:
                    found.append(clean)
    return found


def _supported(metrics: list[Metric]) -> bool:
    return v3_metric(metrics) is not None or v4_metric(metrics) is not None


def v3_metric(metrics: list[Metric]) -> tuple[str, CvssV3] | None:
    """The first CVSS v3.1 metric, else the first v3.0 one, with its key (cve_processor.py:495)."""
    for key in ("cvss_v3_1", "cvss_v3_0"):
        for metric in metrics:
            if getattr(metric, key) is not None:
                return ("cvssV3_1" if key == "cvss_v3_1" else "cvssV3_0", getattr(metric, key))
    return None


def v4_metric(metrics: list[Metric]) -> CvssV4 | None:
    for metric in metrics:
        if metric.cvss_v4_0 is not None:
            return metric.cvss_v4_0
    return None


def scoring_metrics(record: CveRecord) -> list[Metric]:
    """Metrics of the CNA when they hold a CVSS v3 or v4 one, else those of the
    first ADP that does (cve_processor.py:403-410)."""
    cna = record.containers.cna
    if cna is not None and _supported(cna.metrics):
        return cna.metrics
    adps: list[Container] = record.containers.adp
    for adp in adps:
        if _supported(adp.metrics):
            return adp.metrics
    return []


# connector property (cve_processor.py:411-486) -> attribute of the metric
_V3_PROPERTIES = {
    "x_opencti_cvss_base_score": "base_score",
    "x_opencti_cvss_base_severity": "base_severity",
    "x_opencti_cvss_attack_vector": "attack_vector",
    "x_opencti_cvss_attack_complexity": "attack_complexity",
    "x_opencti_cvss_privileges_required": "privileges_required",
    "x_opencti_cvss_user_interaction": "user_interaction",
    "x_opencti_cvss_scope": "scope",
    "x_opencti_cvss_integrity_impact": "integrity_impact",
    "x_opencti_cvss_availability_impact": "availability_impact",
    "x_opencti_cvss_confidentiality_impact": "confidentiality_impact",
    "x_opencti_cvss_vector_string": "vector_string",
}
_V4_PROPERTIES = {
    "x_opencti_cvss_v4_base_score": "base_score",
    "x_opencti_cvss_v4_base_severity": "base_severity",
    "x_opencti_cvss_v4_attack_vector": "attack_vector",
    "x_opencti_cvss_v4_attack_complexity": "attack_complexity",
    "x_opencti_cvss_v4_attack_requirements": "attack_requirements",
    "x_opencti_cvss_v4_privileges_required": "privileges_required",
    "x_opencti_cvss_v4_user_interaction": "user_interaction",
    "x_opencti_cvss_v4_confidentiality_impact_v": "vuln_confidentiality_impact",
    "x_opencti_cvss_v4_confidentiality_impact_s": "sub_confidentiality_impact",
    "x_opencti_cvss_v4_integrity_impact_v": "vuln_integrity_impact",
    "x_opencti_cvss_v4_integrity_impact_s": "sub_integrity_impact",
    "x_opencti_cvss_v4_availability_impact_v": "vuln_availability_impact",
    "x_opencti_cvss_v4_availability_impact_s": "sub_availability_impact",
    "x_opencti_cvss_v4_vector_string": "vector_string",
}


def cvss_references(record: CveRecord) -> list[ExternalReference]:
    """CVSS v3.x then v4 metrics as external references, one per connector
    property: ``source_name`` is the property the connector writes
    (``x_opencti_cvss_base_score``...), ``description`` its value as text.
    STIX 2.1 has no CVSS property. A metric field the record omits is skipped."""
    metrics = scoring_metrics(record)
    references: list[ExternalReference] = []
    v3 = v3_metric(metrics)
    v4 = v4_metric(metrics)
    for metric, properties in ((v3[1] if v3 else None, _V3_PROPERTIES), (v4, _V4_PROPERTIES)):
        if metric is None:
            continue
        for source_name, attribute in properties.items():
            value = getattr(metric, attribute)
            if value is not None:
                references.append(ExternalReference(source_name=source_name, description=str(value)))
    return references


# --- notes


def note_sections(record: CveRecord) -> list[tuple[str, str]]:
    """``(label, content)`` of each workaround, solution, exploit and
    configuration with a value, a content once (the connector's note id is the
    content's)."""
    cna = record.containers.cna
    found: list[tuple[str, str]] = []
    if cna is None:
        return found
    for section, label in SECTIONS_TO_NOTES.items():
        entries: list[Description] = getattr(cna, section)
        for entry in entries:
            if entry.value and entry.value not in (content for _, content in found):
                found.append((label, entry.value))
    return found


def note_abstract(record: CveRecord, label: str) -> str:
    return f"{record.cve_metadata.cve_id} - {label}"


# --- vendors and software


def product_name(product: Product) -> str | None:
    return product.product or product.package_name


def vendor_name(product: Product) -> str:
    return product.vendor or "Unknown"


def vendor_names(record: CveRecord) -> list[str]:
    """Vendor of each named product, once each (cve_processor.py:123,150)."""
    cna = record.containers.cna
    products = cna.affected if cna else []
    return list(dict.fromkeys(vendor_name(p) for p in products if product_name(p)))


class SoftwareSpec(NamedTuple):
    """A software to build: ``fixed`` ones are the releases that remediate."""

    name: str
    version: str
    vendor: str
    cpe: str | None
    fixed: bool


def _cpe_version(cpe: str) -> str:
    parts = cpe.split(":")
    if len(parts) >= 7:
        update = parts[6]
        return f"{parts[5]}-{update}" if update not in ("-", "*", "") else parts[5]
    if len(parts) >= 6:
        return parts[5]
    if len(parts) >= 5:
        return parts[4]
    return ""


def _format_version(version: Any) -> str:
    if version.less_than is not None:
        return f"<{version.less_than}"
    if version.less_than_or_equal is not None:
        return f"<={version.less_than_or_equal}"
    return version.version or ""


def fixed_versions(product: Product) -> list[str]:
    """Releases of a product that fix the CVE (cve_processor.py:195-243)."""

    def is_release(value: str | None) -> bool:
        return value is not None and value.strip().lower() not in NON_VERSION_VALUES and "*" not in value

    fixed: list[str] = []
    for version in product.versions:
        if version.version_type in NON_RELEASE_VERSION_TYPES:
            continue
        candidates: list[str | None] = []
        if version.status == "affected":
            candidates.append(version.less_than)
            candidates.extend(c.at for c in version.changes if c.status == "unaffected")
        elif version.status == "unaffected":
            candidates.append(version.version)
        for candidate in candidates:
            if candidate is not None and is_release(candidate) and candidate.strip() not in fixed:
                fixed.append(candidate.strip())
    return fixed


def software_specs(record: CveRecord) -> list[SoftwareSpec]:
    """Every software of the record: the affected ones, then the fixed releases,
    product by product (cve_processor.py:109-193)."""
    cna = record.containers.cna
    specs: list[SoftwareSpec] = []
    for product in cna.affected if cna else []:
        name = product_name(product)
        if not name:
            continue
        vendor = vendor_name(product)
        if product.cpes:
            specs += [
                SoftwareSpec(name, _cpe_version(cpe) or "unspecified", vendor, cpe, False)
                for cpe in product.cpes
            ]
        else:
            for version in product.versions:
                if version.status != "affected":
                    continue
                specs.append(
                    SoftwareSpec(
                        f"{name} {version.version or ''}".strip(),
                        _format_version(version) or "unspecified",
                        vendor,
                        None,
                        False,
                    )
                )
        specs += [
            SoftwareSpec(f"{name} {fixed}", fixed, vendor, None, True) for fixed in fixed_versions(product)
        ]
    return list(dict.fromkeys(specs))


# --- bundle


def objects_of_type(bundle: Bundle, stix_type: str) -> list[Any]:
    """The objects of ``bundle`` of a STIX type (an empty bundle has no ``objects``)."""
    return [obj for obj in bundle.get("objects", []) if obj["type"] == stix_type]


def vulnerability_of(bundle: Bundle) -> Any | None:
    found = objects_of_type(bundle, "vulnerability")
    return found[0] if found else None


def find_software(bundle: Bundle, spec: SoftwareSpec) -> Any | None:
    for obj in objects_of_type(bundle, "software"):
        if (
            obj["name"] == spec.name
            and obj.get("version") == spec.version
            and obj.get("vendor") == spec.vendor
            and obj.get("cpe") == spec.cpe
        ):
            return obj
    return None


def find_vendor(bundle: Bundle, name: str) -> Any | None:
    for obj in objects_of_type(bundle, "identity"):
        if obj["identity_class"] == "organization" and obj["name"] == name:
            return obj
    return None


def relationship(
    relationship_type: str,
    source: _STIXBase21,
    target: _STIXBase21,
    record: CveRecord,
    description: str | None = None,
) -> Relationship:
    """A relationship dated like the record; the connector sets no
    ``start_time`` nor ``stop_time`` here."""
    kwargs: dict[str, Any] = {}
    if description:
        kwargs["description"] = description
    return Relationship(
        relationship_type=relationship_type,
        source_ref=source["id"],
        target_ref=target["id"],
        **record_dates(record),
        **kwargs,
    )
