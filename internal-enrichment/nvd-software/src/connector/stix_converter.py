"""Convert the NVD data to STIX objects."""

from __future__ import annotations

import json
import re
from collections import Counter
from enum import StrEnum
from typing import TYPE_CHECKING, Any, TypeVar
from urllib.parse import urlparse

from connectors_sdk import EnrichmentMessage
from connectors_sdk.models import (
    BaseIdentifiedObject,
    CourseOfAction,
    ExternalReference,
    Note,
    OrganizationAuthor,
    Reference,
    Relationship,
    Software,
    TLPMarking,
    Vulnerability,
)
from connectors_sdk.models.enums import (
    CvssSeverity,
    NoteType,
    RelationshipType,
    SsvcAutomatable,
    SsvcExploitation,
    SsvcTechnicalImpact,
    TLPLevel,
)
from nvd_client import CpeMatch, Cve
from nvd_client.cpe import ANY, NOT_APPLICABLE, version_key
from nvd_client.models import CveReference

if TYPE_CHECKING:
    from connector.enrichment_processors.software_processor import (
        SoftwareData,
        Target,
    )

CVE_URL = "https://nvd.nist.gov/vuln/detail/{id}"
CPE_URL = "https://nvd.nist.gov/products/cpe/detail/{id}"
KEV_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve={id}"

CISA_SCOPE = (
    "Note: CISA requires this action, and sets this due date, for US federal agencies. "
    "It is a recommendation for the other organizations."
)

MAX_LISTED_AFFECTED = 10  # versions or ranges, in the description of a link
MAX_CPE_REFERENCES = 5  # editions of the same version
MAX_LISTED_VERSIONS = 30
MAX_LISTED_CVES = 10
MAX_OTHER_PRODUCTS = 5

# NVD tags of the references worth keeping, the most useful first
USEFUL_REFERENCE_TAGS = (
    "Vendor Advisory",
    "Patch",
    "Mitigation",
    "Exploit",
    "US Government Resource",
)
USELESS_REFERENCE_TAGS = frozenset({"Broken Link", "Not Applicable"})

# connectors-sdk field: NVD field
CVSS_V2_FIELDS = {
    "vector_string": "vectorString",
    "base_score": "baseScore",
    "access_vector": "accessVector",
    "access_complexity": "accessComplexity",
    "authentication": "authentication",
    "confidentiality_impact": "confidentialityImpact",
    "integrity_impact": "integrityImpact",
    "availability_impact": "availabilityImpact",
}
CVSS_V3_FIELDS = {
    "vector_string": "vectorString",
    "base_score": "baseScore",
    "attack_vector": "attackVector",
    "attack_complexity": "attackComplexity",
    "privileges_required": "privilegesRequired",
    "user_interaction": "userInteraction",
    "scope": "scope",
    "confidentiality_impact": "confidentialityImpact",
    "integrity_impact": "integrityImpact",
    "availability_impact": "availabilityImpact",
}
CVSS_V4_FIELDS = {
    "vector_string": "vectorString",
    "base_score": "baseScore",
    "attack_vector": "attackVector",
    "attack_complexity": "attackComplexity",
    "attack_requirements": "attackRequirements",
    "privileges_required": "privilegesRequired",
    "user_interaction": "userInteraction",
    "vs_confidentiality_impact": "vulnConfidentialityImpact",
    "ss_confidentiality_impact": "subConfidentialityImpact",
    "vs_integrity_impact": "vulnIntegrityImpact",
    "ss_integrity_impact": "subIntegrityImpact",
    "vs_availability_impact": "vulnAvailabilityImpact",
    "ss_availability_impact": "subAvailabilityImpact",
}

EnumT = TypeVar("EnumT", bound=StrEnum)


def _to_enum(enum: type[EnumT], value: str | None) -> EnumT | None:
    """Return the enum member, `None` for a value that OpenCTI does not know."""
    return enum(value) if value in list(enum) else None


def _cvss(prefix: str, fields: dict[str, str], data: dict[str, Any]) -> dict[str, Any]:
    return {f"{prefix}_{name}": data.get(nvd_name) for name, nvd_name in fields.items()}


class StixConverter:
    """Build the STIX objects, with the author and the marking of NVD."""

    def __init__(
        self, max_references: int, create_courses_of_action: bool, create_note: bool
    ) -> None:
        """Create the author and the marking, shared by all the objects."""
        self.max_references = max_references
        self.create_courses_of_action = create_courses_of_action
        self.create_note = create_note
        # Same name (so same id) as the author of the NVD CVE connector
        self.author = OrganizationAuthor(name="NIST NVD")
        self.marking = TLPMarking(level=TLPLevel.CLEAR)
        self._common: dict[str, Any] = dict(author=self.author, markings=[self.marking])
        self.shared_objects = [self.author, self.marking]

    # ------------------------------------------------------------------
    # Software
    # ------------------------------------------------------------------

    def convert_context(
        self, data: SoftwareData, message: EnrichmentMessage
    ) -> list[BaseIdentifiedObject | dict[str, Any]]:
        """Build what is about the software itself: its references, and the note."""
        objects: list[BaseIdentifiedObject | dict[str, Any]] = []
        if software := self._build_software(data, message):
            objects.append(software)
        if self.create_note:
            objects.append(self._build_note(data, message))
        return objects

    @staticmethod
    def _build_software(
        data: SoftwareData, message: EnrichmentMessage
    ) -> dict[str, Any] | None:
        """Rebuild the software (as a STIX dict), with the references of its version.

        The CPE found is not set on the software: the id of a software depends on
        its name, CPE, SWID, vendor and version, so a new CPE would create another
        software. The CPE is in the external reference and in the note.
        """
        if data.target.version is None:
            return None
        references = []
        records = [
            record
            for record in data.target.records
            if record.cpe.version == data.target.version
        ]
        # `2.14.1` is not `2.14.1 rc1`: without update in the software, prefer the
        # entries without update
        update = data.target.cpes[0].attributes[4]
        updates = {ANY, NOT_APPLICABLE} if update in {ANY, NOT_APPLICABLE} else {update}
        records = [
            record for record in records if record.cpe.attributes[4] in updates
        ] or records
        for record in records[:MAX_CPE_REFERENCES]:
            references.append(
                ExternalReference(
                    source_name="NIST NVD",
                    description=record.title,
                    url=CPE_URL.format(id=record.cpe_name_id),
                    external_id=record.cpe_name,
                )
            )
            references += [
                ExternalReference(
                    source_name=reference.type or "Reference",
                    description=f"{record.title}, from the NVD dictionary",
                    url=reference.ref,
                )
                for reference in record.refs
            ]
        if not references:
            return None

        entity = message.stix_entity
        software = Software(
            name=entity.name,
            version=getattr(entity, "version", None),
            vendor=getattr(entity, "vendor", None),
            swid=getattr(entity, "swid", None),
            cpe=getattr(entity, "cpe", None),
            languages=getattr(entity, "languages", None),
            external_references=list({item.url: item for item in references}.values()),
        )
        # OpenCTI lowers the case of the name to compute the id, but stix2 does not:
        # keep the id of OpenCTI, for the bundle to have this software only once
        stix_software = json.loads(software.to_stix2_object().serialize())
        return {**stix_software, "id": entity.id}

    def _build_note(self, data: SoftwareData, message: EnrichmentMessage) -> Note:
        """Summarize the enrichment. The same result gives the same note."""
        target = data.target
        lines = ["## Search", ""]
        origins = {
            "cpe": "CPE of the software",
            "name": "name of the software",
            "family": "name of the software, shared by several products",
        }
        lines.append(f"- **Found with:** {origins[target.origin]}")
        if target.invalid_cpe:
            lines.append(f"- **Invalid CPE, not used:** `{target.invalid_cpe}`")
        incomplete = " (incomplete)" if target.branch_versions else ""
        lines.append(f"- **Version:** {target.version or 'unknown'}{incomplete}")
        lines.append("- **Products searched:**")
        lines += [f"    - `{cpe.name}`" for cpe in target.cpes]
        if data.period:
            start, end = (moment.strftime("%Y-%m-%d") for moment in data.period)
            lines.append(
                f"- **Period:** from {start} to {end} (UTC). Only the vulnerabilities "
                "published or modified in NVD during this period are counted below."
            )
        else:
            lines.append("- **Period:** all the vulnerabilities, without date limit")
        if target.ignored_products:
            labels = ", ".join(product.label for product in target.ignored_products)
            lines.append(f"- **Products ignored (limit reached):** {labels}")

        if target.branch_versions:
            lines += [
                "",
                f"**The version is incomplete: NVD does not know {target.version}, only "
                "more precise versions. The vulnerabilities of all of them are linked. "
                "Some of them may not apply to this software.** Set the complete version "
                "of the software, then enrich it again, to get only its own ones.",
            ]
        elif target.version is None:
            lines += [
                "",
                "**The version is unknown: the vulnerabilities of all the versions are "
                "linked. Some of them may not apply to this software.** Set the version "
                "of the software, then enrich it again, to get only its own ones.",
            ]
        if target.branch_versions or target.version is None:
            versions = {
                record.cpe.version
                for record in target.records
                if record.cpe.version and not record.deprecated
            }
            if versions:
                recent = sorted(versions, key=version_key, reverse=True)
                more = "..." if len(recent) > MAX_LISTED_VERSIONS else ""
                listed = ", ".join(recent[:MAX_LISTED_VERSIONS])
                lines += ["", f"Versions known by NVD: {listed}{more}"]

        lines += ["", "## Vulnerabilities", ""]
        lines.append(f"- **Found:** {data.total_cves}")
        if len(data.cves) < data.total_cves:
            lines.append(f"- **Imported (limit reached):** {len(data.cves)}")
        if data.unbounded_count:
            lines.append(
                "- **Declared by NVD for all the versions, without detail:** "
                f"{data.unbounded_count}"
            )
        severities = Counter(self._severity(cve) for cve in data.cves)
        for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NOT SCORED"):
            if severities[severity]:
                lines.append(f"- **{severity.capitalize()}:** {severities[severity]}")
        exploited = [cve for cve in data.cves if cve.cisa_exploit_add]
        lines.append(f"- **Known exploited (CISA KEV):** {len(exploited)}")

        if data.cves:
            lines += ["", "Most important ones:", ""]
            for cve in data.cves[:MAX_LISTED_CVES]:
                kev = ", known exploited" if cve.cisa_exploit_add else ""
                lines.append(
                    f"- [{cve.id}]({CVE_URL.format(id=cve.id)}): "
                    f"CVSS {cve.base_score or 'not scored'}{kev}"
                )
        return Note(
            abstract=f"NIST NVD: {message.stix_entity.name}",
            content="\n".join(lines),
            note_types=[NoteType.ANALYSIS],
            objects=[Reference(id=message.stix_entity.id)],
            **self._common,
        )

    @staticmethod
    def _severity(cve: Cve) -> str:
        """The CVSS v3 qualitative severity, from the main base score."""
        for severity, minimum in (("CRITICAL", 9), ("HIGH", 7), ("MEDIUM", 4)):
            if cve.base_score >= minimum:
                return severity
        return "LOW" if cve.base_score > 0 else "NOT SCORED"

    # ------------------------------------------------------------------
    # Vulnerabilities
    # ------------------------------------------------------------------

    def convert_cve(
        self,
        cve: Cve,
        matches: list[CpeMatch],
        target: Target,
        software_id: str,
    ) -> list[BaseIdentifiedObject]:
        """Build a vulnerability, its link to the software, and its CISA action.

        Args:
            cve: The CVE.
            matches: The CPE criteria of the CVE about the software.
            target: What was looked for, with the version of the software.
            software_id: The STIX id of the software.
        """
        vulnerability = self._build_vulnerability(cve)
        objects: list[BaseIdentifiedObject] = [
            vulnerability,
            Relationship(
                type=RelationshipType.HAS,
                source=Reference(id=software_id),
                target=vulnerability,
                description=self._describe_link(cve, matches, target),
                **self._common,
            ),
        ]
        if self.create_courses_of_action and cve.cisa_required_action:
            course_of_action = self._build_course_of_action(cve)
            objects += [
                course_of_action,
                Relationship(
                    type=RelationshipType.MITIGATES,
                    source=course_of_action,
                    target=vulnerability,
                    **self._common,
                ),
            ]
        return objects

    def _build_vulnerability(self, cve: Cve) -> Vulnerability:
        descriptions = [item.value for item in cve.descriptions if item.lang == "en"]
        cwe_ids = {
            item.value
            for weakness in cve.weaknesses
            for item in weakness.description
            if item.value.startswith("CWE-")
        }
        tags = {tag for cve_tag in cve.cve_tags for tag in cve_tag.tags}
        ssvc = {
            key: value
            for metric in cve.metrics.ssvc[:1]
            for option in metric.ssvc_data.options
            for key, value in option.items()
        }
        exploitation = ssvc.get("exploitation")
        return Vulnerability(
            name=cve.id,
            description=descriptions[0] if descriptions else None,
            created=cve.published,
            cwe_ids=sorted(cwe_ids) or None,
            labels=sorted(tags) or None,
            # Never `False`: NVD can be late on the CISA catalog
            is_cisa_kev=True if cve.cisa_exploit_add else None,
            ssvc_exploitation=_to_enum(
                SsvcExploitation,
                "proof_of_concept" if exploitation == "poc" else exploitation,
            ),
            ssvc_automatable=_to_enum(SsvcAutomatable, ssvc.get("automatable")),
            ssvc_technical_impact=_to_enum(
                SsvcTechnicalImpact, ssvc.get("technicalImpact")
            ),
            cvss_v3_base_severity=_to_enum(
                CvssSeverity, cve.cvss_v3.get("baseSeverity")
            ),
            cvss_v4_base_severity=_to_enum(
                CvssSeverity, cve.cvss_v4.get("baseSeverity")
            ),
            external_references=self._build_cve_references(cve),
            **_cvss("cvss_v2", CVSS_V2_FIELDS, cve.cvss_v2),
            **_cvss("cvss_v3", CVSS_V3_FIELDS, cve.cvss_v3),
            **_cvss("cvss_v4", CVSS_V4_FIELDS, cve.cvss_v4),
            **self._common,
        )

    @staticmethod
    def _rank_reference(reference: CveReference) -> int | None:
        """Return the rank of a reference (0 is the most useful), `None` to ignore it.

        A reference without tag comes last: NVD did not qualify it yet.
        """
        if not reference.tags:
            return len(USEFUL_REFERENCE_TAGS)
        if not USELESS_REFERENCE_TAGS.isdisjoint(reference.tags):
            return None
        ranks = [
            rank
            for rank, tag in enumerate(USEFUL_REFERENCE_TAGS)
            if tag in reference.tags
        ]
        return min(ranks, default=None)

    @staticmethod
    def _name_source(reference: CveReference) -> str:
        """Return a readable source: NVD identifies some of them with a UUID."""
        source = reference.source
        if source and not re.fullmatch(
            r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", source
        ):
            return source
        hostname = urlparse(reference.url).hostname or "Reference"
        return hostname.removeprefix("www.")

    def _build_cve_references(self, cve: Cve) -> list[ExternalReference]:
        """Build the references: NVD, CISA KEV, then the most useful ones.

        NVD can give more than 50 references (CVE-2021-44228), and often gives the
        same URL twice. All of them stay one click away, on the page of NVD.
        """
        references = [
            ExternalReference(source_name="NIST NVD", url=CVE_URL.format(id=cve.id))
        ]
        if cve.cisa_exploit_add:
            due = (
                f", action due {cve.cisa_action_due} for US federal agencies"
                if cve.cisa_action_due
                else ""
            )
            references.append(
                ExternalReference(
                    source_name="CISA KEV",
                    description=f"{cve.cisa_vulnerability_name or cve.id}: "
                    f"added {cve.cisa_exploit_add}{due}",
                    url=KEV_URL.format(id=cve.id),
                )
            )
        known_urls = {item.url for item in references}
        ranked: dict[str, tuple[int, CveReference]] = {}
        for reference in cve.references:
            rank = self._rank_reference(reference)
            if rank is None or reference.url in known_urls:
                continue
            # The same URL can have tags only once: keep the most useful one
            if reference.url not in ranked or rank < ranked[reference.url][0]:
                ranked[reference.url] = (rank, reference)
        # The references without tag are only used when there is nothing better
        untagged_rank = len(USEFUL_REFERENCE_TAGS)
        tagged = [item for item in ranked.values() if item[0] < untagged_rank]
        # The sort is stable: the order of NVD is kept within a rank
        selected = sorted(tagged or ranked.values(), key=lambda item: item[0])
        return references + [
            ExternalReference(
                source_name=self._name_source(reference),
                description=", ".join(reference.tags) or None,
                url=reference.url,
            )
            for _, reference in selected[: self.max_references]
        ]

    @staticmethod
    def _describe_link(cve: Cve, matches: list[CpeMatch], target: Target) -> str:
        """Explain why the vulnerability is linked, for the analyst to check it."""
        vulnerable = [match for match in matches if match.vulnerable]
        if target.versions:
            covering = [
                match for match in vulnerable if match.covers_any(target.versions)
            ]
            vulnerable = covering or vulnerable
        sentences = []
        if target.branch_versions:
            sentences.append(
                f"The version of the software is incomplete ({target.version}): this "
                "vulnerability affects some versions of this branch, maybe not the one "
                "of the software."
            )
        elif target.version is None:
            sentences.append(
                "The version of the software is unknown: this vulnerability may not "
                "apply to it."
            )
        if vulnerable:
            affected = StixConverter._list_affected_versions(vulnerable)
            sentences.append(f"Affected according to NVD: {affected}.")
        fixed = dict.fromkeys(
            match.version_end_excluding
            for match in vulnerable
            if match.version_end_excluding
        )
        if fixed:
            sentences.append(f"No longer affected from: {', '.join(fixed)}.")

        if others := StixConverter._required_products(cve, vulnerable):
            sentences.append(f"Only in combination with: {others}.")
        return " ".join(sentences) or "Linked by NVD."

    @staticmethod
    def _list_affected_versions(matches: list[CpeMatch]) -> str:
        """List the affected versions of each product: ranges first, then the latest.

        NVD can list dozens of versions, even when a range already covers them
        (CVE-2008-6536: `<= 4.56`, `3.13`, `4.20`...): these ones are left out.
        """
        products: dict[str, list[CpeMatch]] = {}
        for match in matches:
            products.setdefault(match.cpe.product.label, []).append(match)

        lists = []
        for label, product_matches in products.items():
            ranges = [match for match in product_matches if not match.cpe.version]
            versions = [
                match
                for match in product_matches
                if match.cpe.version
                and not any(
                    item.edition == match.edition and item.covers(match.cpe.version)
                    for item in ranges
                )
            ]
            versions.sort(
                key=lambda match: version_key(match.cpe.version), reverse=True
            )
            texts = list(
                dict.fromkeys(match.affected_versions for match in ranges + versions)
            )
            listed = "; ".join(texts[:MAX_LISTED_AFFECTED])
            if len(texts) > MAX_LISTED_AFFECTED:
                listed += f"; ... ({len(texts) - MAX_LISTED_AFFECTED} more)"
            lists.append(f"{label} {listed}")
        return "; ".join(lists)

    @staticmethod
    def _required_products(cve: Cve, matches: list[CpeMatch]) -> str:
        """Return the products required with the matches for the CVE to apply.

        `a or b` when one of them is enough. Empty when at least one configuration of
        the CVE needs no other product.
        """
        keys = {match.key for match in matches}
        combinations: dict[str, None] = {}
        for configuration in cve.configurations:
            nodes = configuration.nodes
            if all(
                keys.isdisjoint(match.key for match in node.cpe_match) for node in nodes
            ):
                continue
            if configuration.operator != "AND":
                return ""
            required = [
                StixConverter._join_alternatives(
                    [match.cpe.product.label for match in node.cpe_match]
                )
                for node in nodes
                # Its other criteria are alternatives to the software
                if keys.isdisjoint(match.key for match in node.cpe_match)
            ]
            if not required:
                return ""
            if len(required) > 1:
                required = [
                    f"({item})" if " or " in item else item for item in required
                ]
            combinations[" and ".join(dict.fromkeys(required))] = None
        return StixConverter._join_alternatives(list(combinations))

    @staticmethod
    def _join_alternatives(items: list[str]) -> str:
        """Join the items with `or`, without duplicates, and only the first ones."""
        items = list(dict.fromkeys(items))
        more = " or others" if len(items) > MAX_OTHER_PRODUCTS else ""
        return " or ".join(items[:MAX_OTHER_PRODUCTS]) + more

    def _build_course_of_action(self, cve: Cve) -> CourseOfAction:
        due = f"\n\nDue date: {cve.cisa_action_due}" if cve.cisa_action_due else ""
        return CourseOfAction(
            name=f"CISA KEV required action for {cve.id}",
            description=f"{cve.cisa_required_action}{due}\n\n{CISA_SCOPE}",
            external_references=[
                ExternalReference(source_name="CISA KEV", url=KEV_URL.format(id=cve.id))
            ],
            **self._common,
        )
