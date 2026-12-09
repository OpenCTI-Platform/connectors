"""Enrich Software observables with the CVEs that affect their exact version.

BreachSpider matches a device or software (vendor, product, version, as an inventory writes them) to the CVEs
whose affected range contains that version, with the source of the range and the vendor's fix. This processor
sends the `vendor`, `name` and `version` of a Software observable (nothing else) and links each affected CVE to
the Software with a `has` relationship that carries the affected range and the fix.

A result BreachSpider could not resolve, or that it marks as needing review, is never read as "no
vulnerabilities": by default the processor adds a note to the Software that says so.

Markings: the Vulnerability objects are public CVE records and stay TLP:CLEAR. The `has` relationships and the
review notes describe the enriched Software itself, so they carry the Software's own markings (TLP and any
other marking), never a less restrictive one.
"""

from typing import Any

from breachspider_client import BreachSpiderClient, DeviceResult, Finding
from connector.settings import ConnectorSettings
from connectors_sdk import BaseEnrichmentProcessor, EnrichmentMessage
from connectors_sdk.models import (
    BaseIdentifiedObject,
    ExternalReference,
    Note,
    OrganizationAuthor,
    Reference,
    Relationship,
    TLPMarking,
    Vulnerability,
)
from connectors_sdk.models.enums import CvssSeverity, NoteType, TLPLevel
from pydantic import ValidationError

CONFIRMED = "CONFIRMED_AFFECTED"
TO_REVIEW = frozenset(
    {"POSSIBLY_AFFECTED", "NEEDS_REVIEW", "PRODUCT_WIDE"}
)  # listed, but not confirmed
FIX_SOURCES = {
    "vendor": "vendor-stated",
    "manual_curation": "vendor-stated, curated",
    "derived": "derived from the end of the affected range",
}


class SoftwareProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich a Software observable with the CVEs that affect its version."""

    handled_entity_types = frozenset({"Software"})

    def post_init(self) -> None:
        cfg = self.settings.breachspider
        self.client = BreachSpiderClient(
            base_url=str(cfg.api_base_url).rstrip("/"),
            api_key=cfg.api_key.get_secret_value(),
        )
        self.author = OrganizationAuthor(name="BreachSpider")
        self.tlp_marking = TLPMarking(level=TLPLevel.CLEAR)

    def collect(self, message: EnrichmentMessage) -> DeviceResult | None:
        """Check the Software's vendor, name and version with BreachSpider."""
        entity = message.stix_entity
        name = getattr(entity, "name", None)
        version = getattr(entity, "version", None)
        if not name or not version:
            # Without a version BreachSpider cannot compare anything; say so instead of guessing.
            self.logger.info(
                "Software has no version; BreachSpider compares exact versions, nothing to enrich",
                meta=message.to_log_metadata(),
            )
            return None
        cfg = self.settings.breachspider
        return self.client.check_device(
            vendor=getattr(entity, "vendor", None),
            product=name,
            version=version,
            page_size=cfg.max_cves,
            confirmed_only=not cfg.include_unconfirmed,
        )

    def transform(
        self, data: DeviceResult | None, message: EnrichmentMessage
    ) -> list[BaseIdentifiedObject]:
        if data is None:
            return []
        software = Reference(id=message.stix_entity.id)
        subject_markings = self._subject_markings(message)
        objects: list[BaseIdentifiedObject] = []

        if data.resolution.status != "resolved":
            return self._review_note(
                software,
                subject_markings,
                f"BreachSpider could not match this software to a single catalog product "
                f"(status: {data.resolution.status}). Its CVEs were not checked: this is not a clean result. "
                f"Check the vendor and product name, or send the exact model.",
            )

        wanted = {CONFIRMED} | (
            TO_REVIEW if self.settings.breachspider.include_unconfirmed else set()
        )
        findings = [f for f in data.cves if f.applicability in wanted]
        for finding in findings:
            try:
                vulnerability = self._vulnerability(finding)
            except (ValueError, ValidationError) as err:
                # One malformed finding must not discard the others.
                self.logger.warning(
                    "Skipping a CVE that could not be converted",
                    meta={
                        **message.to_log_metadata(),
                        "cve": finding.cve_id,
                        "error": str(err),
                    },
                )
                continue
            objects += [
                vulnerability,
                Relationship(
                    type="has",
                    source=software,
                    target=vulnerability,
                    description=self._relationship_text(finding, data),
                    external_references=[
                        ExternalReference(
                            source_name="Vendor advisory",
                            url=a.url,
                            description=a.title,
                        )
                        for a in (
                            finding.references.vendor_advisories
                            if finding.references
                            else []
                        )
                    ]
                    or None,
                    author=self.author,
                    markings=subject_markings,
                ),
            ]

        notes: list[str] = []
        if data.needs_review:
            notes.append(
                "BreachSpider marked this result as needing review (for example, the product matched only a "
                "family, or the version could not be compared for every CVE). Treat it as incomplete."
            )
        if data.cves_page and data.cves_page.has_more:
            notes.append(
                f"Only the first {len(data.cves)} of {data.cves_page.total} CVEs were read "
                f"(setting BREACHSPIDER_MAX_CVES)."
            )
        if notes:
            objects += [
                o
                for o in self._review_note(software, subject_markings, " ".join(notes))
                if isinstance(o, Note)
            ]
        if not objects:
            self.logger.info(
                "No CVE confirmed for this version",
                meta=message.to_log_metadata(),
            )
            return []
        return [self.author, self.tlp_marking, *objects]

    # ---- helpers -------------------------------------------------------------------------------------------------

    def _subject_markings(self, message: EnrichmentMessage) -> list[Any]:
        """The enriched Software's own markings, for the objects that describe it.

        They are referenced by their STIX ids, so every marking of the Software (TLP or not) is kept as is.
        A Software with no marking gives TLP:CLEAR, as before.
        """
        refs = getattr(message.stix_entity, "object_marking_refs", None) or []
        return [Reference(id=ref) for ref in refs] or [self.tlp_marking]

    # ---- conversion -------------------------------------------------------------------------------------------------

    def _vulnerability(self, f: Finding) -> Vulnerability:
        cvss = f.scoring.cvss if f.scoring else None
        epss = f.scoring.epss if f.scoring else None
        vector = (cvss.vector or "") if cvss else ""
        # Match the severity by member name, case-insensitively: CvssSeverity.UNKNOWN has the value "Unknown",
        # so the value constructor would refuse "UNKNOWN". An unexpected value leaves the severity empty.
        severity = (cvss.severity or "").strip().upper() if cvss else ""
        severity_enum = CvssSeverity.__members__.get(severity)
        v3 = vector.startswith("CVSS:3")
        v4 = vector.startswith("CVSS:4")
        refs = [
            ExternalReference(
                source_name="cve",
                external_id=f.cve_id,
                url=f.references.nvd_url if f.references else None,
            )
        ]
        if f.references and f.references.breachspider_url:
            refs.append(
                ExternalReference(
                    source_name="BreachSpider", url=f.references.breachspider_url
                )
            )
        return Vulnerability(
            name=f.cve_id,
            description=f.description,
            cwe_ids=(
                [f"CWE-{c.id}" for c in f.classification.cwes]
                if f.classification and f.classification.cwes
                else None
            ),
            cvss_v3_vector_string=vector if v3 else None,
            cvss_v3_base_score=cvss.score if (v3 and cvss) else None,
            cvss_v3_base_severity=severity_enum if v3 else None,
            cvss_v4_vector_string=vector if v4 else None,
            cvss_v4_base_score=cvss.score if (v4 and cvss) else None,
            cvss_v4_base_severity=severity_enum if v4 else None,
            epss_score=epss.score if epss else None,
            epss_percentile=epss.percentile if epss else None,
            is_cisa_kev=f.exploitation.kev_flagged if f.exploitation else None,
            external_references=refs,
            author=self.author,
            markings=[self.tlp_marking],
        )

    @staticmethod
    def _range_text(f: Finding) -> str | None:
        """The structured affected range, with its inclusive or exclusive ends, e.g. "from 1.0 (incl.) to 3.11 (excl.)"."""
        r = f.affected_range
        if r is None or not (r.version_start or r.version_end):
            return None

        def end(v: str, inclusive: bool | None) -> str:
            if inclusive is None:
                return v
            return f"{v} ({'inclusive' if inclusive else 'exclusive'})"

        parts = []
        if r.version_start:
            parts.append("from " + end(r.version_start, r.version_start_inclusive))
        if r.version_end:
            parts.append("up to " + end(r.version_end, r.version_end_inclusive))
        return " ".join(parts)

    @classmethod
    def _relationship_text(cls, f: Finding, data: DeviceResult) -> str:
        parts = [
            f"BreachSpider: {f.applicability_reason or f.applicability or 'listed'}."
        ]
        affected = cls._range_text(f)
        if affected:
            parts.append(f"Affected versions: {affected}.")
        if f.applicability != CONFIRMED:
            parts.append("Not confirmed for this exact version: review.")
        if f.fix and f.fix.action:
            src = FIX_SOURCES.get(
                f.fix.source or "", (f.fix.source or "unknown source").replace("_", " ")
            )
            doc = f", {f.fix.document}" if f.fix.document else ""
            parts.append(f"Fix: {f.fix.action} ({src}{doc}).")
        elif f.fix and f.fix.available is False:
            parts.append(
                "The vendor states no fix is available; see the advisory for mitigations."
            )
        product = data.resolution.product.name if data.resolution.product else None
        vendor = data.resolution.vendor.name if data.resolution.vendor else None
        if product:
            parts.append(f"Matched as {vendor + ' ' if vendor else ''}{product}.")
        return " ".join(parts)

    def _review_note(
        self, software: Reference, markings: list[Any], text: str
    ) -> list[BaseIdentifiedObject]:
        if not self.settings.breachspider.create_review_note:
            return []
        note = Note(
            abstract="BreachSpider: needs review",
            # The Note id is built from its content, abstract and creation date, not from `objects`: naming the
            # Software keeps one deterministic note per Software instead of one shared note for the same text.
            content=f"{text}\n\nSoftware: {software.id}",
            note_types=[NoteType.ASSESSMENT],
            objects=[software],
            author=self.author,
            markings=markings,
        )
        return [self.author, self.tlp_marking, note]
