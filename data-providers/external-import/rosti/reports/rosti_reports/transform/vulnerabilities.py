"""The CVEs of the report (converter.py:752)."""

from stix2.v21 import ExternalReference, Vulnerability

from shared.transformer import StixObjectCreator

from rosti_reports.models import RostiReport
from rosti_reports.transform.base import record_dates


class VulnerabilitiesCreator(StixObjectCreator[RostiReport, Vulnerability]):
    """One vulnerability per CVE id, once per id, with its ``cve`` external reference."""

    def transform(self, item: RostiReport) -> list[Vulnerability]:
        found: dict[str, Vulnerability] = {}
        for cve in item.cve or []:
            name = (cve.id or "").strip()
            if not name or name in found:
                continue
            found[name] = Vulnerability(
                name=name,
                description=cve.description,
                external_references=[
                    ExternalReference(
                        source_name="cve",
                        external_id=name,
                        url=f"https://www.cve.org/CVERecord?id={name}",
                    )
                ],
                **record_dates(item),
            )
        return list(found.values())
