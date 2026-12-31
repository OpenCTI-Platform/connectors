"""The affected software and the releases that fix the CVE (cve_processor.py:178,248)."""

from typing import Any

from shared.transformer import Criticality, StixObjectCreator
from stix2.v21 import Software

from cvelistv5_cve.models import CveRecord
from cvelistv5_cve.transform.base import is_imported, software_specs


class SoftwareCreator(StixObjectCreator[CveRecord, Software]):
    criticality = Criticality.COMPULSORY

    def transform(self, item: CveRecord) -> list[Software]:
        if not is_imported(item):
            return []
        built: dict[str, Software] = {}
        for spec in software_specs(item):
            kwargs: dict[str, Any] = {"cpe": spec.cpe} if spec.cpe else {}
            software = Software(name=spec.name, version=spec.version, vendor=spec.vendor, **kwargs)
            built[software["id"]] = software  # an observable's id is derived from its values
        return list(built.values())
