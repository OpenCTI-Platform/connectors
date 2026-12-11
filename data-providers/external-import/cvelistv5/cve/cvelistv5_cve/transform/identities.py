"""The software vendors, as organizations (cve_processor.py:144-153)."""

from shared.transformer import Criticality, StixObjectCreator
from stix2 import ExternalReference
from stix2.v21 import Identity

from cvelistv5_cve.models import CveRecord
from cvelistv5_cve.transform.base import VENDOR_DESCRIPTION, is_imported, record_dates, vendor_names


class IdentitiesCreator(StixObjectCreator[CveRecord, Identity]):
    criticality = Criticality.COMPULSORY

    def transform(self, item: CveRecord) -> list[Identity]:
        if not is_imported(item):
            return []
        return [
            Identity(
                name=name,
                identity_class="organization",
                description=VENDOR_DESCRIPTION,
                external_references=[
                    ExternalReference(source_name="x_opencti_organization_type", description="vendor")
                ],
                **record_dates(item),
            )
            for name in vendor_names(item)
        ]
