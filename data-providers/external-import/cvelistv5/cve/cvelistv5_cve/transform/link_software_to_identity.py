"""Software ``related-to`` its vendor (cve_processor.py:206,238)."""

from stix2 import Bundle
from stix2.v21 import Relationship

from cvelistv5_cve.models import CveRecord
from cvelistv5_cve.transform.base import (
    VENDOR_RELATIONSHIP_DESCRIPTION,
    find_software,
    find_vendor,
    relationship,
    software_specs,
)


def link_software_to_identity(record: CveRecord, bundle: Bundle) -> list[Relationship]:
    links = []
    for spec in software_specs(record):
        software = find_software(bundle, spec)
        vendor = find_vendor(bundle, spec.vendor)
        if software is not None and vendor is not None:
            links.append(
                relationship("related-to", software, vendor, record, VENDOR_RELATIONSHIP_DESCRIPTION)
            )
    return links
