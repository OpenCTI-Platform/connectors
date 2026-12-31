"""Products that NVD has under several names.

NVD sometimes uses several CPE products for the same software: after a change of name or
of owner, or without any rule. Each name has its own vulnerabilities, so searching only
one of them misses the others: CVE-2019-0604 is for `sharepoint_enterprise_server` 2016,
CVE-2024-38094 for `sharepoint_server` 2016.

A wrong entry would link the vulnerabilities of another software. Only add products that
are the same software (not another edition with its own code), after checking in NVD that
each name has vulnerabilities that the others do not have. Each name costs one or two more
requests to NVD: leave out the ones that only have a few old vulnerabilities, such as
`nginx:nginx`, `mysql:mysql_server`, `springsource:spring_framework`,
`ipswitch:moveit_dmz` or `foxitsoftware:pdf_reader`.
"""

from nvd_client import Product
from nvd_client.cpe import version_key

SAME_PRODUCTS = (
    # The edition only depends on the license key
    ("microsoft:sharepoint_server", "microsoft:sharepoint_enterprise_server"),
    ("f5:nginx", "f5:nginx_open_source"),
    ("oracle:mysql", "oracle:mysql_server", "mysql:mysql"),
    ("redis:redis", "redislabs:redis"),
    ("vmware:spring_framework", "pivotal_software:spring_framework"),
    # Ipswitch was bought by Progress
    ("progress:moveit_transfer", "ipswitch:moveit_transfer"),
    # Pulse Secure was bought by Ivanti
    ("ivanti:connect_secure", "pulsesecure:pulse_connect_secure"),
    (
        "citrix:netscaler_application_delivery_controller",
        "citrix:application_delivery_controller",
    ),
    # Foxit Reader is Foxit PDF Reader since its version 11
    ("foxit:pdf_reader", "foxitsoftware:reader", "foxitsoftware:foxit_reader"),
)

# Since its version 79, Edge is based on Chromium: before, it was another software.
# The first name covers both, the second one only the versions since 79.
SAME_PRODUCTS_SINCE = {"microsoft:edge": ("microsoft:edge_chromium", "79")}


def _parse(label: str) -> Product:
    vendor, product = label.split(":")
    return Product("a", vendor, product)


def get_equivalents(product: Product, version: str | None = None) -> list[Product]:
    """Return the other NVD products that are the same software.

    Args:
        product: The product to look for.
        version: The version of the software. Unknown, it does not filter anything.
    """
    if product.part != "a":
        return []
    label = f"{product.vendor}:{product.product}"
    equivalents = [
        _parse(other)
        for group in SAME_PRODUCTS
        if label in group
        for other in group
        if other != label
    ]
    if label in SAME_PRODUCTS_SINCE:
        other, since = SAME_PRODUCTS_SINCE[label]
        if version is None or version_key(version) >= version_key(since):
            equivalents.append(_parse(other))
    if version is not None:
        # Without version, `edge` would also bring the versions before Chromium
        equivalents += [
            _parse(name)
            for name, (other, since) in SAME_PRODUCTS_SINCE.items()
            if label == other and version_key(version) >= version_key(since)
        ]
    return equivalents
