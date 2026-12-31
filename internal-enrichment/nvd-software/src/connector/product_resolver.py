"""Find which NVD products a software name refers to.

A wrong product would link dozens of wrong vulnerabilities to the software. So the
vendor must match, and an ambiguous name gives no product.
"""

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from connector.equivalent_products import get_equivalents
from nvd_client import CpeRecord, Product
from nvd_client.cpe import unescape

# Words that are in the legal name of a vendor, but not in its CPE name
VENDOR_NOISE = frozenset(
    "ag co company corp corporation foundation gmbh inc incorporated limited llc ltd "
    "sa sas software the".split()
)


@dataclass(frozen=True)
class Resolution:
    """The result of the resolution of a name.

    Attributes:
        products: The products found, the closest to the name first.
        is_exact: Whether the name is exactly the one of the product. Otherwise the
            products are a family (`SharePoint` gives `sharepoint_server`...).
        ambiguous: The products of several vendors that match the name. When there
            are some, `products` is empty.
    """

    products: list[Product] = field(default_factory=list)
    is_exact: bool = False
    ambiguous: list[Product] = field(default_factory=list)


def tokenize(value: str) -> list[str]:
    """Split a name into lower case words. `+` and `#` are kept (`c++`, `c#`)."""
    return re.findall(r"[a-z0-9+#]+", unescape(value).lower())


def tokenize_vendor(vendor: str) -> list[str]:
    """Split a vendor name into words, without the legal form."""
    words = tokenize(vendor)
    return [word for word in words if word not in VENDOR_NOISE] or words


def split_trailing_version(name: str) -> tuple[str, str | None]:
    """Split `SharePoint Server 2019` into `SharePoint Server` and `2019`."""
    match = re.fullmatch(r"(.*\S)[\s_]+v?(\d[\w.\-+]*(?:\s+SP\d+)?)", name, re.I)
    return (match[1], match[2]) if match else (name, None)


def _is_prefix(words: list[str], of: list[str]) -> bool:
    return of[: len(words)] == words


def _contains(words: list[str], within: list[str]) -> bool:
    return any(_is_prefix(words, within[i:]) for i in range(len(within)))


def resolve_products(
    records: Iterable[CpeRecord], name: str, vendor: str | None
) -> Resolution:
    """Choose the products that match the name, among CPE dictionary entries.

    Args:
        records: The CPE entries found by a keyword search.
        name: The name of the software, with or without its vendor.
        vendor: The vendor of the software, if known.
    """
    name_words = tokenize(name)
    vendor_words = tokenize_vendor(vendor) if vendor else []
    products = {record.cpe.product for record in records if not record.deprecated}

    exact: list[tuple[Product, bool]] = []
    family: list[tuple[Product, bool]] = []
    for product in products:
        product_words = tokenize(product.product)
        cpe_vendor_words = tokenize_vendor(product.vendor)
        if vendor_words and "".join(vendor_words) != "".join(cpe_vendor_words):
            continue

        names = [name_words]
        if len(name_words) > len(cpe_vendor_words) and _is_prefix(
            cpe_vendor_words, name_words
        ):
            names.append(name_words[len(cpe_vendor_words) :])
        is_vendor_known = bool(vendor_words) or len(names) > 1

        if any("".join(words) == "".join(product_words) for words in names):
            exact.append((product, is_vendor_known))
        elif any(
            _is_prefix(words, product_words)
            or (is_vendor_known and _contains(words, product_words))
            for words in names
        ):
            family.append((product, is_vendor_known))

    # `Microsoft Word` names its vendor: ignore a `microsoft_word` of another vendor,
    # even if the name of the product of Microsoft is not exactly `word`
    if any(is_vendor_known for _, is_vendor_known in exact + family):
        exact = [item for item in exact if item[1]]
        family = [item for item in family if item[1]]
    candidates = exact or family
    found = sorted(
        (product for product, _ in candidates),
        key=lambda product: (len(tokenize(product.product)), product),
    )
    if len({product.vendor for product in found}) > 1 and not (
        # The same software, that NVD has under several vendors
        set(found)
        <= {found[0], *get_equivalents(found[0])}
    ):
        return Resolution(ambiguous=found)
    return Resolution(products=found, is_exact=bool(exact))
