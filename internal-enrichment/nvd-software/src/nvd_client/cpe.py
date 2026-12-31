"""CPE parsing, and version helpers.

NVD identifies a software with a CPE name:
`cpe:2.3:<part>:<vendor>:<product>:<version>:<update>:<edition>:<language>:<...>`.
"""

import re
from dataclasses import dataclass
from functools import lru_cache
from urllib.parse import unquote

CPE_ATTRIBUTES_COUNT = 11
ANY = "*"
NOT_APPLICABLE = "-"
UNKNOWN_VERSIONS = frozenset({"", "*", "-", "n/a", "na", "none", "null", "unknown"})
PRE_RELEASES = frozenset({"alpha", "beta", "dev", "pre", "preview", "rc"})


@dataclass(frozen=True, order=True)
class Product:
    """A product in NVD, whatever its version."""

    part: str
    vendor: str
    product: str

    @property
    def match_string(self) -> str:
        """The CPE prefix that matches all the versions of the product."""
        return f"cpe:2.3:{self.part}:{self.vendor}:{self.product}"

    @property
    def label(self) -> str:
        """Readable name, e.g. `microsoft:sharepoint_server`."""
        return f"{unescape(self.vendor)}:{unescape(self.product)}"


@dataclass(frozen=True)
class Cpe:
    """A parsed CPE name. The attributes keep their CPE 2.3 escaping."""

    attributes: tuple[str, ...]

    @classmethod
    def parse(cls, value: str) -> "Cpe":
        """Parse a CPE 2.3 name, or a CPE 2.2 URI (`cpe:/a:vendor:product:version`).

        Raises:
            ValueError: If the part, the vendor or the product is missing.
        """
        value = value.strip().lower()
        if value.startswith("cpe:2.3:"):
            # A colon inside an attribute is escaped with a backslash
            attributes = re.split(r"(?<!\\):", value.removeprefix("cpe:2.3:"))
        elif value.startswith("cpe:/"):
            attributes = _parse_uri(value.removeprefix("cpe:/"))
        else:
            raise ValueError(f"Unknown CPE format: {value}")

        attributes = [attribute or ANY for attribute in attributes]
        attributes += [ANY] * (CPE_ATTRIBUTES_COUNT - len(attributes))
        if len(attributes) != CPE_ATTRIBUTES_COUNT or attributes[0] not in {
            "a",
            "h",
            "o",
        }:
            raise ValueError(f"Invalid CPE: {value}")
        if any(item in {ANY, NOT_APPLICABLE} for item in attributes[1:3]):
            raise ValueError(f"CPE without vendor or product: {value}")
        return cls(tuple(attributes))

    @property
    def product(self) -> Product:
        """The product, without its version."""
        return Product(*self.attributes[:3])

    @property
    def version(self) -> str | None:
        """The unescaped version, `None` if the CPE has no concrete version."""
        return clean_version(unescape(self.attributes[3]))

    @property
    def name(self) -> str:
        """The complete CPE 2.3 name."""
        return "cpe:2.3:" + ":".join(self.attributes)

    def with_version(self, version: str) -> "Cpe":
        """Return this CPE with another version.

        A service pack goes to the CPE update: `2013 SP1` gives `2013:sp1`.
        """
        attributes = list(self.attributes)
        if match := re.fullmatch(r"(\S+)\s+(sp\d+)", version.strip().lower()):
            attributes[3], attributes[4] = escape(match[1]), match[2]
        else:
            attributes[3] = escape(version)
        return Cpe(tuple(attributes))

    @classmethod
    def from_product(cls, product: Product) -> "Cpe":
        """Build the CPE of a product, for any version."""
        return cls.parse(product.match_string)


def _parse_uri(value: str) -> list[str]:
    """Return the CPE 2.3 attributes of a CPE 2.2 URI, without its `cpe:/`."""
    attributes = value.split(":")
    if len(attributes) > 5 and attributes[5].startswith("~"):
        # The 2.2 edition can pack the attributes that only exist in 2.3:
        # `~edition~sw_edition~target_sw~target_hw~other`
        edition, *others = attributes[5].split("~")[1:]
        attributes[5] = edition
        attributes += [""] * (7 - len(attributes))  # the language, before them
        attributes += others
    # An empty attribute means "any"
    return [
        item if item == NOT_APPLICABLE else escape(unquote(item)) for item in attributes
    ]


def escape(value: str) -> str:
    """Escape a raw value as a CPE 2.3 attribute (`1.0+b` gives `1.0\\+b`)."""
    value = re.sub(r"\s+", "_", value.strip().lower())
    return re.sub(r"([^a-z0-9_.\-])", r"\\\1", value)


def unescape(value: str) -> str:
    """Remove the CPE 2.3 escaping of an attribute."""
    return re.sub(r"\\(.)", r"\1", value)


def clean_version(version: str | None) -> str | None:
    """Return the version without its `v` prefix, `None` if it says nothing."""
    if version is None or version.strip().lower() in UNKNOWN_VERSIONS:
        return None
    return re.sub(r"^v(?=\d)", "", version.strip(), flags=re.IGNORECASE)


def versions_of_branch(version: str, known_versions: set[str]) -> list[str]:
    """Return the known versions of a branch, if the version is only a branch.

    `2.4` gives `2.4.1`, `2.4.2`... as `2.4` itself is not known. A version that is
    known (`2019`), or that has no more precise version, gives nothing.
    """
    if version in known_versions:
        return []
    in_branch = re.compile(re.escape(version) + r"[._]\d")
    return sorted(filter(in_branch.match, known_versions), key=version_key)


@lru_cache(maxsize=65536)
def version_key(version: str) -> tuple[tuple[int, int | str], ...]:
    """Return a key to order versions: `1.0-rc1 < 1.0 < 1.0a < 1.0.1 < 1.0.10`.

    Used to sort and to describe versions, and to filter the vulnerabilities of a
    branch. For a precise version, NVD itself decides whether it is vulnerable.
    """
    key: list[tuple[int, int | str]] = []
    for item in re.findall(r"\d+|[a-z]+", version.lower()):
        if item.isdigit():
            key.append((3, int(item)))
        else:
            key.append((0 if item in PRE_RELEASES else 2, item))
    return (*key, (1, 0))  # the end of the version
