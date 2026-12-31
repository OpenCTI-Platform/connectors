"""Enrich a software with the data of NVD."""

from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any

import requests
from connector.equivalent_products import get_equivalents
from connector.product_resolver import (
    Resolution,
    resolve_products,
    split_trailing_version,
    tokenize_vendor,
)
from connector.settings import ConnectorSettings
from connector.stix_converter import StixConverter
from connectors_sdk import ApiClientError, BaseEnrichmentProcessor, EnrichmentMessage
from connectors_sdk.connectors.internal_enrichment.exceptions import (
    UnsupportedEntityError,
)
from connectors_sdk.exceptions.error import DataRetrievalError
from connectors_sdk.models import BaseIdentifiedObject
from nvd_client import Cpe, CpeMatch, CpeRecord, Cve, NvdClient, Product
from nvd_client.cpe import clean_version, version_key, versions_of_branch

# In the message shown in OpenCTI
MAX_LISTED_PRODUCTS = 5
MAX_CPE_LENGTH = 100


@dataclass(frozen=True)
class Target:
    """What to look for in NVD.

    Attributes:
        cpes: One CPE per product, including its other names in NVD.
        version: The version of the software, `None` if unknown.
        origin: How the products were found: `cpe` (the CPE of the software),
            `name` (exact name) or `family` (several products share the name).
        records: The CPE dictionary entries of the products.
        ignored_products: The products above `max_products`.
        branch_versions: The versions of the branch, when the version of the software
            is only a branch (`2.4` for `2.4.1`, `2.4.2`...). Empty otherwise.
        invalid_cpe: The CPE of the software, when the name was used instead of it.
    """

    cpes: list[Cpe]
    version: str | None
    origin: str
    records: list[CpeRecord] = field(default_factory=list)
    ignored_products: list[Product] = field(default_factory=list)
    branch_versions: list[str] = field(default_factory=list)
    invalid_cpe: str | None = None

    @property
    def versions(self) -> list[str]:
        """The versions the software can have, empty if unknown."""
        return self.branch_versions or ([self.version] if self.version else [])


@dataclass(frozen=True)
class SoftwareData:
    """What `collect()` found in NVD for one software.

    Attributes:
        target: What was looked for.
        cves: The vulnerabilities to import.
        total_cves: The number of vulnerabilities before `max_vulnerabilities`.
        unbounded_count: The number of vulnerabilities found for a known version,
            for which NVD declares all the versions affected.
        period: The start and the end of `modified_within_days`, `None` if it is 0.
    """

    target: Target
    cves: list[Cve]
    total_cves: int
    unbounded_count: int = 0
    period: tuple[datetime, datetime] | None = None


def product_matches(cve: Cve, products: list[Product]) -> list[CpeMatch]:
    """Return the CPE criteria of the CVE about the given products."""
    prefixes = tuple(f"{product.match_string}:" for product in products)
    return [
        match
        for configuration in cve.configurations
        for node in configuration.nodes
        for match in node.cpe_match
        if match.criteria.startswith(prefixes)
    ]


def target_matches(cve: Cve, target: Target) -> list[CpeMatch]:
    """Return the CPE criteria of the CVE about the software.

    The criteria about another update, edition or platform of the same product are
    left out.
    """
    return [
        match
        for match in product_matches(cve, [cpe.product for cpe in target.cpes])
        if any(match.concerns(cpe) for cpe in target.cpes)
    ]


class SoftwareProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich a software with its vulnerabilities and its NVD product page."""

    handled_entity_types = frozenset({"Software"})

    def post_init(self) -> None:
        """Create the NVD client and the STIX converter once."""
        self.config = self.settings.nvd_software
        # What the user has to know about their data, shown in OpenCTI
        self.warnings: list[str] = []
        self.client = NvdClient(
            base_url=str(self.config.api_base_url),
            api_key=(
                self.config.api_key.get_secret_value() if self.config.api_key else None
            ),
        )
        self.converter = StixConverter(
            max_references=self.config.max_references,
            create_courses_of_action=self.config.create_courses_of_action,
            create_note=self.config.create_note,
        )

    def collect(self, message: EnrichmentMessage) -> SoftwareData:
        """Find the software in NVD, then get its vulnerabilities.

        Raises:
            UnsupportedEntityError: If NVD has no (or no certain) match. OpenCTI shows
                the reason on the enrichment, which is not in error.
            DataRetrievalError: If NVD cannot be reached or refuses a request.
        """
        try:
            target = self._add_equivalents(self._find_target(message))
            data = self._collect_cves(target)
        except (ApiClientError, requests.RequestException) as err:
            raise DataRetrievalError(f"Failed to query NVD: {err}") from err
        self._add_result_warnings(data)
        return data

    def _add_result_warnings(self, data: SoftwareData) -> None:
        """Tell the user when the search was wider, or the result smaller, than asked."""
        target = data.target
        if data.period:
            self.warnings.append(
                "only the vulnerabilities published or modified in the last "
                f"{self.config.modified_within_days} days were searched "
                "(NVD_SOFTWARE_MODIFIED_WITHIN_DAYS, 0 for all of them)"
            )
        if target.version is None:
            self.warnings.append(
                "the version is unknown, all the versions were searched"
            )
        elif target.branch_versions:
            self.warnings.append(
                f"the version is incomplete ({target.version}), all the "
                f"{target.version}.x versions were searched"
            )
        if ignored := len(target.ignored_products):
            self.warnings.append(
                f"{ignored} {'products were' if ignored > 1 else 'product was'} ignored "
                f"(NVD_SOFTWARE_MAX_PRODUCTS: {self.config.max_products})"
            )
        if len(data.cves) < data.total_cves:
            self.warnings.append(
                f"only {len(data.cves)} of the {data.total_cves} vulnerabilities were "
                f"imported (NVD_SOFTWARE_MAX_VULNERABILITIES: {self.config.max_vulnerabilities})"
            )

    def _find_target(self, message: EnrichmentMessage) -> Target:
        """Find the products and the version, from the CPE, or else from the name."""
        software = message.stix_entity
        version = clean_version(getattr(software, "version", None))
        invalid_cpe = None

        if raw_cpe := getattr(software, "cpe", None):
            try:
                cpe = Cpe.parse(raw_cpe)
            except ValueError as err:
                self.logger.warning(
                    "Invalid CPE, using the name of the software",
                    meta={**message.to_log_metadata(), "error": str(err)},
                )
                invalid_cpe = raw_cpe
                self.warnings.append(
                    f"the CPE of the software is invalid ({raw_cpe[:MAX_CPE_LENGTH]}), "
                    "its name was used instead"
                )
            else:
                if cpe.version is None and version:
                    cpe = cpe.with_version(version)
                return self._build_target_from_cpe(cpe)
        target = self._find_target_by_name(message, version)
        return replace(target, invalid_cpe=invalid_cpe)

    def _build_target_from_cpe(self, cpe: Cpe) -> Target:
        match_string = cpe.name if cpe.version else cpe.product.match_string
        records = self.client.get_cpes(match_string)
        branch_versions: list[str] = []
        if cpe.version and not records:
            # Not in the dictionary: a version too recent, or only a branch?
            product_records = self.client.get_cpes(cpe.product.match_string)
            branch_versions = self._find_branch(cpe.version, product_records)
            records = [
                record
                for record in product_records
                if record.cpe.version in branch_versions
            ]
        return Target(
            cpes=[cpe],
            version=cpe.version,
            origin="cpe",
            records=records,
            branch_versions=branch_versions,
        )

    def _add_equivalents(self, target: Target) -> Target:
        """Add the other names of the products in NVD, with the same version."""
        cpes = {cpe.product: cpe for cpe in target.cpes}
        for cpe in target.cpes:
            for product in get_equivalents(cpe.product, target.version):
                other = (product.part, product.vendor, product.product)
                cpes.setdefault(product, Cpe((*other, *cpe.attributes[3:])))
        added = list(cpes.values())[len(target.cpes) :]
        target = replace(target, cpes=list(cpes.values()))

        known_versions = {record.cpe.version for record in target.records}
        if not added or target.version is None or target.version in known_versions:
            return target
        # The version, or its branch, can be in the dictionary with another name only
        records = [
            record
            for cpe in added
            for record in self.client.get_cpes(cpe.product.match_string)
        ]
        if target.version in {record.cpe.version for record in records}:
            # Complete with another name: the branch found with the first one is wrong
            branch = set()
            target = replace(
                target,
                records=[
                    record
                    for record in target.records
                    if record.cpe.version not in target.branch_versions
                ],
            )
        else:
            branch = {
                *target.branch_versions,
                *self._find_branch(target.version, records),
            }
        versions = branch or {target.version}
        return replace(
            target,
            records=[
                *target.records,
                *(record for record in records if record.cpe.version in versions),
            ],
            branch_versions=sorted(branch, key=version_key),
        )

    @staticmethod
    def _find_branch(version: str, records: list[CpeRecord]) -> list[str]:
        """Return the versions of the branch, if the version is only a branch."""
        known_versions = {record.cpe.version for record in records}
        return versions_of_branch(version, known_versions - {None})

    def _find_target_by_name(
        self, message: EnrichmentMessage, version: str | None
    ) -> Target:
        software = message.stix_entity
        name = getattr(software, "x_opencti_product", None) or software.name
        vendor = getattr(software, "vendor", None)

        # The name can end with the version (`SharePoint Server 2019`), but a number
        # can also be part of the product (`Windows 10`): try the full name first
        attempts = [(name, version)]
        short_name, name_version = split_trailing_version(name)
        if name_version:
            attempts.append((short_name, version or name_version))

        for searched_name, searched_version in attempts:
            records, resolution = self._search(searched_name, vendor)
            if resolution.ambiguous:
                labels = [item.label for item in resolution.ambiguous]
                self.logger.warning(
                    "Several vendors match the software: set its vendor or its CPE",
                    meta={**message.to_log_metadata(), "products": labels[:20]},
                )
                more = ", ..." if len(labels) > MAX_LISTED_PRODUCTS else ""
                listed = ", ".join(labels[:MAX_LISTED_PRODUCTS])
                raise UnsupportedEntityError(
                    f"Several vendors match the software ({listed}{more}): "
                    "set its vendor or its CPE"
                )
            if resolution.products:
                return self._build_target(resolution, records, searched_version)

        self.logger.info(
            "Software not found in the NVD dictionary", meta=message.to_log_metadata()
        )
        raise UnsupportedEntityError(
            "Software not found in NVD: check its name and its vendor, or set its CPE"
        )

    def _search(
        self, name: str, vendor: str | None
    ) -> tuple[list[CpeRecord], Resolution]:
        """Search a name in the CPE dictionary, with its vendor, then without it.

        The vendor is checked in both cases, but the titles do not always have it.
        """
        words = name.replace("_", " ").split()
        lower_words = {word.lower() for word in words}
        extra_words = [
            word
            for word in (tokenize_vendor(vendor) if vendor else [])
            if word not in lower_words
        ]
        records: list[CpeRecord] = []
        resolution = Resolution()
        for keywords in dict.fromkeys(
            (" ".join([*extra_words, *words]), " ".join(words))
        ):
            records = self.client.search_cpes(keywords)
            resolution = resolve_products(records, name, vendor)
            if resolution.products or resolution.ambiguous:
                break
        return records, resolution

    def _build_target(
        self, resolution: Resolution, records: list[CpeRecord], version: str | None
    ) -> Target:
        products = resolution.products
        records = [record for record in records if record.cpe.product in products]
        branch_versions: list[str] = []
        if version:
            wanted = Cpe.from_product(products[0]).with_version(version).version
            branch_versions = self._find_branch(wanted, records)
            # Of a family, keep the products that exist in this version, if any
            in_version = {
                record.cpe.product
                for record in records
                if record.cpe.version in (branch_versions or [wanted])
            }
            products = [item for item in products if item in in_version] or products

        limit = self.config.max_products
        products, ignored_products = products[:limit], products[limit:]
        if ignored_products:
            self.logger.warning(
                "Too many products match the software, some are ignored",
                meta={"ignored": [product.label for product in ignored_products]},
            )

        cpes = [Cpe.from_product(product) for product in products]
        if version:
            cpes = [cpe.with_version(version) for cpe in cpes]
        return Target(
            cpes=cpes,
            version=cpes[0].version,
            origin="name" if resolution.is_exact else "family",
            records=[record for record in records if record.cpe.product in products],
            ignored_products=ignored_products,
            branch_versions=branch_versions,
        )

    def _collect_cves(self, target: Target) -> SoftwareData:
        """Get the vulnerabilities of all the products, without duplicates."""
        modified_since = period = None
        if days := self.config.modified_within_days:
            now = datetime.now(timezone.utc)
            modified_since = now - timedelta(days=days)
            period = (modified_since, now)
        cves: dict[str, Cve] = {}
        for cpe in target.cpes:
            if target.version and not target.branch_versions:
                found = self.client.get_cves_by_version(cpe, modified_since)
            else:
                found = self.client.get_cves_by_product(cpe.product, modified_since)
            cves.update(
                {cve.id: cve for cve in found if self._is_vulnerable(cve, target)}
            )

        unbounded = set()
        if target.version:
            unbounded = {
                cve.id for cve in cves.values() if self._is_only_unbounded(cve, target)
            }
            if not self.config.include_unbounded_matches:
                cves = {key: cve for key, cve in cves.items() if key not in unbounded}

        selected = sorted(
            cves.values(),
            key=lambda cve: (
                cve.cisa_exploit_add is not None,
                cve.base_score,
                cve.published,
            ),
            reverse=True,
        )[: self.config.max_vulnerabilities]
        if len(selected) < len(cves):
            self.logger.warning(
                "Too many vulnerabilities, some are ignored",
                meta={"found": len(cves), "imported": len(selected)},
            )
        return SoftwareData(
            target=target,
            cves=selected,
            total_cves=len(cves),
            unbounded_count=len(unbounded),
            period=period,
        )

    @staticmethod
    def _is_vulnerable(cve: Cve, target: Target) -> bool:
        """Whether a product is vulnerable, and not only the platform of another one.

        Also needed with a version: NVD returns CVE-2007-4723 for Apache HTTP Server
        with `isVulnerable`, although its criteria is `"vulnerable": false`.

        Without any criteria about the products (NVD matched them with a former
        name), the answer of NVD is trusted.
        """
        all_matches = product_matches(cve, [cpe.product for cpe in target.cpes])
        matches = target_matches(cve, target)
        if all_matches and not matches:
            # Only about other updates, editions or platforms of the products
            return False
        if matches and target.versions:
            covering = [match for match in matches if match.covers_any(target.versions)]
            if target.branch_versions and not covering:
                return False  # NVD was asked for all the versions
            matches = covering or matches
        return not matches or any(match.vulnerable for match in matches)

    @staticmethod
    def _is_only_unbounded(cve: Cve, target: Target) -> bool:
        """Whether NVD links the versions to the CVE only as "all the versions"."""
        matches = [
            match
            for match in target_matches(cve, target)
            if match.vulnerable and match.covers_any(target.versions)
        ]
        return bool(matches) and all(match.is_unbounded for match in matches)

    def transform(
        self, data: SoftwareData, message: EnrichmentMessage
    ) -> list[BaseIdentifiedObject | Any]:
        """Convert the NVD data to STIX objects, empty if there is nothing to add."""
        objects = self.converter.convert_context(data, message)
        for cve in data.cves:
            try:
                objects += self.converter.convert_cve(
                    cve,
                    matches=target_matches(cve, data.target),
                    target=data.target,
                    software_id=message.stix_entity.id,
                )
            except ValueError as err:  # includes Pydantic validation errors
                self.logger.warning(
                    "Skipping a vulnerability that cannot be converted",
                    meta={"cve": cve.id, "error": str(err)},
                )
        # The author and the marking alone say nothing: OpenCTI must not show that
        # the software was enriched
        return [*self.converter.shared_objects, *objects] if objects else []
