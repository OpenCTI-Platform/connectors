from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from connector.settings import ConnectorSettings
from connectors_sdk import BaseEnrichmentProcessor, EnrichmentMessage
from connectors_sdk.models import (
    URL,
    DomainName,
    ExternalReference,
    IPV4Address,
    OrganizationAuthor,
    TLPMarking,
)
from otx_client import OtxClient, OtxGeneral

OTX_INDICATOR_PAGE_URL = "https://otx.alienvault.com/indicator/{path}/{value}"


# OTX section and connectors-sdk model of each supported entity type. Keyed by the
# lowercase entity type: the SDK matches entity types case-insensitively, and OpenCTI
# sends `IPv4-Addr` where STIX says `ipv4-addr`
OBSERVABLE_TYPES: dict[
    str, tuple[str, type[IPV4Address] | type[DomainName] | type[URL]]
] = {
    "ipv4-addr": ("IPv4", IPV4Address),
    "domain-name": ("domain", DomainName),
    "url": ("url", URL),
}

# Path of the indicator page on the OTX website, by OTX section
OTX_PAGE_PATHS = {
    "IPv4": "ip",
    "domain": "domain",
    "hostname": "hostname",
    "url": "url",
}


@dataclass(frozen=True)
class OtxLookup:
    """The answer of OTX to the lookup of an entity.

    Attributes:
        page_path: Path of the indicator page on the OTX website of the section that
            answered (`ip`, `domain`, `hostname` or `url`).
        general: The `general` section that answered.
    """

    page_path: str
    general: OtxGeneral


class AlienVaultOtxProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich IPv4 addresses, domain names and URLs with AlienVault OTX.

    One call to the OTX `general` endpoint tells whether OTX knows the indicator: it
    does when at least one pulse contains it. A known indicator is rebuilt with an
    external reference to its OTX page. The summary note and the country sightings
    are added by the next sub-issues of epic #8537.
    """

    handled_entity_types = frozenset({"IPv4-Addr", "Domain-Name", "Url"})

    def post_init(self) -> None:
        """Build the API client, the author and the marking once."""
        otx_config = self.settings.alienvault_otx
        self.client = OtxClient(str(otx_config.api_base_url), otx_config.api_key)
        # Same name and class as the AlienVault external-import connector: same id
        self.author = OrganizationAuthor(name="AlienVault")
        self.tlp_marking = TLPMarking(level="clear")

    def collect(self, message: EnrichmentMessage) -> OtxLookup | None:
        """Fetch the OTX `general` section of the entity.

        A domain name that its `domain` section does not know (no pulse) is looked up
        again in the `hostname` section. No second call is made when the first one
        returned nothing (HTTP 400 or 404).

        Returns:
            The `general` section and the page it belongs to, `None` when OTX has no
            such indicator or rejects its value. `OtxClient` raises
            `DataRetrievalError` on any other failure, the fallback call included.
        """
        section, _ = OBSERVABLE_TYPES[message.enrichment_entity.entity_type.lower()]
        self.logger.debug(
            "Fetching the OTX general section",
            meta={**message.to_log_metadata(), "section": section},
        )
        value = message.stix_entity.value
        general = self.client.get_general(section, value)
        if general is None:
            return None
        # OTX files subdomains under `hostname`: `domain` answers 200 with no pulse for them
        if section == "domain" and not general.pulse_info.is_known:
            self.logger.debug(
                "Domain unknown to OTX, looking it up as a hostname",
                meta={**message.to_log_metadata(), "section": "hostname"},
            )
            hostname_general = self.client.get_general("hostname", value)
            if hostname_general is not None:
                return OtxLookup(OTX_PAGE_PATHS["hostname"], hostname_general)
        return OtxLookup(OTX_PAGE_PATHS[section], general)

    def transform(
        self, data: OtxLookup | None, message: EnrichmentMessage
    ) -> list[Any]:
        """Convert the OTX data into connectors-sdk models.

        An indicator is known to OTX when at least one pulse contains it: otherwise
        nothing is sent.

        Returns:
            The author, the marking and the observable rebuilt with an OTX external
            reference, or `[]` when OTX does not know the indicator.
        """
        if data is None or not data.general.pulse_info.is_known:
            return []
        _, model = OBSERVABLE_TYPES[message.enrichment_entity.entity_type.lower()]
        value = message.stix_entity.value
        # The value is kept as is, so that the model has the id of the entity received:
        # it replaces it in the bundle and OpenCTI merges it with the entity it holds.
        # No author and no marking are set, to leave those of the entity untouched.
        observable = model(
            value=value,
            external_references=[
                ExternalReference(
                    source_name="AlienVault OTX",
                    url=OTX_INDICATOR_PAGE_URL.format(
                        path=data.page_path, value=quote(value, safe="")
                    ),
                )
            ],
        )
        return [self.author, self.tlp_marking, observable]
