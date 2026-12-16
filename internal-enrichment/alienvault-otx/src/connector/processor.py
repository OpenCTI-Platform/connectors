from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from connector.settings import ConnectorSettings
from connector.summary_note import NOTE_TITLE, render_summary
from connectors_sdk import BaseEnrichmentProcessor, EnrichmentMessage
from connectors_sdk.models import (
    URL,
    DomainName,
    ExternalReference,
    IPV4Address,
    Note,
    OrganizationAuthor,
    TLPMarking,
)
from connectors_sdk.models.enums import TLPLevel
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

# The TLP levels from the least to the most restrictive. TLP:WHITE is TLP:CLEAR.
TLP_ORDER = (
    TLPLevel.CLEAR,
    TLPLevel.GREEN,
    TLPLevel.AMBER,
    TLPLevel.AMBER_STRICT,
    TLPLevel.RED,
)


@dataclass(frozen=True)
class OtxLookup:
    """The answer of OTX to the lookup of an entity.

    Attributes:
        section: OTX API section that answered (`IPv4`, `domain`, `hostname` or `url`).
            The path of the indicator page on the OTX website follows from it.
        general: The `general` section that answered.
    """

    section: str
    general: OtxGeneral


class AlienVaultOtxProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich IPv4 addresses, domain names and URLs with AlienVault OTX.

    One call to the OTX `general` endpoint tells whether OTX knows the indicator: it
    does when at least one pulse contains it. A known indicator is rebuilt with an
    external reference to its OTX page, and a summary note is attached to it. The
    country sightings are added by the next sub-issue of epic #8537.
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
            The `general` section, with the OTX section and the page it belongs to,
            `None` when OTX has no such indicator or rejects its value. `OtxClient`
            raises `DataRetrievalError` on any other failure, the fallback call
            included.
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
                return OtxLookup("hostname", hostname_general)
        return OtxLookup(section, general)

    def transform(
        self, data: OtxLookup | None, message: EnrichmentMessage
    ) -> list[Any]:
        """Convert the OTX data into connectors-sdk models.

        An indicator is known to OTX when at least one pulse contains it: otherwise
        nothing is sent. The note is built from the `general` section already fetched:
        no network call is made here.

        Returns:
            The author, the marking, the observable rebuilt with an OTX external
            reference and the summary note attached to it, or `[]` when OTX does not
            know the indicator.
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
                        path=OTX_PAGE_PATHS[data.section], value=quote(value, safe="")
                    ),
                )
            ],
        )
        note_marking = self._note_marking(data, message)
        # `created` is never set: the id of the note is built from its abstract and its
        # content, which names the indicator, so the same OTX data on the same
        # observable gives the same note, and two observables never share one
        note = Note(
            abstract=NOTE_TITLE,
            content=render_summary(data.section, data.general, indicator=value),
            objects=[observable],
            author=self.author,
            markings=[note_marking],
        )
        return [self.author, note_marking, observable, note]

    def _note_marking(self, data: OtxLookup, message: EnrichmentMessage) -> TLPMarking:
        """Return the most restrictive TLP of the observable and of the pulses.

        The note names the observable and merges data from every pulse, so it is never
        marked less restrictively than any of them. A missing or unknown TLP (a custom
        marking, a pulse without TLP) counts as TLP:CLEAR.

        Returns:
            The TLP:CLEAR marking of the connector when nothing is more restrictive,
            a TLP marking of the most restrictive level otherwise.
        """
        tlps = [
            *message.enrichment_entity.tlp_levels,
            *(pulse.tlp for pulse in data.general.pulse_info.pulses if pulse.tlp),
        ]
        rank = max((self._tlp_rank(tlp) for tlp in tlps), default=0)
        if rank == 0:
            return self.tlp_marking
        return TLPMarking(level=TLP_ORDER[rank])

    def _tlp_rank(self, tlp: str) -> int:
        """Return the position of a TLP in `TLP_ORDER`, 0 for TLP:CLEAR or unknown.

        An unknown TLP is logged at WARNING, so that a note marked TLP:CLEAR because of
        it does not go unnoticed.
        """
        try:
            level = TLPLevel(tlp)
        except ValueError:
            self.logger.warning("Unknown TLP, counted as TLP:CLEAR", meta={"tlp": tlp})
            return 0
        if level == TLPLevel.WHITE:
            return 0
        return TLP_ORDER.index(level)
