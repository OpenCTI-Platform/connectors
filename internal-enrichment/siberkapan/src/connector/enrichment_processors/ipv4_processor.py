"""Enrich IPv4 addresses with their SiberKapan record."""

from connector.settings import ConnectorSettings
from connectors_sdk import ApiNotFoundError, BaseEnrichmentProcessor, EnrichmentMessage
from connectors_sdk.models import (
    AutonomousSystem,
    BaseIdentifiedObject,
    ExternalReference,
    IPV4Address,
    OrganizationAuthor,
    Reference,
    Relationship,
    TLPMarking,
)
from connectors_sdk.models.enums import TLPLevel
from siberkapan_client import IPRecord, SiberkapanClient

NOISE_LABELS = {
    "mass": "noise-mass-scanning",
    "focused": "noise-focused",
    "opportunistic": "noise-opportunistic",
}


def parse_asn(asn: str | int | None) -> int | None:
    """Convert an ASN such as `AS64500` or `64500` to an integer.

    Args:
        asn: The ASN as the API sends it.

    Returns:
        The ASN number, or `None` if it cannot be parsed.
    """
    if asn is None:
        return None
    text = str(asn).strip().upper().removeprefix("AS")
    return int(text) if text.isdigit() else None


class IPv4Processor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich an IPv4 address with its SiberKapan threat score, attack types and ASN."""

    handled_entity_types = frozenset({"IPv4-Addr"})

    def post_init(self) -> None:
        """Create the API client, the author and the marking."""
        self.client = SiberkapanClient(
            base_url=str(self.settings.siberkapan.api_base_url).rstrip("/")
        )
        self.author = OrganizationAuthor(name="SiberKapan")
        # SiberKapan data is public.
        self.tlp_marking = TLPMarking(level=TLPLevel.CLEAR)

    def collect(self, message: EnrichmentMessage) -> IPRecord | None:
        """Fetch the SiberKapan record of the IP address.

        Args:
            message: The enrichment message.

        Returns:
            The record of the IP, or `None` if the IP is not listed.
        """
        try:
            return self.client.get_ip(message.stix_entity.value)
        except ApiNotFoundError:
            self.logger.info(
                "IP address not listed in SiberKapan",
                meta=message.to_log_metadata(),
            )
            return None

    def transform(
        self, data: IPRecord | None, message: EnrichmentMessage
    ) -> list[BaseIdentifiedObject]:
        """Convert the SiberKapan record of the IP address to STIX objects.

        Args:
            data: The record returned by `collect()`.
            message: The enrichment message.

        Returns:
            The enriched IP address with the author and the marking, plus its
            autonomous system if enabled. An empty list when the IP is not listed.
        """
        if data is None:
            return []

        labels = sorted(set(data.attack_types))
        if data.noise and data.noise.noise_class:
            labels.append(
                NOISE_LABELS.get(
                    data.noise.noise_class, f"noise-{data.noise.noise_class}"
                )
            )

        enriched_ip = IPV4Address(
            value=message.stix_entity.value,  # same value, so same id
            score=data.score,
            labels=labels or None,
            external_references=(
                [ExternalReference(source_name="SiberKapan", url=data.siberkapan_url)]
                if data.siberkapan_url
                else None
            ),
        )
        stix_objects: list[BaseIdentifiedObject] = [
            self.author,
            self.tlp_marking,
            enriched_ip,
        ]

        asn = parse_asn(data.asn)
        if self.settings.siberkapan.create_autonomous_system and asn is not None:
            autonomous_system = AutonomousSystem(
                number=asn,
                name=data.asn_org,
                author=self.author,
                markings=[self.tlp_marking],
            )
            relationship = Relationship(
                type="belongs-to",
                source=Reference(id=message.stix_entity.id),
                target=autonomous_system,
                author=self.author,
                markings=[self.tlp_marking],
            )
            stix_objects += [autonomous_system, relationship]

        return stix_objects
