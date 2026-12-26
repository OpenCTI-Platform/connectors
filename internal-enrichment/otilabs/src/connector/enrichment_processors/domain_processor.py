"""Enrich domain names and hostnames with OTI Labs."""

import ipaddress

import requests
from connector.settings import ConnectorSettings
from connectors_sdk import ApiClientError, BaseEnrichmentProcessor, EnrichmentMessage
from connectors_sdk.exceptions.error import DataRetrievalError
from connectors_sdk.models import (
    AutonomousSystem,
    BaseIdentifiedEntity,
    BaseIdentifiedObject,
    DomainName,
    ExternalReference,
    Hostname,
    IPV4Address,
    IPV6Address,
    Note,
    OrganizationAuthor,
    Relationship,
    TLPMarking,
)
from connectors_sdk.models.enums import RelationshipType
from otilabs_client import DomainAnswer, OTILabsClient
from pydantic import ValidationError


def build_author() -> OrganizationAuthor:
    """The OTI Labs author of the objects the connector creates."""
    return OrganizationAuthor(
        name="OTI Labs",
        description=(
            "OTI Labs looks up a domain's registration, DNS records, certificate, "
            "subdomains and email authentication."
        ),
        contact_information="https://oti-labs.com",
    )


class DomainProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich a domain name or a hostname with its OTI Labs answer."""

    handled_entity_types = frozenset({"Domain-Name", "Hostname"})

    def post_init(self) -> None:
        """Create the API client, the author and the marking, once."""
        config = self.settings.otilabs
        self.client = OTILabsClient(
            base_url=str(config.api_base_url),
            api_key=config.api_key.get_secret_value(),
        )
        self.author = build_author()
        self.tlp_marking = TLPMarking(level=config.tlp_level)

    def collect(self, message: EnrichmentMessage) -> DomainAnswer | None:
        """Look the name up, `None` when the API refuses it as invalid.

        Raises:
            DataRetrievalError: When the lookup fails.
        """
        value = message.stix_entity.value
        try:
            answer = self.client.lookup(value.strip().rstrip(".").lower())
        except (ApiClientError, requests.RequestException) as err:
            raise DataRetrievalError(
                f"Failed to look up {value} with OTI Labs: {err}"
            ) from err
        except ValidationError as err:
            raise DataRetrievalError(
                f"OTI Labs returned an invalid answer for {value}: {err}"
            ) from err
        if answer is None:
            self.logger.warning(
                "OTI Labs refused the value as an invalid domain name",
                meta={**message.to_log_metadata(), "value": value},
            )
        return answer

    def transform(
        self, data: DomainAnswer | None, message: EnrichmentMessage
    ) -> list[BaseIdentifiedObject]:
        """Convert the answer to STIX: the addresses, their networks and a note."""
        if data is None:
            return []
        entity = self._build_entity(data, message)
        objects: list[BaseIdentifiedObject] = [self.author, self.tlp_marking, entity]
        objects += self._build_addresses(data, entity)
        objects.append(self._build_note(data, entity))
        return objects

    @staticmethod
    def _build_entity(
        data: DomainAnswer, message: EnrichmentMessage
    ) -> DomainName | Hostname:
        """Rebuild the entity with the same value (same id), adding the link."""
        entity_class = (
            Hostname
            if message.enrichment_entity.entity_type.lower() == "hostname"
            else DomainName
        )
        reference = (
            [
                ExternalReference(
                    source_name="OTI Labs",
                    description="OTI Labs domain report",
                    url=data.report_url,
                )
            ]
            if data.report_url
            else None
        )
        return entity_class(
            value=message.stix_entity.value, external_references=reference
        )

    def _relationship(
        self,
        relationship_type: RelationshipType,
        source: BaseIdentifiedEntity,
        target: BaseIdentifiedEntity,
    ) -> Relationship:
        return Relationship(
            type=relationship_type,
            source=source,
            target=target,
            author=self.author,
            markings=[self.tlp_marking],
        )

    def _build_addresses(
        self, data: DomainAnswer, entity: DomainName | Hostname
    ) -> list[BaseIdentifiedObject]:
        """The addresses the name resolves to, and the autonomous system of each.

        They carry no marking: other sources share their IDs, and a marking
        would hide them from users without it.
        """
        objects: list[BaseIdentifiedObject] = []
        systems: dict[int, AutonomousSystem] = {}
        for value in dict.fromkeys(data.dns.a + data.dns.aaaa):
            try:
                version = ipaddress.ip_address(value).version
            except ValueError:
                continue
            address_class = IPV6Address if version == 6 else IPV4Address
            address = address_class(value=value, author=self.author)
            objects += [
                address,
                self._relationship(RelationshipType.RESOLVES_TO, entity, address),
            ]
            network = data.dns.networks.get(value)
            if network is None or network.asn is None:
                continue
            if network.asn not in systems:
                systems[network.asn] = AutonomousSystem(
                    number=network.asn,
                    name=network.as_name or network.network or None,
                    author=self.author,
                )
                objects.append(systems[network.asn])
            objects.append(
                self._relationship(
                    RelationshipType.BELONGS_TO, address, systems[network.asn]
                )
            )
        return objects

    def _build_note(self, data: DomainAnswer, entity: DomainName | Hostname) -> Note:
        """A note with the registration, DNS, certificate and email facts.

        It holds dates, never "days left" or "days old": the note's ID comes from
        its content, so a number that changes every day would add a note a day.
        """
        lines = [
            f"- **{title}**: {value}"
            for title, value in self._facts(data)
            if value not in (None, "")
        ]
        failed = [
            title
            for title, section in (
                ("DNS", data.dns),
                ("registration", data.whois),
                ("certificate", data.ssl),
                ("subdomains", data.subdomains),
                ("email authentication", data.email_security),
            )
            if section.error
        ]
        # Nothing but the registry's "no" is expected for an unregistered domain.
        if failed and data.registered is not False:
            lines += ["", f"No data for: {', '.join(failed)}."]
        return Note(
            abstract=f"OTI Labs lookup of {data.domain}",
            content="\n".join(lines),
            objects=[entity],
            author=self.author,
            markings=[self.tlp_marking],
        )

    @staticmethod
    def _facts(data: DomainAnswer) -> list[tuple[str, str | int | None]]:
        if data.registered is False:
            return [("Registered", "No")]
        whois, ssl, email = data.whois, data.ssl, data.email_security
        facts: list[tuple[str, str | int | None]] = [
            ("Registered domain", whois.registered_domain),
            ("Registrar", whois.registrar),
            ("Created", whois.created),
            ("Updated", whois.updated),
            ("Expires", whois.expires),
            ("Status", ", ".join(sorted(whois.status))),
            ("Nameservers", ", ".join(sorted(n.lower() for n in whois.nameservers))),
            ("MX", ", ".join(sorted(data.dns.mx))),
            ("Certificate issuer", ssl.issuer),
            ("Certificate subject", ssl.subject),
            ("Certificate valid from", ssl.valid_from),
            ("Certificate valid to", ssl.valid_to),
            ("Subdomains found", data.subdomains.count),
        ]
        if email.spf is not None and email.spf.present is not None:
            facts.append(("SPF record", "Yes" if email.spf.present else "No"))
        if email.dmarc is not None:
            policy = email.dmarc.policy or "None"
            if email.dmarc.inherited_from:
                policy += f" (from {email.dmarc.inherited_from})"
            facts.append(("DMARC policy", policy))
        return facts
