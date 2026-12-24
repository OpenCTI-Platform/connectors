"""Enrich IPv4 and IPv6 addresses with InternetData."""

import ipaddress

import requests
from connector.settings import ConnectorSettings
from connectors_sdk import ApiClientError, BaseEnrichmentProcessor, EnrichmentMessage
from connectors_sdk.exceptions.error import DataRetrievalError
from connectors_sdk.models import (
    AutonomousSystem,
    BaseIdentifiedEntity,
    BaseIdentifiedObject,
    Country,
    ExternalReference,
    Infrastructure,
    IPV4Address,
    IPV6Address,
    Note,
    OrganizationAuthor,
    Relationship,
    TLPMarking,
)
from connectors_sdk.models.enums import InfrastructureType, RelationshipType
from internetdata_client import Detection, InternetDataClient, IPAnswer
from pydantic import ValidationError

INTERNETDATA_IP_URL = "https://internetdata.io/{ip}"

# (field, label, title, anonymization): in the order the note lists them. An
# anonymization service's provider becomes an Infrastructure.
DETECTIONS = (
    ("vpn", "vpn", "VPN", True),
    ("relay", "privacy-relay", "Privacy relay", True),
    ("tor", "tor", "Tor", True),
    ("resproxy", "residential-proxy", "Residential proxy", True),
    ("dcproxy", "datacenter-proxy", "Datacenter proxy", True),
    ("mobproxy", "mobile-proxy", "Mobile proxy", True),
    ("ispproxy", "isp-proxy", "ISP proxy", True),
    ("pubproxy", "public-proxy", "Public proxy", True),
    ("hosting", "hosting", "Hosting", False),
    ("cdn", "cdn", "CDN", False),
    ("bot", "bot", "Bot", False),
)


def build_author() -> OrganizationAuthor:
    """The InternetData author of the objects the connector creates."""
    return OrganizationAuthor(
        name="InternetData",
        description=(
            "InternetData tells where an IP address is, which network and company "
            "hold it and who to reach about abuse, and whether it is a VPN, a privacy "
            "relay, a Tor node, a proxy, a hosting or CDN address or a bot."
        ),
        contact_information="https://internetdata.io",
    )


class IPProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich an IPv4 or IPv6 address with its InternetData answer."""

    handled_entity_types = frozenset({"IPv4-Addr", "IPv6-Addr"})

    def post_init(self) -> None:
        """Create the API client, the author and the marking, once."""
        config = self.settings.internetdata
        self.client = InternetDataClient(
            base_url=str(config.api_base_url),
            api_key=config.api_key.get_secret_value() if config.api_key else None,
        )
        self.author = build_author()
        self.tlp_marking = TLPMarking(level=config.tlp_level)

    def collect(self, message: EnrichmentMessage) -> IPAnswer | None:
        """Look the address up, `None` when it cannot be looked up.

        Raises:
            DataRetrievalError: When the lookup fails, or when the answer holds
                only the basics because the quota is used: a missing flag would
                then read as a clean address.
        """
        value = message.stix_entity.value
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            self.logger.warning(
                "Skipping a value that is not a single IP address",
                meta={**message.to_log_metadata(), "value": value},
            )
            return None
        if not ip.is_global:
            self.logger.warning(
                "Skipping a private or reserved IP address",
                meta={**message.to_log_metadata(), "value": value},
            )
            return None
        try:
            answer = self.client.lookup(str(ip))
        except (ApiClientError, requests.RequestException) as err:
            raise DataRetrievalError(
                f"Failed to look up {ip} with InternetData: {err}"
            ) from err
        except ValidationError as err:
            raise DataRetrievalError(
                f"InternetData returned an invalid answer for {ip}: {err}"
            ) from err
        if answer is None or answer.is_bogon:
            self.logger.warning(
                "InternetData refused the IP address as a bogon",
                meta={**message.to_log_metadata(), "value": value},
            )
            return None
        if answer.cap_reached:
            raise DataRetrievalError(
                f"InternetData answered {ip} with the basics only: the quota is used"
            )
        return answer

    def transform(
        self, data: IPAnswer | None, message: EnrichmentMessage
    ) -> list[BaseIdentifiedObject]:
        """Convert the answer to STIX: labels on the address, its providers, AS and country, and a note."""
        if data is None:
            return []
        ip = self._build_ip(data, message)
        objects: list[BaseIdentifiedObject] = [self.author, self.tlp_marking, ip]
        objects += self._build_infrastructures(data, ip)
        objects += self._build_autonomous_system(data, ip)
        objects += self._build_country(data, ip)
        objects.append(self._build_note(data, ip))
        return objects

    @staticmethod
    def _detail(data: IPAnswer, field: str) -> Detection:
        detail = getattr(data, field)
        return detail if detail is not None else Detection()

    def _build_ip(
        self, data: IPAnswer, message: EnrichmentMessage
    ) -> IPV4Address | IPV6Address:
        """Rebuild the address with the same value (same id), adding the labels and the link."""
        ip_class = (
            IPV6Address
            if message.enrichment_entity.entity_type.lower() == "ipv6-addr"
            else IPV4Address
        )
        labels = [
            label
            for field, label, _, _ in DETECTIONS
            if getattr(data, f"is_{field}") is True
        ]
        return ip_class(
            value=message.stix_entity.value,
            labels=labels or None,
            external_references=[
                ExternalReference(
                    source_name="InternetData",
                    description="InternetData IP address lookup",
                    url=INTERNETDATA_IP_URL.format(ip=data.ip),
                )
            ],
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

    def _build_infrastructures(
        self, data: IPAnswer, ip: IPV4Address | IPV6Address
    ) -> list[BaseIdentifiedObject]:
        """One anonymization Infrastructure per named provider, which `consists-of` the address.

        Like the autonomous system and the country, it carries no marking: other
        sources share its ID, and a marking would hide it from users without it.
        """
        objects: list[BaseIdentifiedObject] = []
        names: set[str] = set()
        for field, _, title, anonymization in DETECTIONS:
            if not anonymization or getattr(data, f"is_{field}") is not True:
                continue
            name = self._detail(data, field).provider_name
            if not name or name in names:
                continue
            names.add(name)
            infrastructure = Infrastructure(
                name=name,
                description=f"{title} provider, as named by InternetData.",
                infrastructure_types=[InfrastructureType.ANONYMIZATION],
                author=self.author,
            )
            objects += [
                infrastructure,
                self._relationship(RelationshipType.CONSISTS_OF, infrastructure, ip),
            ]
        return objects

    def _build_autonomous_system(
        self, data: IPAnswer, ip: IPV4Address | IPV6Address
    ) -> list[BaseIdentifiedObject]:
        if data.asn is None or data.asn.asn is None:
            return []
        autonomous_system = AutonomousSystem(
            number=data.asn.asn,
            name=data.asn.name or None,
            author=self.author,
        )
        return [
            autonomous_system,
            self._relationship(RelationshipType.BELONGS_TO, ip, autonomous_system),
        ]

    def _build_country(
        self, data: IPAnswer, ip: IPV4Address | IPV6Address
    ) -> list[BaseIdentifiedObject]:
        if data.location is None or not data.location.country_name:
            return []
        country = Country(
            name=data.location.country_name,
            aliases=[data.location.country] if data.location.country else None,
            author=self.author,
        )
        return [country, self._relationship(RelationshipType.LOCATED_AT, ip, country)]

    def _build_note(self, data: IPAnswer, ip: IPV4Address | IPV6Address) -> Note:
        """A note with every detection: yes, no, or not checked when the answer left it out."""
        rows = [
            "| Detection | Answer | Provider | Confidence | Last seen |",
            "|---|---|---|---|---|",
        ]
        unchecked = False
        for field, _, title, _ in DETECTIONS:
            flag = getattr(data, f"is_{field}")
            detail = self._detail(data, field)
            if flag is None:
                unchecked = True
                answer = "Not checked"
            else:
                answer = "Yes" if flag else "No"
            provider = (detail.provider_name or "") if flag else ""
            confidence = (detail.confidence or "") if flag else ""
            last_seen = (detail.last_seen or "") if flag else ""
            rows.append(
                f"| {title} | {answer} | {provider} | {confidence} | {last_seen} |"
            )
        lines = rows
        if unchecked:
            lines += [
                "",
                "Not checked: the answer left these detections out, which does not "
                "mean the address is clean. A paid InternetData API key adds them.",
            ]
        facts = []
        if data.asn is not None and data.asn.asn is not None:
            asn = f"AS{data.asn.asn}" + (f" {data.asn.name}" if data.asn.name else "")
            facts.append(("ASN", asn))
            facts.append(("Prefix", data.asn.prefix))
        if data.company is not None:
            facts.append(("Organization", data.company.name))
        if data.abuse is not None and data.abuse.email:
            contact = data.abuse.email + (
                f" ({data.abuse.name})" if data.abuse.name else ""
            )
            facts.append(("Abuse contact", contact))
        if data.location is not None:
            location = ", ".join(
                part
                for part in (
                    data.location.city,
                    data.location.region,
                    data.location.country_name,
                )
                if part
            )
            facts.append(("Location", location))
        if data.place is not None and data.place.name:
            kind = (data.place.category or "").replace("_", " ")
            facts.append(
                ("Place", f"{data.place.name} ({kind})" if kind else data.place.name)
            )
        facts.append(("Hostname", data.hostname))
        facts_lines = [f"- **{title}**: {value}" for title, value in facts if value]
        if facts_lines:
            lines += [""] + facts_lines
        return Note(
            abstract=f"InternetData lookup of {data.ip}",
            content="\n".join(lines),
            objects=[ip],
            author=self.author,
            markings=[self.tlp_marking],
        )
