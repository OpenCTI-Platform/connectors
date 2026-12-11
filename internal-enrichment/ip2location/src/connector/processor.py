"""Enrich IPv4 and IPv6 addresses with the IP2Location.io API.

One processor handles both types: the API takes IPv4 and IPv6 addresses the
same way (`GET https://api.ip2location.io/?ip=<address>`).

Every mapped field is optional, because the fields returned depend on the plan
of the API key. A Free plan key still gives the country, the city with its
coordinates and the autonomous system.
"""

import ipaddress
from typing import Any

import pycountry
import requests
from connector.settings import ConnectorSettings
from connectors_sdk import ApiClientError, BaseEnrichmentProcessor, EnrichmentMessage
from connectors_sdk.exceptions.error import DataRetrievalError
from connectors_sdk.models import (
    AutonomousSystem,
    BaseIdentifiedEntity,
    City,
    Country,
    ExternalReference,
    IPV4Address,
    IPV6Address,
    Note,
    Organization,
    OrganizationAuthor,
    Reference,
    Relationship,
    TLPMarking,
)
from connectors_sdk.models.enums import RelationshipType
from ip2location_client import IP2LocationClient, IPGeolocation
from pydantic import ValidationError

IP2LOCATION_IP_URL = "https://www.ip2location.io/{ip}"
# Usage type of data center, hosting and transit ranges (Starter plan and above)
DATA_CENTER_USAGE_TYPE = "DCH"
# Flags of the `proxy` object (Security plan) turned into labels, in this order
PROXY_FLAG_LABELS: tuple[tuple[str, str], ...] = (
    ("is_vpn", "vpn"),
    ("is_tor", "tor"),
    ("is_public_proxy", "proxy"),
    ("is_web_proxy", "proxy"),
    ("is_residential_proxy", "residential-proxy"),
    ("is_consumer_privacy_network", "relay"),
    ("is_data_center", "hosting"),
    ("is_spammer", "spammer"),
    ("is_scanner", "scanner"),
    ("is_botnet", "botnet"),
    ("is_bogon", "bogon"),
)


def build_author() -> OrganizationAuthor:
    """The IP2Location.io author of the objects the connector creates."""
    return OrganizationAuthor(
        name="IP2Location.io",
        description=(
            "IP2Location.io is an IP geolocation API that returns the location, "
            "network and proxy information of IPv4 and IPv6 addresses."
        ),
    )


def single_ip(value: str) -> str | None:
    """Return the IP address of an OpenCTI value, `None` for a network or an invalid value.

    OpenCTI accepts a CIDR as IP value: a `/32` (or `/128`) is a single IP.
    """
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    if network.num_addresses != 1:
        return None
    return str(network.network_address)


def is_public_ip(ip: str) -> bool:
    """Whether the address is publicly routable (not private, reserved, loopback...)."""
    address = ipaddress.ip_address(ip)
    return address.is_global and not address.is_multicast


def _unique(values: list[str]) -> list[str]:
    """Remove duplicates, keeping the order."""
    return list(dict.fromkeys(values))


class IP2LocationProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich an IPv4 or IPv6 address with one IP2Location.io lookup."""

    handled_entity_types = frozenset({"IPv4-Addr", "IPv6-Addr"})

    def post_init(self) -> None:
        """Build the API client, the author and the marking once."""
        config = self.settings.ip2location
        self.client = IP2LocationClient(
            base_url=str(config.api_base_url),
            api_key=config.api_key.get_secret_value(),
        )
        self.author = build_author()
        # Only applied to the relationships and the note, never to shared entities
        self.tlp_marking = TLPMarking(level=config.tlp_level)
        self.create_labels = config.create_labels
        self.create_note = config.create_note

    def collect(self, message: EnrichmentMessage) -> IPGeolocation | None:
        """Look up the IP address, `None` when it cannot or should not be looked up.

        Networks, invalid values and non public addresses (private, reserved,
        loopback, link-local, multicast...) are skipped without calling the API.
        """
        value = message.stix_entity.value
        ip = single_ip(value)
        if ip is None:
            self.logger.warning(
                "Skipping a value that is not a single IP address",
                meta={**message.to_log_metadata(), "value": value},
            )
            return None
        if not is_public_ip(ip):
            self.logger.info(
                "Skipping a private or reserved IP address, the API is not called",
                meta={**message.to_log_metadata(), "ip": ip},
            )
            return None
        try:
            return self.client.get_ip_geolocation(ip)
        except (ApiClientError, requests.RequestException) as err:
            raise DataRetrievalError(
                f"Failed to look up {ip} on IP2Location.io: {err}"
            ) from err
        except ValidationError as err:
            raise DataRetrievalError(
                f"IP2Location.io returned an invalid response for {ip}: {err}"
            ) from err

    def transform(
        self, data: IPGeolocation | None, message: EnrichmentMessage
    ) -> list[Any]:
        """Convert the lookup to STIX objects.

        Returns:
            The author, the marking, the enriched IP and the related objects, or
            `[]` when there is no data.
        """
        if data is None:
            return []
        # The API expands IPv6 addresses: keep the address as it was looked up
        address = single_ip(message.stix_entity.value) or data.ip
        ip = self._build_ip(data, message, address)
        objects: list[Any] = [self.author, self.tlp_marking, ip]
        objects.extend(self._build_locations(data, ip))
        objects.extend(self._build_autonomous_system(data, ip))
        objects.extend(self._build_isp(data, ip))
        if self.create_note:
            objects.extend(self._build_note(data, ip, address))
        return objects

    def _build_ip(
        self, data: IPGeolocation, message: EnrichmentMessage, address: str
    ) -> IPV4Address | IPV6Address:
        """Rebuild the enriched IP with the labels and the external reference.

        The value is kept as is, so the model has the id of the IP received.
        No author and no marking are set, to leave those of the IP untouched.
        """
        ip_class = (
            IPV6Address
            if message.enrichment_entity.entity_type.lower() == "ipv6-addr"
            else IPV4Address
        )
        labels = self._build_labels(data) if self.create_labels else []
        return ip_class(
            value=message.stix_entity.value,
            labels=labels or None,
            external_references=[
                ExternalReference(
                    source_name="IP2Location.io",
                    description="IP2Location.io IP address details",
                    url=IP2LOCATION_IP_URL.format(ip=address),
                )
            ],
        )

    @staticmethod
    def _build_labels(data: IPGeolocation) -> list[str]:
        """Build the labels of the proxy, VPN, Tor, hosting and threat flags.

        With the `proxy` object (Security plan), each flag gives its own label.
        Without it, `is_proxy` gives a `proxy` label: on the Free and Starter
        plans it covers open proxies only, on the Plus plan every proxy type.
        A data center usage type (Starter plan and above) gives `hosting`.
        """
        labels: list[str] = []
        if data.proxy is not None:
            for flag, label in PROXY_FLAG_LABELS:
                if getattr(data.proxy, flag):
                    labels.append(label)
        elif data.is_proxy:
            labels.append("proxy")
        if DATA_CENTER_USAGE_TYPE in data.usage_types:
            labels.append("hosting")
        return _unique(labels)

    def _relationship(
        self,
        relationship_type: RelationshipType,
        source: BaseIdentifiedEntity | Reference,
        target: BaseIdentifiedEntity,
    ) -> Relationship:
        """Build a relationship, with the author and the configured marking."""
        return Relationship(
            type=relationship_type,
            source=source,
            target=target,
            author=self.author,
            markings=[self.tlp_marking],
        )

    def _build_locations(
        self, data: IPGeolocation, ip: IPV4Address | IPV6Address
    ) -> list[Any]:
        """Build the country and the city, each one linked to the IP by `located-at`.

        The country is named after its ISO 3166 name (as the other OpenCTI
        connectors do), with its alpha-2 code as alias. A code that is not ISO
        3166 is skipped. The city keeps its coordinates and is linked to its
        country. Countries and cities are shared entities: no marking is set.
        """
        objects: list[Any] = []
        country = None
        iso_country = (
            pycountry.countries.get(alpha_2=data.country_code.upper())
            if data.country_code
            else None
        )
        if iso_country is not None:
            country = Country(
                name=iso_country.name,
                aliases=[iso_country.alpha_2],
                author=self.author,
            )
            objects.append(country)
            objects.append(self._relationship(RelationshipType.LOCATED_AT, ip, country))

        if data.city_name:
            has_coordinates = data.latitude is not None and data.longitude is not None
            city = City(
                name=data.city_name,
                latitude=data.latitude if has_coordinates else None,
                longitude=data.longitude if has_coordinates else None,
                author=self.author,
            )
            objects.append(city)
            objects.append(self._relationship(RelationshipType.LOCATED_AT, ip, city))
            if country is not None:
                objects.append(
                    self._relationship(RelationshipType.LOCATED_AT, city, country)
                )
        return objects

    def _build_autonomous_system(
        self, data: IPGeolocation, ip: IPV4Address | IPV6Address
    ) -> list[Any]:
        """Build the autonomous system (shared, no marking) and its `belongs-to` relationship."""
        if data.asn is None:
            return []
        autonomous_system = AutonomousSystem(
            number=data.asn,
            name=data.as_name,
            author=self.author,
        )
        return [
            autonomous_system,
            self._relationship(RelationshipType.BELONGS_TO, ip, autonomous_system),
        ]

    def _build_isp(
        self, data: IPGeolocation, ip: IPV4Address | IPV6Address
    ) -> list[Any]:
        """Build the ISP organization (Starter plan and above, shared, no marking)."""
        if not data.isp:
            return []
        organization = Organization(name=data.isp, author=self.author)
        return [
            organization,
            self._relationship(RelationshipType.RELATED_TO, ip, organization),
        ]

    def _build_note(
        self, data: IPGeolocation, ip: IPV4Address | IPV6Address, address: str
    ) -> list[Any]:
        """Build a note with the details that have no STIX object of their own.

        The note has no date, so the same details give the same note id.
        """
        rows: list[tuple[str, Any]] = [
            ("Region", data.region_name),
            ("ZIP code", data.zip_code),
            ("Time zone (UTC offset)", data.time_zone),
            ("Domain", data.domain),
            ("Usage type", data.usage_type),
            ("Proxy (is_proxy)", data.is_proxy),
        ]
        if data.proxy is not None:
            rows += [
                ("Proxy type", data.proxy.proxy_type),
                ("Proxy provider", data.proxy.provider),
                ("Threat", data.proxy.threat),
                # Flags without a label, only shown when set
                (
                    "Enterprise private network",
                    data.proxy.is_enterprise_private_network or None,
                ),
                ("Web crawler", data.proxy.is_web_crawler or None),
            ]
        rows.append(("Fraud score (0-99)", data.fraud_score))
        lines = [
            f"| {name} | {str(value).lower() if isinstance(value, bool) else value} |"
            for name, value in rows
            if value is not None
        ]
        if not lines:
            return []
        title = f"IP2Location.io details of {address}"
        content = "\n".join([title, "", "| Field | Value |", "|---|---|"] + lines)
        return [
            Note(
                abstract=title,
                content=content,
                objects=[ip],
                author=self.author,
                markings=[self.tlp_marking],
            )
        ]
