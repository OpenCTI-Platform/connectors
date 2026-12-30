"""Enrich IPv4 and IPv6 addresses with the IPWho.org API.

One processor handles both types: the API takes IPv4 and IPv6 addresses the
same way (`GET https://api.ipwho.org/ip/<address>`).

The connector adds location and network data only: country, city, autonomous
system and organization, plus a note with the region, postal code, the estimated
coordinates of the IP address and their accuracy radius. The coordinates stay in
the note: a city is a shared entity, and the estimate for one IP address must not
move it. The connector never reads the `security` object or `connection_type` of
the response, and it creates no label.
"""

import ipaddress
import re
from typing import Any

import pycountry
from connector.settings import ConnectorSettings
from connectors_sdk import (
    ApiClientError,
    ApiNotFoundError,
    BaseEnrichmentProcessor,
    EnrichmentMessage,
)
from connectors_sdk.exceptions.error import DataRetrievalError
from connectors_sdk.models import (
    AutonomousSystem,
    BaseIdentifiedEntity,
    City,
    Country,
    Note,
    Organization,
    OrganizationAuthor,
    Reference,
    Relationship,
    TLPMarking,
)
from connectors_sdk.models.enums import RelationshipType, TLPLevel
from ipwho_client import IPWhoClient, IPWhoData, IPWhoTransportError

GLOBAL_UNICAST_IPV6 = ipaddress.IPv6Network("2000::/3")

# Rank of the TLP levels (`TLPLevel` values), the least restrictive first.
TLP_RANK = {"clear": 0, "white": 0, "green": 1, "amber": 2, "amber+strict": 3, "red": 4}


def strictest_tlp(configured: str, source_levels: list[str]) -> str:
    """The most restrictive of the configured TLP and the TLP of the source entity.

    The note repeats the address and the relationships describe it, so they must
    not be readable by more people than the address itself. A level is read the
    way the SDK reads it for its max TLP check (`TLPLevel`): in any case, with
    or without the `TLP:` prefix, surrounding white space ignored (`TLP:GREEN`,
    `tlp:green`, ` TLP:Green `). A level that is not a known TLP is ignored.
    """
    strictest = configured
    for level in source_levels:
        try:
            name = TLPLevel(level).value
        except ValueError:
            continue
        if TLP_RANK[name] > TLP_RANK[strictest]:
            strictest = name
    return strictest


def build_author() -> OrganizationAuthor:
    """The IPWho.org author of the objects the connector creates."""
    return OrganizationAuthor(
        name="IPWho.org",
        description=(
            "IPWho.org is an IP geolocation API that returns the location and "
            "network data of IPv4 and IPv6 addresses."
        ),
    )


def public_ip(value: str) -> str | None:
    """Return the address to look up, `None` when the value must not be sent to the API.

    OpenCTI accepts a CIDR as IP value: a `/32` (or `/128`) is a single IP, a
    wider network is refused. Private, reserved, loopback, link-local,
    site-local and multicast addresses and scoped addresses (`fe80::1%eth0`)
    are refused too. An IPv4-mapped IPv6 address (`::ffff:8.8.8.8`) is looked up
    as the IPv4 address it wraps. An IPv6 address is only sent when it is in
    `2000::/3` (global unicast): the other ranges are reserved, or embed an IPv4
    address that could be private (`::10.0.0.1`, `64:ff9b::10.0.0.1`).
    """
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None
    if network.num_addresses != 1:
        return None
    address = network.network_address
    if isinstance(address, ipaddress.IPv6Address):
        if address.scope_id is not None:
            return None
        address = address.ipv4_mapped or address
        if address.version == 6 and address not in GLOBAL_UNICAST_IPV6:
            return None
    if not address.is_global or address.is_multicast:
        return None
    return str(address)


def table_cell(value: Any) -> str:
    """A value of the API as a Markdown table cell, as plain text.

    Control characters are dropped, white space (line breaks included) becomes a
    single space, a pipe becomes `/` and the characters Markdown or HTML would
    interpret are escaped.
    """
    text = "".join(c if c.isprintable() or c.isspace() else " " for c in str(value))
    text = " ".join(text.replace("|", "/").split())
    return re.sub(r"([\\`\[\]<>])", r"\\\1", text)


def number_text(value: float) -> str:
    """A number without trailing zeros, up to 6 decimals (`37.751`, `1000`)."""
    text = f"{value:.6f}".rstrip("0").rstrip(".")
    return "0" if text == "-0" else text


def same_ip(returned: str, requested: str) -> bool:
    """Whether the API answered for the address that was requested.

    The textual form does not matter (`2001:db8::1` and its expanded form are
    the same address, and so are `::ffff:8.8.8.8` and `8.8.8.8`).
    """
    try:
        answer = ipaddress.ip_address(returned)
        asked = ipaddress.ip_address(requested)
    except ValueError:
        return False
    answer = getattr(answer, "ipv4_mapped", None) or answer
    return answer == asked


class IPProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich an IPv4 or IPv6 address with one IPWho.org lookup."""

    handled_entity_types = frozenset({"IPv4-Addr", "IPv6-Addr"})

    def post_init(self) -> None:
        """Build the API client, the author and the marking once."""
        config = self.settings.ipwho
        self.client = IPWhoClient(
            base_url=str(config.api_base_url),
            api_key=config.api_key.get_secret_value(),
        )
        self.author = build_author()
        # Applied to the relationships and the note, never to shared entities. The
        # marking of an enrichment is the stricter of this level and the TLP of
        # the enriched IP address.
        self.tlp_level = config.tlp_level
        self.create_note = config.create_note

    def collect(self, message: EnrichmentMessage) -> IPWhoData | None:
        """Look up the IP address, `None` when it cannot or should not be looked up.

        Networks, invalid values and non public addresses are skipped without
        calling the API. An address the API does not know (HTTP 404) is not an
        error.

        Raises:
            DataRetrievalError: If the request fails, or the API answers with
                an error, or with data for another address. The message holds
                the HTTP status at most, never the body of the response.
        """
        value = message.stix_entity.value
        ip = public_ip(value)
        if ip is None:
            self.logger.info(
                "Skipping a value that is not a single public IP address, "
                "the API is not called",
                meta=message.to_log_metadata(),
            )
            return None
        try:
            response = self.client.get_ip(ip)
        except ApiNotFoundError:
            self.logger.warning(
                "IP address not found in IPWho.org", meta=message.to_log_metadata()
            )
            return None
        except IPWhoTransportError as err:
            raise DataRetrievalError(
                f"IPWho.org request failed ({err.failure_type})"
            ) from err
        except ApiClientError as err:
            status = err.status_code
            raise DataRetrievalError(
                f"IPWho.org lookup failed (HTTP status: {status})"
                if status is None or not 200 <= status < 300
                else "IPWho.org returned an unreadable response"
            ) from err
        if not response.success or response.data is None:
            raise DataRetrievalError("IPWho.org reported a failed lookup")
        if not same_ip(response.data.ip, ip):
            raise DataRetrievalError(
                "IPWho.org did not return the requested IP address"
            )
        return response.data

    def transform(
        self, data: IPWhoData | None, message: EnrichmentMessage
    ) -> list[Any]:
        """Convert the lookup to STIX objects.

        The IP address itself is not rebuilt: the API gives nothing to add to
        it, so the relationships and the note point to it with a `Reference`.

        Returns:
            The author, the marking and the new objects, or `[]` when there is
            nothing to add.
        """
        if data is None:
            return []
        ip = Reference(id=message.stix_entity.id)
        marking = TLPMarking(
            level=strictest_tlp(self.tlp_level, message.enrichment_entity.tlp_levels)
        )
        objects: list[Any] = []
        objects.extend(self._build_locations(data, ip, marking))
        objects.extend(self._build_autonomous_system(data, ip, marking))
        objects.extend(self._build_organization(data, ip, marking))
        if self.create_note:
            objects.extend(
                self._build_note(data, ip, message.stix_entity.value, marking)
            )
        if not objects:
            self.logger.info(
                "IPWho.org returned no usable location or network data",
                meta=message.to_log_metadata(),
            )
            return []
        return [self.author, marking, *objects]

    def _relationship(
        self,
        relationship_type: RelationshipType,
        source: BaseIdentifiedEntity | Reference,
        target: BaseIdentifiedEntity,
        marking: TLPMarking,
    ) -> Relationship:
        """Build a relationship, with the author and the marking."""
        return Relationship(
            type=relationship_type,
            source=source,
            target=target,
            author=self.author,
            markings=[marking],
        )

    def _build_locations(
        self, data: IPWhoData, ip: Reference, marking: TLPMarking
    ) -> list[Any]:
        """Build the country and the city, each one linked to the IP by `located-at`.

        The country is named after its ISO 3166 name (as the other OpenCTI
        connectors do), with its alpha-2 code as alias. A code that is not ISO
        3166 falls back to the country name of the API. The city is identified by
        its name only and is linked to its country. It carries no coordinates:
        they are an estimate for this IP address, not a property of the city, and
        they could overwrite better ones. They are in the note. Countries and
        cities are shared entities: no marking is set.
        """
        location = data.geo_location
        if location is None:
            return []
        objects: list[Any] = []
        country = None
        iso_country = (
            pycountry.countries.get(alpha_2=location.country_code)
            if location.country_code
            else None
        )
        if iso_country is not None:
            country = Country(
                name=iso_country.name,
                aliases=[iso_country.alpha_2],
                author=self.author,
            )
        elif location.country:
            country = Country(name=location.country, author=self.author)
        if country is not None:
            objects.append(country)
            objects.append(
                self._relationship(RelationshipType.LOCATED_AT, ip, country, marking)
            )

        if location.city:
            city = City(name=location.city, author=self.author)
            objects.append(city)
            objects.append(
                self._relationship(RelationshipType.LOCATED_AT, ip, city, marking)
            )
            if country is not None:
                objects.append(
                    self._relationship(
                        RelationshipType.LOCATED_AT, city, country, marking
                    )
                )
        return objects

    def _build_autonomous_system(
        self, data: IPWhoData, ip: Reference, marking: TLPMarking
    ) -> list[Any]:
        """Build the autonomous system (shared, no marking) and its `belongs-to` relationship."""
        connection = data.connection
        if connection is None or connection.asn_number is None:
            return []
        autonomous_system = AutonomousSystem(
            number=connection.asn_number,
            name=connection.asn_org,
            author=self.author,
        )
        return [
            autonomous_system,
            self._relationship(
                RelationshipType.BELONGS_TO, ip, autonomous_system, marking
            ),
        ]

    def _build_organization(
        self, data: IPWhoData, ip: Reference, marking: TLPMarking
    ) -> list[Any]:
        """Build the organization of the IP (shared, no marking).

        The API returns an organization (`org`) and an ISP (`isp`). The
        organization is used, and the ISP when there is none. Both are listed in
        the note.
        """
        connection = data.connection
        if connection is None:
            return []
        name = connection.org or connection.isp
        if not name:
            return []
        organization = Organization(name=name, author=self.author)
        if organization.id == self.author.id:
            # The API names the organization "IPWho.org": same STIX id as the
            # author. A second identity with this id would replace the author in
            # the bundle, so the author is the target and nothing is added.
            return [
                self._relationship(
                    RelationshipType.RELATED_TO, ip, self.author, marking
                )
            ]
        return [
            organization,
            self._relationship(RelationshipType.RELATED_TO, ip, organization, marking),
        ]

    def _build_note(
        self, data: IPWhoData, ip: Reference, address: str, marking: TLPMarking
    ) -> list[Any]:
        """Build a note with the details that have no STIX object of their own.

        The note has no date, so the same details give the same note id.
        """
        location, connection = data.geo_location, data.connection
        rows: list[tuple[str, Any]] = []
        if location is not None:
            rows += [
                ("Region", location.region),
                ("Postal code", location.postal_code),
                (
                    "Coordinates",
                    (
                        f"{number_text(location.coordinates[0])}, "
                        f"{number_text(location.coordinates[1])}"
                        if location.coordinates
                        else None
                    ),
                ),
                (
                    "Accuracy radius (km)",
                    (
                        number_text(location.accuracy_radius)
                        if location.accuracy_radius is not None
                        else None
                    ),
                ),
            ]
        if connection is not None:
            rows += [
                ("ISP", connection.isp),
                ("Organization", connection.org),
            ]
        lines = [
            f"| {name} | {table_cell(value)} |"
            for name, value in rows
            if value is not None
        ]
        if not lines:
            return []
        title = f"IPWho.org details of {address}"
        content = "\n".join(
            [
                title,
                "",
                "| Field | Value |",
                "|---|---|",
                *lines,
                "",
                "An IP location is an estimate.",
            ]
        )
        return [
            Note(
                abstract=title,
                content=content,
                objects=[ip],
                author=self.author,
                markings=[marking],
            )
        ]
