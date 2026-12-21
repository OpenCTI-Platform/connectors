"""Enrichment processors: what Rogue22 knows about an IP address.

`IPv4Processor` and `IPv6Processor` share `_IPMixin`. For an address that
Rogue22 has seen attacking SSH, `transform()` returns:

    - the address itself, with Rogue22's confidence as its score and the
      `ssh-bruteforce` label (same id, so OpenCTI merges it);
    - an `Indicator` (STIX pattern) based on the address;
    - a `Sighting` of that indicator by Rogue22 (count, first and last seen);
    - the autonomous system, the country and the MITRE ATT&CK technique T1110
      (Brute Force), each linked by a relationship;
    - a `Note` with the evidence.

Everything the connector creates is marked TLP:AMBER+STRICT, the marking
Rogue22 puts on its data. The processors never check the scope or the TLP and
never send a bundle: `InternalEnrichmentConnector` does.
"""

from datetime import date, datetime, timedelta, timezone

from connector.settings import ConnectorSettings
from connectors_sdk import ApiNotFoundError, BaseEnrichmentProcessor, EnrichmentMessage
from connectors_sdk.models import (
    AttackPattern,
    AutonomousSystem,
    BaseIdentifiedObject,
    Country,
    ExternalReference,
    Indicator,
    IPV4Address,
    IPV6Address,
    Note,
    OrganizationAuthor,
    Reference,
    Relationship,
    Sighting,
    TLPMarking,
)
from connectors_sdk.models.enums import TLPLevel
from rogue22_client import IPProfile, Rogue22Client

LABEL = "ssh-bruteforce"


def _parse_time(value: str | None) -> datetime | None:
    """Parse a date (`2026-12-13`) or a timestamp (`2026-12-17T10:42:47Z`) as UTC."""
    if not value:
        return None
    try:
        if len(value) == 10:
            parsed = datetime.combine(date.fromisoformat(value), datetime.min.time())
        else:
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


class _IPMixin:
    """Shared behaviour of the IPv4 and IPv6 processors.

    A mixin, not a processor: `BaseEnrichmentProcessor` refuses a subclass that
    does not declare `handled_entity_types`, so only the two concrete classes
    below derive from it.
    """

    settings: ConnectorSettings

    observable_class: type[IPV4Address] | type[IPV6Address]
    stix_type: str  # `ipv4-addr` or `ipv6-addr`, as used in a STIX pattern
    main_observable_type: str  # OpenCTI name of the observable, e.g. `IPv4-Addr`

    def post_init(self) -> None:
        """Create the API client, the author and the marking once."""
        self.client = Rogue22Client(
            base_url=str(self.settings.rogue22.api_base_url),
            api_key=self.settings.rogue22.api_key.get_secret_value(),
        )
        self.author = OrganizationAuthor(
            name="Rogue22",
            description="Rogue22 publishes live lists of addresses attacking SSH, "
            "built from its own sensors and servers.",
        )
        # Rogue22 data is for the customer's own organisation: TLP:AMBER+STRICT.
        # Applied to the objects the connector creates, never to the entity.
        self.tlp_marking = TLPMarking(level=TLPLevel.AMBER_STRICT)

    def collect(self, message: EnrichmentMessage) -> IPProfile | None:
        """Fetch the profile of the address from Rogue22.

        Returns:
            The profile, or `None` when Rogue22 has not seen the address.
        """
        try:
            profile = self.client.get_ip_profile(message.stix_entity.value)
        except ApiNotFoundError:
            self.logger.warning(
                "Address not seen by Rogue22", meta=message.to_log_metadata()
            )
            return None
        if not profile.threat:
            self.logger.info(
                "Address not seen attacking SSH by Rogue22",
                meta=message.to_log_metadata(),
            )
            return None
        return profile

    def transform(
        self, data: IPProfile | None, message: EnrichmentMessage
    ) -> list[BaseIdentifiedObject]:
        """Convert the profile to STIX objects linked to the address."""
        if data is None:
            return []

        cfg = self.settings.rogue22
        ip = message.stix_entity.value
        entity = Reference(id=message.stix_entity.id)
        markings = [self.tlp_marking]
        first_seen = _parse_time(data.first_seen)
        last_seen = _parse_time(data.last_seen)
        valid_until = datetime.now(timezone.utc) + timedelta(
            hours=cfg.indicator_ttl_hours
        )

        # The address itself: same value, so same id. No author or marking, so
        # the entity keeps its own.
        enriched = self.observable_class(
            value=ip,
            score=data.confidence,
            labels=[LABEL],
            external_references=[
                ExternalReference(
                    source_name="Rogue22",
                    description="Rogue22: live SSH attacker intelligence",
                    url="https://rogue22.com",
                )
            ],
        )
        window = f"last {data.window_days} days" if data.window_days else "recent"
        indicator = Indicator(
            name=f"SSH attacker {ip}",
            description=(
                f"Seen attacking SSH: {data.attempts} login attempts on "
                f"{data.sensors} Rogue22 sensor(s) ({window})."
            ),
            pattern=f"[{self.stix_type}:value = '{ip}']",
            pattern_type="stix",
            main_observable_type=self.main_observable_type,
            indicator_types=["malicious-activity"],
            valid_from=first_seen,
            valid_until=valid_until,
            score=data.confidence,
            labels=[LABEL],
            author=self.author,
            markings=markings,
        )
        objects: list[BaseIdentifiedObject] = [
            self.author,
            self.tlp_marking,
            enriched,
            indicator,
            Relationship(
                type="based-on",
                source=indicator,
                target=entity,
                author=self.author,
                markings=markings,
            ),
            Sighting(
                sighting_of=indicator,
                where_sighted=[self.author],
                first_seen=first_seen,
                last_seen=last_seen or first_seen,
                count=max(data.attempts, 1),
                author=self.author,
                markings=markings,
            ),
        ]

        info = data.network_info
        if cfg.create_autonomous_system and info.asn is not None:
            autonomous_system = AutonomousSystem(
                number=info.asn, name=info.org, author=self.author, markings=markings
            )
            objects += [
                autonomous_system,
                Relationship(
                    type="belongs-to",
                    source=entity,
                    target=autonomous_system,
                    author=self.author,
                    markings=markings,
                ),
            ]
        if cfg.create_country and (info.country_name or info.country):
            country = Country(name=info.country_name or str(info.country))
            objects += [
                country,
                Relationship(
                    type="located-at",
                    source=entity,
                    target=country,
                    author=self.author,
                    markings=markings,
                ),
            ]
        if cfg.create_attack_pattern:
            # No author or marking on the MITRE technique: other sources own it.
            brute_force = AttackPattern(name="Brute Force", mitre_id="T1110")
            objects += [
                brute_force,
                Relationship(
                    type="indicates",
                    source=indicator,
                    target=brute_force,
                    description="Repeated SSH password guessing.",
                    author=self.author,
                    markings=markings,
                ),
            ]
        if cfg.create_note:
            objects.append(
                Note(
                    abstract="Rogue22 SSH attacker profile",
                    content=self._note_content(ip, data),
                    objects=[entity, indicator],
                    author=self.author,
                    markings=markings,
                )
            )
        return objects

    @staticmethod
    def _note_content(ip: str, data: IPProfile) -> str:
        """The evidence, in plain text. Attacker-supplied fields are never included."""
        lines = [
            f"Rogue22 confidence {data.confidence}/100 for SSH brute-force from {ip}.",
            f"{data.attempts} attempt(s)"
            + (
                f" ({data.weighted_attempts:g} after discounting known users)"
                if data.weighted_attempts is not None
                else ""
            )
            + f" on {data.sensors} independent sensor(s).",
            f"First seen {data.first_seen or 'n/a'}, last seen {data.last_seen or 'n/a'}, "
            f"active on {data.days_active if data.days_active is not None else 'n/a'} day(s).",
            (
                "Also listed on: " + ", ".join(data.external.lists) + "."
                if data.external.lists
                else "Not listed on the public lists Rogue22 tracks."
            ),
        ]
        if data.seen_from:
            lines.append(
                "Seen from: "
                + ", ".join(f"{r.region} ({r.attempts})" for r in data.seen_from)
                + "."
            )
        info = data.network_info
        if info.asn is not None:
            lines.append(
                f"Network: AS{info.asn} {info.org or ''}, "
                f"{info.country_name or info.country or ''}. "
                "IP geolocation by DB-IP.com (CC BY 4.0)."
            )
        return "\n".join(lines)


class IPv4Processor(_IPMixin, BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich IPv4 addresses."""

    handled_entity_types = frozenset({"IPv4-Addr"})
    observable_class = IPV4Address
    stix_type = "ipv4-addr"
    main_observable_type = "IPv4-Addr"


class IPv6Processor(_IPMixin, BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich IPv6 addresses."""

    handled_entity_types = frozenset({"IPv6-Addr"})
    observable_class = IPV6Address
    stix_type = "ipv6-addr"
    main_observable_type = "IPv6-Addr"
