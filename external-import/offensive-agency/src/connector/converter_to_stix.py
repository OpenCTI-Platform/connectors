"""Conversion of offensive.agency records into OpenCTI objects (no network call)."""

import ipaddress
import warnings
from datetime import date, datetime, time, timedelta, timezone
from typing import Literal

import pycountry
from connectors_sdk.exceptions.error import UseCaseError
from connectors_sdk.models import (
    AutonomousSystem,
    BaseIdentifiedObject,
    Country,
    DomainName,
    ExternalReference,
    Indicator,
    IPV4Address,
    IPV6Address,
    OrganizationAuthor,
    Relationship,
    TLPMarking,
    Tool,
)
from offensive_agency_client.models import Agent, Domain, Host, HostAgent, Level

SOURCE_URL = "https://www.offensive.agency"
ONYPHE_URL = "https://www.onyphe.io"
TOOL_TYPE = "ai-offensive-tool"
SCORES: dict[str, int] = {"confirmed": 100, "probable": 50}
LEVEL_RANKS: dict[str, int] = {"probable": 1, "confirmed": 2}
DISCLAIMER = (
    "An exposed instance says nothing about who runs it or why: "
    "researchers, students, penetration testers and attackers all appear in this data."
)


def build_author() -> OrganizationAuthor:
    """Build the author of every object: the offensive.agency organization."""
    return OrganizationAuthor(
        name="offensive.agency",
        description="Tracker of the consoles of offensive AI agents exposed on the "
        "Internet. Data by ONYPHE, published by offensive.agency.",
        external_references=[
            ExternalReference(source_name="offensive.agency", url=SOURCE_URL),
            ExternalReference(source_name="ONYPHE", url=ONYPHE_URL),
        ],
    )


def build_marking() -> TLPMarking:
    """Build the marking of every object: the data is public."""
    return TLPMarking(level="clear")


class ConverterToStix:
    """Convert hosts and domain names into OpenCTI objects.

    Every converted record returns its own objects plus the tools it references,
    so that a bundle is self-contained.
    """

    def __init__(
        self,
        author: OrganizationAuthor,
        marking: TLPMarking,
        agents: list[Agent],
        min_level: Level,
        indicator_validity: timedelta,
    ) -> None:
        """Initialize the converter.

        Args:
            author: The author of every object.
            marking: The marking of every object.
            agents: The agent catalog, used to describe the tools.
            min_level: Minimum detection level to keep.
            indicator_validity: Validity of an indicator after the last observation.
        """
        self.author = author
        self.marking = marking
        self._agents = {agent.slug: agent for agent in agents}
        self._min_rank = LEVEL_RANKS[min_level]
        self._validity = indicator_validity
        self._tools: dict[str, Tool] = {}

    def convert_host(self, host: Host) -> list[BaseIdentifiedObject]:
        """Convert a host into an IP observable, its indicator and relationships.

        Args:
            host: The host. CDN fronts must be filtered out before.

        Returns:
            The objects, or an empty list when no agent reaches the minimum level.

        Raises:
            UseCaseError: If the host cannot be converted.
        """
        agents = [agent for agent in host.agents if self._keep(agent.level)]
        if not agents:
            return []
        try:
            version = ipaddress.ip_address(host.ip).version
            score = max(SCORES[agent.level] for agent in agents)
            labels = self._host_labels(host)
            description = self._host_description(host, agents)
            external_references = [
                ExternalReference(
                    source_name="offensive.agency", url=f"{SOURCE_URL}/host/{host.ip}"
                )
            ]
            autonomous_system = self._autonomous_system(host)
            observable_class = IPV4Address if version == 4 else IPV6Address
            observable = observable_class(
                value=host.ip,
                score=score,
                description=description,
                labels=labels,
                belongs_to=[autonomous_system] if autonomous_system else None,
                external_references=external_references,
                author=self.author,
                markings=[self.marking],
            )
            indicator = self._indicator(
                name=host.ip,
                pattern=f"[ipv{version}-addr:value = '{host.ip}']",
                main_observable_type="IPv4-Addr" if version == 4 else "IPv6-Addr",
                first_seen=host.first_seen,
                last_seen=host.last_seen,
                score=score,
                description=description,
                labels=labels,
                external_references=external_references,
            )
            tools = [self._tool(agent.slug, agent.name) for agent in agents]
            objects: list[BaseIdentifiedObject] = [observable, indicator, *tools]
            if autonomous_system:
                objects.append(autonomous_system)
            objects.extend(self._observable_relationships(observable, indicator, tools))
            country = self._country(host.network.country)
            if country:
                objects.append(country)
                objects.append(self._relationship("located-at", observable, country))
            return objects
        except (ValueError, TypeError) as err:
            raise UseCaseError(f"Failed to convert host {host.ip}: {err}") from err

    def convert_domain(self, domain: Domain) -> list[BaseIdentifiedObject]:
        """Convert a domain name into an observable, its indicator and relationships.

        The domain name resolves to its IPs, unless they are CDN fronts.

        Args:
            domain: The domain name.

        Returns:
            The objects, or an empty list when no agent reaches the minimum level.

        Raises:
            UseCaseError: If the domain name cannot be converted.
        """
        slugs = sorted(
            slug for slug, level in domain.agents.items() if self._keep(level)
        )
        if not slugs:
            return []
        try:
            score = max(SCORES[domain.agents[slug]] for slug in slugs)
            ips = [] if domain.behind_cdn else [self._ip(ip) for ip in domain.ips]
            tools = [self._tool(slug) for slug in slugs]
            description = "\n".join(
                [
                    "Domain name serving the console of an offensive AI agent, "
                    "seen by ONYPHE.",
                    *(
                        f"- {tool.name}: {domain.agents[slug]}"
                        for slug, tool in zip(slugs, tools)
                    ),
                    *(["Served through a CDN."] if domain.behind_cdn else []),
                    "",
                    DISCLAIMER,
                ]
            )
            observable = DomainName(
                value=domain.name,
                score=score,
                description=description,
                resolves_to=ips or None,
                author=self.author,
                markings=[self.marking],
            )
            indicator = self._indicator(
                name=domain.name,
                pattern=f"[domain-name:value = '{_escape_pattern_value(domain.name)}']",
                main_observable_type="Domain-Name",
                first_seen=domain.first_seen,
                last_seen=domain.last_seen,
                score=score,
                description=description,
            )
            return [
                observable,
                indicator,
                *ips,
                *tools,
                *self._observable_relationships(observable, indicator, tools),
            ]
        except (ValueError, TypeError) as err:
            raise UseCaseError(
                f"Failed to convert domain name {domain.name}: {err}"
            ) from err

    def _keep(self, level: str) -> bool:
        return LEVEL_RANKS.get(level, 0) >= self._min_rank

    def _tool(self, slug: str, name: str | None = None) -> Tool:
        if slug not in self._tools:
            agent = self._agents.get(slug)
            external_references = [
                ExternalReference(
                    source_name="offensive.agency", url=f"{SOURCE_URL}/agent/{slug}"
                )
            ]
            if agent and agent.repository:
                external_references.append(
                    ExternalReference(source_name="source code", url=agent.repository)
                )
            # `ai-offensive-tool` is not in the STIX tool-type vocabulary: the SDK
            # accepts it with a warning, which would be logged for every tool.
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                self._tools[slug] = Tool(
                    name=agent.name if agent else (name or slug),
                    description=agent.summary if agent else None,
                    tool_types=[TOOL_TYPE],
                    external_references=external_references,
                    author=self.author,
                    markings=[self.marking],
                )
        return self._tools[slug]

    def _indicator(
        self,
        name: str,
        pattern: str,
        main_observable_type: Literal["IPv4-Addr", "IPv6-Addr", "Domain-Name"],
        first_seen: date,
        last_seen: date,
        score: int,
        description: str,
        labels: list[str] | None = None,
        external_references: list[ExternalReference] | None = None,
    ) -> Indicator:
        return Indicator(
            name=name,
            pattern=pattern,
            pattern_type="stix",
            main_observable_type=main_observable_type,
            indicator_types=["anomalous-activity"],
            # The validity starts at the last observation: with indicator decay
            # enabled (the OpenCTI default), the platform ignores `valid_until`
            # and computes it from `valid_from` and the score, so the first
            # observation (possibly weeks ago) would create indicators that are
            # already revoked. The first observation is kept in `created`.
            valid_from=_start_of_day(last_seen),
            # Only used by OpenCTI when indicator decay is disabled.
            valid_until=_start_of_day(last_seen) + self._validity,
            created=_start_of_day(first_seen),
            score=score,
            description=description,
            labels=labels,
            external_references=external_references,
            author=self.author,
            markings=[self.marking],
        )

    def _observable_relationships(
        self,
        observable: BaseIdentifiedObject,
        indicator: Indicator,
        tools: list[Tool],
    ) -> list[Relationship]:
        relationships = [self._relationship("based-on", indicator, observable)]
        for tool in tools:
            relationships.append(self._relationship("indicates", indicator, tool))
            relationships.append(self._relationship("related-to", observable, tool))
        return relationships

    def _relationship(
        self,
        relationship_type: str,
        source: BaseIdentifiedObject,
        target: BaseIdentifiedObject,
    ) -> Relationship:
        # No start/stop time: they are part of the relationship id, and a moving
        # last-seen date would create a new relationship on every run.
        return Relationship(
            type=relationship_type,
            source=source,
            target=target,
            author=self.author,
            markings=[self.marking],
        )

    def _ip(self, value: str) -> IPV4Address | IPV6Address:
        observable_class = (
            IPV4Address if ipaddress.ip_address(value).version == 4 else IPV6Address
        )
        return observable_class(
            value=value, author=self.author, markings=[self.marking]
        )

    def _autonomous_system(self, host: Host) -> AutonomousSystem | None:
        asn = host.network.asn
        if not asn:
            return None
        return AutonomousSystem(
            number=int(asn.upper().removeprefix("AS")),
            name=host.network.org,
            author=self.author,
            markings=[self.marking],
        )

    def _country(self, code: str | None) -> Country | None:
        country = pycountry.countries.get(alpha_2=code) if code else None
        if country is None:
            return None
        return Country(
            name=getattr(country, "common_name", None) or country.name,
            aliases=[country.alpha_2],
            author=self.author,
            markings=[self.marking],
        )

    @staticmethod
    def _host_labels(host: Host) -> list[str] | None:
        labels = [f"c2:{name.lower()}" for name in host.cohosting.c2]
        labels += [f"cluster:{slug}" for slug in host.clusters]
        return labels or None

    @staticmethod
    def _host_description(host: Host, agents: list[HostAgent]) -> str:
        lines = [
            "Console of an offensive AI agent exposed on the Internet, seen by ONYPHE."
        ]
        for agent in agents:
            ports = ", ".join(str(port) for port in agent.ports) or "unknown"
            families = ", ".join(agent.families) or "unknown"
            lines.append(
                f"- {agent.name}: {agent.level} (port {ports}; fingerprints: {families})"
            )
        if host.cohosting.c2:
            lines.append(f"Co-hosted C2 frameworks: {', '.join(host.cohosting.c2)}.")
        if host.network.kind:
            lines.append(f"Network type: {host.network.kind}.")
        lines += ["", DISCLAIMER]
        return "\n".join(lines)


def _escape_pattern_value(value: str) -> str:
    """Escape a value for a quoted string of a STIX pattern."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


def _start_of_day(day: date) -> datetime:
    return datetime.combine(day, time.min, tzinfo=timezone.utc)
