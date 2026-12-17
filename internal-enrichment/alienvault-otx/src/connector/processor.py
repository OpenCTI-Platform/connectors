from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from connector.pulse_report import PulseReport
from connector.settings import ConnectorSettings
from connector.summary_note import IPV4_SECTION, NOTE_TITLE, render_summary
from connectors_sdk import BaseEnrichmentProcessor, EnrichmentMessage
from connectors_sdk.models import (
    URL,
    BaseIdentifiedEntity,
    City,
    Country,
    DomainName,
    ExternalReference,
    IPV4Address,
    Note,
    OrganizationAuthor,
    Reference,
    Relationship,
    TLPMarking,
)
from connectors_sdk.models.enums import RelationshipType, TLPLevel
from otx_client import OtxClient, OtxGeneral, OtxPulse

OTX_INDICATOR_PAGE_URL = "https://otx.alienvault.com/indicator/{path}/{value}"
OTX_PULSE_PAGE_URL = "https://otx.alienvault.com/pulse/{pulse_id}"
AUTHOR_NAME = "AlienVault"


# OTX section and connectors-sdk model of each supported entity type. Keyed by the
# lowercase entity type: the SDK matches entity types case-insensitively, and OpenCTI
# sends `IPv4-Addr` where STIX says `ipv4-addr`
OBSERVABLE_TYPES: dict[
    str, tuple[str, type[IPV4Address] | type[DomainName] | type[URL]]
] = {
    "ipv4-addr": (IPV4_SECTION, IPV4Address),
    "domain-name": ("domain", DomainName),
    "url": ("url", URL),
}

# Path of the indicator page on the OTX website, by OTX section
OTX_PAGE_PATHS = {
    IPV4_SECTION: "ip",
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
# Ids of the TLP marking definitions (TLP:WHITE has the id of TLP:CLEAR)
TLP_MARKING_IDS = frozenset(TLPMarking(level=level).id for level in TLPLevel)


@dataclass(frozen=True)
class OtxLookup:
    """The answer of OTX to the lookup of an entity.

    Attributes:
        section: OTX API section that answered (`IPv4`, `domain`, `hostname` or `url`).
            The path of the indicator page on the OTX website follows from it.
        general: The `general` section that answered.
        fetched_at: When OTX answered (UTC). The age of the pulses is measured from
            it, so that `transform()` never reads the clock.
    """

    section: str
    general: OtxGeneral
    fetched_at: datetime


@dataclass(frozen=True)
class ReportablePulse:
    """A pulse that can be imported as a report: it has a name and a creation date.

    Attributes:
        pulse: The pulse.
        name: The name of the pulse, never empty.
        created: The creation date of the pulse.
    """

    pulse: OtxPulse
    name: str
    created: datetime


class AlienVaultOtxProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich IPv4 addresses, domain names and URLs with AlienVault OTX.

    One call to the OTX `general` endpoint tells whether OTX knows the indicator: it
    does when at least one pulse contains it. A known indicator is rebuilt with an
    external reference to its OTX page, and a summary note is attached to it. An IPv4
    address is also linked (`located-at`) to the country and the city OTX places it in.

    The recent pulses that contain the indicator (modified less than `pulse_max_age`
    before the lookup) give the countries they target. By default the indicator is
    linked (`related-to`) to each of those countries. With `import_pulses_as_reports`,
    each recent pulse is imported as a report instead, that holds the indicator and
    the countries the pulse targets.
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
            The `general` section, with the OTX section that answered and the time
            of the answer, `None` when OTX has no such indicator or
            rejects its value. `OtxClient` raises `DataRetrievalError` on any other
            failure, the fallback call included.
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
                return OtxLookup(
                    "hostname", hostname_general, datetime.now(timezone.utc)
                )
        return OtxLookup(section, general, datetime.now(timezone.utc))

    def transform(
        self, data: OtxLookup | None, message: EnrichmentMessage
    ) -> list[Any]:
        """Convert the OTX data into connectors-sdk models.

        An indicator is known to OTX when at least one pulse contains it: otherwise
        nothing is sent. The note is built from the `general` section already fetched:
        no network call is made here, and the clock is not read.

        Returns:
            The author, the TLP:CLEAR marking, the observable rebuilt with an OTX
            external reference and the summary note attached to it, then the marking
            of the note when it is not TLP:CLEAR, followed for an IPv4
            address by its locations and `located-at` relationships. Then come the
            countries targeted by the recent pulses (the one of the geolocation is not
            repeated), and either the `related-to` relationships from the observable
            to each of them or, with `import_pulses_as_reports`, the authors and the
            markings of the pulses and one report per pulse. `[]` when OTX does not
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
        # observable gives the same note, and two observables never share one.
        # The note names the observable, so it keeps the observable's markings that
        # are not TLP (access-control markings): only the TLP is recomputed
        note = Note(
            abstract=NOTE_TITLE,
            content=render_summary(data.section, data.general, indicator=value),
            objects=[observable],
            author=self.author,
            markings=[note_marking, *self._non_tlp_markings(message)],
        )
        locations: list[Any] = []
        if data.section == IPV4_SECTION:
            locations = self._geolocation(observable, data.general)
        recent_pulses = self._recent_pulses(data)
        as_reports = self.settings.alienvault_otx.import_pulses_as_reports
        reportable: list[ReportablePulse] = []
        if as_reports:
            # A pulse that cannot be a report gives no report and no country
            reportable = self._reportable_pulses(recent_pulses, message)
            recent_pulses = [item.pulse for item in reportable]
        pulse_countries, new_countries = self._targeted_countries(
            recent_pulses,
            [obj for obj in locations if isinstance(obj, Country)],
        )
        # The note is marked like the most restrictive of the observable and the
        # pulses: its marking is sent too when it is not the TLP:CLEAR one
        note_markings = [] if note_marking is self.tlp_marking else [note_marking]
        targeted: list[Any]
        if as_reports:
            targeted = self._pulse_reports(
                observable,
                [
                    (item, countries)
                    for item, (_, countries) in zip(
                        reportable, pulse_countries, strict=True
                    )
                ],
                {marking.id for marking in [self.tlp_marking, *note_markings]},
            )
        else:
            # Every targeted country, the geolocated one included, once
            countries = {
                country.id: country
                for _, pulse_targets in pulse_countries
                for country in pulse_targets
            }
            targeted = [
                self._related_to(observable, country) for country in countries.values()
            ]
        return [
            self.author,
            self.tlp_marking,
            observable,
            note,
            *note_markings,
            *locations,
            *new_countries,
            *targeted,
        ]

    def _recent_pulses(self, data: OtxLookup) -> list[OtxPulse]:
        """Return the pulses modified at most `pulse_max_age` before the lookup.

        A pulse modified exactly at the limit is kept. A pulse without a
        modification date is ignored.
        """
        try:
            cutoff = data.fetched_at - self.settings.alienvault_otx.pulse_max_age
        except OverflowError:
            # A duration longer than the clock can go back: every pulse is recent
            cutoff = datetime.min.replace(tzinfo=timezone.utc)
        return [
            pulse
            for pulse in data.general.pulse_info.pulses
            if pulse.modified is not None and pulse.modified >= cutoff
        ]

    def _targeted_countries(
        self, pulses: list[OtxPulse], geolocated: list[Country]
    ) -> tuple[list[tuple[OtxPulse, list[Country]]], list[Country]]:
        """Build one country per distinct name targeted by the pulses.

        A country that the geolocation already built is reused, so that the result
        holds one object per id.

        Returns:
            Each pulse with its countries (names as parsed, in order), and the
            countries to add to the result, in first-seen order.
        """
        known = {country.id: country for country in geolocated}
        new: dict[str, Country] = {}
        per_pulse: list[tuple[OtxPulse, list[Country]]] = []
        for pulse in pulses:
            countries: dict[str, Country] = {}
            for name in pulse.targeted_countries:
                country = Country(
                    name=name, author=self.author, markings=[self.tlp_marking]
                )
                if country.id in known:
                    country = known[country.id]
                else:
                    known[country.id] = country
                    new[country.id] = country
                countries.setdefault(country.id, country)
            per_pulse.append((pulse, list(countries.values())))
        return per_pulse, list(new.values())

    def _related_to(
        self, observable: BaseIdentifiedEntity, country: Country
    ) -> Relationship:
        return Relationship(
            type=RelationshipType.RELATED_TO,
            source=observable,
            target=country,
            author=self.author,
            markings=[self.tlp_marking],
        )

    def _pulse_author(self, pulse: OtxPulse) -> OrganizationAuthor:
        """Return the author of a pulse report, as the AlienVault external import does."""
        if not pulse.author_name:
            return self.author
        author = OrganizationAuthor(name=pulse.author_name, author=self.author)
        # Same id as the connector author (name normalised): one object, no self link
        return self.author if author.id == self.author.id else author

    def _reportable_pulses(
        self, pulses: list[OtxPulse], message: EnrichmentMessage
    ) -> list[ReportablePulse]:
        """Keep the pulses that have a name and a creation date, in order.

        The others are dropped with a warning.
        """
        reportable = []
        for pulse in pulses:
            if not pulse.name or pulse.created is None:
                self.logger.warning(
                    "Pulse without a name or a creation date, no report made",
                    meta={**message.to_log_metadata(), "pulse_id": pulse.id},
                )
                continue
            reportable.append(ReportablePulse(pulse, pulse.name, pulse.created))
        return reportable

    def _pulse_marking(self, pulse: OtxPulse) -> TLPMarking:
        """Return the marking of a pulse report.

        The TLP of the pulse is read as for the note: `white`, a missing or an
        unknown TLP is the TLP:CLEAR marking of the connector (same id, so no second
        object).
        """
        if not pulse.tlp:
            return self.tlp_marking
        return self._marking_of_rank(self._tlp_rank(pulse.tlp))

    def _pulse_reports(
        self,
        observable: BaseIdentifiedEntity,
        pulse_countries: list[tuple[ReportablePulse, list[Country]]],
        sent_marking_ids: set[str],
    ) -> list[Any]:
        """Build one report per pulse, with the authors and markings they need.

        A marking whose id is in `sent_marking_ids` is already in the result and is
        not added again.

        Returns:
            The authors and the markings of the reports that are not already in the
            result, then the reports.
        """
        authors: dict[str, OrganizationAuthor] = {}
        markings: dict[str, TLPMarking] = {}
        reports: list[PulseReport] = []
        for reportable, countries in pulse_countries:
            pulse = reportable.pulse
            author = self._pulse_author(pulse)
            marking = self._pulse_marking(pulse)
            if author is not self.author:
                authors.setdefault(author.id, author)
            if marking.id not in sent_marking_ids:
                markings.setdefault(marking.id, marking)
            reports.append(
                PulseReport(
                    name=reportable.name,
                    publication_date=reportable.created,
                    description=pulse.description,
                    labels=pulse.tags or None,
                    external_references=(
                        [
                            ExternalReference(
                                source_name=AUTHOR_NAME,
                                url=OTX_PULSE_PAGE_URL.format(pulse_id=pulse.id),
                                external_id=pulse.id,
                            )
                        ]
                        if pulse.id
                        else None
                    ),
                    objects=[observable, *countries],
                    author=author,
                    markings=[marking],
                )
            )
        return [*authors.values(), *markings.values(), *reports]

    def _relationship(
        self, source: BaseIdentifiedEntity, target: BaseIdentifiedEntity
    ) -> Relationship:
        return Relationship(
            type=RelationshipType.LOCATED_AT,
            source=source,
            target=target,
            author=self.author,
            markings=[self.tlp_marking],
        )

    def _geolocation(
        self, observable: BaseIdentifiedEntity, general: OtxGeneral
    ) -> list[Any]:
        """Build the locations of an IPv4 address and the `located-at` links.

        The id of a city depends on its name only, so it is the one of any other
        connector's city of that name. Locations missing from the answer are skipped,
        and so are the links that need them.

        Returns:
            The country and the city, then the `located-at` relationships from the
            address to each of them and from the city to the country.
        """
        country = (
            Country(
                name=general.country_name,
                author=self.author,
                markings=[self.tlp_marking],
            )
            if general.country_name
            else None
        )
        city = (
            City(name=general.city, author=self.author, markings=[self.tlp_marking])
            if general.city
            else None
        )
        locations = [location for location in (country, city) if location]
        relationships = [self._relationship(observable, loc) for loc in locations]
        if country and city:
            relationships.append(self._relationship(city, country))
        return [*locations, *relationships]

    def _note_marking(self, data: OtxLookup, message: EnrichmentMessage) -> TLPMarking:
        """Return the most restrictive TLP of the observable and of the pulses.

        The note names the observable and merges data from every pulse, so it is never
        marked less restrictively than any of them. A missing or unknown TLP (a custom
        marking, a pulse without TLP) counts as TLP:CLEAR here: the custom markings of
        the observable are added to the note as they are (`_non_tlp_markings`).

        Returns:
            The TLP:CLEAR marking of the connector when nothing is more restrictive,
            a TLP marking of the most restrictive level otherwise.
        """
        tlps = [
            *message.enrichment_entity.tlp_levels,
            *(pulse.tlp for pulse in data.general.pulse_info.pulses if pulse.tlp),
        ]
        return self._marking_of_rank(
            max((self._tlp_rank(tlp) for tlp in tlps), default=0)
        )

    @staticmethod
    def _non_tlp_markings(message: EnrichmentMessage) -> list[Reference]:
        """Return the markings of the observable that are not TLP, by reference.

        They already exist in OpenCTI, as the observable carries them: only their
        ids are sent.
        """
        refs = getattr(message.stix_entity, "object_marking_refs", None) or []
        return [Reference(id=ref) for ref in refs if ref not in TLP_MARKING_IDS]

    def _marking_of_rank(self, rank: int) -> TLPMarking:
        """Return the TLP marking at this position of `TLP_ORDER`.

        Rank 0 is the TLP:CLEAR marking of the connector itself.
        """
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
