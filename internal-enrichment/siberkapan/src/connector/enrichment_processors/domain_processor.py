"""Enrich domain names, hostnames and URLs with SiberKapan phishing and malware domain records."""

from urllib.parse import urlsplit

from connector.settings import ConnectorSettings
from connectors_sdk import BaseEnrichmentProcessor, EnrichmentMessage
from connectors_sdk.models import (
    URL,
    BaseIdentifiedObject,
    DomainName,
    ExternalReference,
    Hostname,
    OrganizationAuthor,
    Reference,
    Relationship,
    TLPMarking,
)
from connectors_sdk.models.enums import TLPLevel
from siberkapan_client import DomainLookup, DomainMatch, SiberkapanClient

ENTITY_MODELS = {
    "Domain-Name": DomainName,
    "Hostname": Hostname,
    "Url": URL,
}

SOURCE_LABELS = {
    "siberkapan": "siberkapan-detection",
    "usom": "usom",
}


def url_hostname(url: str) -> str | None:
    """Extract the hostname of a URL locally.

    Only the hostname is sent to SiberKapan, never the full URL: a URL can hold
    credentials, tokens in its query string or other sensitive data.

    Args:
        url: The URL.

    Returns:
        The lowercase hostname, or `None` if the URL has no valid hostname.
    """
    value = url.strip()
    if "://" not in value:
        value = "//" + value
    try:
        hostname = urlsplit(value).hostname
    except ValueError:
        return None
    return hostname.rstrip(".").lower() if hostname else None


def criticality_to_score(level: int | None) -> int | None:
    """Map a SiberKapan criticality level (1 to 10) to an OpenCTI score (10 to 100).

    Args:
        level: The criticality level.

    Returns:
        The score, or `None` if the level is unknown.
    """
    if level is None:
        return None
    return max(0, min(100, level * 10))


def match_labels(matches: list[DomainMatch]) -> list[str] | None:
    """Build the labels of a group of matches: their categories and origins.

    Args:
        matches: The matching SiberKapan records.

    Returns:
        The sorted labels, or `None` if there are none.
    """
    labels = set()
    for match in matches:
        category = match.category_desc or match.category
        if category:
            labels.add(category.lower().replace(" ", "-"))
        if match.source:
            labels.add(SOURCE_LABELS.get(match.source, match.source))
    return sorted(labels) or None


def max_score(matches: list[DomainMatch]) -> int | None:
    """Return the highest score of a group of matches.

    Args:
        matches: The matching SiberKapan records.

    Returns:
        The highest score, or `None` if no match has a criticality level.
    """
    scores = [
        s
        for s in (criticality_to_score(m.criticality_level) for m in matches)
        if s is not None
    ]
    return max(scores) if scores else None


class DomainProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Enrich a domain name, a hostname or a URL with SiberKapan domain records.

    A record can match the queried host exactly, or one of its parent domains:
    `login.example.test` matches a record for `example.test`. An exact match
    enriches the entity itself. A parent match creates the parent domain and
    links the entity to it.
    """

    handled_entity_types = frozenset(ENTITY_MODELS)

    def post_init(self) -> None:
        """Create the API client, the author and the marking."""
        self.client = SiberkapanClient(
            base_url=str(self.settings.siberkapan.api_base_url).rstrip("/")
        )
        self.author = OrganizationAuthor(name="SiberKapan")
        # SiberKapan data is public.
        self.tlp_marking = TLPMarking(level=TLPLevel.CLEAR)

    def collect(self, message: EnrichmentMessage) -> DomainLookup | None:
        """Look up the domain, the hostname or the hostname of the URL in SiberKapan.

        Args:
            message: The enrichment message.

        Returns:
            The lookup result, or `None` if nothing is listed.
        """
        value = message.stix_entity.value
        if message.enrichment_entity.entity_type == "Url":
            hostname = url_hostname(value)
            if hostname is None:
                self.logger.warning(
                    "URL has no valid hostname, skipping",
                    meta=message.to_log_metadata(),
                )
                return None
            value = hostname
        lookup = self.client.lookup_domain(value)
        if not lookup.listed or not lookup.matches:
            self.logger.info(
                "Value not listed in SiberKapan",
                meta=message.to_log_metadata(),
            )
            return None
        return lookup

    def transform(
        self, data: DomainLookup | None, message: EnrichmentMessage
    ) -> list[BaseIdentifiedObject]:
        """Convert the SiberKapan domain records to STIX objects.

        Args:
            data: The lookup result returned by `collect()`.
            message: The enrichment message.

        Returns:
            The STIX objects to send with the author and the marking. An empty
            list when nothing is listed.
        """
        if data is None:
            return []

        external_references = (
            [ExternalReference(source_name="SiberKapan", url=data.reference)]
            if data.reference
            else None
        )
        exact = [m for m in data.matches if m.match == "exact"]
        parents = [m for m in data.matches if m.match != "exact"]

        stix_objects: list[BaseIdentifiedObject] = []

        if exact:
            model = ENTITY_MODELS[message.enrichment_entity.entity_type]
            stix_objects.append(
                model(
                    value=message.stix_entity.value,  # same value, so same id
                    score=max_score(exact),
                    labels=match_labels(exact),
                    external_references=external_references,
                )
            )

        if parents and self.settings.siberkapan.create_parent_domain:
            for indicator in sorted({m.indicator for m in parents}):
                group = [m for m in parents if m.indicator == indicator]
                parent_domain = DomainName(
                    value=indicator,
                    score=max_score(group),
                    labels=match_labels(group),
                    external_references=external_references,
                    author=self.author,
                    markings=[self.tlp_marking],
                )
                relationship = Relationship(
                    type="related-to",
                    source=Reference(id=message.stix_entity.id),
                    target=parent_domain,
                    description="The parent domain is listed in SiberKapan.",
                    author=self.author,
                    markings=[self.tlp_marking],
                )
                stix_objects += [parent_domain, relationship]

        if not stix_objects:
            return []
        return [self.author, self.tlp_marking, *stix_objects]
