"""Enrichment processor looking up observables and STIX indicators in MISP."""

from dataclasses import dataclass, field
from typing import Any

from connector.converter_to_stix import (
    ConverterToStix,
    label_names,
    misp_tlp,
    tlp_rank,
)
from connector.event_filter import EventFilter
from connector.misp_client import MispClient, MispMatch
from connector.pattern_extractor import extract_values_from_pattern
from connector.settings import ConnectorSettings
from connectors_sdk import BaseEnrichmentProcessor, EnrichmentMessage
from connectors_sdk.models import BaseIdentifiedObject, Reference, TLPMarking
from connectors_sdk.models.enums import TLPLevel

# STIX file hashes looked up in MISP, in this order
_HASH_ALGORITHMS = ("SHA-256", "SHA-1", "MD5", "SHA-512")


@dataclass(frozen=True)
class MispLookup:
    """What `collect()` found in MISP for one entity.

    Attributes:
        values: The values looked up.
        matches: The MISP events retained by the event filters, with their
            matched attributes.
    """

    values: list[str]
    matches: list[MispMatch] = field(default_factory=list)


class MispProcessor(BaseEnrichmentProcessor[ConnectorSettings]):
    """Look up an observable, or every supported value of a STIX indicator, in MISP.

    For each MISP event retained by the event filters, the entity gets an external
    reference to the event and, depending on the configuration, the attribute and
    event tags as labels. A Note describes the match and, optionally, a Report
    contains the entity.
    """

    handled_entity_types = frozenset(
        {
            "IPv4-Addr",
            "IPv6-Addr",
            "Domain-Name",
            "Url",
            "StixFile",
            "Email-Addr",
            "Indicator",
        }
    )

    def post_init(self) -> None:
        """Build the MISP client, the event filter and the converter once."""
        misp_config = self.settings.misp
        misp_url = str(misp_config.url).rstrip("/")
        self.client = MispClient(
            url=misp_url,
            api_key=misp_config.api_key.get_secret_value(),
            ssl_verify=misp_config.ssl_verify,
        )
        self.event_filter = EventFilter(misp_config)
        self.converter_to_stix = ConverterToStix(
            misp_url=misp_url,
            attribute_comment_filter_regex=misp_config.attribute_comment_filter_regex,
        )

    def collect(self, message: EnrichmentMessage) -> MispLookup | None:
        """Look the values of the entity up in MISP and keep the accepted events.

        Returns:
            The values and the retained matches, or `None` when the entity has no
            value to look up (e.g. an indicator that is not a STIX pattern).

        Raises:
            DataRetrievalError: If MISP cannot be queried.
        """
        values = self._values_to_look_up(message)
        if not values:
            self.logger.info(
                "No value to look up in MISP", meta=message.to_log_metadata()
            )
            return None

        matches = self.client.search(values)
        retained = [
            match for match in matches if self.event_filter.accepts(match.event)
        ]
        self.logger.info(
            "MISP events found",
            meta={
                **message.to_log_metadata(),
                "values": values,
                "found": len(matches),
                "retained_after_filters": len(retained),
            },
        )
        return MispLookup(values=values, matches=retained)

    def transform(
        self, data: MispLookup | None, message: EnrichmentMessage
    ) -> list[BaseIdentifiedObject]:
        """Build the enriched entity, the author, the Notes and the Reports.

        Returns:
            The objects to add to the bundle, or `[]` when no MISP event was retained.
        """
        if data is None or not data.matches:
            return []

        misp_config = self.settings.misp
        entity = Reference(id=message.stix_entity.id)
        # The markings of the entity go on the Notes and the Reports
        entity_markings = [
            Reference(id=marking_id)
            for marking_id in getattr(message.stix_entity, "object_marking_refs", None)
            or []
        ]
        entity_tlp_levels = message.enrichment_entity.tlp_levels
        entity_tlp_rank = max(map(tlp_rank, entity_tlp_levels), default=0)
        entity_tlp_ids = self._tlp_marking_ids(entity_tlp_levels)

        labels: list[str] = []
        external_references = []
        tlp_markings: dict[str, TLPMarking] = {}
        notes_and_reports: list[BaseIdentifiedObject] = []
        for match in data.matches:
            event_tlp = misp_tlp(match)
            # An event more restricted than the entity adds neither its name nor its
            # tags to the entity: they stay in its Note and Report, marked with its TLP
            restricted = tlp_rank(event_tlp) > entity_tlp_rank
            external_references.append(
                self.converter_to_stix.create_external_reference(match, restricted)
            )
            if not restricted:
                if misp_config.import_attribute_tags_as_labels:
                    for attribute in match.attributes:
                        labels.extend(label_names(attribute.get("Tag")))
                if misp_config.import_associated_events_tags_as_labels:
                    labels.extend(label_names(match.event.get("Tag")))

            # One TLP on the Note and the Report: the event's when it is more
            # restrictive than the entity's, which it then replaces
            markings: list[TLPMarking | Reference] = list(entity_markings)
            if restricted and event_tlp is not None:
                tlp_marking = tlp_markings.setdefault(
                    event_tlp, TLPMarking(level=event_tlp)
                )
                markings = [
                    marking for marking in markings if marking.id not in entity_tlp_ids
                ] + [tlp_marking]
            notes_and_reports.append(
                self.converter_to_stix.create_note(
                    match, self._matched_values(match, data.values), entity, markings
                )
            )
            if misp_config.import_events:
                notes_and_reports.append(
                    self.converter_to_stix.create_report(match, entity, markings)
                )

        objects: list[BaseIdentifiedObject] = [
            self.converter_to_stix.author,
            *tlp_markings.values(),
        ]
        enriched_entity = self.converter_to_stix.enrich_entity(
            message.enrichment_entity.entity_type,
            message.stix_entity,
            external_references,
            list(dict.fromkeys(labels)),
        )
        if enriched_entity is not None:
            objects.append(enriched_entity)
        return objects + notes_and_reports

    @staticmethod
    def _tlp_marking_ids(tlp_levels: list[str]) -> set[str]:
        """The ids of the TLP markings of the entity (custom TLP markings are left out)."""
        ids = set()
        for level in tlp_levels:
            try:
                ids.add(TLPMarking(level=TLPLevel(level)).id)
            except ValueError:
                continue
        return ids

    @staticmethod
    def _matched_values(match: MispMatch, values: list[str]) -> list[str]:
        """The looked-up values found in the attributes of a match (composite values included)."""
        found: set[str] = set()
        for attribute in match.attributes:
            attribute_value = str(attribute.get("value") or "")
            found.add(attribute_value.lower())
            found.update(part.lower() for part in attribute_value.split("|"))
        return [value for value in values if value.lower() in found] or values

    @staticmethod
    def _values_to_look_up(message: EnrichmentMessage) -> list[str]:
        stix_entity = message.stix_entity
        entity_type = message.enrichment_entity.entity_type.lower()
        if entity_type == "stixfile":
            hashes: dict[str, Any] = getattr(stix_entity, "hashes", None) or {}
            return list(
                dict.fromkeys(
                    hashes[algorithm].strip()
                    for algorithm in _HASH_ALGORITHMS
                    if (hashes.get(algorithm) or "").strip()
                )
            )
        if entity_type == "indicator":
            if getattr(stix_entity, "pattern_type", None) != "stix":
                return []
            return extract_values_from_pattern(getattr(stix_entity, "pattern", ""))
        value = (getattr(stix_entity, "value", None) or "").strip()
        return [value] if value else []
