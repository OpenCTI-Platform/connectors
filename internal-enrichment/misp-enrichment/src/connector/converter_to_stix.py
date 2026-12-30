"""Convert MISP matches into connectors-sdk models."""

import re
from datetime import datetime, timezone
from typing import Any

from connector.misp_client import MispMatch
from connectors_sdk.models import (
    URL,
    BaseIdentifiedEntity,
    DomainName,
    EmailAddress,
    ExternalReference,
    File,
    Indicator,
    IPV4Address,
    IPV6Address,
    Note,
    OrganizationAuthor,
    Reference,
    Report,
    TLPMarking,
)

_THREAT_LEVELS = {"1": "High", "2": "Medium", "3": "Low", "4": "Undefined"}

# TLP levels from the least to the most restrictive. MISP `tlp:white` is TLP:CLEAR.
_TLP_LEVELS = ["clear", "green", "amber", "amber+strict", "red"]
# MISP tags that are markings, never labels (as in the MISP import connector)
_MARKING_TAG_PREFIXES = ("tlp:", "pap:")

# Models of the observables identified by their value, by OpenCTI entity type
_VALUE_OBSERVABLE_MODELS: dict[str, type[BaseIdentifiedEntity]] = {
    "ipv4-addr": IPV4Address,
    "ipv6-addr": IPV6Address,
    "domain-name": DomainName,
    "url": URL,
    "email-addr": EmailAddress,
}


class ConverterToStix:
    """Build the connectors-sdk models of an enrichment from MISP matches.

    The models compute deterministic ids: the enriched entity keeps the id of the
    entity received, the Notes do not depend on a date, and the Reports get the id
    the MISP import connector computes for the same event.
    """

    def __init__(
        self, misp_url: str, attribute_comment_filter_regex: str | None = None
    ) -> None:
        self.misp_url = misp_url.rstrip("/")
        self.comment_regex = (
            re.compile(attribute_comment_filter_regex)
            if attribute_comment_filter_regex
            else None
        )
        self.author = self.create_author()

    @staticmethod
    def create_author() -> OrganizationAuthor:
        return OrganizationAuthor(
            name="MISP",
            description=(
                "MISP (Malware Information Sharing Platform) is an open-source threat intelligence "
                "platform for sharing, storing and correlating Indicators of Compromise."
            ),
            external_references=[
                ExternalReference(
                    source_name="MISP Project",
                    url="https://www.misp-project.org/",
                )
            ],
        )

    def event_url(self, event_id: str) -> str:
        return f"{self.misp_url}/events/view/{event_id}"

    # ------------------------------------------------------------------
    # Enriched entity: external references and labels
    # ------------------------------------------------------------------

    def create_external_reference(
        self, match: MispMatch, restricted: bool = False
    ) -> ExternalReference:
        """The reference to the MISP event of a match.

        Args:
            match: The MISP event and its matched attributes.
            restricted: Whether the event is more restricted than the entity the
                reference goes on: its name is then left out.
        """
        description = None if restricted else match.event.get("info")
        return ExternalReference(
            source_name=f"MISP Event #{match.event_id}",
            url=self.event_url(match.event_id),
            description=description or f"MISP event {match.event_id}",
        )

    def enrich_entity(
        self,
        entity_type: str,
        stix_entity: Any,
        external_references: list[ExternalReference],
        labels: list[str],
    ) -> BaseIdentifiedEntity | None:
        """Rebuild the entity with the external references and the labels.

        The entity is built from the values that identify it, so that it keeps its
        id, with only the new properties and without author or markings: OpenCTI
        merges it with the entity it holds.

        Args:
            entity_type: The OpenCTI type of the entity (e.g. `IPv4-Addr`).
            stix_entity: The entity received, as a STIX object.
            external_references: The references to the MISP events.
            labels: The labels to add.

        Returns:
            The enriched entity, or `None` for an entity type it cannot rebuild.
        """
        properties: dict[str, Any] = {
            "external_references": list(
                {reference.url: reference for reference in external_references}.values()
            )
            or None,
            "labels": labels or None,
        }
        entity_type = entity_type.lower()
        if entity_type in _VALUE_OBSERVABLE_MODELS:
            return _VALUE_OBSERVABLE_MODELS[entity_type](
                value=stix_entity.value, **properties
            )
        if entity_type == "stixfile":
            # The name is part of the id of a file: keep it
            return File(
                hashes=stix_entity.hashes,
                name=getattr(stix_entity, "name", None),
                **properties,
            )
        if entity_type == "indicator":
            return Indicator(
                name=stix_entity.name,
                pattern=stix_entity.pattern,
                pattern_type=stix_entity.pattern_type,
                # Kept as received, so that OpenCTI does not move it to now
                valid_from=getattr(stix_entity, "valid_from", None),
                **properties,
            )
        return None

    # ------------------------------------------------------------------
    # Note: one per matched event
    # ------------------------------------------------------------------

    def create_note(
        self,
        match: MispMatch,
        matched_values: list[str],
        entity: Reference,
        markings: list[TLPMarking | Reference],
    ) -> Note:
        event = match.event
        name = event.get("info") or "N/A"
        return Note(
            abstract=f'MISP match: {", ".join(matched_values)} in "{name}"',
            content=self._note_content(match),
            objects=[entity],
            author=self.author,
            markings=markings or None,
        )

    def _note_content(self, match: MispMatch) -> str:
        event = match.event
        lines: list[str] = []

        for attribute in match.attributes:
            lines.append(f"#### Attribute #{attribute.get('id') or 'N/A'}\n")
            lines.append(f"- **Category**: {attribute.get('category') or 'N/A'}")
            lines.append(f"- **Type**: {attribute.get('type') or 'N/A'}")
            lines.append(f"- **Value**: `{attribute.get('value') or 'N/A'}`")
            lines.append(f"- **First Seen**: {attribute.get('first_seen') or 'N/A'}")
            lines.append(f"- **Last Seen**: {attribute.get('last_seen') or 'N/A'}")
            lines.append(f"- **To IDS**: {'Yes' if attribute.get('to_ids') else 'No'}")
            object_id = attribute.get("object_id")
            if object_id and str(object_id) != "0":
                lines.append(f"- **Object ID**: {object_id}")
            comment = (attribute.get("comment") or "").strip()
            if comment and (
                self.comment_regex is None or self.comment_regex.search(comment)
            ):
                lines.append(f"- **Comment**: {comment}")
            attribute_tags = tag_names(attribute.get("Tag"))
            if attribute_tags:
                lines.append(f"- **Tags**: {', '.join(attribute_tags)}")
            lines.append("")

        event_url = self.event_url(match.event_id)
        lines.append(f"### Event: {event.get('info') or 'N/A'}\n")
        lines.append(
            f"- **Threat level**: {_THREAT_LEVELS.get(str(event.get('threat_level_id')), 'Undefined')}"
        )
        event_tags = tag_names(event.get("Tag"))
        if event_tags:
            lines.append(f"- **Tags**: {', '.join(event_tags)}")
        lines.append(f"- **URL**: [{event_url}]({event_url})")

        analysis_comments = self._analysis_comments(event)
        if analysis_comments:
            lines.append("- **Analysis comments**:")
            lines.extend(f"  - {comment}" for comment in analysis_comments)

        return "\n".join(lines)

    @staticmethod
    def _analysis_comments(event: dict[str, Any]) -> list[str]:
        """Values of the "External analysis / comment" attributes of the event and its objects."""
        attributes = list(event.get("Attribute") or [])
        for misp_object in event.get("Object") or []:
            attributes.extend(misp_object.get("Attribute") or [])
        return [
            attribute["value"].strip()
            for attribute in attributes
            if (attribute.get("category") or "").lower() == "external analysis"
            and (attribute.get("type") or "").lower() == "comment"
            and (attribute.get("value") or "").strip()
        ]

    # ------------------------------------------------------------------
    # Report: one per matched event (optional)
    # ------------------------------------------------------------------

    def create_report(
        self,
        match: MispMatch,
        entity: Reference,
        markings: list[TLPMarking | Reference],
    ) -> Report:
        """
        One Report per MISP event, containing the enriched entity.
        Its ID is computed like the MISP import connector does, so both converge on the same Report.
        """
        event = match.event
        name = event.get("info") or f"MISP event {match.event_id}"
        # MISP always sets the event date: the fallback only guards against malformed events
        published = self._parse_date(event.get("date")) or datetime.now(tz=timezone.utc)
        return Report(
            name=name,
            description=f"MISP event #{match.event_id}.",
            publication_date=published,
            report_types=["threat-report"],
            objects=[entity],
            labels=label_names(event.get("Tag")) or None,
            external_references=[self.create_external_reference(match)],
            author=self.author,
            markings=markings or None,
        )

    @staticmethod
    def _parse_date(date: str | None) -> datetime | None:
        if date:
            try:
                return datetime.strptime(date, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            except ValueError:
                pass
        return None


def tag_names(tags: list[dict] | None) -> list[str]:
    """Distinct, non-empty names of a list of MISP tags, in order."""
    names: list[str] = []
    for tag in tags or []:
        name = (tag.get("name") or "").strip()
        if name and name not in names:
            names.append(name)
    return names


def label_names(tags: list[dict] | None) -> list[str]:
    """The names of the MISP tags to use as labels: every tag but the markings."""
    return [
        name
        for name in tag_names(tags)
        if not name.lower().startswith(_MARKING_TAG_PREFIXES)
    ]


def tlp_rank(level: str | None) -> int:
    """The rank of a TLP level (`TLP:AMBER`, `tlp:amber`, `amber`...) in `_TLP_LEVELS`.

    `white` is `clear`. No TLP, or an unknown one, ranks as `clear`.
    """
    level = (level or "").strip().lower().removeprefix("tlp:")
    level = "clear" if level == "white" else level
    return _TLP_LEVELS.index(level) if level in _TLP_LEVELS else 0


def misp_tlp(match: MispMatch) -> str | None:
    """The most restrictive TLP of the tags of the event and of the matched attributes.

    Returns:
        The TLP level (e.g. `amber+strict`), or `None` when no tag is a TLP.
    """
    tags = tag_names(match.event.get("Tag"))
    for attribute in match.attributes:
        tags.extend(tag_names(attribute.get("Tag")))
    levels = [
        "clear" if level == "white" else level
        for level in (
            tag.lower().removeprefix("tlp:")
            for tag in tags
            if tag.lower().startswith("tlp:")
        )
        if level in _TLP_LEVELS or level == "white"
    ]
    return max(levels, key=tlp_rank) if levels else None
