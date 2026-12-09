"""Native actor -> bundle holding its intrusion set (actor/builder.py:106)."""

import logging
from datetime import datetime, timedelta
from html.parser import HTMLParser
from typing import Any

from shared.transformer import InitialTransformer
from stix2 import Bundle
from stix2.v21 import ExternalReference, IntrusionSet

from crowdstrike_actor.models import CrowdStrikeActor, SlugValue

LOGGER = logging.getLogger(__name__)

# Source name of the actor's external reference: the connector uses the name
# of its author, the "CrowdStrike" organization (importer.py:75, connector.py:292).
SOURCE_NAME = "CrowdStrike"

# CrowdStrike motivation -> attack-motivation-ov, as the connector maps it
# (builder.py:46). "geopolitical" is the connector's value, kept as is.
MOTIVATIONS = {
    "criminal": "personal-gain",
    "destruction": "dominance",
    "espionage": "organizational-gain",
    "hacktivist": "ideology",
    "state-sponsored": "geopolitical",
}

# Native data the bundle steps need, carried on the intrusion set.
ORIGINS = "x_temporary_origins"
TARGET_COUNTRIES = "x_temporary_target_countries"
TARGET_INDUSTRIES = "x_temporary_target_industries"
TTP_IDS = "x_temporary_ttp_ids"
USES_THREATS = "x_temporary_uses_threats"
DEVELOPS_THREATS = "x_temporary_develops_threats"


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)


def remove_html_tags(html_text: str) -> str:
    """Text content of an HTML fragment, stripped (utils/__init__.py:947)."""
    extractor = _TextExtractor()
    extractor.feed(html_text)
    extractor.close()
    return "".join(extractor.parts).strip()


def description_of(actor: CrowdStrikeActor) -> str | None:
    """Description, else rich text without HTML, else short one (builder.py:135)."""
    if actor.description:
        return actor.description
    if actor.rich_text_description:
        return remove_html_tags(actor.rich_text_description) or None
    return actor.short_description or None


def aliases_of(actor: CrowdStrikeActor) -> list[str]:
    """Name without spaces and ``known_as`` entries, minus the name (builder.py:153)."""
    aliases = [actor.name.replace(" ", "")]
    for alias in (actor.known_as or "").split(","):
        alias = alias.strip()
        if alias:
            aliases.append(alias)
    unique = list(dict.fromkeys(aliases))
    return [alias for alias in unique if alias != actor.name]


def motivations_of(actor: CrowdStrikeActor) -> list[str]:
    """STIX motivations, unsupported ones logged and skipped (builder.py:176)."""
    motivations = []
    for motivation in actor.motivations:
        if not motivation.value:
            continue
        value = str(motivation.value).strip()
        stix_motivation = MOTIVATIONS.get(value.lower())
        if stix_motivation is None:
            LOGGER.warning("Unsupported actor motivation: %s", value)
            continue
        motivations.append(stix_motivation)
    return motivations


def labels_of(actor: CrowdStrikeActor) -> list[str]:
    """Raw motivation values and the actor type, deduplicated (utils:437)."""
    labels: list[str] = []
    candidates = [str(m.value or m.slug or "").strip() for m in actor.motivations]
    if actor.actor_type:
        candidates.append(actor.actor_type.strip())
    for label in candidates:
        if label and label not in labels:
            labels.append(label)
    return labels


def activity_dates(actor: CrowdStrikeActor) -> tuple[datetime | None, datetime | None]:
    """First and last seen; equal dates get 1 s apart, reversed ones swap (utils:291)."""
    first_seen, last_seen = actor.first_activity_date, actor.last_activity_date
    if first_seen is not None and last_seen is not None:
        if first_seen == last_seen:
            last_seen = last_seen + timedelta(seconds=1)
        elif first_seen > last_seen:
            first_seen, last_seen = last_seen, first_seen
    return first_seen, last_seen


def _places(entities: list[SlugValue]) -> list[dict[str, str]]:
    return [
        {"slug": entity.slug, "value": entity.value}
        for entity in entities
        if entity.slug is not None and entity.value is not None
    ]


def _families(actor: CrowdStrikeActor, field: str) -> list[str]:
    threats = actor.uses_threats if field == "uses" else actor.develops_threats
    return list(dict.fromkeys(t.family_name for t in threats if t.family_name))


def temporary_properties(actor: CrowdStrikeActor) -> dict[str, Any]:
    """The native data of the later steps, only when there is some."""
    values: dict[str, Any] = {
        ORIGINS: _places(actor.origins),
        TARGET_COUNTRIES: _places(actor.target_countries),
        TARGET_INDUSTRIES: [e.value for e in actor.target_industries if e.value],
        TTP_IDS: list(actor.ttp_ids),
        USES_THREATS: _families(actor, "uses"),
        DEVELOPS_THREATS: _families(actor, "develops"),
    }
    return {name: value for name, value in values.items() if value}


def record_dates(actor: CrowdStrikeActor) -> tuple[datetime, datetime]:
    """``created`` and ``modified`` of every object built from the actor."""
    modified = actor.last_modified_date
    created = actor.created_date or modified
    return min(created, modified), modified


class IntrusionSetTransformer(InitialTransformer[CrowdStrikeActor]):
    """The actor as an intrusion set (builder.py:106, utils:513)."""

    def convert(self, item: CrowdStrikeActor) -> Bundle:
        created, modified = record_dates(item)
        first_seen, last_seen = activity_dates(item)
        motivations = motivations_of(item)
        external_references = (
            [ExternalReference(source_name=SOURCE_NAME, external_id=str(item.id), url=item.url)]
            if item.url
            else None
        )
        temporaries = temporary_properties(item)
        intrusion_set = IntrusionSet(
            name=item.name,
            created=created,
            modified=modified,
            description=description_of(item),
            aliases=aliases_of(item) or None,
            first_seen=first_seen,
            last_seen=last_seen,
            primary_motivation=motivations[0] if motivations else None,
            secondary_motivations=motivations[1:] or None,
            labels=labels_of(item) or None,
            external_references=external_references,
            allow_custom=bool(temporaries),
            **temporaries,
        )
        return Bundle(objects=[intrusion_set], allow_custom=bool(temporaries))
