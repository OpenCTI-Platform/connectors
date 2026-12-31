"""Native data model: a CrowdStrike indicator as the Intel API returns it.

Fields are typed from three sources, in this order:

- the connector, which reads them to build the STIX bundle
  (``external-import/crowdstrike/src/crowdstrike_feeds_connector/indicator/``
  ``importer.py`` and ``builder.py``, ``related_actors/importer.py`` and
  ``builder.py``, and ``crowdstrike_feeds_services/utils/labels.py``);
- the indicator entity of ``GetIntelIndicatorEntities``
  (doc: https://developer.crowdstrike.com/api-reference/collections/intel/);
- real records (the nested shape of ``labels``).

Only ``id``, ``indicator`` (the value, used as the name) and ``last_updated``
are required: every other field is optional, as the connector reads them with
``.get()`` or tolerates their absence. Unknown fields are kept as received
(``extra="allow"``).
"""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


def _null_is_empty(value: Any) -> Any:
    """The API may send ``null`` for an empty list."""
    return [] if value is None else value


class IndicatorLabel(BaseModel):
    """A label of the indicator, e.g. ``MaliciousConfidence/High``, ``Malware/Emotet``.

    The connector reads ``name`` (``labels.py:56`` ``extract_label_names``, and
    ``parse_crowdstrike_labels``, which buckets them into malware families,
    ATT&CK techniques, actors and threat types).
    """

    model_config = ConfigDict(extra="allow")

    name: str | None = None
    created_on: datetime | None = None  # Unix timestamp; real records
    last_valid_on: datetime | None = None  # Unix timestamp; real records


class IndicatorRelation(BaseModel):
    """An indicator related to this one (``include_relations``, on by default).

    Never seen populated: keys from the API ``domain.IndicatorRelation`` schema,
    all optional and loosely typed.
    """

    model_config = ConfigDict(extra="allow")

    id: str | None = None
    indicator: str | None = None
    type: str | None = None
    created_date: datetime | None = None
    last_valid_date: datetime | None = None


class SlugValue(BaseModel):
    """A ``{id, slug, value}`` entity of an actor: motivation, objective, country..."""

    model_config = ConfigDict(extra="allow")

    id: int | None = None
    slug: str | None = None
    value: str | None = None


class RelatedActor(BaseModel):
    """Full actor record resolved from a name of ``actors``.

    Typed with the keys ``related_actors/builder.py`` reads to build the
    intrusion set; the rest of the actor record is kept as received.
    """

    model_config = ConfigDict(extra="allow")

    id: int | None = None  # builder.py:246, external id
    name: str | None = None  # builder.py:151, required by the builder
    slug: str | None = None  # related_actors/importer.py:74, name matching
    url: str | None = None  # builder.py:247, external reference
    description: str | None = None  # builder.py:156, first choice
    short_description: str | None = None  # builder.py:156, second choice
    known_as: str | None = None  # builder.py:82, comma-separated aliases
    aliases: str | list[Any] | None = None  # builder.py:82, preferred over known_as
    first_activity_date: datetime | None = None  # builder.py:162, first_seen
    last_activity_date: datetime | None = None  # builder.py:166, last_seen
    last_modified_date: datetime | None = None  # actor entity
    motivations: list[SlugValue] = Field(default_factory=list)  # builder.py:190
    objectives: list[SlugValue] = Field(default_factory=list)  # builder.py:229, goals

    # Actor entity (GetIntelActorEntities __full__), not read for indicators.
    # The complex ones stay loose: the actor provider types them.
    rich_text_description: str | None = None
    actor_type: str | None = None
    created_date: datetime | None = None  # Unix timestamp
    active: bool | None = None
    notify_users: bool | None = None
    status: str | None = None
    animal_classifier: str | None = None
    origins: list[SlugValue] = Field(default_factory=list)
    target_countries: list[SlugValue] = Field(default_factory=list)
    target_industries: list[SlugValue] = Field(default_factory=list)
    target_regions: list[SlugValue] = Field(default_factory=list)
    capability: dict[str, Any] | None = None
    capabilities: list[Any] = Field(default_factory=list)
    kill_chain: dict[str, Any] | None = None
    ecrime_kill_chain: dict[str, Any] | None = None
    image: dict[str, Any] | None = None
    thumbnail: dict[str, Any] | None = None
    uses_threats: list[Any] = Field(default_factory=list)
    develops_threats: list[Any] = Field(default_factory=list)

    @field_validator("first_activity_date", "last_activity_date", mode="before")
    @classmethod
    def _unset_activity_date(cls, value: Any) -> Any:
        """A timestamp of 0 or less means unknown, as in builder.py:162-167."""
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value <= 0:
            return None
        return value

    @field_validator(
        "motivations",
        "objectives",
        "origins",
        "target_countries",
        "target_industries",
        "target_regions",
        "capabilities",
        "uses_threats",
        "develops_threats",
        mode="before",
    )
    @classmethod
    def _null_list_is_empty(cls, value: Any) -> Any:
        return _null_is_empty(value)


class CrowdStrikeIndicator(BaseModel):
    """Full indicator record, with the actor records its actor names resolve to."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    # Required: identity, value and change date.
    id: str  # e.g. "domain_evil.example"; connector: importer.py:544
    indicator: str  # the value; builder.py:353, 426 (pattern, name)
    last_updated: datetime  # Unix timestamp; importer.py:521, builder.py:439 (modified)

    # Enrichment: QueryIntelActorEntities by name for each of ``actors``.
    resolved_actors: list[RelatedActor] = Field(default_factory=list)  # importer.py:696-703

    # Read by the connector.
    marker: str | None = Field(default=None, alias="_marker")  # importer.py:180, cursor
    type: str | None = None  # builder.py:151, observable factory (domain, url, hash_sha256...)
    published_date: datetime | None = None  # Unix timestamp; builder.py:432 (valid_from), importer.py:580
    labels: list[IndicatorLabel] = Field(default_factory=list)  # importer.py:622, builder.py:344
    malicious_confidence: str | None = None  # importer.py:689: high, medium, low, unverified
    threat_types: list[str] = Field(default_factory=list)  # importer.py:645, indicator_types
    domain_types: list[str] = Field(default_factory=list)  # importer.py:647, indicator_types
    ip_address_types: list[str] = Field(default_factory=list)  # importer.py:648, indicator_types
    actors: list[str] = Field(default_factory=list)  # importer.py:698, actor names to resolve
    kill_chains: list[str] = Field(default_factory=list)  # builder.py:163, kill chain phases
    targets: list[str] = Field(default_factory=list)  # builder.py:258, sectors
    vulnerabilities: list[str] = Field(default_factory=list)  # builder.py:285, CVE names

    # Documented by the API, not read by the connector.
    deleted: bool | None = None
    malware_families: list[str] = Field(default_factory=list)  # the connector reads labels instead
    reports: list[str] = Field(default_factory=list)  # report slugs
    relations: list[IndicatorRelation] = Field(default_factory=list)

    @field_validator(
        "labels",
        "threat_types",
        "domain_types",
        "ip_address_types",
        "actors",
        "kill_chains",
        "targets",
        "vulnerabilities",
        "malware_families",
        "reports",
        "relations",
        "resolved_actors",
        mode="before",
    )
    @classmethod
    def _null_list_is_empty(cls, value: Any) -> Any:
        return _null_is_empty(value)
