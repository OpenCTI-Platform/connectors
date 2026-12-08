"""Native data model: a CrowdStrike actor as the Intel API returns it.

Fields are typed from two sources, in this order:

- the connector, which reads them to build the STIX bundle
  (``external-import/crowdstrike/src/crowdstrike_feeds_connector/actor/``
  ``importer.py`` and ``builder.py``, and the helpers of
  ``crowdstrike_feeds_services/utils/__init__.py`` they call);
- the actor entity of ``GetIntelActorEntities`` with ``fields=__full__``
  (doc: https://developer.crowdstrike.com/api-reference/collections/intel/).

Only ``id``, ``name`` and ``last_modified_date`` are required: every other field
is optional, as the connector reads them with ``.get()`` or tolerates their
absence. Unknown fields are kept as received (``extra="allow"``).
"""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator


class SlugValue(BaseModel):
    """A ``{id, slug, value}`` entity: motivation, country, region, industry...

    For countries, ``slug`` is the ISO 3166 alpha-2 code; the connector treats a
    slug longer than two characters as a region, and skips ``unknown``
    (utils/__init__.py:1063 ``create_regions_and_countries_from_entities``).
    """

    model_config = ConfigDict(extra="allow")

    id: int | None = None
    slug: str | None = None
    value: str | None = None


class ThreatFamily(BaseModel):
    """A malware family the actor uses or develops."""

    model_config = ConfigDict(extra="allow")

    family_name: str | None = None  # connector: actor/importer.py:235, builder.py:300


class ImageRef(BaseModel):
    """An image or thumbnail of the actor."""

    model_config = ConfigDict(extra="allow")

    url: str | None = None


class KillChain(BaseModel):
    """CrowdStrike kill chain narrative, plain and rich text (HTML)."""

    model_config = ConfigDict(extra="allow")

    reconnaissance: str | None = None
    weaponization: str | None = None
    delivery: str | None = None
    exploitation: str | None = None
    installation: str | None = None
    command_and_control: str | None = None
    actions_and_objectives: str | None = None
    rich_text_reconnaissance: str | None = None
    rich_text_weaponization: str | None = None
    rich_text_delivery: str | None = None
    rich_text_exploitation: str | None = None
    rich_text_installation: str | None = None
    rich_text_command_and_control: str | None = None
    rich_text_actions_and_objectives: str | None = None


class ECrimeKillChain(BaseModel):
    """CrowdStrike eCrime kill chain narrative, plain and rich text (HTML)."""

    model_config = ConfigDict(extra="allow")

    attribution: str | None = None
    crimes: str | None = None
    customers: str | None = None
    exploitation: str | None = None
    marketing: str | None = None
    monetization: str | None = None
    services_offered: str | None = None
    services_used: str | None = None
    technical_tradecraft: str | None = None
    victims: str | None = None
    rich_text_attribution: str | None = None
    rich_text_crimes: str | None = None
    rich_text_customers: str | None = None
    rich_text_exploitation: str | None = None
    rich_text_marketing: str | None = None
    rich_text_monetization: str | None = None
    rich_text_services_offered: str | None = None
    rich_text_services_used: str | None = None
    rich_text_technical_tradecraft: str | None = None
    rich_text_victims: str | None = None


class CrowdStrikeActor(BaseModel):
    """Full actor record, with the ATT&CK techniques CrowdStrike links to it."""

    model_config = ConfigDict(extra="allow")

    # Required: identity and change date.
    id: int  # connector: actor/importer.py:188, builder.py:101 (external id)
    name: str  # connector: builder.py:121 (intrusion set name), :156 (alias)
    last_modified_date: datetime  # Unix timestamp; connector: importer.py:133

    # Enrichment: QueryMitreAttacks resources, "<actor>_<tactic>_<technique>".
    ttp_ids: list[str] = Field(default_factory=list)  # connector: importer.py:295

    # Read by the connector.
    url: str | None = None  # builder.py:98 (external reference)
    description: str | None = None  # builder.py:138, first choice
    rich_text_description: str | None = None  # builder.py:139, HTML, second choice
    short_description: str | None = None  # builder.py:140, third choice
    known_as: str | None = None  # builder.py:157, comma-separated aliases
    first_activity_date: datetime | None = None  # builder.py:80, first_seen
    last_activity_date: datetime | None = None  # builder.py:81, last_seen
    motivations: list[SlugValue] = Field(default_factory=list)  # builder.py:179, motivations and labels
    actor_type: str | None = None  # utils/__init__.py:506, label
    origins: list[SlugValue] = Field(default_factory=list)  # builder.py:216, originates-from
    target_countries: list[SlugValue] = Field(default_factory=list)  # builder.py:225, targets
    target_industries: list[SlugValue] = Field(default_factory=list)  # builder.py:237, sectors
    uses_threats: list[ThreatFamily] = Field(default_factory=list)  # importer.py:230, uses
    develops_threats: list[ThreatFamily] = Field(default_factory=list)  # importer.py:231

    # Documented by the API, not read by the connector.
    slug: str | None = None
    created_date: datetime | None = None  # Unix timestamp
    active: bool | None = None
    notify_users: bool | None = None
    status: str | None = None
    animal_classifier: str | None = None  # e.g. "BEAR", "SPIDER"
    target_regions: list[SlugValue] = Field(default_factory=list)
    objectives: list[SlugValue] = Field(default_factory=list)
    capability: SlugValue | None = None
    capabilities: list[Any] = Field(default_factory=list)
    kill_chain: KillChain | None = None
    ecrime_kill_chain: ECrimeKillChain | None = None
    image: ImageRef | None = None
    thumbnail: ImageRef | None = None
    entitlements: list[Any] = Field(default_factory=list)
    group: dict[str, Any] | None = None
    region: dict[str, Any] | None = None
    sells_threats: list[Any] = Field(default_factory=list)
    supports: list[Any] = Field(default_factory=list)
    is_supported_by: list[Any] = Field(default_factory=list)
    has_subgroup: list[Any] = Field(default_factory=list)
    is_subgroup_of: list[Any] = Field(default_factory=list)
    has_successor: list[Any] = Field(default_factory=list)
    is_successor_of: list[Any] = Field(default_factory=list)
    in_reports: list[Any] = Field(default_factory=list)
    uses_vulnerabilities: list[Any] = Field(default_factory=list)
    recent_alerting: int | float | None = None
    description_length: int | None = None
    develops_threats_count: int | None = None
    has_subgroup_actors_count: int | None = None
    has_successor_actors_count: int | None = None
    in_reports_count: int | None = None
    is_subgroup_of_actors_count: int | None = None
    is_successor_of_actors_count: int | None = None
    is_supported_by_actors_count: int | None = None
    sells_threats_count: int | None = None
    supports_actors_count: int | None = None
    uses_distinct_indicators_count: int | None = None
    uses_indicators_count: int | None = None
    uses_mitre_attacks_count: int | None = None
    uses_mitre_tactics_count: int | None = None
    uses_mitre_techniques_count: int | None = None
    uses_threats_count: int | None = None
    vulnerabilities_count: int | None = None

    @field_validator("first_activity_date", "last_activity_date", mode="before")
    @classmethod
    def _unset_activity_date(cls, value: Any) -> Any:
        """A timestamp of 0 or less means unknown, as in builder.py:83-86."""
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value <= 0:
            return None
        return value

    @field_validator(
        "motivations",
        "origins",
        "target_countries",
        "target_industries",
        "target_regions",
        "objectives",
        "uses_threats",
        "develops_threats",
        "capabilities",
        mode="before",
    )
    @classmethod
    def _null_list_is_empty(cls, value: Any) -> Any:
        """The API may send ``null`` for an empty list (builder.py:179, 216...)."""
        return [] if value is None else value
