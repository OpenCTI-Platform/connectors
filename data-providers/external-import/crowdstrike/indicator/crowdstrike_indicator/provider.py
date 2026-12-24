"""CrowdStrike Falcon Intelligence indicators as a StixDataProvider.

Polling rules (shared by every provider):

- a poll is all or nothing: it pages until the result set is exhausted, or
  raises; the caller then keeps its cursor and runs the whole poll again;
- the next cursor is the time the poll started minus POLL_OVERLAP, which
  absorbs clock drift and indexing lag; ids seen again are harmless;
- the listing is sorted on the indicator id, which never changes, and paged
  by key (``id:>'<last id of the previous page>'``), not by offset: an
  indicator updated during the poll keeps its place, so a poll can return an
  id twice but never skip one. Key paging also avoids the offset limit of the
  API (offset + limit < 50000), far below the volume of a 30-day poll;
- the result set ends on an empty page, or when a page holds every id the
  query still matches (``meta.pagination.total``);
- ids are returned once per poll.
"""

import logging
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Self

from shared.stix_data_provider import PollResult, StixDataProvider
from shared.transformer import StixObjectCreator
from stix2 import Bundle, MemoryStore
from stix2.v21.base import _STIXBase21

from crowdstrike_indicator.client import CrowdStrikeAPIError, CrowdStrikeIndicatorsClient
from crowdstrike_indicator.models import CrowdStrikeIndicator
from crowdstrike_indicator.settings import CrowdStrikeIndicatorsSettings
from crowdstrike_indicator.transform import (
    IndicatorCreator,
    IntrusionSetsCreator,
    MalwareCreator,
    MitreAttackCreator,
    ObservableCreator,
    SectorsCreator,
    VulnerabilitiesCreator,
    link_attack_patterns_to_indicator,
    link_intrusion_sets_to_indicator,
    link_malware_to_indicator,
    link_observable_to_indicator,
    link_vulnerabilities_to_indicator,
)

LOGGER = logging.getLogger(__name__)

POLL_OVERLAP = timedelta(minutes=5)
DEFAULT_LOOKBACK = timedelta(days=30)
PAGE_SIZE = 10000  # maximum of QueryIntelIndicatorIds
SORT = "id|asc"


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _as_utc(moment: datetime) -> datetime:
    """A date without time zone is taken as UTC."""
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment


def _fql_string(value: str) -> str:
    """Quoted FQL string literal."""
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _compact(name: Any) -> str:
    """``Fancy Bear``, ``fancy-bear`` and ``FANCYBEAR`` all give ``FANCYBEAR``."""
    return "".join(char for char in str(name or "").upper() if char not in " -_")


def _best_actor(name: str, actors: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The actor whose name or slug is ``name``, else the most recent one.

    As the connector (related_actors/importer.py:69-77), but the names are
    compared without spaces, hyphens and underscores: indicators carry
    ``FANCYBEAR`` for the actor named ``FANCY BEAR``, slug ``fancy-bear``.
    """
    if not actors:
        return None
    wanted = _compact(name)
    for actor in actors:
        if wanted in (_compact(actor.get("name")), _compact(actor.get("slug"))):
            return actor
    return actors[0]


class CrowdStrikeIndicatorsDataProvider(
    StixDataProvider[CrowdStrikeIndicator, CrowdStrikeIndicatorsSettings]
):
    def __init__(
        self,
        client: CrowdStrikeIndicatorsClient,
        start_date: datetime | None = None,
        exclude_types: list[str] | None = None,
        now: Callable[[], datetime] = _utc_now,
    ) -> None:
        self.client = client
        self.start_date = start_date
        self.exclude_types = list(exclude_types or [])
        self.now = now
        # Actor name -> resolved actor record (None when unresolved), kept for
        # the life of the provider, as the connector's class-level cache
        # (related_actors/importer.py:15): indicators share few actors.
        self._actors_by_name: dict[str, dict[str, Any] | None] = {}
        self._mitre_attack_unavailable = False

    @classmethod
    def get_settings_type(cls) -> type[CrowdStrikeIndicatorsSettings]:
        return CrowdStrikeIndicatorsSettings

    @classmethod
    def from_settings(cls, config: CrowdStrikeIndicatorsSettings) -> Self:
        client = CrowdStrikeIndicatorsClient.connect(
            client_id=config.client_id.get_secret_value(),
            client_secret=config.client_secret.get_secret_value(),
            base_url=str(config.base_url),
        )
        return cls(
            client=client,
            start_date=config.indicator_start_date,
            exclude_types=config.indicator_exclude_types,
        )

    def _base_filter(self, since: datetime) -> str:
        fql_filter = f"last_updated:>{int(since.timestamp())}"
        if self.exclude_types:
            types = ",".join(_fql_string(indicator_type) for indicator_type in self.exclude_types)
            fql_filter += f"+type:![{types}]"
        return fql_filter

    def poll_new_ids(self, cursor: datetime | None) -> PollResult[datetime]:
        """Ids of the indicators updated after ``cursor``; raise on any error."""
        poll_start = self.now()
        since = _as_utc(cursor or self.start_date or poll_start - DEFAULT_LOOKBACK)
        base_filter = self._base_filter(since)

        ids: dict[str, None] = {}  # ordered set
        after: str | None = None
        while True:
            fql_filter = base_filter if after is None else f"{base_filter}+id:>{_fql_string(after)}"
            page = self.client.query_indicator_ids(fql_filter=fql_filter, sort=SORT, limit=PAGE_SIZE)
            ids.update(dict.fromkeys(page.ids))
            if not page.ids or len(page.ids) >= page.total:
                break
            if page.ids[-1] == after:
                raise CrowdStrikeAPIError(
                    "QueryIntelIndicatorIds", 200, f"paging does not advance past id {after}"
                )
            after = page.ids[-1]

        return PollResult(ids=list(ids), next_cursor=poll_start - POLL_OVERLAP)

    def _resolve_actor(self, name: str) -> dict[str, Any] | None:
        if name not in self._actors_by_name:
            self._actors_by_name[name] = _best_actor(name, self.client.query_actors_by_name(name))
        return self._actors_by_name[name]

    def extract(self, id: str) -> CrowdStrikeIndicator:
        """Full record of one indicator and its resolved actors; raise on any error.

        Actor names that resolve to no actor are left out, as in the connector
        (related_actors/importer.py:65-67); without the permission to read
        actors, no actor is resolved.
        """
        record = self.client.get_indicator(id)
        names = record.get("actors") or []
        resolved: dict[str, dict[str, Any]] = {}  # by actor id: two names may give one actor
        for name in names if isinstance(names, list) else []:
            if not name:
                continue
            actor = self._resolve_actor(str(name))
            if actor is not None:
                resolved.setdefault(str(actor.get("id") or actor.get("name")), actor)
        return CrowdStrikeIndicator.model_validate(
            {**record, "resolved_actors": list(resolved.values())}
        )

    @property
    def name(self) -> str:
        return "CrowdStrike indicators"

    def _mitre_attack_store(self) -> MemoryStore | None:
        """The MITRE ATT&CK store, ``None`` when it cannot be loaded. The attack patterns
        are nice-to-have: the failure is logged once, and not retried for the next
        indicators, so that a bad URL does not download the bundle for every one."""
        if self._mitre_attack_unavailable:
            return None
        try:
            return self.shared_stores["mitre_attack"].get_store()
        except Exception as error:
            self._mitre_attack_unavailable = True
            LOGGER.warning(
                "MITRE ATT&CK dataset unavailable, no attack pattern is built",
                exc_info=error,
            )
            return None

    def get_object_creators(self) -> list[StixObjectCreator[CrowdStrikeIndicator, _STIXBase21]]:
        return [
            IndicatorCreator(),
            ObservableCreator(),
            IntrusionSetsCreator(),
            MalwareCreator(),
            VulnerabilitiesCreator(),
            SectorsCreator(),
            *([MitreAttackCreator(store)] if (store := self._mitre_attack_store()) else []),
        ]

    def add_relationships(self, data: CrowdStrikeIndicator, bundle: Bundle) -> Bundle:
        relationships = [
            *link_observable_to_indicator(data, bundle),
            *link_intrusion_sets_to_indicator(data, bundle),
            *link_malware_to_indicator(data, bundle),
            *link_vulnerabilities_to_indicator(data, bundle),
            *(
                link_attack_patterns_to_indicator(data, bundle, store)
                if (store := self._mitre_attack_store())
                else []
            ),
        ]
        return Bundle(objects=[*bundle.get("objects", []), *relationships], allow_custom=True)
