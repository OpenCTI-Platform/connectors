"""CrowdStrike Falcon Intelligence actors as a StixDataProvider.

Polling rules (shared by every provider):

- a poll is all or nothing: it pages until the result set is exhausted, or
  raises; the caller then keeps its cursor and runs the whole poll again;
- the next cursor is the time the poll started minus POLL_OVERLAP, which
  absorbs clock drift and indexing lag; ids seen again are harmless;
- the listing is sorted on the actor id, which never changes: an actor updated
  during the poll keeps its place, so offset paging can return an id twice
  but never skip one;
- ids are returned once per poll.
"""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Self

from shared.stix_data_provider import PollResult, StixDataProvider
from shared.transformer import StixObjectCreator
from stix2 import Bundle
from stix2.v21.base import _STIXBase21

from crowdstrike_actor.client import CrowdStrikeActorsClient
from crowdstrike_actor.models import CrowdStrikeActor
from crowdstrike_actor.settings import CrowdStrikeActorsSettings
from crowdstrike_actor.transform import (
    AttackPatternsCreator,
    IntrusionSetCreator,
    LocationsCreator,
    MalwareCreator,
    SectorsCreator,
    link_attack_patterns_to_intrusion_set,
    link_locations_to_intrusion_set,
    link_malware_to_intrusion_set,
    link_sectors_to_intrusion_set,
)

POLL_OVERLAP = timedelta(minutes=5)
DEFAULT_LOOKBACK = timedelta(days=30)
PAGE_SIZE = 5000  # maximum of QueryIntelActorIds
SORT = "id|asc"


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _as_utc(moment: datetime) -> datetime:
    """A date without time zone is taken as UTC."""
    return moment.replace(tzinfo=UTC) if moment.tzinfo is None else moment


class CrowdStrikeActorsDataProvider(
    StixDataProvider[CrowdStrikeActor, CrowdStrikeActorsSettings]
):
    def __init__(
        self,
        client: CrowdStrikeActorsClient,
        start_date: datetime | None = None,
        now: Callable[[], datetime] = _utc_now,
    ) -> None:
        self.client = client
        self.start_date = start_date
        self.now = now

    @classmethod
    def get_settings_type(cls) -> type[CrowdStrikeActorsSettings]:
        return CrowdStrikeActorsSettings

    @classmethod
    def from_settings(cls, config: CrowdStrikeActorsSettings) -> Self:
        client = CrowdStrikeActorsClient.connect(
            client_id=config.client_id.get_secret_value(),
            client_secret=config.client_secret.get_secret_value(),
            base_url=str(config.base_url),
        )
        return cls(client=client, start_date=config.actor_start_date)

    def poll_new_ids(self, cursor: datetime | None) -> PollResult[datetime]:
        """Ids of the actors modified after ``cursor``; raise on any error."""
        poll_start = self.now()
        since = _as_utc(cursor or self.start_date or poll_start - DEFAULT_LOOKBACK)
        fql_filter = f"last_modified_date:>{int(since.timestamp())}"

        ids: dict[str, None] = {}  # ordered set
        offset = 0
        while True:
            page = self.client.query_actor_ids(
                fql_filter=fql_filter, sort=SORT, limit=PAGE_SIZE, offset=offset
            )
            ids.update(dict.fromkeys(page.ids))
            offset += len(page.ids)
            if not page.ids or offset >= page.total:
                break

        return PollResult(ids=list(ids), next_cursor=poll_start - POLL_OVERLAP)

    def extract(self, id: str) -> CrowdStrikeActor:
        """Full record of one actor and its ATT&CK technique ids; raise on any error."""
        record = self.client.get_actor(id)
        ttp_ids = self.client.query_mitre_attacks(id)
        return CrowdStrikeActor.model_validate({**record, "ttp_ids": ttp_ids})

    @property
    def name(self) -> str:
        return "CrowdStrike actors"

    def get_object_creators(
        self,
    ) -> list[StixObjectCreator[CrowdStrikeActor, _STIXBase21]]:
        return [
            IntrusionSetCreator(),
            LocationsCreator(),
            SectorsCreator(),
            AttackPatternsCreator(),
            MalwareCreator(),
        ]

    def add_relationships(self, data: CrowdStrikeActor, bundle: Bundle) -> Bundle:
        relationships = [
            *link_locations_to_intrusion_set(data, bundle),
            *link_sectors_to_intrusion_set(data, bundle),
            *link_attack_patterns_to_intrusion_set(data, bundle),
            *link_malware_to_intrusion_set(data, bundle),
        ]
        return Bundle(objects=[*bundle.get("objects", []), *relationships])
