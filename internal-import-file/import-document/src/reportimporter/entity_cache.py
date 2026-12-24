"""Keep the entities to look for in documents between two files.

Listing every campaign, identity, country, malware... of the platform used to
happen for every file, and on a large platform it can take longer than parsing
the file. The cache lists them all once, then for each file only fetches the
entities updated since, and lists them all again when the TTL expires.

Between two full loads, the cache misses what the updates cannot show:

- An entity deleted or merged stays in the cache. The connector calls
  `invalidate()` when it finds one, so that it is not matched again.
- An entity that stops matching the config filter, without being updated,
  stays in the cache.
- An entity whose ``updated_at`` is older than the newest one seen minus
  `UPDATE_LOOKBACK` when it becomes visible is missed.
"""

import time
from datetime import datetime, timedelta, timezone
from typing import Callable, Dict, List, Optional, Tuple

from pycti import OpenCTIConnectorHelper
from reportimporter.entity_matcher import EntityMatcher
from reportimporter.models import Entity, EntityConfig

# Fetch again the entities updated shortly before the newest one already seen:
# an entity can be indexed after a more recent one, and fetching it twice is
# harmless.
UPDATE_LOOKBACK = timedelta(minutes=1)


def _parse_platform_date(value: Optional[str]) -> Optional[datetime]:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def _same_entity(cached: Optional[Entity], listed: Entity) -> bool:
    # Names come from a set, so their order can differ between two listings.
    return (
        cached is not None
        and cached.name == listed.name
        and set(cached.patterns) == set(listed.patterns)
        and cached.omit_match_in == listed.omit_match_in
    )


def _updated_since_filter(base_filter: Optional[Dict], since: datetime) -> Dict:
    updated_since = {
        "key": "updated_at",
        "values": [since.isoformat()],
        "operator": "gt",
    }
    return {
        "mode": "and",
        "filters": [updated_since],
        "filterGroups": [base_filter] if base_filter else [],
    }


class EntityCache:
    """The entities to look for in documents, with their matcher.

    Not thread-safe: the connector handles one message at a time, and only
    its message handler uses the cache.
    """

    def __init__(
        self,
        helper: OpenCTIConnectorHelper,
        entity_configs: List[EntityConfig],
        ttl: timedelta,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.helper = helper
        self.entity_configs = entity_configs
        self.ttl = ttl
        self._clock = clock
        # Config name -> standard_id -> entity
        self._entities: Dict[str, Dict[str, Entity]] = {}
        self._loaded_at: Optional[float] = None
        self._newest_update: Optional[datetime] = None
        self._snapshot: Optional[Tuple[List[Entity], EntityMatcher]] = None

    def get(self) -> Tuple[List[Entity], EntityMatcher]:
        """Return the entities to look for and their matcher, up to date."""
        if (
            self._loaded_at is None
            or self.ttl <= timedelta(0)
            or self._clock() - self._loaded_at >= self.ttl.total_seconds()
        ):
            self._load_all()
        else:
            self._load_updates()

        if self._snapshot is None:
            entities = [
                entity
                for config in self.entity_configs
                for entity in self._entities.get(config.name, {}).values()
            ]
            self._snapshot = (entities, EntityMatcher(entities))
        return self._snapshot

    def invalidate(self, standard_id: str) -> None:
        """Stop matching an entity that can no longer be read."""
        for entities in self._entities.values():
            if entities.pop(standard_id, None) is not None:
                self._snapshot = None

    def _load_all(self) -> None:
        # Fetch everything before replacing anything: if a request fails, the
        # cache stays as it was and the next call tries again.
        fetched = [
            (config, self._list(config, config.filter))
            for config in self.entity_configs
        ]
        self._entities = {}
        self._newest_update = None
        for config, items in fetched:
            self._entities[config.name] = {}
            self._merge(config, items)
        self._loaded_at = self._clock()
        self._snapshot = None
        self.helper.connector_logger.info(
            "Entities to look for loaded",
            {"count": sum(len(entities) for entities in self._entities.values())},
        )

    def _load_updates(self) -> None:
        if self._newest_update is None:
            # Nothing seen yet: no date to start from, and nothing to lose by
            # listing everything again.
            self._load_all()
            return
        since = self._newest_update - UPDATE_LOOKBACK
        # Fetch every type before merging any: merging moves the date the
        # next updates are fetched from, which a failed request for a later
        # type must not do.
        fetched = [
            (config, self._list(config, _updated_since_filter(config.filter, since)))
            for config in self.entity_configs
        ]
        changed = sum(self._merge(config, items) for config, items in fetched)
        if changed:
            self.helper.connector_logger.debug(
                "Entities to look for updated", {"count": changed}
            )

    def _list(self, config: EntityConfig, filters: Optional[Dict]) -> List[Dict]:
        try:
            api = getattr(self.helper.api, config.stix_class)
        except AttributeError as err:
            raise NotImplementedError(
                f"Selected parser format is not supported: {config.stix_class}"
            ) from err
        return api.list(
            getAll=True,
            filters=filters,
            customAttributes=f"{config.custom_attributes}\nupdated_at",
        )

    def _merge(self, config: EntityConfig, items: List[Dict]) -> int:
        """Merge listed entities into the cache, and count those that changed.

        The matcher is rebuilt only when one did: the update lookback fetches
        the newest entities again for every file, most often unchanged.
        """
        entities = self._entities.setdefault(config.name, {})
        changed = 0
        for item in items:
            standard_id = item.get("standard_id")
            if not standard_id:
                # Nothing to report a match with, nor to keep the entity under.
                self.helper.connector_logger.warning(
                    "Entity to look for skipped: it has no standard_id",
                    {"config": config.name, "id": item.get("id")},
                )
                continue
            updated_at = _parse_platform_date(item.get("updated_at"))
            if updated_at and (
                self._newest_update is None or updated_at > self._newest_update
            ):
                self._newest_update = updated_at
            converted = config.convert_to_entity([item], self.helper)
            if converted:
                if not _same_entity(entities.get(standard_id), converted[0]):
                    entities[standard_id] = converted[0]
                    changed += 1
            # Every name of the entity is now excluded: stop matching it.
            elif entities.pop(standard_id, None) is not None:
                changed += 1
        if changed:
            self._snapshot = None
        return changed
