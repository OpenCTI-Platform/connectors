"""OpenCTI CrowdStrike actor importer module."""

from datetime import datetime
from typing import TYPE_CHECKING, Any, Dict, Generator, List, Optional

from crowdstrike_feeds_connector.related_actors.importer import (
    RelatedActorImporter,
)
from crowdstrike_feeds_services.client.actors import ActorsAPI
from crowdstrike_feeds_services.utils import (
    create_attack_pattern,
    create_malware,
    datetime_to_timestamp,
    paginate,
    timestamp_to_datetime,
)
from stix2 import Bundle, Identity, MarkingDefinition

from ..importer import BaseImporter
from .builder import ActorBundleBuilder

if TYPE_CHECKING:
    from crowdstrike_feeds_connector import ConnectorSettings
    from crowdstrike_feeds_services.utils.attack_lookup import AttackTechniqueLookup
    from pycti import OpenCTIConnectorHelper


class ActorImporter(BaseImporter):
    """CrowdStrike actor importer."""

    _NAME = "Actor"

    _LATEST_ACTOR_TIMESTAMP = "latest_actor_timestamp"

    def __init__(
        self,
        config: "ConnectorSettings",
        helper: "OpenCTIConnectorHelper",
        author: Identity,
        default_latest_timestamp: int,
        tlp_marking: MarkingDefinition,
        attack_lookup: Optional["AttackTechniqueLookup"] = None,
    ) -> None:
        """Initialize CrowdStrike actor importer."""
        super().__init__(config, helper, author, tlp_marking)
        self.actors_api_cs = ActorsAPI(config, helper)
        self.default_latest_timestamp = default_latest_timestamp
        self.attack_lookup = attack_lookup

    def run(self, state: Dict[str, Any]) -> Dict[str, Any]:
        """Run importer."""
        self._info("Running actor importer with state: {0}...", state)

        fetch_timestamp = state.get(
            self._LATEST_ACTOR_TIMESTAMP, self.default_latest_timestamp
        )

        self.current_state = state.copy()

        new_state = state.copy()

        latest_actor_created_timestamp = None

        for actors_batch in self._fetch_actors(fetch_timestamp):
            if not actors_batch:
                break

            latest_actor_created_datetime = self._process_actors(actors_batch)

            if latest_actor_created_datetime is not None:
                latest_actor_created_timestamp = datetime_to_timestamp(
                    latest_actor_created_datetime
                )

                new_state[self._LATEST_ACTOR_TIMESTAMP] = latest_actor_created_timestamp
                self._set_state(new_state)

        latest_actor_timestamp = latest_actor_created_timestamp or fetch_timestamp

        self._info(
            "Actor importer completed, latest fetch {0}.",
            timestamp_to_datetime(latest_actor_timestamp),
        )

        return {self._LATEST_ACTOR_TIMESTAMP: latest_actor_timestamp}

    def _fetch_actors(self, start_timestamp: int) -> Generator[List, None, None]:
        limit = 50
        sort = "last_modified_date|asc"
        fql_filter = f"last_modified_date:>{start_timestamp}"
        fields = ["__full__"]

        paginated_query = paginate(self._query_actor_entities)

        return paginated_query(
            limit=limit, sort=sort, fql_filter=fql_filter, fields=fields
        )

    def _query_actor_entities(
        self,
        limit: int = 50,
        offset: int = 0,
        sort: Optional[str] = None,
        fql_filter: Optional[str] = None,
        fields: Optional[List[str]] = None,
    ):
        self._info(
            "Query actors limit: {0}, offset: {1}, sort: {2}, filter: {3}, fields: {4}",
            limit,
            offset,
            sort,
            fql_filter,
            fields,
        )

        actors = self.actors_api_cs.get_combined_actor_entities(
            limit=limit,
            offset=offset,
            sort=sort,
            fql_filter=fql_filter,
            fields=fields,
            raise_on_error=True,
        )

        return actors

    def _process_actors(self, actors: List) -> Optional[datetime]:
        actor_count = len(actors)
        self._info("Processing {0} actors...", actor_count)

        latest_modified_timestamp: int | None = None

        for actor in actors:
            self._process_actor(actor)

            modified_date = actor.get("last_modified_date")
            if modified_date is None:
                self._warning(
                    "Missing last_modified_date for actor {0} ({1})",
                    actor.get("name"),
                    actor.get("id"),
                )
                continue

            # CrowdStrike returns dates as timestamps; normalize to int for comparisons.
            try:
                modified_ts = int(modified_date)
            except (TypeError, ValueError):
                self._warning(
                    "Invalid last_modified_date for actor {0} ({1}): {2}",
                    actor.get("name"),
                    actor.get("id"),
                    modified_date,
                )
                continue

            if (
                latest_modified_timestamp is None
                or modified_ts > latest_modified_timestamp
            ):
                latest_modified_timestamp = modified_ts

        RelatedActorImporter._resolved_actor_entity_cache.update(
            {
                a.get("id"): a.get("name")
                for a in actors
                if a.get("id") is not None and a.get("name") is not None
            }
        )

        self.helper.connector_logger.debug(
            "Actor batch processed",
            {
                "count": actor_count,
                "latest_modified_timestamp": latest_modified_timestamp,
            },
        )

        self._info(
            "Processing actors completed (imported: {0}, latest: {1})",
            actor_count,
            latest_modified_timestamp,
        )

        if latest_modified_timestamp is None:
            return None

        return timestamp_to_datetime(latest_modified_timestamp)

    def _process_actor(self, actor) -> None:
        self._info("Processing actor {0} ({1})...", actor["name"], actor["id"])

        actor_bundle = self._create_actor_bundle(actor)

        self._send_bundle(actor_bundle)

    def _create_actor_bundle(self, actor) -> Bundle:
        author = self.author
        source_name = self._source_name()
        object_marking_refs = [self.tlp_marking]
        confidence_level = self._confidence_level()

        attack_patterns = self._get_and_create_attack_patterns(actor)

        malware = self._get_and_create_malware(actor)

        # MVP3
        bundle_builder = ActorBundleBuilder(
            actor,
            author,
            source_name,
            object_marking_refs,
            confidence_level,
            attack_patterns,
            malware,
        )
        return bundle_builder.build()

    def _get_and_create_malware(self, actor) -> List:
        """Get malware from actor data and create Malware entities."""
        try:
            actor_id = actor["id"]
            actor_name = actor["name"]

            self._info(
                "Processing malware for actor: {0} (ID: {1})",
                actor_name,
                actor_id,
            )

            all_family_names = set()

            uses_threats = actor.get("uses_threats")
            develops_threats = actor.get("develops_threats")

            if uses_threats:
                for threat in uses_threats:
                    family_name = threat.get("family_name")
                    if family_name:
                        all_family_names.add(family_name)

            if develops_threats:
                for threat in develops_threats:
                    family_name = threat.get("family_name")
                    if family_name:
                        all_family_names.add(family_name)

            if not all_family_names:
                self._info("No malware families found for actor: {0}", actor_name)
                return []

            malware_entities = [
                create_malware(
                    name=family_name,
                    created_by=self.author,
                    is_family=True,
                    confidence=self._confidence_level(),
                    object_markings=[self.tlp_marking],
                )
                for family_name in all_family_names
            ]

            self._info(
                "Created {0} Malware entities for actor: {1}",
                len(malware_entities),
                actor_name,
            )
            return malware_entities

        except Exception as err:
            self.helper.connector_logger.warning(
                "[WARNING] Failed to retrieve and process malware for actor.",
                {
                    "error": err,
                    "actor_id": actor.get("id"),
                    "actor_name": actor.get("name"),
                },
            )
            return []

    def _get_and_create_attack_patterns(self, actor) -> List:
        """Get MITRE ATT&CK TTPs and create AttackPattern entities."""
        try:
            actor_id = actor["id"]
            actor_name = actor["name"]

            self._info(
                "Fetching MITRE ATT&CK TTPs for actor: {0} (ID: {1})",
                actor_name,
                actor_id,
            )

            ttps_response = self.actors_api_cs.query_mitre_attacks(actor_id)
            if not ttps_response:
                self._info("No MITRE ATT&CK response for actor: {0}", actor_name)
                return []

            ttp_ids = ttps_response.get("resources", [])

            if not ttp_ids:
                self._info("No TTPs found for actor: {0}", actor_name)
                return []

            self._info("Retrieved {0} TTPs for actor: {1}", len(ttp_ids), actor_name)

            technique_ids = set()
            for ttp_id in ttp_ids:
                if not isinstance(ttp_id, str):
                    self._warning(
                        "Skipping invalid MITRE ATT&CK TTP entry for actor {0}: {1!r}",
                        actor_name,
                        ttp_id,
                    )
                    continue
                parts = ttp_id.split("_")
                if len(parts) >= 3 and parts[2].startswith("T"):
                    technique_ids.add(parts[2])

            # The actor TTPs only carry the technique ID. A technique that the ATT&CK
            # dataset does not resolve would be named after its ID, and the malware
            # importer, which receives the name, would rename it back: skip it, as the
            # indicator importer does.
            techniques = [
                self.attack_lookup.lookup_technique_by_mitre_id(technique_id)
                for technique_id in technique_ids
                if self.attack_lookup
            ]
            attack_patterns = [
                create_attack_pattern(
                    name=technique.name,
                    mitre_id=technique.mitre_id,
                    created_by=self.author,
                    object_markings=[self.tlp_marking],
                    attack_lookup=self.attack_lookup,
                )
                for technique in techniques
                if technique is not None
            ]
            skipped_count = len(technique_ids) - len(attack_patterns)
            if skipped_count:
                self._info(
                    "Skipped {0} TTPs not found in the ATT&CK dataset for actor: {1}",
                    skipped_count,
                    actor_name,
                )

            self._info(
                "Created {0} AttackPattern entities for actor: {1}",
                len(attack_patterns),
                actor_name,
            )
            return attack_patterns

        except Exception as err:
            self.helper.connector_logger.error(
                "[ERROR] Failed to retrieve and process TTPs for actor.",
                {
                    "error": err,
                    "actor_id": actor.get("id"),
                    "actor_name": actor.get("name"),
                },
            )
            raise
