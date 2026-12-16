"""Imports a team's HC IntelLab entities into OpenCTI.

Each run reads the Data API page by page and sends one bundle per page:

- The first run, and then one run every `full_sync_period`, reads every entity.
- The other runs pass the `syncedAt` of the last sync as `updatedSince`, so only
  what changed is read. The first page of such a run also lists the entities
  deleted since then, handled as the `deletions` setting says.

The Data API already returns STIX 2.1. This processor only adds the author and
the TLP marking to HC IntelLab's own objects. MITRE ATT&CK objects (linked groups,
software and techniques) keep MITRE's ids and are left as they are, so they merge
with the objects of OpenCTI's MITRE connector.
"""

from __future__ import annotations

import copy
from collections.abc import Generator, Iterable
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from connector.settings import ConnectorSettings
from connector.state import ConnectorState
from connectors_sdk import BaseDataProcessor
from connectors_sdk.models import OrganizationAuthor, TLPMarking
from hc_intellab_client import DataApiPage, DeletedEntity, HcIntellabClient

if TYPE_CHECKING:
    from pycti import OpenCTIConnectorHelper

# STIX Cyber-observable types the Data API can return. They take a marking but no author.
OBSERVABLE_TYPES = {
    "ipv4-addr",
    "ipv6-addr",
    "domain-name",
    "url",
    "email-addr",
    "file",
}

# Types that may be MITRE ATT&CK objects linked to an entity
ATTACK_TYPES = {"intrusion-set", "attack-pattern", "malware", "tool"}


def is_mitre_object(stix_object: dict[str, Any]) -> bool:
    """Whether an object is a MITRE ATT&CK record rather than one of the team's own."""
    return stix_object.get("type") in ATTACK_TYPES and any(
        reference.get("source_name") == "mitre-attack"
        for reference in stix_object.get("external_references", [])
    )


class EntitiesProcessor(BaseDataProcessor[ConnectorSettings, ConnectorState]):
    """Reads the team's entities from the Data API and sends them to OpenCTI."""

    work_name = "HC IntelLab entities import"

    def __init__(self, now=lambda: datetime.now(timezone.utc)) -> None:
        """Args:
        now: Returns the current time. Replaced in tests.
        """
        self._now = now
        self._full_sync = False
        self._updated_since: datetime | None = None

    def inject_dependencies(
        self,
        settings: ConnectorSettings,
        helper: OpenCTIConnectorHelper,
        state: ConnectorState,
    ) -> None:
        """Keep the helper as well: deletions go through the OpenCTI API."""
        super().inject_dependencies(settings=settings, helper=helper, state=state)
        self.helper = helper

    def post_init(self) -> None:
        """Build the API client and the author and marking shared by every object."""
        config = self.settings.hc_intellab
        self.client = HcIntellabClient(
            api_url=str(config.api_url),
            export_key=config.export_key.get_secret_value(),
        )
        self.author = OrganizationAuthor(name=config.author_name).to_stix2_object()
        self.tlp_marking = TLPMarking(level=config.tlp_level).to_stix2_object()

    # ------------------------------------------------------------------
    # Collect
    # ------------------------------------------------------------------

    def _is_full_sync_due(self) -> bool:
        if self.state.last_synced_at is None or self.state.last_full_sync_at is None:
            return True
        return (
            self._now() - self.state.last_full_sync_at
            >= self.settings.hc_intellab.full_sync_period
        )

    def collect(self) -> Generator[DataApiPage, None, None]:
        """Read every page of this sync, one request at a time."""
        self._full_sync = self._is_full_sync_due()
        self._updated_since = None if self._full_sync else self.state.last_synced_at

        self.logger.info(
            "Reading entities from HC IntelLab",
            meta={
                "full_sync": self._full_sync,
                "updated_since": (
                    self._updated_since.isoformat() if self._updated_since else None
                ),
            },
        )

        offset = 0
        while True:
            page = self.client.read_page(
                limit=self.settings.hc_intellab.page_size,
                offset=offset,
                updated_since=self._updated_since,
            )
            yield page

            if page.pagination.next_offset is None:
                break
            offset = page.pagination.next_offset

    # ------------------------------------------------------------------
    # Transform
    # ------------------------------------------------------------------

    def transform(
        self, pages: Iterable[DataApiPage]
    ) -> Generator[list[Any], None, None]:
        """Yield one list of STIX objects per page, then save the sync's checkpoint.

        The checkpoint is saved only after the last page was read, so an
        interrupted sync is simply done again on the next run.
        """
        synced_at: datetime | None = None
        count = 0

        for page in pages:
            if synced_at is None:
                synced_at = page.sync.synced_at
                self._handle_deletions(page.sync.deleted)

            objects = self.prepare_objects(page.objects)
            count += len(page.objects)
            if objects:
                yield [self.author, self.tlp_marking, *objects]

        if synced_at is not None:
            self.state.last_synced_at = synced_at
            if self._full_sync:
                self.state.last_full_sync_at = synced_at

        self.logger.info(
            "Sync with HC IntelLab completed",
            meta={"full_sync": self._full_sync, "objects": count},
        )

    def prepare_objects(self, objects: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Add the author and the TLP marking to the team's own objects.

        MITRE ATT&CK objects are returned unchanged.
        """
        prepared = []
        for original in objects:
            stix_object = copy.deepcopy(original)
            object_type = stix_object.get("type")

            if object_type in ("bundle", "marking-definition") or is_mitre_object(
                stix_object
            ):
                prepared.append(stix_object)
                continue

            markings = stix_object.setdefault("object_marking_refs", [])
            if self.tlp_marking.id not in markings:
                markings.append(self.tlp_marking.id)

            # Keep an author already set by HC IntelLab; observables take none
            if (
                object_type not in OBSERVABLE_TYPES
                and "created_by_ref" not in stix_object
            ):
                stix_object.update(created_by_ref=self.author.id)

            prepared.append(stix_object)

        return prepared

    # ------------------------------------------------------------------
    # Deletions
    # ------------------------------------------------------------------

    def _handle_deletions(self, deleted: list[DeletedEntity]) -> None:
        """Revoke or delete in OpenCTI what was deleted in HC IntelLab, if set to."""
        mode = self.settings.hc_intellab.deletions
        if not deleted or mode == "ignore":
            return

        for entity in deleted:
            try:
                if mode == "revoke":
                    self.helper.api.stix_domain_object.update_field(
                        id=entity.stix_id,
                        input=[{"key": "revoked", "value": [True]}],
                    )
                else:
                    self.helper.api.stix.delete(id=entity.stix_id)
            except (
                Exception
            ) as error:  # noqa: BLE001 - one failure must not stop the sync
                self.logger.warning(
                    "Could not apply a deletion in OpenCTI, skipping it",
                    meta={"stix_id": entity.stix_id, "mode": mode, "error": str(error)},
                )

        self.logger.info(
            "Applied deletions from HC IntelLab",
            meta={"mode": mode, "count": len(deleted)},
        )
