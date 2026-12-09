"""Base of the location steps: regions and countries from CrowdStrike entities (utils:1063)."""

from typing import Any, ClassVar

from shared.stix_extensions import ALIASES, AliasesExtension, bundle_header
from stix2 import Filter, MemoryStore
from stix2.v21 import Location
from stix2.v21.vocab import REGION

from crowdstrike_actor.transform.base import IntrusionSetStep


class LocationsStep(IntrusionSetStep):
    """Links the intrusion set to the locations of one ``x_temporary_*`` list."""

    source: ClassVar[str]
    relationship_type: ClassVar[str]
    with_activity: ClassVar[bool]

    def add_context(self, store: MemoryStore, intrusion_set: Any) -> None:
        for entity in intrusion_set.get(self.source) or []:
            slug, value = entity.get("slug"), entity.get("value")
            if slug is None or value is None or slug == "unknown":
                continue
            location = self._find_or_add_location(store, slug, value, intrusion_set)
            self._link(
                store, self.relationship_type, intrusion_set, location, intrusion_set, self.with_activity
            )

    def _find_or_add_location(
        self, store: MemoryStore, slug: str, value: str, intrusion_set: Any
    ) -> Any:
        """The location of a region (slug longer than 2) or a country (utils:669,
        688): the one the store holds already, else a new one."""
        if len(slug) > 2:
            region = self._vocabulary_value(REGION, slug, value) or slug
            properties: dict[str, Any] = {"name": value, "region": region}
            key = "region"
        else:
            code = slug.upper()
            properties = {
                "name": value,
                "country": code,
                "extensions": {ALIASES.id: AliasesExtension(aliases=[code])},
            }
            key = "country"
        found = store.query(
            [
                Filter("type", "=", "location"),
                Filter("name", "=", value),
                Filter(key, "=", properties[key]),
            ]
        )
        if found:
            return found[0]
        location = Location(**self._dates(intrusion_set), **properties)
        if key == "country":
            store.add(bundle_header([ALIASES]))
        store.add(location)
        return location
