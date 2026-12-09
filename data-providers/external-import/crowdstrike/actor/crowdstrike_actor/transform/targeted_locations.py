"""``target_countries`` -> locations the intrusion set ``targets`` (builder.py:222)."""

from crowdstrike_actor.transform.intrusion_set import TARGET_COUNTRIES
from crowdstrike_actor.transform.locations import LocationsStep


class AddTargetedLocations(LocationsStep):
    """Locations the intrusion set targets, over its activity period."""

    source = TARGET_COUNTRIES
    relationship_type = "targets"
    with_activity = True
