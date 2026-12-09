"""``origins`` -> locations the intrusion set ``originates-from`` (builder.py:213)."""

from crowdstrike_actor.transform.intrusion_set import ORIGINS
from crowdstrike_actor.transform.locations import LocationsStep


class AddOriginLocations(LocationsStep):
    """Locations the intrusion set originates from."""

    source = ORIGINS
    relationship_type = "originates-from"
    with_activity = False
