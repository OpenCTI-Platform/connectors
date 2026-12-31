"""Indicator ``related-to`` its observable (the connector's ``based-on``,
builder.py:328; STIX 2.1 suggests ``based-on`` towards observed-data only)."""

from stix2 import Bundle
from stix2.v21 import Relationship

from crowdstrike_indicator.models import CrowdStrikeIndicator
from crowdstrike_indicator.transform.base import (
    indicator_of,
    objects_of_type,
    observable_kind,
    observable_path,
    relationship,
)


def link_observable_to_indicator(
    indicator: CrowdStrikeIndicator, bundle: Bundle
) -> list[Relationship]:
    """``related-to`` from the indicator to the observable of the STIX type its
    ``type`` and value give: none when either creator, nice to have, failed."""
    stix_indicator = indicator_of(bundle)
    if stix_indicator is None or observable_kind(indicator) is None:
        return []
    try:
        stix_type, _ = observable_path(indicator)
    except ValueError:  # not an IP: neither the indicator nor the observable was built
        return []
    return [
        relationship("related-to", stix_indicator, observable, indicator)
        for observable in objects_of_type(bundle, stix_type)
    ]
