from typing import List

from collectors.collector import Collector
from collectors.mappers import threat_feed_to_stix
from zerofox.app.endpoints import CTIEndpoint


def build_collectors(client, feeds: str | List[str] | None = None, logger=None):
    """Builds collectors for the ZeroFox connector.

    Args:
        client: The ZeroFox client.
        feeds: The feeds to collect (list of names or comma-separated string).
            All feeds are collected when empty.

    Returns:
        A dictionary of collectors.
    """
    collectors = {}
    parsed_feeds = _parse(feeds) if feeds else CTIEndpoint

    for feed in parsed_feeds:
        collectors[str(feed)] = Collector(feed, threat_feed_to_stix(feed), client)
    if logger:
        logger.debug(f"Collectors to use are {list(collectors.keys())}")
    return collectors


def _parse(feeds: str | List[str]) -> List[CTIEndpoint]:
    """Parses a list of feeds.

    Args:
        feeds: The feeds to collect, either as a list of feed names (the type of
            the `collectors` setting) or as a comma-separated string.

    Returns:
        A list of CTIEndpoint objects. Names that are not a feed are ignored.
    """
    raw_feeds = feeds.split(",") if isinstance(feeds, str) else feeds
    endpoints = []
    for feed in (name.strip() for name in raw_feeds):
        if not feed:
            continue
        try:
            endpoints.append(CTIEndpoint(feed))
        except ValueError:
            pass
    return endpoints
