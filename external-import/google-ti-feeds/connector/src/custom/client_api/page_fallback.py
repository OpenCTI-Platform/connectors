"""Rebuild a GTI page item by item when the network keeps cutting it off.

Some networks cut a response off partway through particular GTI objects, at the
same byte every time, e.g. a TLS-inspecting proxy whose threat prevention matches
text in the threat intelligence. Retrying cannot help, and one such object used to
fail its whole collection for the run. The page is listed again with only the
object names (`attributes=name`, a few KB, with the same cursor), then each object
is fetched alone from its own endpoint; objects that still fail are skipped and
logged, and pagination carries on from the cursor.
"""

import logging
from typing import Any

from connector.src.utils.api_engine.exceptions.api_network_error import ApiNetworkError
from connector.src.utils.fetchers import GenericFetcherFactory

LOG_PREFIX = "[PageFallback]"

# GTI object type -> fetcher of the object by ID ("/{type}/{entity_id}").
FETCHER_BY_OBJECT_TYPE = {
    "collection": "collections",
    "file": "files",
    "domain": "domains",
    "url": "urls",
    "ip_address": "ip_addresses",
}


def caused_by_network_error(error: BaseException) -> bool:
    """Return whether the error is, or was raised from, an ApiNetworkError."""
    seen: set[int] = set()
    current: BaseException | None = error
    while current is not None and id(current) not in seen:
        if isinstance(current, ApiNetworkError):
            return True
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return False


async def fetch_page_item_by_item(
    fetcher: Any,
    params: dict[str, Any],
    fetcher_factory: GenericFetcherFactory,
    base_url: str,
    logger: logging.Logger,
) -> Any | None:
    """Return the page of `fetcher` at `params`, its objects fetched one at a time.

    Args:
        fetcher: Fetcher of the page that failed.
        params: Page parameters, cursor included.
        fetcher_factory: Factory of the fetchers of single objects.
        base_url: GTI API base URL.
        logger: Logger for the skipped objects.

    Returns:
        The page as the fetcher returns it (its response model, or the raw
        response), holding the objects that could be fetched and the cursor of
        the next page; None when the page cannot be listed either.

    """
    listing = await fetcher.fetch_raw(**{**params, "attributes": "name"})
    if not isinstance(listing, dict) or not isinstance(listing.get("data"), list):
        return None

    # Keep the inline relationship descriptors the page asked for.
    extra = (
        {"relationships": params["relationships"]} if "relationships" in params else {}
    )
    items: list[Any] = []
    skipped: list[str] = []
    for descriptor in listing["data"]:
        object_id = descriptor.get("id")
        name = FETCHER_BY_OBJECT_TYPE.get(str(descriptor.get("type")))
        item = None
        if object_id and name:
            try:
                single = fetcher_factory.create_fetcher_by_name(name, base_url=base_url)
                response = await single.fetch_raw(entity_id=object_id, **extra)
                item = response.get("data") if isinstance(response, dict) else None
            except Exception as e:  # noqa: BLE001  # skipped and logged below
                logger.debug(
                    "Object fetch failed",
                    {"prefix": LOG_PREFIX, "object_id": object_id, "error": str(e)},
                )
        if isinstance(item, dict):
            items.append(item)
        else:
            skipped.append(str(object_id))

    logger.warning(
        "Page cut off by the network: fetched its objects one at a time",
        {
            "prefix": LOG_PREFIX,
            "fetched": len(items),
            "skipped": len(skipped),
            "skipped_ids": skipped,
        },
    )
    page = {
        "data": items,
        "meta": listing.get("meta"),
        "links": listing.get("links") or {},
    }
    model = fetcher.config.response_model
    return model.model_validate(page) if model is not None else page
