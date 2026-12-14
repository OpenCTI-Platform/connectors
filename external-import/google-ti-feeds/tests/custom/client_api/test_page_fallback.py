"""Tests for the item-by-item fallback of GTI pages cut off by the network."""

from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from connector.src.custom.client_api.client_api_base import BaseClientAPI
from connector.src.custom.client_api.page_fallback import (
    caused_by_network_error,
    fetch_page_item_by_item,
)
from connector.src.utils.api_engine.exceptions.api_network_error import ApiNetworkError
from pydantic import HttpUrl

ACTOR = "threat-actor--09b06892-9738-5c53-b704-368d5ac8dd62"
OTHER = "threat-actor--144d3a5e-2328-5b67-8426-567a9ae8b738"
FILE = "10cb24967bfc8e5a4f88b03dc6c63f4706a362efb48f16072ef6e1837e2c1f0a"


class FetchError(Exception):
    """Stand-in for a fetcher's configured exception."""


def _network_failure() -> FetchError:
    """A fetch error raised from an ApiNetworkError, as GenericFetcher raises it."""
    try:
        raise FetchError("page failed") from ApiNetworkError("payload not completed")
    except FetchError as e:
        return e


def _factory(objects: dict[str, Any]) -> MagicMock:
    """Fetchers of single objects: a dict is returned, an exception raised."""

    async def fetch_raw(entity_id: str, **_: Any) -> Any:
        value = objects[entity_id]
        if isinstance(value, Exception):
            raise value
        return {"data": value}

    single = MagicMock()
    single.fetch_raw = AsyncMock(side_effect=fetch_raw)
    factory = MagicMock()
    factory.create_fetcher_by_name.return_value = single
    return factory


def _page_fetcher(listing: dict[str, Any], response_model: Any = None) -> MagicMock:
    fetcher = MagicMock()
    fetcher.config = SimpleNamespace(
        endpoint="/collections", response_model=response_model
    )
    fetcher.fetch_raw = AsyncMock(return_value=listing)
    return fetcher


def test_caused_by_network_error() -> None:
    """Network errors are found through the exception chain only."""
    assert caused_by_network_error(_network_failure())  # noqa: S101
    assert not caused_by_network_error(FetchError("quota exceeded"))  # noqa: S101


@pytest.mark.asyncio
async def test_page_is_rebuilt_and_failing_objects_skipped() -> None:
    """Objects are fetched from their own endpoint; failing ones are skipped."""
    # Given a page listed by name: a blocked actor, a fetchable one and a file
    listing = {
        "data": [
            {"type": "collection", "id": ACTOR},
            {"type": "collection", "id": OTHER},
            {"type": "file", "id": FILE},
            {"type": "unknown", "id": "x"},
        ],
        "meta": {"cursor": "next"},
        "links": {"self": "page"},
    }
    fetcher = _page_fetcher(listing)
    factory = _factory(
        {
            ACTOR: _network_failure(),
            OTHER: {"id": OTHER, "type": "collection"},
            FILE: {"id": FILE, "type": "file"},
        }
    )
    logger = MagicMock()
    params = {"limit": 10, "cursor": "this", "relationships": "associations"}

    # When the page is rebuilt
    page = await fetch_page_item_by_item(fetcher, params, factory, "base", logger)

    # Then the page is listed by name with the same cursor
    fetcher.fetch_raw.assert_awaited_once_with(**params, attributes="name")
    # And the fetchable objects are returned, with the next cursor
    assert page == {  # noqa: S101
        "data": [
            {"id": OTHER, "type": "collection"},
            {"id": FILE, "type": "file"},
        ],
        "meta": {"cursor": "next"},
        "links": {"self": "page"},
    }
    # And each object came from the fetcher of its type, with the page relationships
    names = [c.args[0] for c in factory.create_fetcher_by_name.call_args_list]
    assert names == ["collections", "collections", "files"]  # noqa: S101
    single = factory.create_fetcher_by_name.return_value
    assert all(  # noqa: S101
        c.kwargs["relationships"] == "associations"
        for c in single.fetch_raw.call_args_list
    )
    # And the skipped objects are logged
    meta = logger.warning.call_args.args[1]
    assert meta["skipped_ids"] == [ACTOR, "x"]  # noqa: S101


@pytest.mark.asyncio
async def test_page_unlisted_gives_none() -> None:
    """A listing without data cannot rebuild the page."""
    page = await fetch_page_item_by_item(
        _page_fetcher({}), {}, _factory({}), "base", MagicMock()
    )
    assert page is None  # noqa: S101


def _client() -> BaseClientAPI:
    return BaseClientAPI(
        config=SimpleNamespace(api_url=HttpUrl("https://www.virustotal.com/api/v3")),
        logger=MagicMock(),
        api_client=MagicMock(),
        fetcher_factory=_factory({OTHER: {"id": OTHER, "type": "collection"}}),
    )


@pytest.mark.asyncio
async def test_pagination_carries_on_after_a_cut_off_page() -> None:
    """A cut-off page is rebuilt, then pagination continues from its cursor."""
    # Given a first page cut off by the network, then a normal last page
    fetcher = _page_fetcher(
        {"data": [{"type": "collection", "id": OTHER}], "meta": {"cursor": "p2"}}
    )
    fetcher.fetch_single = AsyncMock(
        side_effect=[_network_failure(), {"data": [{"id": "last"}], "meta": {}}]
    )

    # When paginating
    pages = [page async for page in _client()._paginate_with_cursor(fetcher, {})]

    # Then the rebuilt page and the next one are yielded
    assert pages == [
        [{"id": OTHER, "type": "collection"}],
        [{"id": "last"}],
    ]  # noqa: S101
    assert fetcher.fetch_single.await_args_list[1].kwargs == {  # noqa: S101
        "cursor": "p2"
    }


@pytest.mark.asyncio
async def test_pagination_skips_a_rebuilt_page_left_empty() -> None:
    """A rebuilt page whose objects all failed does not end the pagination."""
    fetcher = _page_fetcher(
        {"data": [{"type": "collection", "id": ACTOR}], "meta": {"cursor": "p2"}}
    )
    fetcher.fetch_single = AsyncMock(
        side_effect=[_network_failure(), {"data": [{"id": "last"}], "meta": {}}]
    )
    client = _client()
    client.fetcher_factory = _factory({ACTOR: _network_failure()})

    pages = [page async for page in client._paginate_with_cursor(fetcher, {})]

    assert pages == [[{"id": "last"}]]  # noqa: S101


@pytest.mark.asyncio
async def test_pagination_reraises_other_errors() -> None:
    """Errors other than network errors are not retried object by object."""
    fetcher = _page_fetcher({})
    fetcher.fetch_single = AsyncMock(side_effect=FetchError("quota exceeded"))

    with pytest.raises(FetchError, match="quota exceeded"):
        _ = [page async for page in _client()._paginate_with_cursor(fetcher, {})]
    fetcher.fetch_raw.assert_not_awaited()


@pytest.mark.asyncio
async def test_pagination_reraises_when_the_page_cannot_be_listed() -> None:
    """The page error is raised when the page cannot be listed by name either."""
    fetcher = _page_fetcher({})
    fetcher.fetch_raw = AsyncMock(side_effect=_network_failure())
    fetcher.fetch_single = AsyncMock(side_effect=_network_failure())

    with pytest.raises(FetchError, match="page failed"):
        _ = [page async for page in _client()._paginate_with_cursor(fetcher, {})]
