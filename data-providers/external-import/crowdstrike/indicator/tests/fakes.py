"""Fake FalconPy Intel service returning canned response envelopes."""

from typing import Any


def envelope(status_code: int = 200, **body: Any) -> dict[str, Any]:
    return {"status_code": status_code, "headers": {}, "body": body}


def ids_page(ids: list[str], total: int) -> dict[str, Any]:
    return envelope(resources=ids, meta={"pagination": {"total": total}}, errors=[])


class FakeIntel:
    """Returns the given responses in order, and records the calls.

    ``actor_entities`` maps an actor name filter, e.g. ``(name:'FANCYBEAR')``,
    to its response.
    """

    def __init__(
        self,
        indicator_ids: list[dict[str, Any]] | None = None,
        indicator_entities: dict[str, Any] | None = None,
        actor_entities: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        self.indicator_ids = list(indicator_ids or [])
        self.indicator_entities = indicator_entities
        self.actor_entities = actor_entities or {}
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def query_indicator_ids(self, **kwargs: Any) -> Any:
        self.calls.append(("query_indicator_ids", kwargs))
        return self.indicator_ids.pop(0)

    def get_indicator_entities(self, **kwargs: Any) -> Any:
        self.calls.append(("get_indicator_entities", kwargs))
        return self.indicator_entities

    def query_actor_entities(self, **kwargs: Any) -> Any:
        self.calls.append(("query_actor_entities", kwargs))
        return self.actor_entities.get(kwargs["parameters"]["filter"], envelope(resources=[]))
