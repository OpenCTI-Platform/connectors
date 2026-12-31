"""Fake FalconPy Intel service returning canned response envelopes."""

from typing import Any


def envelope(status_code: int = 200, **body: Any) -> dict[str, Any]:
    return {"status_code": status_code, "headers": {}, "body": body}


def ids_page(ids: list[int], total: int) -> dict[str, Any]:
    return envelope(resources=ids, meta={"pagination": {"total": total}}, errors=[])


class FakeIntel:
    """Returns the given responses in order, and records the calls."""

    def __init__(
        self,
        actor_ids: list[dict[str, Any]] | None = None,
        actor_entities: dict[str, Any] | None = None,
        mitre_attacks: dict[str, Any] | None = None,
    ) -> None:
        self.actor_ids = list(actor_ids or [])
        self.actor_entities = actor_entities
        self.mitre_attacks = mitre_attacks
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def query_actor_ids(self, **kwargs: Any) -> Any:
        self.calls.append(("query_actor_ids", kwargs))
        return self.actor_ids.pop(0)

    def get_actor_entities(self, **kwargs: Any) -> Any:
        self.calls.append(("get_actor_entities", kwargs))
        return self.actor_entities

    def query_mitre_attacks(self, **kwargs: Any) -> Any:
        self.calls.append(("query_mitre_attacks", kwargs))
        return self.mitre_attacks
