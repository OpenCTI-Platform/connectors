"""Thin wrapper over the FalconPy Intel service class, for actors only.

Each method turns a FalconPy response envelope into plain data, or raises
CrowdStrikeAPIError. FalconPy does not raise on HTTP errors: it returns
``{"status_code": ..., "body": {"resources": ..., "errors": ..., "meta": ...}}``.
"""

from dataclasses import dataclass
from typing import Any, Protocol

from falconpy import Intel

PERMISSION_DENIED = 403


class CrowdStrikeAPIError(Exception):
    """CrowdStrike answered with an error status or an unexpected payload."""

    def __init__(self, operation: str, status_code: int | None, message: str) -> None:
        super().__init__(f"{operation} failed (status {status_code}): {message}")
        self.operation = operation
        self.status_code = status_code
        self.message = message


class IntelService(Protocol):
    """The FalconPy Intel methods the client uses (a fake in unit tests)."""

    def query_actor_ids(self, **kwargs: Any) -> Any: ...

    def get_actor_entities(self, **kwargs: Any) -> Any: ...

    def query_mitre_attacks(self, **kwargs: Any) -> Any: ...


@dataclass(frozen=True)
class IdsPage:
    """One page of an ids query, and the size of the whole result set."""

    ids: list[str]
    total: int


def _error_message(body: dict[str, Any]) -> str:
    """First error message of the body; the shape of ``errors`` is not reliable."""
    errors = body.get("errors")
    if isinstance(errors, (list, tuple)) and errors:
        first = errors[0]
        if isinstance(first, dict) and first.get("message"):
            return str(first["message"])
    return "no error message returned by CrowdStrike"


def _body(operation: str, response: Any) -> dict[str, Any]:
    """Return the body of a successful response, or raise."""
    if not isinstance(response, dict):
        raise CrowdStrikeAPIError(operation, None, f"unexpected response {type(response).__name__}")
    status_code = response.get("status_code")
    body = response.get("body")
    if not isinstance(body, dict):
        body = {}
    if not isinstance(status_code, int) or status_code >= 400:
        raise CrowdStrikeAPIError(operation, status_code, _error_message(body))
    return body


def _resources(operation: str, body: dict[str, Any]) -> list[Any]:
    resources = body.get("resources")
    if resources is None:
        return []
    if not isinstance(resources, list):
        raise CrowdStrikeAPIError(operation, 200, "resources is not a list")
    return resources


class CrowdStrikeActorsClient:
    def __init__(self, intel: IntelService) -> None:
        self.intel = intel

    @classmethod
    def connect(cls, client_id: str, client_secret: str, base_url: str) -> "CrowdStrikeActorsClient":
        """Client authenticated with OAuth2 client credentials (handled by FalconPy)."""
        return cls(Intel(client_id=client_id, client_secret=client_secret, base_url=base_url))

    def query_actor_ids(self, fql_filter: str, sort: str, limit: int, offset: int) -> IdsPage:
        """One page of the ids of the actors matching ``fql_filter`` (QueryIntelActorIds)."""
        operation = "QueryIntelActorIds"
        body = _body(
            operation,
            self.intel.query_actor_ids(filter=fql_filter, sort=sort, limit=limit, offset=offset),
        )
        ids = [str(actor_id) for actor_id in _resources(operation, body)]
        pagination = (body.get("meta") or {}).get("pagination") or {}
        total = pagination.get("total")
        if not isinstance(total, int):
            raise CrowdStrikeAPIError(operation, 200, "meta.pagination.total is missing")
        return IdsPage(ids=ids, total=total)

    def get_actor(self, actor_id: str) -> dict[str, Any]:
        """Full record of one actor (GetIntelActorEntities); raise when unknown."""
        operation = "GetIntelActorEntities"
        body = _body(operation, self.intel.get_actor_entities(ids=[actor_id], fields="__full__"))
        resources = _resources(operation, body)
        if not resources:
            raise CrowdStrikeAPIError(operation, 404, f"actor {actor_id} not found")
        record = resources[0]
        if not isinstance(record, dict):
            raise CrowdStrikeAPIError(operation, 200, "actor record is not an object")
        return record

    def query_mitre_attacks(self, actor_id: str) -> list[str]:
        """ATT&CK technique ids of one actor (QueryMitreAttacks).

        The techniques are optional: a permission-denied answer gives an empty
        list. Any other error raises.
        """
        operation = "QueryMitreAttacks"
        try:
            body = _body(operation, self.intel.query_mitre_attacks(id=actor_id))
        except CrowdStrikeAPIError as error:
            if error.status_code == PERMISSION_DENIED:
                return []
            raise
        return [str(ttp_id) for ttp_id in _resources(operation, body)]
