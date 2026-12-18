"""Thin wrapper over the FalconPy Intel service class, for indicators only.

Each method turns a FalconPy response envelope into plain data, or raises
CrowdStrikeAPIError. FalconPy does not raise on HTTP errors: it returns
``{"status_code": ..., "body": {"resources": ..., "errors": ..., "meta": ...}}``.
"""

from dataclasses import dataclass
from typing import Any

from falconpy import Intel

PERMISSION_DENIED = 403
NOT_FOUND = 404


class CrowdStrikeAPIError(Exception):
    """CrowdStrike answered with an error status or an unexpected payload."""

    def __init__(self, operation: str, status_code: int | None, message: str) -> None:
        super().__init__(f"{operation} failed (status {status_code}): {message}")
        self.operation = operation
        self.status_code = status_code
        self.message = message


@dataclass(frozen=True)
class IdsPage:
    """One page of an ids query, and the number of ids matching the query."""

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


class CrowdStrikeIndicatorsClient:
    def __init__(self, intel: Any) -> None:
        """``intel`` is a FalconPy ``Intel`` instance, or a fake in unit tests.

        Its responses are untyped envelopes, checked by ``_body``."""
        self.intel = intel

    @classmethod
    def connect(
        cls, client_id: str, client_secret: str, base_url: str
    ) -> "CrowdStrikeIndicatorsClient":
        """Client authenticated with OAuth2 client credentials (handled by FalconPy)."""
        return cls(Intel(client_id=client_id, client_secret=client_secret, base_url=base_url))

    def query_indicator_ids(self, fql_filter: str, sort: str, limit: int) -> IdsPage:
        """First page of the ids of the indicators matching ``fql_filter`` (QueryIntelIndicatorIds).

        ``total`` counts every id matching the filter, not only this page.
        """
        operation = "QueryIntelIndicatorIds"
        body = _body(
            operation,
            self.intel.query_indicator_ids(filter=fql_filter, sort=sort, limit=limit),
        )
        ids = [str(indicator_id) for indicator_id in _resources(operation, body)]
        pagination = (body.get("meta") or {}).get("pagination") or {}
        total = pagination.get("total")
        if not isinstance(total, int):
            raise CrowdStrikeAPIError(operation, 200, "meta.pagination.total is missing")
        return IdsPage(ids=ids, total=total)

    def get_indicator(self, indicator_id: str) -> dict[str, Any]:
        """Full record of one indicator (GetIntelIndicatorEntities); raise when unknown.

        An unknown id gives a 200 with no resource and a "Not Found" error.
        """
        operation = "GetIntelIndicatorEntities"
        body = _body(operation, self.intel.get_indicator_entities(ids=[indicator_id]))
        resources = _resources(operation, body)
        if not resources:
            raise CrowdStrikeAPIError(
                operation, NOT_FOUND, f"indicator {indicator_id} not found"
            )
        record = resources[0]
        if not isinstance(record, dict):
            raise CrowdStrikeAPIError(operation, 200, "indicator record is not an object")
        return record

    def query_actors_by_name(self, name: str) -> list[dict[str, Any]]:
        """Full records of the actors named ``name`` (QueryIntelActorEntities).

        Same request as the connector (related_actors/importer.py:49-58): most
        recent first. The actors are optional: a permission-denied answer gives
        an empty list. Any other error raises.
        """
        operation = "QueryIntelActorEntities"
        escaped = name.replace("\\", "\\\\").replace("'", "\\'")
        try:
            body = _body(
                operation,
                self.intel.query_actor_entities(
                    parameters={
                        "filter": f"(name:'{escaped}')",
                        "limit": 100,
                        "offset": 0,
                        "sort": "created_date|desc",
                        "fields": "__full__",
                    }
                ),
            )
        except CrowdStrikeAPIError as error:
            if error.status_code == PERMISSION_DENIED:
                return []
            raise
        actors = _resources(operation, body)
        if not all(isinstance(actor, dict) for actor in actors):
            raise CrowdStrikeAPIError(operation, 200, "actor record is not an object")
        return actors
