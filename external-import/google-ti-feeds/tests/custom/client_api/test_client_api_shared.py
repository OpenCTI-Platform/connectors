"""Test module for ClientAPIShared sub-entity fetching when GTI refuses a relationship."""

from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
from connector.src.custom.client_api.client_api_shared import ClientAPIShared
from connector.src.custom.exceptions import GTIRelationshipFetchError
from connector.src.utils.api_engine.exceptions.api_http_error import ApiHttpError

FORBIDDEN_BODY = (
    '{"error": {"code": "ForbiddenError", '
    '"message": "Invalid relationship: malware_families"}}'
)

# =====================
# Helpers
# =====================


def _relationship_error(status_code: int, body: str) -> GTIRelationshipFetchError:
    """Build the error the relationships fetcher raises for an HTTP error."""
    try:
        raise ApiHttpError(status_code, body)
    except ApiHttpError as http_error:
        try:
            raise GTIRelationshipFetchError(
                "Error fetching relationships", endpoint="/collections"
            ) from http_error
        except GTIRelationshipFetchError as error:
            return error


def _given_client(refused: dict[str, Exception]) -> tuple[ClientAPIShared, list]:
    """Client whose relationships fetcher fails for the given sub-entity types.

    Returns the client and the list of (entity_id, entity_type) calls made.
    """
    calls: list[tuple[str, str]] = []

    async def _fetch_single(**params: Any) -> dict[str, Any]:
        calls.append((params["entity_id"], params["entity_type"]))
        if params["entity_type"] in refused:
            raise refused[params["entity_type"]]
        return {"data": [], "meta": {}}

    fetcher = MagicMock()
    fetcher.config = SimpleNamespace(endpoint="/collections/{entity_id}/{entity_type}")
    fetcher.fetch_single = _fetch_single
    factory = MagicMock()
    factory.create_fetcher_by_name.return_value = fetcher
    client = ClientAPIShared(
        config=SimpleNamespace(api_url=MagicMock()),
        logger=MagicMock(),
        api_client=MagicMock(),
        fetcher_factory=factory,
    )
    return client, calls


SUBENTITIES = ["malware_families", "attack_techniques", "threat_actors"]

# =====================
# Tests
# =====================


@pytest.mark.asyncio
async def test_refused_relationship_is_skipped_for_the_rest_of_the_run() -> None:
    """A 403 on a relationship stops the calls for that relationship type."""
    # Given GTI refuses malware_families for vulnerabilities
    client, calls = _given_client(
        {"malware_families": _relationship_error(403, FORBIDDEN_BODY)}
    )
    # When two vulnerabilities fetch their sub-entities
    for cve in ("vulnerability--cve-2025-1", "vulnerability--cve-2025-2"):
        await client.fetch_subentities("entity_id", cve, SUBENTITIES)
    # Then malware_families is requested once, the other types twice
    assert calls == [  # noqa: S101
        ("vulnerability--cve-2025-1", "malware_families"),
        ("vulnerability--cve-2025-1", "attack_techniques"),
        ("vulnerability--cve-2025-1", "threat_actors"),
        ("vulnerability--cve-2025-2", "attack_techniques"),
        ("vulnerability--cve-2025-2", "threat_actors"),
    ]


@pytest.mark.asyncio
async def test_refused_relationship_logs_one_warning() -> None:
    """The refusal is logged once as a warning with GTI's message."""
    # Given GTI refuses malware_families for vulnerabilities
    client, _ = _given_client(
        {"malware_families": _relationship_error(403, FORBIDDEN_BODY)}
    )
    # When three vulnerabilities fetch their sub-entities
    for idx in range(3):
        await client.fetch_subentities(
            "entity_id", f"vulnerability--cve-2025-{idx}", SUBENTITIES
        )
    # Then one warning names the collection type, the relationship and GTI's message
    warnings = [
        call
        for call in client.logger.warning.call_args_list
        if call.args[0].startswith("GTI refused a relationship")
    ]
    assert len(warnings) == 1  # noqa: S101
    meta = warnings[0].args[1]
    assert meta["collection_type"] == "vulnerability"  # noqa: S101
    assert meta["subentity_type"] == "malware_families"  # noqa: S101
    assert "Invalid relationship: malware_families" in meta["error"]  # noqa: S101


@pytest.mark.asyncio
async def test_refused_relationship_is_skipped_per_collection_type() -> None:
    """A refusal for vulnerabilities does not stop the same relationship on reports."""
    # Given GTI refuses malware_families
    client, calls = _given_client(
        {"malware_families": _relationship_error(403, FORBIDDEN_BODY)}
    )
    # When a vulnerability then a report fetch malware_families
    await client.fetch_subentities(
        "entity_id", "vulnerability--cve-2025-1", ["malware_families"]
    )
    await client.fetch_subentities("entity_id", "report--abc", ["malware_families"])
    # Then the report still requests it
    assert ("report--abc", "malware_families") in calls  # noqa: S101


@pytest.mark.parametrize("status_code", [404, 429, 500])
@pytest.mark.asyncio
async def test_other_errors_do_not_skip_the_relationship(status_code: int) -> None:
    """Errors other than 403 are retried on the next entity."""
    # Given a non-403 error on malware_families
    client, calls = _given_client(
        {"malware_families": _relationship_error(status_code, "error")}
    )
    # When two vulnerabilities fetch their sub-entities
    for cve in ("vulnerability--cve-2025-1", "vulnerability--cve-2025-2"):
        await client.fetch_subentities("entity_id", cve, ["malware_families"])
    # Then both request malware_families
    assert calls == [  # noqa: S101
        ("vulnerability--cve-2025-1", "malware_families"),
        ("vulnerability--cve-2025-2", "malware_families"),
    ]


@pytest.mark.asyncio
async def test_error_without_http_cause_does_not_skip_the_relationship() -> None:
    """An error with no HTTP status (e.g. network) does not skip the relationship."""
    # Given a network-like error on malware_families
    client, calls = _given_client({"malware_families": RuntimeError("timeout")})
    # When two vulnerabilities fetch their sub-entities
    for cve in ("vulnerability--cve-2025-1", "vulnerability--cve-2025-2"):
        await client.fetch_subentities("entity_id", cve, ["malware_families"])
    # Then both request malware_families
    assert len(calls) == 2  # noqa: S101


@pytest.mark.asyncio
async def test_refused_relationship_is_skipped_for_unprefixed_ids() -> None:
    """Ids without a type prefix share the cache entry of their collection type."""
    # Given GTI refuses malware_families for malware families
    client, calls = _given_client(
        {"malware_families": _relationship_error(403, FORBIDDEN_BODY)}
    )
    # When two community malware families without a prefix fetch their sub-entities
    for family_id in ("malpedia_win.first", "malpedia_win.second"):
        await client.fetch_subentities(
            "entity_id", family_id, ["malware_families"], "malware_family"
        )
    # Then malware_families is requested only once
    assert calls == [("malpedia_win.first", "malware_families")]  # noqa: S101
