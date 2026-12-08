"""Integration tests against the real CrowdStrike API.

Skipped, naming the missing variables, unless CROWDSTRIKE_CLIENT_ID,
CROWDSTRIKE_CLIENT_SECRET and CROWDSTRIKE_BASE_URL are set.
"""

from datetime import UTC, datetime, timedelta

import pytest

from crowdstrike_actors.provider import CrowdStrikeActorsDataProvider
from crowdstrike_actors.settings import CrowdStrikeActorsSettings

pytestmark = pytest.mark.integration

LOOKBACK = timedelta(days=30)


@pytest.fixture(scope="module")
def polled(crowdstrike_credentials: None) -> tuple[CrowdStrikeActorsDataProvider, list[str]]:
    """One poll shared by both tests, to keep the API calls few."""
    provider = CrowdStrikeActorsDataProvider.from_settings(CrowdStrikeActorsSettings())
    result = provider.poll_new_ids(datetime.now(UTC) - LOOKBACK)
    return provider, result.ids


def test_poll_returns_ids(polled: tuple[CrowdStrikeActorsDataProvider, list[str]]) -> None:
    _, ids = polled

    assert ids, f"no actor modified during the last {LOOKBACK.days} days"


def test_extract_a_polled_id(polled: tuple[CrowdStrikeActorsDataProvider, list[str]]) -> None:
    provider, ids = polled
    if not ids:
        pytest.skip("the poll returned no id")

    actor = provider.extract(ids[0])

    assert str(actor.id) == ids[0]
