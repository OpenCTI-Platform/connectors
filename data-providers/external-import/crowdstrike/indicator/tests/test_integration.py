"""Integration tests against the real CrowdStrike API.

Skipped, naming the missing variables, unless CROWDSTRIKE_CLIENT_ID,
CROWDSTRIKE_CLIENT_SECRET and CROWDSTRIKE_BASE_URL are set.
"""

from datetime import UTC, datetime, timedelta

import pytest

from crowdstrike_indicator.provider import CrowdStrikeIndicatorsDataProvider
from crowdstrike_indicator.settings import CrowdStrikeIndicatorsSettings

pytestmark = pytest.mark.integration

# About 2,500 indicators a day with the default excluded types (6,700 without),
# ~140,000 over 30 days: a 30-day poll is 6 to 15 pages of 10,000 ids, a few
# seconds. The poll lists ids only, so the full lookback stays short.
LOOKBACK = timedelta(days=30)


@pytest.fixture(scope="module")
def polled(
    crowdstrike_credentials: None,
) -> tuple[CrowdStrikeIndicatorsDataProvider, list[str]]:
    """One poll shared by both tests, to keep the API calls few."""
    provider = CrowdStrikeIndicatorsDataProvider.from_settings(CrowdStrikeIndicatorsSettings())
    result = provider.poll_new_ids(datetime.now(UTC) - LOOKBACK)
    return provider, result.ids


def test_poll_returns_ids(polled: tuple[CrowdStrikeIndicatorsDataProvider, list[str]]) -> None:
    _, ids = polled

    assert ids, f"no indicator updated during the last {LOOKBACK.days} days"


def test_extract_a_polled_id(polled: tuple[CrowdStrikeIndicatorsDataProvider, list[str]]) -> None:
    provider, ids = polled
    if not ids:
        pytest.skip("the poll returned no id")

    indicator = provider.extract(ids[0])

    assert indicator.id == ids[0]
