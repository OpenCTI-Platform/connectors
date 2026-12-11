"""Integration tests against the real Rösti API.

Skipped, naming the missing variable, unless ROSTI_API_KEY is set.
"""

from datetime import UTC, datetime, timedelta

import pytest

from rosti_reports.provider import RostiReportsDataProvider
from rosti_reports.settings import RostiReportsSettings

pytestmark = pytest.mark.integration

LOOKBACK = timedelta(days=30)


@pytest.fixture(scope="module")
def polled(rosti_credentials: None) -> tuple[RostiReportsDataProvider, list[str]]:
    """One poll shared by both tests, to keep the API calls (and the key's quota) few."""
    provider = RostiReportsDataProvider.from_settings(RostiReportsSettings())
    result = provider.poll_new_ids(datetime.now(UTC) - LOOKBACK)
    return provider, result.ids


def test_poll_returns_ids(polled: tuple[RostiReportsDataProvider, list[str]]) -> None:
    _, ids = polled

    assert ids, f"no report created or updated during the last {LOOKBACK.days} days"


def test_extract_a_polled_id(polled: tuple[RostiReportsDataProvider, list[str]]) -> None:
    provider, ids = polled
    if not ids:
        pytest.skip("the poll returned no id")

    report = provider.extract(ids[0])

    assert report.id == ids[0]
