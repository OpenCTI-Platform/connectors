"""Integration tests against the public CVEProject/cvelistV5 git repository.

No credential is needed. The clone goes to CVELISTV5_LOCAL_PATH when it is set,
else to a temporary directory: a partial, shallow clone of about 30 MB.
"""

import os
from datetime import UTC, datetime, timedelta

import pytest

from cvelistv5_cve.provider import Cvelistv5CveDataProvider
from cvelistv5_cve.settings import Cvelistv5CveSettings

pytestmark = pytest.mark.integration

LOOKBACK = timedelta(days=30)


@pytest.fixture(scope="module")
def polled(
    tmp_path_factory: pytest.TempPathFactory,
) -> tuple[Cvelistv5CveDataProvider, list[str]]:
    """One poll shared by both tests, to keep the git calls few."""
    if os.environ.get("CVELISTV5_LOCAL_PATH"):
        settings = Cvelistv5CveSettings()
    else:
        settings = Cvelistv5CveSettings(local_path=tmp_path_factory.mktemp("cvelistV5"))
    provider = Cvelistv5CveDataProvider.from_settings(settings)
    result = provider.poll_new_ids(datetime.now(UTC) - LOOKBACK)
    return provider, result.ids


def test_poll_returns_ids(polled: tuple[Cvelistv5CveDataProvider, list[str]]) -> None:
    _, ids = polled

    assert ids, f"no CVE record changed during the last {LOOKBACK.days} days"


def test_extract_a_polled_id(polled: tuple[Cvelistv5CveDataProvider, list[str]]) -> None:
    provider, ids = polled
    if not ids:
        pytest.skip("the poll returned no id")

    cve = provider.extract(ids[0])

    assert cve.id == ids[0]
