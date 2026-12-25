import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest

FIXTURES_DIR = Path(__file__).parent.parent / "fixtures"


def load_fixture(name: str) -> dict:
    """Load a mocked Silent Push API response from `tests/fixtures`."""
    return json.loads((FIXTURES_DIR / name).read_text())


@pytest.fixture
def helper() -> MagicMock:
    """Fake `OpenCTIConnectorHelper`: no OpenCTI platform is needed."""
    helper = MagicMock()
    helper.api.label.read_or_create_unchecked.side_effect = lambda value, color: {
        "value": value,
        "color": color,
    }
    return helper


@pytest.fixture
def client() -> MagicMock:
    """Fake `SilentpushClient` returning the mocked API responses."""
    client = MagicMock()
    client.get_diversity_data.return_value = load_fixture("ip_diversity.json")
    client.get_webscan.return_value = load_fixture("webscan.json")["data"]

    def get_enrichment_data(api_type, value):
        if api_type == "domain":
            return load_fixture("domain_enrichment.json")
        return load_fixture("ip_enrichment.json")

    client.get_enrichment_data.side_effect = get_enrichment_data
    return client
