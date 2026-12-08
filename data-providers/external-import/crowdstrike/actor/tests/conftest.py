import os

import pytest

CREDENTIAL_VARIABLES = (
    "CROWDSTRIKE_CLIENT_ID",
    "CROWDSTRIKE_CLIENT_SECRET",
    "CROWDSTRIKE_BASE_URL",
)


@pytest.fixture(scope="session")
def crowdstrike_credentials() -> None:
    """Skip the test, naming the variables, when a credential is not set."""
    missing = [name for name in CREDENTIAL_VARIABLES if not os.environ.get(name)]
    if missing:
        pytest.skip(f"Missing environment variables: {', '.join(missing)}")
