import os
from pathlib import Path

import pytest
from dotenv import load_dotenv

# Credentials for the integration tests can be kept in a git-ignored `.env`
# file next to pyproject.toml (copy `.env.sample`). Variables already set in
# the environment win over the file.
load_dotenv(Path(__file__).parent.parent / ".env", override=False)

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


@pytest.fixture(autouse=True)
def local_mitre_attack_bundle(monkeypatch: pytest.MonkeyPatch) -> None:
    """Read a small MITRE ATT&CK bundle from a file, so that no test downloads the real one."""
    monkeypatch.setenv(
        "MITRE_ATTACK_LOCAL_FILE_PATH", str(Path(__file__).parent / "fixtures" / "mitre_attack.json")
    )
