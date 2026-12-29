"""Keep the settings variables of the runner and of the fake provider out of each test."""

import pytest


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "FAKE_API_KEY",
        "FAKE_LABEL",
        "PROVIDER_RUNNER_OUTPUT_PATH",
        "PROVIDER_RUNNER_LIMIT",
        "PROVIDER_RUNNER_LOOKBACK",
        "PROVIDER_RUNNER_SAVE_NATIVE",
    ):
        monkeypatch.delenv(name, raising=False)
