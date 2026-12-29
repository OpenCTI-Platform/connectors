import pytest
from pydantic import ValidationError

from rosti_reports.settings import RostiReportsSettings


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("ROSTI_API_KEY", "ROSTI_API_BASE_URL", "ROSTI_REPORTS_START_DATE"):
        monkeypatch.delenv(name, raising=False)


def test_settings_are_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ROSTI_API_KEY", "a-key")
    monkeypatch.setenv("ROSTI_API_BASE_URL", "https://rosti.example.com/v2")
    monkeypatch.setenv("ROSTI_REPORTS_START_DATE", "2026-01-01T00:00:00Z")

    settings = RostiReportsSettings()

    assert settings.api_key.get_secret_value() == "a-key"
    assert str(settings.api_base_url) == "https://rosti.example.com/v2"
    assert settings.reports_start_date is not None
    assert settings.reports_start_date.year == 2026


def test_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ROSTI_API_KEY", "a-key")

    settings = RostiReportsSettings()

    assert str(settings.api_base_url) == "https://api.rosti.dev/v2"
    assert settings.reports_start_date is None


def test_missing_secret_names_the_variable() -> None:
    with pytest.raises(ValidationError) as error:
        RostiReportsSettings()

    assert "ROSTI_API_KEY" in str(error.value)


def test_secrets_are_masked() -> None:
    settings = RostiReportsSettings(api_key="a-key")

    assert "a-key" not in repr(settings)
    assert "a-key" not in str(settings.model_dump())
