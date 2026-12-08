import pytest
from pydantic import ValidationError

from crowdstrike_indicator.settings import CrowdStrikeIndicatorsSettings


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "CROWDSTRIKE_CLIENT_ID",
        "CROWDSTRIKE_CLIENT_SECRET",
        "CROWDSTRIKE_BASE_URL",
        "CROWDSTRIKE_INDICATOR_EXCLUDE_TYPES",
        "CROWDSTRIKE_INDICATOR_START_DATE",
    ):
        monkeypatch.delenv(name, raising=False)


def test_settings_are_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CROWDSTRIKE_CLIENT_ID", "an-id")
    monkeypatch.setenv("CROWDSTRIKE_CLIENT_SECRET", "a-secret")
    monkeypatch.setenv("CROWDSTRIKE_BASE_URL", "https://api.eu-1.crowdstrike.com")
    monkeypatch.setenv("CROWDSTRIKE_INDICATOR_EXCLUDE_TYPES", "hash_md5, username,")
    monkeypatch.setenv("CROWDSTRIKE_INDICATOR_START_DATE", "2026-01-01T00:00:00Z")

    settings = CrowdStrikeIndicatorsSettings()

    assert settings.client_id.get_secret_value() == "an-id"
    assert settings.client_secret.get_secret_value() == "a-secret"
    assert str(settings.base_url) == "https://api.eu-1.crowdstrike.com/"
    assert settings.indicator_exclude_types == ["hash_md5", "username"]
    assert settings.indicator_start_date is not None
    assert settings.indicator_start_date.year == 2026


def test_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CROWDSTRIKE_CLIENT_ID", "an-id")
    monkeypatch.setenv("CROWDSTRIKE_CLIENT_SECRET", "a-secret")

    settings = CrowdStrikeIndicatorsSettings()

    assert str(settings.base_url) == "https://api.crowdstrike.com/"
    assert settings.indicator_exclude_types == [
        "hash_ion",
        "hash_md5",
        "hash_sha1",
        "password",
        "username",
    ]
    assert settings.indicator_start_date is None


def test_empty_exclude_types_excludes_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CROWDSTRIKE_CLIENT_ID", "an-id")
    monkeypatch.setenv("CROWDSTRIKE_CLIENT_SECRET", "a-secret")
    monkeypatch.setenv("CROWDSTRIKE_INDICATOR_EXCLUDE_TYPES", "")

    assert CrowdStrikeIndicatorsSettings().indicator_exclude_types == []


def test_missing_secret_names_the_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CROWDSTRIKE_CLIENT_ID", "an-id")

    with pytest.raises(ValidationError) as error:
        CrowdStrikeIndicatorsSettings()

    assert "CROWDSTRIKE_CLIENT_SECRET" in str(error.value)


def test_secrets_are_masked() -> None:
    settings = CrowdStrikeIndicatorsSettings(client_id="an-id", client_secret="a-secret")

    assert "a-secret" not in repr(settings)
    assert "an-id" not in repr(settings)
    assert "a-secret" not in str(settings.model_dump())
