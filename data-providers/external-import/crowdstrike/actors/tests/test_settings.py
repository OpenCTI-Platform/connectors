import pytest
from pydantic import ValidationError

from crowdstrike_actors.settings import CrowdStrikeActorsSettings


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "CROWDSTRIKE_CLIENT_ID",
        "CROWDSTRIKE_CLIENT_SECRET",
        "CROWDSTRIKE_BASE_URL",
        "CROWDSTRIKE_ACTOR_START_DATE",
    ):
        monkeypatch.delenv(name, raising=False)


def test_settings_are_read_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CROWDSTRIKE_CLIENT_ID", "an-id")
    monkeypatch.setenv("CROWDSTRIKE_CLIENT_SECRET", "a-secret")
    monkeypatch.setenv("CROWDSTRIKE_BASE_URL", "https://api.eu-1.crowdstrike.com")
    monkeypatch.setenv("CROWDSTRIKE_ACTOR_START_DATE", "2026-01-01T00:00:00Z")

    settings = CrowdStrikeActorsSettings()

    assert settings.client_id.get_secret_value() == "an-id"
    assert settings.client_secret.get_secret_value() == "a-secret"
    assert str(settings.base_url) == "https://api.eu-1.crowdstrike.com/"
    assert settings.actor_start_date is not None
    assert settings.actor_start_date.year == 2026


def test_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CROWDSTRIKE_CLIENT_ID", "an-id")
    monkeypatch.setenv("CROWDSTRIKE_CLIENT_SECRET", "a-secret")

    settings = CrowdStrikeActorsSettings()

    assert str(settings.base_url) == "https://api.crowdstrike.com/"
    assert settings.actor_start_date is None


def test_missing_secret_names_the_variable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CROWDSTRIKE_CLIENT_ID", "an-id")

    with pytest.raises(ValidationError) as error:
        CrowdStrikeActorsSettings()

    assert "CROWDSTRIKE_CLIENT_SECRET" in str(error.value)


def test_secrets_are_masked() -> None:
    settings = CrowdStrikeActorsSettings(client_id="an-id", client_secret="a-secret")

    assert "a-secret" not in repr(settings)
    assert "an-id" not in repr(settings)
    assert "a-secret" not in str(settings.model_dump())
