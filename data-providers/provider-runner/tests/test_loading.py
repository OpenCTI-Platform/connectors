import logging
from pathlib import Path

import pytest

from provider_runner.loading import SettingsError, build_provider
from tests.fakes import FakeProvider


def test_settings_come_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FAKE_API_KEY", "from-environment")

    provider = build_provider(FakeProvider)

    assert isinstance(provider, FakeProvider) and provider.settings is not None
    assert provider.settings.api_key.get_secret_value() == "from-environment"


def test_no_env_file_is_loaded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("FAKE_API_KEY=from-file\n")

    with pytest.raises(SettingsError):
        build_provider(FakeProvider)


def test_missing_variable_is_named_without_a_value() -> None:
    with pytest.raises(SettingsError) as error:
        build_provider(FakeProvider)

    assert "FAKE_API_KEY: Field required" in str(error.value)
    assert error.value.__cause__ is None
    assert error.value.__suppress_context__


def test_secret_value_never_appears_in_the_log(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setenv("FAKE_API_KEY", "super-secret-value")
    caplog.set_level(logging.DEBUG)

    build_provider(FakeProvider)

    assert "Built the provider" in caplog.text
    assert "super-secret-value" not in caplog.text
