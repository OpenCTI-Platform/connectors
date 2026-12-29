import pytest
from conftest import make_settings
from connector.settings import DEFAULT_CATEGORIES, ConnectorSettings
from connectors_sdk import ConfigValidationError


@pytest.mark.parametrize("athar", [{}, {"git_ref": "v0.5.0", "tlp_level": "green"}])
def test_a_valid_configuration_is_loaded(athar):
    config = {"opencti": {"url": "http://localhost:8080", "token": "token"}}

    class FakeSettings(ConnectorSettings):
        @classmethod
        def _load_config_dict(cls, _, handler):
            return handler({**config, "connector": {}, "athar": athar})

    assert FakeSettings().athar.git_ref == athar.get("git_ref", "main")


def test_defaults():
    settings = make_settings()

    assert settings.athar.git_ref == "main"
    assert settings.athar.categories == DEFAULT_CATEGORIES
    assert settings.athar.import_attack_patterns is True


def test_categories_are_read_from_a_comma_separated_string():
    assert make_settings(categories="c2, cms").athar.categories == ["c2", "cms"]


@pytest.mark.parametrize("categories", ["c2,malware", ""])
def test_unknown_or_empty_categories_are_refused(categories):
    with pytest.raises(ConfigValidationError) as err:
        make_settings(categories=categories)

    assert "Possible values" in str(err.value.__cause__)
