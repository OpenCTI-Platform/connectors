from typing import TypeVar

from pydantic_settings import BaseSettings

Settings = TypeVar("Settings", bound=BaseSettings)


def load_config(settings_class: type[Settings]) -> Settings:
    """Load the settings from their sources (environment, .env...) and validate them.

    Raises pydantic.ValidationError when a value is missing or invalid.
    """
    return settings_class()
