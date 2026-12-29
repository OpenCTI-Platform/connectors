"""Load the settings of the runner and of a provider, and build the provider."""

import logging
from typing import Any

from pydantic import ValidationError

from shared.config import load_config
from shared.stix_data_provider import StixDataProvider
from provider_runner.settings import RunnerSettings

LOGGER = logging.getLogger(__name__)

ProviderClass = type[StixDataProvider[Any, Any, Any]]


class SettingsError(ValueError):
    """The runner or provider settings are missing or invalid. The message names the variables
    and never a value: settings hold secrets."""


def describe_settings_error(error: ValidationError, subject: str = "provider settings") -> str:
    """Name each invalid variable and why, without the input values."""
    problems = [
        f"{'.'.join(str(part) for part in problem['loc']) or 'settings'}: {problem['msg']}"
        for problem in error.errors()
    ]
    return f"Invalid {subject}, " + "; ".join(problems)


def load_runner_settings() -> RunnerSettings:
    try:
        return load_config(RunnerSettings)
    except ValidationError as error:
        raise SettingsError(describe_settings_error(error, "runner settings")) from None


def build_provider(provider_class: ProviderClass) -> StixDataProvider[Any, Any, Any]:
    """Load the settings type the provider exposes, then build the provider from them."""
    LOGGER.info("Loading the settings of %s", provider_class.__name__)
    try:
        settings = load_config(provider_class.get_settings_type())
    except ValidationError as error:
        # From None: the chained error would print the input values.
        raise SettingsError(describe_settings_error(error)) from None
    provider = provider_class.from_settings(settings)
    LOGGER.info("Built the provider %s", provider.name)
    return provider
