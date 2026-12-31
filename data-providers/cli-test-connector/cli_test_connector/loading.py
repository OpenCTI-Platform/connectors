"""Load the .env file, then the settings of a provider, and build the provider."""

import logging
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from pydantic import ValidationError

from shared.config import load_config
from shared.stix_data_provider import StixDataProvider
from cli_test_connector.providers import ProviderClass

LOGGER = logging.getLogger(__name__)

ENV_FILE_NAME = ".env"


class EnvFileMissingError(FileNotFoundError):
    """The file given with --env-file does not exist."""


class SettingsError(ValueError):
    """The provider settings are missing or invalid. The message names the variables
    and never a value: settings hold secrets."""


def load_env_file(env_file: Path | None) -> Path | None:
    """Load ``env_file``, or the .env of the current directory when none is given.

    Variables already set in the environment are kept. Returns the file loaded, or None
    when the current directory holds no .env."""
    if env_file is not None:
        if not env_file.is_file():
            raise EnvFileMissingError(f"Env file not found: {env_file}")
        path = env_file
    else:
        path = Path.cwd() / ENV_FILE_NAME
        if not path.is_file():
            LOGGER.info(
                "No %s file in the current directory, reading the settings from the environment",
                ENV_FILE_NAME,
            )
            return None
    load_dotenv(path, override=False)
    LOGGER.info("Loaded the environment file %s", path)
    return path


def describe_settings_error(error: ValidationError, subject: str = "provider settings") -> str:
    """Name each invalid variable and why, without the input values."""
    problems = [
        f"{'.'.join(str(part) for part in problem['loc']) or 'settings'}: {problem['msg']}"
        for problem in error.errors()
    ]
    return f"Invalid {subject}, " + "; ".join(problems)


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
