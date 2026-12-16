"""Authentication settings shared by the Recorded Future connectors."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator


class RecordedFutureAuthConfigMixin(BaseModel):
    """Mixin for the settings section of a Recorded Future connector.

    Add it to the section model, before the base config model::

        class MyConnectorConfig(RecordedFutureAuthConfigMixin, BaseConfigModel):
            ...

    Validation errors of this section never echo the raw input
    (``hide_input_in_errors``). The settings model that contains the section must set
    the same option, otherwise its own error would show the input again.

    Attributes:
        token: Recorded Future API token.
    """

    model_config = ConfigDict(hide_input_in_errors=True)

    token: SecretStr = Field(description="API Token for Recorded Future.")

    @field_validator("token", mode="before")
    @classmethod
    def _blank_is_unset(cls, value: Any) -> Any:
        """Treat a blank value as unset (empty variables are common in compose files)."""
        raw = value.get_secret_value() if isinstance(value, SecretStr) else value
        if isinstance(raw, str) and not raw.strip():
            raise ValueError("The Recorded Future API token is not set (blank value).")
        # Surrounding whitespace (e.g. a docker secret read with a newline) is never part of it
        return SecretStr(raw.strip()) if isinstance(raw, str) else value
