"""Tests for the Recorded Future authentication settings."""

import pytest
from connectors_sdk.shared.recorded_future import RecordedFutureAuthConfigMixin
from pydantic import BaseModel, SecretStr, ValidationError


class _Section(RecordedFutureAuthConfigMixin, BaseModel):
    """Connector section using the mixin, as a connector settings would."""


def test_token_is_a_secret():
    config = _Section(token="rf-secret-token")

    assert isinstance(config.token, SecretStr)
    assert config.token.get_secret_value() == "rf-secret-token"
    assert "rf-secret-token" not in repr(config) + str(config.model_dump())


@pytest.mark.parametrize("value", [" rf-token\n", SecretStr("rf-token\n")])
def test_surrounding_whitespace_is_stripped(value):
    assert _Section(token=value).token.get_secret_value() == "rf-token"


def test_secret_str_input_is_accepted():
    assert _Section(token=SecretStr("rf-token")).token.get_secret_value() == "rf-token"


@pytest.mark.parametrize("value", ["", "   ", SecretStr("  ")])
def test_blank_token_is_refused(value):
    with pytest.raises(ValidationError) as exc_info:
        _Section(token=value)

    assert "not set" in str(exc_info.value)


def test_missing_token_is_refused():
    with pytest.raises(ValidationError):
        _Section()


def test_validation_error_does_not_echo_the_input():
    with pytest.raises(ValidationError) as exc_info:
        _Section(token=12345)

    assert "12345" not in str(exc_info.value)
