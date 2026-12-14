"""Tests for the message of the GTI errors: it carries the reason given by the caller."""

import inspect
import itertools
from typing import Any

import pytest
from connector.src.custom import exceptions
from connector.src.custom.exceptions import GTIBaseError

ERROR_CLASSES = [
    error_class
    for error_class in vars(exceptions).values()
    if isinstance(error_class, type) and issubclass(error_class, GTIBaseError)
]


def _constructor_arguments(error_class: type[GTIBaseError]) -> list[dict[str, Any]]:
    """Every combination of the optional arguments, given or left out."""
    parameters = list(inspect.signature(error_class.__init__).parameters.values())[2:]
    required = {p.name: "value" for p in parameters if p.default is p.empty}
    optional = [p.name for p in parameters if p.default is not p.empty]
    combinations = []
    for given in itertools.product([False, True], repeat=len(optional)):
        arguments = dict(required)
        for name, is_given in zip(optional, given):
            if is_given:
                arguments[name] = {"key": "value"} if name == "details" else "value"
        combinations.append(arguments)
    return combinations


@pytest.mark.parametrize("error_class", ERROR_CLASSES, ids=lambda c: c.__name__)
def test_given_a_reason_when_error_is_built_then_its_message_carries_the_reason(
    error_class: type[GTIBaseError],
) -> None:
    """The reason is in the message, whatever the optional arguments, never as a literal."""
    for arguments in _constructor_arguments(error_class):
        message = str(error_class("HTTP 401 Unauthorized", **arguments))

        assert "HTTP 401 Unauthorized" in message, arguments
        assert "{message}" not in message, arguments
