"""Errors raised by the Cyble Vision clients."""

from connectors_sdk import ApiClientError


class InvalidResponseError(ApiClientError):
    """Cyble Vision answered with a body the client cannot read."""
