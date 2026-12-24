"""HTTP client of the security platforms, bounded by the deadline of a query."""

from __future__ import annotations

from typing import Any

import requests
from connectors_sdk.client.base_client_api import BaseClientApi
from connectors_sdk.client.exceptions import ApiClientError
from connectors_sdk.connectors.internal_hunt.deadline import HuntDeadline
from connectors_sdk.connectors.internal_hunt.exceptions import (
    HuntAccessError,
    HuntError,
)

MAX_ATTEMPTS = 4
MAX_REQUEST_SECONDS = 60.0
RETRY_STATUSES = frozenset({408, 429, 500, 502, 503, 504})


class HuntApiClient(BaseClientApi):
    """Calls a platform within a deadline, and says in plain words what it answered.

    Transient failures are retried here and not by the session, whose retries
    would go past the deadline.

    Args:
        base_url: URL of the platform.
        access_hint: What the account of the connector needs, told when it is refused.
        **kwargs: Other `BaseClientApi` arguments.
    """

    def __init__(self, base_url: str, *, access_hint: str, **kwargs: Any) -> None:
        """Initialize the client."""
        super().__init__(base_url, max_retries=0, **kwargs)
        self._access_hint = access_hint

    def call(
        self, method: str, path: str, deadline: HuntDeadline, **kwargs: Any
    ) -> Any:
        """Call the platform.

        Raises:
            HuntAccessError: If the platform refuses the account of the connector.
            HuntError: If the platform cannot be reached or refuses the request.
        """
        for attempt in range(1, MAX_ATTEMPTS + 1):
            timeout = min(MAX_REQUEST_SECONDS, deadline.remaining())
            delay = float(2 ** (attempt - 1))
            try:
                return self._request(method, path, timeout=timeout, **kwargs)
            except ApiClientError as err:
                if err.status_code in (401, 403):
                    raise HuntAccessError(
                        f"The platform refused the connector ({err.status_code}): {self._access_hint}"
                    ) from err
                if err.status_code not in RETRY_STATUSES or attempt == MAX_ATTEMPTS:
                    raise HuntError(self._refusal(err)) from err
                delay = getattr(err, "retry_after", None) or delay
            except requests.RequestException as err:
                if attempt == MAX_ATTEMPTS:
                    raise HuntError(
                        f"The platform cannot be reached ({type(err).__name__})."
                    ) from err
            deadline.sleep(delay)
        raise AssertionError("unreachable")  # pragma: no cover

    @staticmethod
    def _refusal(err: ApiClientError) -> str:
        body = err.response_body
        if isinstance(body, dict):
            errors = body.get("errors")
            if isinstance(errors, list) and errors:
                body = errors[0]
            if isinstance(body, dict):
                body = body.get("message") or body.get("error") or body
        text = f": {str(body).strip()[:500]}" if body else "."
        return f"The platform refused the request ({err.status_code}){text}"
