"""Client for the ThreatMon TAXII 2.1 server (IOC feed).

Live behaviour this client relies on (checked against the ThreatMon server):
    - Basic authentication: an optional username and the IOC/Feed API Key as
      the password. A wrong key returns 401.
    - `added_after` must be `%Y-%m-%dT%H:%M:%S.%fZ`. A malformed value
      returns 400. The bound is inclusive.
    - Pages hold at most 500 objects (a larger `limit` is capped), newest
      first, with `more` / `next` (an opaque cursor).
    - Object timestamps can be ahead of the server clock, so the checkpoint is
      taken from the HTTP `Date` header of the response, never from the objects.
    - An unknown collection returns 404.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any

from connectors_sdk import (
    BaseClientApi,
    ProviderApiAuthenticationError,
    ProviderApiAuthorizationError,
    ProviderApiConnectionError,
    ProviderApiInvalidResponseError,
    ProviderApiRateLimitError,
    ProviderApiServerError,
    ProviderApiTimeoutError,
)
from connectors_sdk.client.exceptions import ApiClientError, ApiNotFoundError

TAXII_MEDIA_TYPE = "application/taxii+json;version=2.1"
TAXII_TIME_FORMAT = "%Y-%m-%dT%H:%M:%S.%fZ"
PAGE_SIZE = 500
USER_AGENT = "threatmon-opencti/1.0.0"

# The ThreatMon collections. They are not subsets of each other, so every
# collection is read by default.
COLLECTIONS: dict[str, str] = {
    "All Threat Indicators": "91a7b528-80eb-42ed-a74d-c6fbd5a26116",
    "IP Address Indicators": "f438912e-d4a2-46cd-9c95-a36d62a07ef9",
    "IP Address Indicators with Ports": "f438912e-d367-43cd-1295-l98d62a07ef9",
    "URL Indicators": "e8832f1d-938e-4033-bafa-90ed74ec305d",
    "Domain Name Indicators": "2d9083b6-7662-467a-852f-df25f739227f",
    "File Hash Indicators": "c51fc32b-7eee-4ac4-9a61-feb151a1c99e",
    "C2 Server Indicators": "3f6872bf-f561-4b6a-9eb3-d6fe71d109a1",
}


class ThreatMonAuthError(ApiClientError, ProviderApiAuthenticationError):
    """The IOC/Feed API Key was rejected (401, or 403 for the subclass)."""


class ThreatMonForbiddenError(ThreatMonAuthError, ProviderApiAuthorizationError):
    """ThreatMon refused the IOC/Feed request (403)."""

    code = ProviderApiAuthorizationError.code


class ThreatMonConnectionError(ApiClientError, ProviderApiConnectionError):
    """ThreatMon could not be reached, or kept failing after the retries."""


class ThreatMonTimeoutError(ApiClientError, ProviderApiTimeoutError):
    """ThreatMon answered 408."""


class ThreatMonRateLimitError(ApiClientError, ProviderApiRateLimitError):
    """ThreatMon answered 429 (after the client retries)."""


class ThreatMonServerError(ApiClientError, ProviderApiServerError):
    """ThreatMon answered 5xx (after the client retries)."""


class ThreatMonInvalidResponseError(ApiClientError, ProviderApiInvalidResponseError):
    """ThreatMon answered with a body the connector cannot read, or a redirect."""


def http_error(status: int, message: str, body: str) -> ApiClientError:
    """The typed error of a failed answer (the OpenCTI error code shows the cause)."""
    kwargs: dict[str, Any] = {"status_code": status, "response_body": body}
    if 300 <= status < 400:
        # Redirects are not followed: the key would go to the new host.
        return ThreatMonInvalidResponseError(
            f"{message}: unexpected redirect, check the URL setting", **kwargs
        )
    if status == 408:
        return ThreatMonTimeoutError(message, **kwargs)
    if status == 429:
        return ThreatMonRateLimitError(message, **kwargs)
    if 500 <= status < 600:
        return ThreatMonServerError(message, **kwargs)
    return ApiClientError(message, **kwargs)


class ThreatMonClientMixin:
    """Turn the `requests` errors (network, exhausted retries) into API errors."""

    def _raw_request(self, method: str, path: str, **kwargs: Any) -> Any:
        try:
            return super()._raw_request(method, path, **kwargs)  # type: ignore[misc]
        except OSError as err:  # requests.RequestException is an OSError
            raise ThreatMonConnectionError(
                f"ThreatMon request failed ({type(err).__name__}) on {path}"
            ) from err


def to_taxii_time(value: datetime) -> str:
    """Format a datetime the only way the ThreatMon server accepts."""
    return value.astimezone(timezone.utc).strftime(TAXII_TIME_FORMAT)


def from_taxii_time(value: str) -> datetime:
    """Parse a timestamp written by `to_taxii_time`."""
    return datetime.strptime(value, TAXII_TIME_FORMAT).replace(tzinfo=timezone.utc)


@dataclass
class TaxiiPage:
    """One page of a collection."""

    objects: list[dict[str, Any]]
    more: bool
    next: str | None
    server_time: datetime | None
    extra: dict[str, Any] = field(default_factory=dict)


class ThreatMonTaxiiClient(ThreatMonClientMixin, BaseClientApi):
    """Read the ThreatMon TAXII 2.1 collections."""

    def __init__(
        self,
        api_root: str,
        api_key: str,
        username: str = "",
        timeout: int = 120,
        max_retries: int = 4,
        backoff_factor: float = 2.0,
    ) -> None:
        """Build the client.

        Args:
            api_root: The TAXII API root, e.g. `https://ioc.threatmonit.io/taxii/`.
                The server root (`https://ioc.threatmonit.io`) is accepted too.
            api_key: The ThreatMon IOC/Feed API Key.
            username: The TAXII username (optional).
            timeout: The request timeout in seconds (a large page can take a while).
            max_retries: Retries of 429, 5xx and network errors (GET only).
            backoff_factor: Exponential backoff factor between retries, in seconds.
        """
        api_root = api_root.rstrip("/")
        if not api_root.endswith("/taxii"):
            api_root += "/taxii"
        super().__init__(
            base_url=api_root,
            timeout=timeout,
            max_retries=max_retries,
            backoff_factor=backoff_factor,
        )
        self._auth = base64.b64encode(f"{username}:{api_key}".encode()).decode()

    @property
    def session_headers(self) -> dict[str, str]:
        """Headers sent with every request. Never log them."""
        return {
            "Accept": TAXII_MEDIA_TYPE,
            "Authorization": f"Basic {self._auth}",
            "User-Agent": USER_AGENT,
        }

    def get_collections(self) -> list[dict[str, Any]]:
        """Return the collections the key can read."""
        response = self._raw_request("GET", "/collections/")
        self._check(response, "/collections/")
        return (response.json() or {}).get("collections") or []

    def get_objects_page(
        self,
        collection_id: str,
        added_after: str | None,
        next_cursor: str | None = None,
        limit: int = PAGE_SIZE,
    ) -> TaxiiPage:
        """Return one page of objects of a collection.

        Args:
            collection_id: The collection ID.
            added_after: The lower bound, formatted with `to_taxii_time`.
            next_cursor: The `next` value of the previous page.
            limit: The page size (the server caps it at 500).
        """
        path = f"/collections/{collection_id}/objects/"
        params: dict[str, Any] = {"limit": limit}
        if added_after:
            params["added_after"] = added_after
        if next_cursor:
            params["next"] = next_cursor
        response = self._raw_request("GET", path, params=params)
        self._check(response, path)
        try:
            envelope = response.json() or {}
        except ValueError as err:
            raise ThreatMonInvalidResponseError(
                "ThreatMon returned a non-JSON TAXII page",
                status_code=response.status_code,
            ) from err
        return TaxiiPage(
            objects=[
                obj for obj in envelope.get("objects") or [] if isinstance(obj, dict)
            ],
            more=bool(envelope.get("more")),
            next=envelope.get("next") or None,
            server_time=_parse_http_date(response.headers.get("Date")),
        )

    def _check(self, response: Any, path: str) -> None:
        """Raise a typed error, with a hint that says what to fix."""
        status = response.status_code
        if 200 <= status < 300:
            return
        body = (response.text or "")[:300]
        if status in (401, 403):
            error = ThreatMonForbiddenError if status == 403 else ThreatMonAuthError
            raise error(
                f"ThreatMon rejected the IOC/Feed API Key ({status}). Check "
                "THREATMON_IOC_API_KEY: it is the IOC/Feed API Key from the "
                "ThreatMon dashboard (Settings > Integrations > Settings), not the "
                "External API Key. A renewed key must be updated here too.",
                status_code=status,
                response_body=body,
            )
        if status == 404:
            raise ApiNotFoundError(
                f"ThreatMon TAXII path not found: {path}", response_body=body
            )
        raise http_error(
            status, f"ThreatMon TAXII request failed ({status}) on {path}", body
        )


def _parse_http_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return parsedate_to_datetime(value).astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


__all__ = [
    "COLLECTIONS",
    "PAGE_SIZE",
    "TaxiiPage",
    "ThreatMonAuthError",
    "ThreatMonTaxiiClient",
    "from_taxii_time",
    "to_taxii_time",
]
