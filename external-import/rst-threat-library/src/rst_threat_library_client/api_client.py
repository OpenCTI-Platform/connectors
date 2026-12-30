"""RST Cloud Threat Library HTTP client."""

from collections.abc import Generator
from datetime import datetime
from typing import TypeVar

import requests
from connectors_sdk import BaseClientApi, ProviderApiInvalidResponseError
from pydantic import ValidationError
from rst_threat_library_client.models import RstThreatObject, RstThreatObjectsResponse

T = TypeVar("T", bound=RstThreatObject)


class ThreatLibraryClient(BaseClientApi):
    """Read threat objects from the RST Cloud Threat Library API."""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str,
        auth_header: str,
        timeout: int,
        max_retries: int,
        ssl_verify: bool,
        page_size: int,
        proxy: str | None = None,
    ) -> None:
        """Initialize the client.

        Args:
            base_url: Base URL of the RST Cloud API.
            api_key: API key. It is sent in the ``auth_header`` header.
            auth_header: Name of the header that carries the API key.
            timeout: Timeout of one request, in seconds.
            max_retries: Number of HTTP retries (408, 429, 5xx).
            ssl_verify: Verify the TLS certificate.
            page_size: Number of objects asked per request.
            proxy: Optional HTTP proxy URL.
        """
        super().__init__(
            base_url, timeout=timeout, ssl_verify=ssl_verify, max_retries=max_retries
        )
        self._api_key = api_key
        self._auth_header = auth_header
        self._page_size = page_size
        self._proxy = proxy

    @property
    def session_headers(self) -> dict[str, str]:
        """Headers sent with every request. Never log them (they hold the key)."""
        return {
            self._auth_header: self._api_key,
            "User-Agent": "opencti-connector-rst-threat-library",
        }

    @property
    def _session(self) -> requests.Session:
        """Session of the base class, with the optional proxy."""
        session = super()._session
        if self._proxy:
            session.proxies = {"http": self._proxy, "https": self._proxy}
        return session

    def iter_threat_objects(
        self, path: str, model: type[T], *, since: datetime
    ) -> Generator[list[T], None, None]:
        """Yield the objects modified since a date, one page at a time.

        The API sorts by ``modified``, newest first. The loop stops at the first
        object older than ``since``, so a normal run reads only the newest pages.
        A short page is not the end: the API may return fewer objects than asked.
        The offset is only used inside this run. It is never stored.

        Args:
            path: Object type path, for example ``intrusion-sets``.
            model: Pydantic model used to validate each object.
            since: Oldest ``modified`` date to return (included).

        Yields:
            Lists of validated objects, newest first.

        Raises:
            ProviderApiInvalidResponseError: If the response does not match the
                RST schema.
        """
        offset = 0
        while True:
            body = self._get(
                f"/threat-objects/{path}",
                params={
                    "limit": self._page_size,
                    "offset": offset,
                    "orderBy": "modified",
                    "orderMode": "desc",
                },
            )
            try:
                page = RstThreatObjectsResponse.model_validate(body)
                items = [model.model_validate(raw) for raw in page.data]
            except ValidationError as err:
                raise ProviderApiInvalidResponseError(
                    "Unexpected response format from the RST Threat Library API"
                ) from err

            fresh = [item for item in items if item.modified >= since]
            if fresh:
                yield fresh
            if not items or len(fresh) < len(items):
                return
            offset += len(items)
