"""Client for the Aikido public API.

`BaseClientApi` provides the session, the retries (429 and 5xx, honouring
`Retry-After`) and the typed HTTP exceptions. This client adds the OAuth2
client-credentials token and the malware feed pagination.
"""

import time
from collections.abc import Generator
from datetime import datetime
from typing import Any

from aikido_client.models import MalwarePackage
from connectors_sdk import BaseClientApi, ConnectorLoggerAdapter
from pydantic import ValidationError

TOKEN_PATH = "/api/oauth/token"
API_PATH = "/api/public/v1"
MALWARE_PACKAGES_PATH = "/research/malware/packages"
# The API silently clamps larger values to 20.
MALWARE_PAGE_SIZE = 20
# Refresh the token this many seconds before it expires.
TOKEN_EXPIRY_MARGIN = 60


class AikidoClient(BaseClientApi):
    """Client for the Aikido public API.

    Args:
        base_url: Aikido host of the workspace region, e.g. `https://app.aikido.dev`.
        client_id: Client ID of the Aikido API client.
        client_secret: Client secret of the Aikido API client.
        logger: Connector logger.
        **kwargs: Forwarded to `BaseClientApi` (timeout, max_retries, ...).
    """

    def __init__(
        self,
        base_url: str,
        client_id: str,
        client_secret: str,
        logger: ConnectorLoggerAdapter,
        **kwargs: Any,
    ) -> None:
        self._host = base_url.rstrip("/")
        super().__init__(base_url=self._host + API_PATH, **kwargs)
        self._client_id = client_id
        self._client_secret = client_secret
        self._logger = logger
        self._token: str | None = None
        self._token_expires_at = 0.0

    # -- OAuth2 ---------------------------------------------------------------

    def _access_token(self) -> str:
        """Return a valid bearer token, requesting a new one when needed.

        Raises:
            ApiClientError: If the token request fails (`ApiUnauthorizedError`
                on wrong credentials).
        """
        if self._token and time.monotonic() < self._token_expires_at:
            return self._token

        # The token endpoint is outside the API prefix and must not carry
        # the bearer header, so it bypasses this class' `_raw_request`.
        response = super()._raw_request(
            "POST",
            self._host + TOKEN_PATH,
            auth=(self._client_id, self._client_secret),
            json={"grant_type": "client_credentials"},
        )
        if not response.ok:
            self._raise_for_status(response, "POST", TOKEN_PATH)
        payload = response.json()
        self._token = payload["access_token"]
        self._token_expires_at = (
            time.monotonic()
            + int(payload.get("expires_in", 3600))
            - TOKEN_EXPIRY_MARGIN
        )
        return self._token

    def _raw_request(self, method: str, path: str, **kwargs: Any) -> Any:
        """Add the bearer token to every API request."""
        headers = dict(kwargs.pop("headers", None) or {})
        headers["Authorization"] = f"Bearer {self._access_token()}"
        return super()._raw_request(method, path, headers=headers, **kwargs)

    # -- Endpoints ------------------------------------------------------------

    def get_workspace(self) -> dict[str, Any]:
        """Return the workspace of the API client (cheap connectivity check)."""
        return self._get("/workspace")

    def iter_malware_packages(
        self, since: datetime
    ) -> Generator[list[MalwarePackage], None, None]:
        """Yield the malware feed records updated at or after `since`, page by page.

        The feed is sorted by `last_updated`, newest first, so paging stops at
        the first record older than `since`, or at an empty page. Records
        updated exactly at `since` are read again: the overlap is harmless
        because the STIX IDs are deterministic.

        A record that does not match `MalwarePackage` is logged and skipped.

        Args:
            since: Checkpoint of the previous run, or the import start date.

        Yields:
            The records of one page that are not older than `since`.

        Raises:
            ApiClientError: If a request fails after the retries.
        """
        page = 0
        while True:
            records = self._get(
                MALWARE_PACKAGES_PATH,
                params={"page": page, "per_page": MALWARE_PAGE_SIZE},
            )
            if not records:
                return

            packages = []
            reached_checkpoint = False
            for record in records:
                try:
                    package = MalwarePackage.model_validate(record)
                except ValidationError as err:
                    self._logger.warning(
                        "Skipping malformed malware feed record",
                        meta={"record_id": record.get("id"), "error": str(err)},
                    )
                    continue
                if package.last_updated < since:
                    reached_checkpoint = True
                    break
                packages.append(package)

            self._logger.debug(
                "Malware feed page fetched",
                meta={"page": page, "records": len(packages)},
            )
            if packages:
                yield packages
            if reached_checkpoint:
                return
            page += 1
