"""HTTP client for the Cyble Vision threat actor and malware profile API."""

from __future__ import annotations

import re
from typing import Any

from connectors_sdk import ApiClientError, BaseClientApi
from connectors_sdk.client.exceptions import ApiNotFoundError
from cyble_client.errors import InvalidResponseError

ACTOR_PATH = "/ti/engine/v1/actors/x/info"
MALWARE_PATH = "/ti/engine/v1/malware/x/info"


def profile_key(name: str) -> str:
    """Key the profile API expects for a name.

    Lowercase, letters and digits only: "Vinci Rat" -> "vincirat",
    "Plume Castle" -> "plumecastle", "Storm-2562" -> "storm2562".
    """
    return re.sub(r"[^a-z0-9]", "", name.lower())


class CybleProfileClient(BaseClientApi):
    """GET queries for actor and malware profiles, one request per second.

    GET is retried by the SDK session on 429 and 5xx.
    """

    def __init__(self, *, base_url: str, api_token: str) -> None:
        super().__init__(
            base_url=base_url.rstrip("/"),
            max_retries=3,
            rate_limit="1/second",
            raise_on_limit_exceeded=False,
        )
        self._api_token = api_token

    @property
    def session_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._api_token}"}

    def get_actor(self, key: str) -> dict[str, Any] | None:
        """Profile of a threat actor, or None when Cyble has none."""
        return self._fetch(ACTOR_PATH, {"ta": key})

    def get_malware(self, key: str) -> dict[str, Any] | None:
        """Profile of a malware family, or None when Cyble has none."""
        return self._fetch(MALWARE_PATH, {"tm": key})

    def _fetch(self, path: str, params: dict[str, str]) -> dict[str, Any] | None:
        try:
            response = self._get(path, params=params)
        except ApiNotFoundError:
            return None
        # requests' network errors (connection, timeout) are OSErrors.
        except OSError as err:
            raise ApiClientError(f"Network error on GET {path}: {err}") from err
        if not isinstance(response, dict) or response.get("success") is False:
            raise InvalidResponseError("Unexpected Cyble Vision profile response")
        data = response.get("data")
        # An unknown name comes back as {"data": null, "success": true}.
        return data if isinstance(data, dict) else None
