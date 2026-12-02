"""HTTP client for the CSIS Cyber Data Feed (CDF) API."""

import gzip
import zlib
from datetime import datetime, timedelta, timezone

import requests
from connectors_sdk import (
    ProviderApiAuthenticationError,
    ProviderApiAuthorizationError,
    ProviderApiConnectionError,
    ProviderApiError,
    ProviderApiInvalidResponseError,
    ProviderApiNotFoundError,
    ProviderApiRateLimitError,
    ProviderApiServerError,
    ProviderApiTimeoutError,
    ProviderApiUnknownError,
)

TOKEN_URL = "https://login.csis.com/oauth2/v2/token"
API_BASE_URL = "https://api.csis.com"
FEED_SCOPE = "https://api.csis.com/feed:read"

# Refresh slightly early so a token can't expire mid-download.
TOKEN_REFRESH_MARGIN_SECONDS = 15
DEFAULT_TOKEN_TTL_SECONDS = 299

_STATUS_ERRORS: dict[int, type[ProviderApiError]] = {
    401: ProviderApiAuthenticationError,
    403: ProviderApiAuthorizationError,
    404: ProviderApiNotFoundError,
    429: ProviderApiRateLimitError,
}


def _redact(url: str) -> str:
    """URL without its query string (the signed GCS URL's is a credential)."""
    return url.split("?", 1)[0]


class CSISAuthError(ProviderApiAuthenticationError):
    """CSIS OAuth2 token request failed."""


class CSISClient:
    """OAuth2 client-credentials auth and feed download for CSIS CDF.

    Every failure is raised as a connectors-sdk `ProviderApiError` subclass.
    """

    def __init__(
        self, client_id: str, client_secret: str, request_timeout_seconds: int = 60
    ) -> None:
        self.client_id = client_id
        self.client_secret = client_secret
        self.request_timeout_seconds = request_timeout_seconds
        self.session = requests.Session()
        self._token: str | None = None
        self._token_expires_at: datetime | None = None

    def _send(self, method: str, url: str, **kwargs) -> requests.Response:
        """Send a request; transport failures become SDK errors.

        Raised `from None` with the type and path only: the requests exception
        text and its chained cause both carry the full signed GCS URL.
        """
        try:
            return self.session.request(
                method, url, timeout=self.request_timeout_seconds, **kwargs
            )
        except requests.RequestException as err:
            error_cls: type[ProviderApiError] = ProviderApiUnknownError
            if isinstance(err, requests.Timeout):
                error_cls = ProviderApiTimeoutError
            elif isinstance(err, requests.ConnectionError):
                error_cls = ProviderApiConnectionError
            raise error_cls(
                f"CSIS request failed: {type(err).__name__} on {method} {_redact(url)}"
            ) from None

    @staticmethod
    def _check_status(response: requests.Response) -> None:
        """Raise the SDK error matching a 4xx/5xx status, with the response body."""
        status = response.status_code
        if status < 400:
            return
        # GCS gives the reason for a 403 in the body (expired URL, network policy).
        message = (
            f"HTTP {status} from {_redact(response.url)}: "
            f"{response.text.strip()[:500]}"
        )
        if status >= 500:
            raise ProviderApiServerError(message)
        raise _STATUS_ERRORS.get(status, ProviderApiUnknownError)(message)

    def _get_token(self) -> str:
        now = datetime.now(timezone.utc)
        if self._token and self._token_expires_at and now < self._token_expires_at:
            return self._token

        response = self._send(
            "POST",
            TOKEN_URL,
            data={
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "scope": FEED_SCOPE,
            },
        )
        if not response.ok:
            # OAuth2 error reason (e.g. 'invalid_client') is only in the body.
            raise CSISAuthError(
                f"CSIS token request failed with HTTP {response.status_code}: "
                f"{response.text.strip()[:500]}"
            )
        try:
            payload = response.json()
        except ValueError as err:
            raise ProviderApiInvalidResponseError(
                "CSIS token response is not JSON."
            ) from err
        token = payload.get("access_token")
        if not token:
            raise CSISAuthError("CSIS token response has no 'access_token'.")

        expires_in = int(payload.get("expires_in", DEFAULT_TOKEN_TTL_SECONDS))
        margin = min(TOKEN_REFRESH_MARGIN_SECONDS, expires_in)
        self._token = token
        self._token_expires_at = now + timedelta(seconds=expires_in - margin)
        return token

    def fetch_feed(self, feed_type: str) -> list[str]:
        """Download a feed and return its non-empty NDJSON lines (parsed per row
        by the caller, so one bad line doesn't discard the feed)."""
        response = self._send(
            "GET",
            f"{API_BASE_URL}/feeds/1.0/feed/{feed_type}",
            headers={
                "Authorization": f"Bearer {self._get_token()}",
                "Accept": "application/json",
            },
            allow_redirects=False,
        )
        if response.is_redirect or response.is_permanent_redirect:
            # Signed GCS URL: rejects requests carrying the CSIS Authorization header.
            response = self._send("GET", response.headers["Location"])
        self._check_status(response)

        try:
            text = gzip.decompress(response.content).decode("utf-8")
        except (OSError, EOFError, zlib.error, UnicodeDecodeError) as err:
            raise ProviderApiInvalidResponseError(
                f"CSIS '{feed_type}' feed is not gzip UTF-8: {err}"
            ) from err
        return [line for line in text.splitlines() if line.strip()]
