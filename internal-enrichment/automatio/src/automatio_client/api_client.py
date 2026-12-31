"""HTTP client of the two Automatio API tools the connector uses.

- `POST /api/v1/tools/web_read_url`: the title and the text of a web page;
- `POST /api/v1/tools/web_screenshot`: a picture of a web page.
"""

import json
from collections.abc import Iterable
from typing import Any, TypeVar
from urllib.parse import urlsplit

import requests
from automatio_client.models import PageScreenshot, PageText
from automatio_client.png import is_whole_png
from connectors_sdk import (
    ApiClientError,
    ApiForbiddenError,
    ApiNotFoundError,
    ApiRateLimitError,
    ApiServerError,
    ApiUnauthorizedError,
    BaseClientApi,
)
from pydantic import BaseModel, ValidationError

TOOLS_PATH = "/api/v1/tools"
# More than any answer or picture of the API. The body is read piece by piece, so
# nothing larger is ever held in memory.
MAX_BODY_BYTES = 10 * 1024 * 1024

ModelT = TypeVar("ModelT", bound=BaseModel)


class AutomatioTransportError(ApiClientError):
    """The request did not complete (connection, TLS, timeout, proxy...).

    It holds the type of the failure (`ConnectionError`, `Timeout`...) and
    nothing else: the exception of `requests` can carry text taken from the
    network, so it is neither kept nor chained.
    """

    def __init__(self, failure_type: str) -> None:
        """Create the error from the class name of the failure."""
        super().__init__(f"Request failed ({failure_type})")


class AutomatioUnreadablePageError(ApiClientError):
    """Automatio cannot open this address (HTTP 400): there is no such site, for example."""


ERROR_CLASSES: dict[int, type[ApiClientError]] = {
    400: AutomatioUnreadablePageError,
    401: ApiUnauthorizedError,
    403: ApiForbiddenError,
    404: ApiNotFoundError,
    429: ApiRateLimitError,
}


def _status_error(status: int, path: str) -> ApiClientError:
    """The error of an HTTP status. The body of the answer is not read at all."""
    default = ApiServerError if status >= 500 else ApiClientError
    return ERROR_CLASSES.get(status, default)(
        f"HTTP {status} on POST {path}", status_code=status
    )


def _read_body(response: requests.Response) -> bytes | None:
    """Read a streamed body, `None` when it is larger than `MAX_BODY_BYTES`."""
    body = bytearray()
    for chunk in response.iter_content(chunk_size=65536):
        body += chunk
        if len(body) > MAX_BODY_BYTES:
            return None
    return bytes(body)


class AutomatioClient(BaseClientApi):
    """Client of the Automatio API.

    Every error it raises is an `ApiClientError` that holds the HTTP status or
    the type of the failure at most: never the API key, never the response.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str,
        screenshot_hosts: Iterable[str],
    ):
        """Create the client.

        Args:
            base_url: The Automatio base URL.
            api_key: The Automatio API key.
            screenshot_hosts: The only hosts a screenshot is downloaded from.
        """
        # No automatic retry: every answered request can cost credits, and the
        # SDK would wait for the whole `Retry-After` of a 429. A failed
        # enrichment is reported and can be run again.
        super().__init__(base_url=base_url, timeout=120, max_retries=0)
        self._api_key = api_key
        self._screenshot_hosts = frozenset(screenshot_hosts)

    @property
    def session_headers(self) -> dict[str, str]:
        """Headers sent with every API request. The API key is sent here, never in the URL."""
        return {"Authorization": f"Bearer {self._api_key}"}

    def read_page(self, url: str) -> PageText:
        """Read the title and the text of a web page.

        Raises:
            AutomatioUnreadablePageError: If Automatio cannot open the address.
            ApiClientError: If the request fails.
        """
        return self._call_tool("web_read_url", {"url": url}, PageText)

    def take_screenshot(self, url: str) -> bytes:
        """Take a picture of a web page, as a desktop browser shows it (PNG).

        Raises:
            AutomatioUnreadablePageError: If Automatio cannot open the address.
            ApiClientError: If the request fails or the answer is not a PNG picture.
        """
        body = {"url": url, "device": "desktop", "fullPage": False}
        screenshot = self._call_tool("web_screenshot", body, PageScreenshot)
        return self._download_picture(screenshot.screenshotUrl)

    def _call_tool(
        self, tool: str, body: dict[str, Any], model: type[ModelT]
    ) -> ModelT:
        """Call one tool and return its validated `data`.

        Redirects are not followed, so the key is never sent to another host.
        """
        path = f"{TOOLS_PATH}/{tool}"
        failure: ApiClientError | None = None
        answer: bytes | None = None
        try:
            with self._raw_request(
                "POST", path, json=body, allow_redirects=False, stream=True
            ) as response:
                if response.status_code != 200:
                    failure = _status_error(response.status_code, path)
                else:
                    answer = _read_body(response)
        except (requests.RequestException, ValueError) as err:
            failure = AutomatioTransportError(type(err).__name__)
        # Raised outside the `except` blocks: the error has no chain, so the
        # original exception and its text never reach the logs.
        if failure is not None:
            raise failure
        if answer is None:
            raise ApiClientError(f"The answer is too large on POST {path}")
        try:
            return model.model_validate(json.loads(answer)["data"])
        except (ValidationError, ValueError, KeyError, TypeError, RecursionError):
            pass
        raise ApiClientError(
            f"Unexpected response format on POST {path}", status_code=200
        )

    def _download_picture(self, url: str) -> bytes:
        """Download the picture from the storage of Automatio.

        Only a known storage host is contacted, over https and with no redirect:
        the address comes from an answer, and the connector can run where internal
        services are reachable. The request is made outside the API session, so it
        does not carry the API key.
        """
        failure: str | None = None
        picture: bytes | None = None
        try:
            parts = urlsplit(url)
            # The whole network location is compared: a user name, a password or
            # another port makes it different from the name of the host.
            if (
                parts.scheme != "https"
                or parts.netloc.lower() not in self._screenshot_hosts
            ):
                failure = "not an address of a trusted host"
            else:
                with requests.get(
                    parts.geturl(), timeout=60, allow_redirects=False, stream=True
                ) as response:
                    if response.status_code != 200:
                        failure = f"HTTP {response.status_code}"
                    else:
                        picture = _read_body(response)
                        if picture is None:
                            failure = "the picture is too large"
        except (requests.RequestException, ValueError) as err:
            failure = type(err).__name__
        if failure is None and picture is not None and is_whole_png(picture):
            return picture
        raise ApiClientError(
            f"Picture download failed ({failure or 'not a whole PNG picture'})"
        )
