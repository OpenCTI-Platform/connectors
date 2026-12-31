"""HTTP client of the two Automatio API tools the connector uses.

- `POST /api/v1/tools/web_read_url`: the title and the text of a web page;
- `POST /api/v1/tools/web_screenshot`: a picture of a web page.
"""

import copy
from typing import Any, TypeVar
from urllib.parse import urlsplit

import requests
from automatio_client.models import PageScreenshot, PageText
from connectors_sdk import ApiClientError, BaseClientApi
from pydantic import BaseModel, ValidationError

TOOLS_PATH = "/api/v1/tools"
MAX_PICTURE_BYTES = 10 * 1024 * 1024
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"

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


def _status_only(error: ApiClientError, path: str) -> ApiClientError:
    """A copy of an API error that holds the HTTP status only.

    The SDK errors keep the response body, and an excerpt of it in the exception
    chain. The copy has the same class, no body and no chain.
    """
    clean = copy.copy(error)
    clean.args = (f"HTTP {error.status_code} on POST {path}",)
    clean.response_body = None
    clean.__cause__ = None
    clean.__context__ = None
    return clean


class AutomatioClient(BaseClientApi):
    """Client of the Automatio API.

    Every error it raises is an `ApiClientError` that holds the HTTP status or
    the type of the failure at most: never the API key, never the response.
    """

    def __init__(self, base_url: str, api_key: str):
        """Create the client.

        Args:
            base_url: The Automatio base URL.
            api_key: The Automatio API key.
        """
        # No automatic retry: every answered request can cost credits, and the
        # SDK would wait for the whole `Retry-After` of a 429. A failed
        # enrichment is reported and can be run again.
        super().__init__(base_url=base_url, timeout=120, max_retries=0)
        self._api_key = api_key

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
        parsed: Any = None
        try:
            response = self._raw_request("POST", path, json=body, allow_redirects=False)
            if response.status_code == 400:
                raise AutomatioUnreadablePageError("", status_code=400)
            if 300 <= response.status_code < 400:
                raise ApiClientError("", status_code=response.status_code)
            if not response.ok:
                self._raise_for_status(response, "POST", path)
            parsed = self._parse_response(response)
        except ApiClientError as err:
            failure = _status_only(err, path)
        except (requests.RequestException, ValueError) as err:
            failure = AutomatioTransportError(type(err).__name__)
        # Raised outside the `except` blocks: the error has no chain, so the
        # original exception and its text never reach the logs.
        if failure is not None:
            raise failure
        try:
            return model.model_validate(parsed["data"])
        except (ValidationError, KeyError, TypeError):
            pass
        raise ApiClientError(
            f"Unexpected response format on POST {path}",
            status_code=response.status_code,
        )

    def _download_picture(self, url: str) -> bytes:
        """Download the picture from the storage of Automatio.

        The storage is another host, so the request is made outside the API
        session: it does not carry the API key.
        """
        failure: str | None = None
        content = b""
        try:
            if urlsplit(url).scheme != "https":
                raise ValueError("not https")
            with requests.get(
                url, timeout=60, allow_redirects=False, stream=True
            ) as response:
                if response.status_code != 200:
                    failure = f"HTTP {response.status_code}"
                else:
                    for chunk in response.iter_content(chunk_size=65536):
                        content += chunk
                        if len(content) > MAX_PICTURE_BYTES:
                            failure = "the picture is too large"
                            break
        except (requests.RequestException, ValueError) as err:
            failure = type(err).__name__
        if failure is None and not content.startswith(PNG_SIGNATURE):
            failure = "not a PNG picture"
        if failure is not None:
            raise ApiClientError(f"Picture download failed ({failure})")
        return content
